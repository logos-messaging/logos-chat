use std::collections::HashMap;

use crate::DeliveryService;
use crate::types::{AddressedEnvelope, DeliveryInfo, DeliveryMsgId, PublishReceipt, PublishedId};

/// A Wrapper for a DeliveryService which keeps the delivery tracking state
///
/// Holds every envelope published through it until [`Self::flush`], which core calls once the
/// operation's transaction has committed, or [`Self::discard`] once it was dropped.
///
/// A service that learns a payload's id only after `publish` returns names the payload by its own
/// receipt. This type keeps the message each receipt names, so implementations need not.
#[derive(Debug)]
pub struct TrackedDelivery<T: DeliveryService> {
    inner: T,
    pending: HashMap<PublishReceipt, TrackedMessage>,
    /// In publish order, each with the message whose result its conversation tracks.
    held: Vec<(AddressedEnvelope, Option<TrackedMessage>)>,
}

/// The message a payload carries, kept until the service reports the payload's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedMessage {
    pub convo_id: String,
    pub message_id: String,
}

/// What publishing the held envelopes returned.
#[derive(Debug)]
pub struct Flushed<E> {
    /// Each tracked message's result: its payload's id, or `None` when publishing failed. A
    /// message whose id the service reports later has none yet.
    pub reports: Vec<(TrackedMessage, Option<DeliveryInfo>)>,
    /// Why publishing an envelope no conversation tracks failed, for each that did.
    pub failures: Vec<E>,
}

impl<T: DeliveryService> TrackedDelivery<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            pending: HashMap::new(),
            held: Vec::new(),
        }
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Holds `envelope`, which carries `message_id` in `convo_id`. Its result is reported to
    /// `convo_id` after the flush, or later under a receipt.
    pub fn publish_tracked(
        &mut self,
        envelope: AddressedEnvelope,
        convo_id: &str,
        message_id: &str,
    ) {
        let message = TrackedMessage {
            convo_id: convo_id.into(),
            message_id: message_id.into(),
        };
        self.held.push((envelope, Some(message)));
    }

    /// Publishes every held envelope, in order, a failure included.
    pub fn flush(&mut self) -> Flushed<T::Error> {
        let mut flushed = Flushed {
            reports: Vec::new(),
            failures: Vec::new(),
        };
        for (envelope, tracked) in std::mem::take(&mut self.held) {
            match (self.inner.publish(envelope), tracked) {
                (Ok(PublishedId::Known(delivery_msg_id)), Some(message)) => {
                    flushed
                        .reports
                        .push((message, Some(DeliveryInfo { delivery_msg_id })));
                }
                (Ok(PublishedId::Pending(receipt)), Some(message)) => {
                    self.pending.insert(receipt, message);
                }
                (Ok(_), _) => {}
                (Err(_), Some(message)) => flushed.reports.push((message, None)),
                (Err(e), None) => flushed.failures.push(e),
            }
        }
        flushed
    }

    /// Drops every held envelope, with the transaction that made them.
    pub fn discard(&mut self) {
        self.held.clear();
    }

    /// The message published under `receipt`, for the service's first report under it only.
    pub fn take_tracked(&mut self, receipt: &PublishReceipt) -> Option<TrackedMessage> {
        self.pending.remove(receipt)
    }
}

impl<T: DeliveryService> DeliveryService for TrackedDelivery<T> {
    type Error = T::Error;

    /// Holds `envelope`: a failure to publish it fails the operation, at the flush.
    fn publish(&mut self, envelope: AddressedEnvelope) -> Result<PublishedId, Self::Error> {
        self.held.push((envelope, None));
        Ok(PublishedId::Unknown)
    }

    fn subscribe(&mut self, delivery_address: &str) -> Result<(), Self::Error> {
        self.inner.subscribe(delivery_address)
    }

    fn fetch_messages(
        &mut self,
        delivery_address: &str,
        delivery_msg_ids: &[DeliveryMsgId],
    ) -> Result<(), Self::Error> {
        self.inner
            .fetch_messages(delivery_address, delivery_msg_ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service whose `publish` returns the next of `results`, and records what it published.
    #[derive(Debug, Default)]
    struct Scripted {
        results: Vec<Result<PublishedId, String>>,
        published: Vec<Vec<u8>>,
    }

    impl DeliveryService for Scripted {
        type Error = String;

        fn publish(&mut self, envelope: AddressedEnvelope) -> Result<PublishedId, String> {
            self.published.push(envelope.data);
            self.results.remove(0)
        }

        fn subscribe(&mut self, _: &str) -> Result<(), String> {
            Ok(())
        }

        fn fetch_messages(&mut self, _: &str, _: &[DeliveryMsgId]) -> Result<(), String> {
            Ok(())
        }
    }

    fn envelope(data: &[u8]) -> AddressedEnvelope {
        AddressedEnvelope {
            delivery_address: "group".into(),
            data: data.to_vec(),
        }
    }

    fn message(id: &str) -> TrackedMessage {
        TrackedMessage {
            convo_id: "convo".into(),
            message_id: id.into(),
        }
    }

    #[test]
    fn nothing_goes_out_before_the_flush() {
        let mut delivery = TrackedDelivery::new(Scripted::default());

        delivery.publish(envelope(b"m1")).unwrap();
        delivery.publish_tracked(envelope(b"m2"), "convo", "m2");

        assert!(delivery.get_mut().published.is_empty());
    }

    #[test]
    fn a_discarded_envelope_never_goes_out() {
        let mut delivery = TrackedDelivery::new(Scripted::default());

        delivery.publish(envelope(b"m1")).unwrap();
        delivery.discard();
        let flushed = delivery.flush();

        assert!(delivery.get_mut().published.is_empty());
        assert!(flushed.reports.is_empty() && flushed.failures.is_empty());
    }

    #[test]
    fn a_flush_publishes_every_envelope_in_order_past_a_failure() {
        let id = DeliveryMsgId::from(b"h3".to_vec());
        let mut delivery = TrackedDelivery::new(Scripted {
            results: vec![
                Err("refused".into()),
                Err("refused".into()),
                Ok(PublishedId::Known(id.clone())),
            ],
            ..Default::default()
        });

        delivery.publish(envelope(b"m1")).unwrap();
        delivery.publish_tracked(envelope(b"m2"), "convo", "m2");
        delivery.publish_tracked(envelope(b"m3"), "convo", "m3");
        let flushed = delivery.flush();

        assert_eq!(delivery.get_mut().published, [b"m1", b"m2", b"m3"]);
        assert_eq!(flushed.failures, ["refused"]);
        assert_eq!(
            flushed.reports,
            [
                (message("m2"), None),
                (
                    message("m3"),
                    Some(DeliveryInfo {
                        delivery_msg_id: id
                    })
                ),
            ]
        );
    }

    #[test]
    fn a_receipt_names_its_message_for_one_report() {
        let receipt = PublishReceipt::from(b"r1".to_vec());
        let mut delivery = TrackedDelivery::new(Scripted {
            results: vec![Ok(PublishedId::Pending(receipt.clone()))],
            ..Default::default()
        });

        delivery.publish_tracked(envelope(b"m1"), "convo", "m1");
        let flushed = delivery.flush();

        assert!(flushed.reports.is_empty());
        assert_eq!(delivery.take_tracked(&receipt), Some(message("m1")));
        assert!(
            delivery.take_tracked(&receipt).is_none(),
            "a repeated report"
        );
    }
}

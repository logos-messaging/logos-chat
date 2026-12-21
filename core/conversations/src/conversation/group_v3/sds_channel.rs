use std::collections::HashMap;
use std::time::Duration;

use openmls::group::MlsGroup;
use sds::{Channel, Config, Event, SDSRecord, StartPoint};
use tracing::{debug, warn};

use crate::conversation::ConversationId;
use crate::errors::SendError;
use crate::kv::ScopedKvStore;
use crate::service_context::ServiceContext;
use crate::{
    ChatError, DeliveryInfo, DeliveryMsgId, DeliveryService as _, ExternalServices,
    IdentityProvider as _, Observation,
};

use super::payloads::{EncryptedSdsMessage, GroupV3Packet, ReceivedGroupV3Packet, message_id_for};
use super::sds_fs::ReliabilityKeys;
use super::sds_store::{self, ScopedLog};
use super::send::Outgoing;
use super::{debug_events, delivery_address_from_id};

pub(super) const SDS_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// The longest delivery id kept as a retrieval hint, so a full header still encrypts under
/// `MAX_ENCRYPTED_HEADER_LEN`. A message without a hint can't be fetched: a member missing it waits
/// for the sender's resend or gives up after the dependency timeout.
const MAX_RETRIEVAL_HINT_LEN: usize = 256;

/// The longest MLS group id we join. Every encrypted header carries it, hex-encoded, as the SDS
/// channel id; ours are 16 bytes.
pub(super) const MAX_GROUP_ID_LEN: usize = 32;

/// GroupV3's packets over SDS: orders, resends and fetches them, and hands back what SDS sends.
pub(super) struct SdsChannel {
    channel: Channel<ScopedLog>,
    /// The commit that added us, `None` for the group's creator.
    start: Option<StartPoint>,
    convo_id: ConversationId,
    keys: ReliabilityKeys,
    /// Each of our messages SDS may still resend, as first sent, so a resend keeps the key of the
    /// epoch it was sent in. Dropped once SDS reports it acknowledged or given up.
    sent: HashMap<String, EncryptedSdsMessage>,
}

/// What a receive or a tick changed, for GroupV3 to act on.
#[derive(Default)]
pub(super) struct SdsOutput {
    /// Messages SDS newly buffered, waiting on their history.
    pub(super) buffered: Vec<ReceivedGroupV3Packet>,
    /// Messages SDS released, in order.
    pub(super) released: Vec<ReceivedGroupV3Packet>,
    /// Messages SDS sends: resends, repairs and syncs.
    pub(super) outgoing: Vec<Outgoing>,
    pub(super) observations: Vec<Observation>,
}

impl SdsChannel {
    pub(super) fn new<S: ExternalServices>(
        cx: &ServiceContext<S>,
        convo_id: &str,
        start: Option<StartPoint>,
        keys: ReliabilityKeys,
    ) -> Result<Self, ChatError> {
        let config = Self::config(cx, convo_id, start.clone());
        Ok(Self {
            channel: Channel::with_storage(config, ScopedLog::default())
                .map_err(ChatError::generic)?,
            start,
            convo_id: convo_id.to_owned(),
            keys,
            sent: HashMap::new(),
        })
    }

    /// The channel [`Self::store`] last wrote into the group's scope.
    pub(super) fn load<S: ExternalServices>(
        cx: &ServiceContext<S>,
        kv: ScopedKvStore<'_>,
        convo_id: &str,
    ) -> Result<Self, ChatError> {
        let (start, state) = sds_store::load_channel(kv)?;
        let config = Self::config(cx, convo_id, start.clone());
        Ok(Self {
            channel: Channel::restore(config, ScopedLog::load(kv)?, state)
                .map_err(ChatError::generic)?,
            start,
            convo_id: convo_id.to_owned(),
            keys: sds_store::load_keys(kv)?,
            sent: sds_store::load_sent(kv)?,
        })
    }

    fn config<S: ExternalServices>(
        cx: &ServiceContext<S>,
        convo_id: &str,
        start: Option<StartPoint>,
    ) -> Config {
        // The signer, not the account: two installations of one account would drop each other's
        // messages as their own.
        let mut config = Config::new(cx.mls_identity.signer_key().to_string(), convo_id);
        config.repair = None;
        config.start = start;
        config
    }

    /// Writes the channel into the group's scope: the log entries that changed, and the rest
    /// whole.
    pub(super) fn store(&mut self, kv: ScopedKvStore<'_>) -> Result<(), ChatError> {
        self.channel.storage_mut().store(kv)?;
        sds_store::store_channel(kv, self.start.as_ref(), self.channel.state())?;
        sds_store::store_keys(kv, &self.keys)?;
        sds_store::store_sent(kv, &self.sent)
    }

    /// Moves the reliability keys to `group`'s epoch. Call once per merged commit.
    pub(super) fn advance_keys<S: ExternalServices>(
        &mut self,
        cx: &ServiceContext<S>,
        group: &MlsGroup,
    ) {
        if let Err(e) = self.keys.advance(group, &cx.crypto) {
            warn!(convo = %self.convo_id, error = %e, "failed to advance the sds reliability keys");
        }
    }

    /// The GroupInfo extension a Welcome into `group`'s next epoch carries.
    pub(super) fn joiner_keys_extension(
        &self,
        group: &MlsGroup,
    ) -> Result<openmls::extensions::Extension, ChatError> {
        self.keys
            .joiner_extension(group.epoch().as_u64())
            .map_err(ChatError::generic)
    }

    /// Logs `packet`, and returns its place in the channel and the message to publish. An error
    /// means it will not reach anyone: SDS did not log it, or its header could not be encrypted.
    pub(super) fn send<S: ExternalServices>(
        &mut self,
        cx: &ServiceContext<S>,
        packet: GroupV3Packet,
    ) -> Result<(StartPoint, Outgoing), SendError> {
        let record = self
            .channel
            .send(packet.into_outgoing_message(), now_ms(cx))?;
        let start = StartPoint {
            message_id: record.header.message_id.clone(),
            // `Channel::send` always stamps the header.
            lamport_timestamp: record.header.lamport_timestamp.unwrap_or_default(),
        };
        let message_id = record.header.message_id.clone();
        let message = EncryptedSdsMessage::encrypt(record, &self.keys)
            .map_err(|e| SendError::EncryptHeader(e.to_string()))?;
        self.sent.insert(message_id.clone(), message.clone());
        Ok((start, Outgoing::Logged(message_id, message)))
    }

    /// Processes an inbout message with SDS.
    /// A message refused based on SDS criterial logs a warning rather tha emitting an error.
    pub(super) fn receive<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        message: EncryptedSdsMessage,
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<SdsOutput, ChatError> {
        let mut output = SdsOutput::default();
        // Not ours to read: an outsider's, or encrypted under a key we never held or dropped.
        let record = match message.decrypt(&self.keys) {
            Ok(record) => record,
            Err(e) => {
                debug!(convo = %self.convo_id, error = %e, "dropping an sds message we cannot decrypt");
                return Ok(output);
            }
        };
        // SDS keeps the first record under an id, so a forged one would cause a real message to be dropped.
        if let Some(content) = &record.content
            && message_id_for(content) != record.header.message_id
        {
            warn!(convo = %self.convo_id, "dropping a record whose content does not match its id");
            return Ok(output);
        }
        // A sync carries no message, so it has no steps to report.
        let message_id = record
            .content
            .is_some()
            .then(|| record.header.message_id.clone());
        output
            .observations
            .extend(debug_events::sds_received(&record, delivery_info));

        let arriving = record
            .content
            .as_ref()
            .and_then(|c| GroupV3Packet::from_sds_content(&record.header.message_id, c).ok());

        let retrieval_hint = delivery_info.and_then(|info| self.kept_hint(&info.delivery_msg_id));
        match self.channel.receive(record, retrieval_hint, now_ms(cx)) {
            Ok(events) => self.handle_events(cx, events, arriving, &mut output),
            // A peer's record SDS refuses is dropped, like a released message that fails.
            Err(e) => {
                warn!(convo = %self.convo_id, error = %e, "sds refused a record");
                output
                    .observations
                    .extend(message_id.and_then(|id| debug_events::sds_ignored_for_error(id, &e)));
            }
        }
        Ok(output)
    }

    pub(super) fn tick<S: ExternalServices>(&mut self, cx: &mut ServiceContext<S>) -> SdsOutput {
        let events = self.channel.tick(now_ms(cx), &mut rand_0_10::rng());
        let mut output = SdsOutput::default();
        self.handle_events(cx, events, None, &mut output);
        output
    }

    /// Keeps the id the delivery service learned for `message_id` as its retrieval hint.
    pub(super) fn handle_delivery_report(
        &mut self,
        message_id: &str,
        info: &DeliveryInfo,
    ) -> Result<(), ChatError> {
        self.keep_retrieval_hint(message_id, &info.delivery_msg_id)
            .map_err(ChatError::generic)
    }

    /// Act on SDS events in order: a released or buffered message, and a message SDS sends, are
    /// handed back. A failure warns and moves on to the next event.
    /// What SDS reports missing is fetched in one ask, once every event is handled.
    fn handle_events<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        events: Vec<Event>,
        mut arriving: Option<ReceivedGroupV3Packet>,
        output: &mut SdsOutput,
    ) {
        let observations = &mut output.observations;
        let mut to_fetch = Vec::new();
        for event in events {
            match event {
                Event::MessageReady {
                    message_id,
                    content,
                    ..
                } => match GroupV3Packet::from_sds_content(&message_id, &content) {
                    Ok(received) => output.released.push(received),
                    Err(e) => {
                        warn!(convo = %self.convo_id, error = %e, "dropping released message");
                        observations.push(debug_events::sds_released(&message_id, &Err(e)));
                    }
                },
                Event::Resend(record) => {
                    observations.push(debug_events::sds_resent(&record));
                    output.outgoing.extend(self.as_first_sent(record));
                }
                // Repair is off. A repaired record would need its first encryption too.
                Event::Repair(record) => output.outgoing.extend(self.as_first_sent(record)),
                // SDS logs no sync message, so it has no hint to keep.
                Event::Sync(record) => match EncryptedSdsMessage::encrypt(record, &self.keys) {
                    Ok(message) => {
                        let env = message.into_envelope(self.convo_id.clone());
                        output.outgoing.push(Outgoing::Plain(env));
                    }
                    Err(e) => {
                        warn!(convo = %self.convo_id, error = %e, "failed to encrypt sds sync");
                    }
                },
                Event::MessageAcknowledged { message_id } => {
                    self.sent.remove(&message_id);
                    observations.push(Observation::Delivered(message_id))
                }
                Event::MessageBuffered {
                    message_id,
                    missing_dependencies,
                    buffered_dependencies,
                    ..
                } => {
                    // SDS buffers only the message that just arrived.
                    if let Some(packet) = arriving.take() {
                        output.buffered.push(packet);
                    }
                    observations.push(debug_events::sds_buffered(
                        message_id,
                        &missing_dependencies,
                        &buffered_dependencies,
                    ));
                    to_fetch.extend(
                        missing_dependencies
                            .into_iter()
                            .filter_map(|entry| entry.retrieval_hint)
                            .map(DeliveryMsgId::from),
                    );
                }
                // A sync is never buffered, so this is the only report of what it shows missing.
                Event::SyncNamesMissing {
                    missing_dependencies,
                    ..
                } => to_fetch.extend(
                    missing_dependencies
                        .into_iter()
                        .filter_map(|entry| entry.retrieval_hint)
                        .map(DeliveryMsgId::from),
                ),
                Event::MessageIgnored { message_id, reason } => {
                    observations.push(debug_events::sds_ignored(message_id, reason))
                }
                Event::Lost { message_id, reason } => {
                    observations.push(debug_events::sds_lost(message_id, reason))
                }
                Event::SendFailed { message_id } => {
                    self.sent.remove(&message_id);
                    observations.push(debug_events::sds_send_failed(message_id))
                }
            }
        }
        observations.extend(self.fetch_missing(cx, to_fetch));
    }

    /// Asks the delivery service for the payloads `delivery_msg_ids` name. A failure only warns, as
    /// the next report naming them asks again.
    fn fetch_missing<S: ExternalServices>(
        &self,
        cx: &mut ServiceContext<S>,
        delivery_msg_ids: Vec<DeliveryMsgId>,
    ) -> Option<Observation> {
        if delivery_msg_ids.is_empty() {
            return None;
        }
        if let Err(e) = cx
            .ds
            .fetch_messages(&delivery_address_from_id(&self.convo_id), &delivery_msg_ids)
        {
            warn!(convo = %self.convo_id, error = %e, "failed to fetch missing messages");
            return Some(debug_events::sds_fetch_failed(delivery_msg_ids));
        }
        None
    }

    /// `message` with junk for content, its header decrypted and re-encrypted under our key.
    #[cfg(feature = "test-support")]
    pub(super) fn forge_content(
        &self,
        message: EncryptedSdsMessage,
    ) -> Result<crate::AddressedEnvelope, ChatError> {
        let mut record = message.decrypt(&self.keys).map_err(ChatError::generic)?;
        record.content = Some(b"junk".to_vec());
        let message =
            EncryptedSdsMessage::encrypt(record, &self.keys).map_err(ChatError::generic)?;
        Ok(message.into_envelope(self.convo_id.clone()))
    }

    /// A record SDS sends again, exactly as first sent.
    fn as_first_sent(&self, record: SDSRecord) -> Option<Outgoing> {
        let message_id = record.header.message_id;
        let Some(message) = self.sent.get(&message_id).cloned() else {
            warn!(convo = %self.convo_id, %message_id, "no sent copy kept to send again");
            return None;
        };
        Some(Outgoing::Logged(message_id, message))
    }

    /// Publishes a message SDS logged, and gives it the id the delivery service returned as its
    /// retrieval hint, which later histories name it by. An id the service reports later comes
    /// through `handle_delivery_report`.
    pub(super) fn publish_record<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        message_id: &str,
        message: EncryptedSdsMessage,
    ) -> Result<(), SendError> {
        let env = message.into_envelope(self.convo_id.clone());
        let published = cx
            .ds
            .publish_tracked(env, &self.convo_id, message_id)
            .map_err(|e| SendError::Delivery(e.to_string()))?;

        let Some(delivery_msg_id) = published else {
            return Ok(());
        };
        if let Err(e) = self.keep_retrieval_hint(message_id, &delivery_msg_id) {
            warn!(convo = %self.convo_id, error = %e, "failed to keep the retrieval hint");
        }
        Ok(())
    }

    /// Keeps `delivery_msg_id` as `message_id`'s retrieval hint, unless it is too long to keep
    /// every header under the encrypted-header limit.
    fn keep_retrieval_hint(
        &mut self,
        message_id: &str,
        delivery_msg_id: &DeliveryMsgId,
    ) -> Result<(), sds::Error> {
        match self.kept_hint(delivery_msg_id) {
            Some(hint) => self.channel.set_retrieval_hint(message_id, hint),
            None => Ok(()),
        }
    }

    /// `delivery_msg_id` as a retrieval hint, or `None` if it is too long to keep.
    fn kept_hint(&self, delivery_msg_id: &DeliveryMsgId) -> Option<Vec<u8>> {
        let hint = delivery_msg_id.as_bytes();
        if hint.len() > MAX_RETRIEVAL_HINT_LEN {
            warn!(convo = %self.convo_id, len = hint.len(), "not keeping an oversized retrieval hint");
            return None;
        }
        Some(hint.to_vec())
    }
}

fn now_ms<S: ExternalServices>(cx: &ServiceContext<S>) -> u64 {
    cx.clock.now().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use sds::{HistoryEntry, OutgoingMessage};

    use super::*;

    #[test]
    fn a_header_full_of_the_longest_kept_hints_still_encrypts() {
        let long = |c: char| c.to_string().repeat(128);
        let config = Config::new(long('s'), "c".repeat(2 * MAX_GROUP_ID_LEN));
        let entries = config.max_causal_history;
        let mut channel = Channel::new(config).unwrap();
        let mut record = channel
            .send(
                OutgoingMessage {
                    message_id: long('m'),
                    content: b"content".to_vec(),
                    retrieval_hint: None,
                },
                0,
            )
            .unwrap();
        assert!(record.header.bloom_filter.is_some());
        record.header.causal_history = (0..entries)
            .map(|_| HistoryEntry {
                message_id: long('h'),
                retrieval_hint: Some(vec![0; MAX_RETRIEVAL_HINT_LEN]),
                sender_id: Some(long('s')),
            })
            .collect();

        let keys = ReliabilityKeys::for_test(1, 1..=1);
        assert!(EncryptedSdsMessage::encrypt(record, &keys).is_ok());
    }
}

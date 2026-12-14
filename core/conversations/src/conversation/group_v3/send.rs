use openmls::framing::MlsMessageOut;
use sds::StartPoint;
use std::time::Duration;

use tracing::warn;

use crate::errors::SendError;
use crate::service_context::{ConvoContext, ServiceContext};
use crate::{
    AddressedEnvelope, DeliveryService as _, ExternalServices, IdentityProvider as _, MessageId,
};

use super::payloads::{GroupV3External, GroupV3FrameType, GroupV3Header, GroupV3Packet};
use super::{Frame, GroupV3Convo, delivery_address_from_id, recovery_convo_id, trace};

impl GroupV3Convo {
    /// Primary entry point to putting a Frame into the conversation.
    ///
    /// EncodeFrame -> MlsEncrypt -> SDS -> Wrap in Envelope
    pub(super) fn send_frame<S: ExternalServices>(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        frame: Frame,
    ) -> Result<MessageId, SendError> {
        let is_post = matches!(frame.payload, Some(GroupV3FrameType::Content(_)));
        let message_id = self.encrypt_and_send(cx, frame)?;

        if is_post {
            trace::sent(self, &message_id);
        }
        Ok(message_id)
    }

    fn encrypt_and_send<S: ExternalServices>(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        frame: Frame,
    ) -> Result<MessageId, SendError> {
        let mls_message = self.mls_group.create_message(
            &cx.mls(),
            &cx.services.mls_identity,
            frame.encode().as_slice(),
        )?;

        self.send_mls_msg(cx.services, mls_message)
            .map(|start_point| start_point.message_id)
    }

    /// Sends the pending commit through SDS. Returns the commit's place in the SDS channel, where a
    /// member it adds starts. The commit stays pending until `defer_pending_commit`; on failure it
    /// is discarded.
    pub(super) fn send_pending_commit<S: ExternalServices>(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        commit_msg: MlsMessageOut,
    ) -> Result<StartPoint, SendError> {
        self.send_mls_msg(cx.services, commit_msg)
            .inspect_err(|_| self.discard_pending_commit(cx.kv))
    }

    fn send_mls_msg<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        mls_msg: MlsMessageOut,
    ) -> Result<StartPoint, SendError> {
        let header = GroupV3Header::new(cx.mls_identity.signer_key(), &self.epoch_data);
        let packet = GroupV3Packet::from_mls_message(header, mls_msg)?;

        self.channel.send(cx, packet)
    }

    /// Hands our beacon to delivery once it is due. A failure is reported back and retried on a
    /// later tick, rather than failing the operation that changed the epoch.
    pub(super) fn send_beacon<S: ExternalServices>(&mut self, cx: &mut ServiceContext<S>) {
        let Some(beacon) = self.beacons.due(cx.clock.now()) else {
            return;
        };
        let message_id = beacon_message_id(beacon.epoch);
        let env = self.external_envelope(GroupV3External::beacon(beacon.clone()));
        cx.ds.publish_tracked(env, &self.convo_id, &message_id);
        self.beacons.sending();
    }

    /// Takes delivery's result for our beacon of `epoch`.
    pub(super) fn beacon_reported(&mut self, epoch: u64, delivered: bool, now: Duration) {
        if delivered {
            self.beacons.delivered(epoch);
        } else {
            warn!(convo = %self.convo_id, epoch, "beacon not sent");
            self.beacons.failed(epoch, now);
        }
    }

    /// Sends a frame outside SDS, under the recovery convo id: nothing orders or resends it, and a
    /// forked member must still be able to read it.
    pub(super) fn publish_external<S: ExternalServices>(
        &self,
        cx: &mut ServiceContext<S>,
        frame: GroupV3External,
    ) -> Result<(), SendError> {
        Self::publish_envelope(cx, self.external_envelope(frame))
    }

    fn external_envelope(&self, frame: GroupV3External) -> AddressedEnvelope {
        AddressedEnvelope::new(
            delivery_address_from_id(&self.convo_id),
            recovery_convo_id(&self.convo_id),
            frame.encode(),
        )
    }

    pub(super) fn publish_envelope<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        env: AddressedEnvelope,
    ) -> Result<(), SendError> {
        cx.ds
            .publish(env)
            .map_err(|e| SendError::Delivery(e.to_string()))
            .map(drop)
    }
}

/// The id our beacon of `epoch` is tracked under while delivery has it. No SDS message id has a `/`.
fn beacon_message_id(epoch: u64) -> String {
    format!("beacon/{epoch}")
}

/// The epoch of the beacon `message_id` names, if it names one.
pub(super) fn beacon_epoch(message_id: &str) -> Option<u64> {
    message_id.strip_prefix("beacon/")?.parse().ok()
}

mod direct;
pub mod group_v1;
mod group_v2;
mod group_v3;
pub mod mls_extensions;
pub(crate) mod mls_groups;
pub(crate) mod mls_storage;
pub(crate) mod mls_trace;
mod mls_utils;

pub use crate::errors::ChatError;
use crate::identity::{Signer, SignerKey, SignerRef};
use crate::outcomes::ConvoOutcome;
use crate::service_context::{ConvoContext, ExternalServices, ServiceContext};
use crate::types::{ConvoMetadata, DebugData, DeliveryInfo};
use crate::utils::{blake2b_hex, hash_size};
pub use direct::convo_types::*;
pub use group_v1::GroupV1Convo;
pub use group_v2::{GroupV2Convo, GroupV2Frame, GroupV2Payload};
pub use group_v3::GroupV3Convo;
#[cfg(any(test, feature = "test-support"))]
pub use group_v3::inspect as group_v3_wire;

pub type ConversationId = String;
pub type ConversationIdRef<'a> = &'a str;

/// Tells apart the payloads a conversation receives under its additional convo ids. Each
/// conversation type picks its own; opaque to `Core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PayloadTag(pub u8);

/// Identifies one message within a conversation, as carried by the
/// causal-history envelope. Handed back by a send so a caller can match later
/// observations — acknowledgements, gaps — to the message that produced them.
pub type MessageId = String;

/// Identifies one frame of a conversation: a hash of the frame as it travels,
/// which its sender and every receiver hold, whether they can read it or not.
pub(crate) type FrameId = String;

pub(crate) fn frame_id(encoded: &[u8]) -> FrameId {
    blake2b_hex::<hash_size::FrameId>(&[b"logos-chat|frame_id|".as_slice(), encoded])
}

/// Behaviour shared by every conversation kind.
///
/// An operation takes a [`ConvoContext`]: the services, and this conversation's scope in the store.
/// The conversation opens its transactions over it, and publishes a frame only once the
/// transaction holding its state has committed.
pub(crate) trait Convo<S: ExternalServices>:
    Identified + Typed + Debuggable + HasStatus + ConvoBase + Send
{
    /// Encrypt and publish `content`, returning the id assigned to it.
    fn send_content(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        content: &[u8],
    ) -> Result<MessageId, ChatError>;

    /// Decrypts and processes an incoming payload
    ///
    /// Returns the [`ConvoOutcome`] describing what the frame produced, with no
    /// `Content` for protocol-only frames (placeholders, MLS commits). Errors
    /// only on decryption or frame-parsing failure.
    fn handle_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        enc: &[u8],
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<ConvoOutcome, ChatError>;

    /// Advances any time-driven protocol work (de-mls consensus deadlines) and
    /// reports what it observed, mirroring [`Self::handle_frame`].
    fn wakeup(&mut self, cx: &mut ConvoContext<'_, S>) -> Result<ConvoOutcome, ChatError>;

    /// Takes the id the delivery service learned, after `publish` returned, for the payload
    /// that carried `message_id`.
    fn handle_delivery_report(
        &mut self,
        message_id: &str,
        info: &DeliveryInfo,
    ) -> Result<(), ChatError>;

    // Defaults below: a conversation overrides only what it uses.

    /// Ids this conversation also receives payloads under, each with the tag its payloads are
    /// handed back with. Not conversations of their own.
    fn additional_convo_ids(&self) -> Vec<(ConversationId, PayloadTag)> {
        Vec::new()
    }

    /// Handles a payload sent under one of [`Self::additional_convo_ids`].
    fn handle_additional_payload(
        &mut self,
        _cx: &mut ConvoContext<'_, S>,
        _tag: PayloadTag,
        _payload: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().into(),
            "Additional payload".into(),
        ))
    }
}

/// Base functionality for every conversation kind.
///
/// Separate from [`Convo`] because these take no [`ConvoContext`]: a type
/// implements `Convo<S>` for every `S`, so reaching them through it needs a
/// turbofish.
pub(crate) trait ConvoBase {
    /// Each current signer, self included.
    fn signers(&self) -> Result<Vec<Signer>, ChatError>;

    /// Each signer this conversation invited and the group has not committed
    /// yet. Covers only invites [`GroupConvo::add_signer`] made here, and is empty for
    /// a conversation kind whose add takes effect within that call.
    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError>;

    /// Whether the local identity may currently submit content: it is still a
    /// signer of this (loaded) conversation with send rights.
    ///
    /// This is the "can submit new content" capability, kept deliberately
    /// separate from whether the conversation merely *exists* — see
    /// [`Core::can_send`](crate::Core::can_send) /
    /// [`Core::can_receive`](crate::Core::can_receive). Send permission
    /// (read-only / broadcast conversations) will refine this once roles carry
    /// that distinction; today it reflects live membership.
    fn can_send(&self) -> bool;

    // All GroupConvos MUST return ConvoMetadata
    // the return type is Option<_> to support legacy ConvoTypes which
    // are being phased out.
    fn metadata(&self) -> Option<ConvoMetadata>;
}

/// Group-only operations.
pub(crate) trait GroupConvo<S: ExternalServices>: Convo<S> + std::fmt::Debug + Send {
    fn add_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        signer: &[SignerKey],
    ) -> Result<(), ChatError>;

    /// Remove signers from the group, naming them by signer (installation) id
    /// exactly as [`Self::add_signer`] does.
    fn remove_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        signer: &[SignerRef],
    ) -> Result<(), ChatError>;

    /// Ask to be re-added after a fork. `next_answerer` asks the next member.
    fn request_readd(
        &mut self,
        _cx: &mut ConvoContext<'_, S>,
        _next_answerer: bool,
    ) -> Result<usize, ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().into(),
            "Re-add".into(),
        ))
    }

    /// The message in the envelope `data` with junk for content, its header decrypted and
    /// re-encrypted under our key, as a member who saw it could send.
    #[cfg(feature = "test-support")]
    fn forge_content(&self, _data: &[u8]) -> Result<crate::AddressedEnvelope, ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().into(),
            "Forge content".into(),
        ))
    }

    /// Remove and add `signer` in one commit, unasked, as an attacker could.
    #[cfg(feature = "test-support")]
    fn force_readd(
        &mut self,
        _cx: &mut ConvoContext<'_, S>,
        _signer: SignerRef,
    ) -> Result<(), ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().into(),
            "Re-add".into(),
        ))
    }
}

pub(crate) trait Identified {
    fn id(&self) -> ConversationIdRef<'_>;
}

pub(crate) trait Typed {
    /// Never changes once released. Stored conversations name their type with it.
    fn type_name(&self) -> &'static str;
}

/// How a conversation is doing, as an app needs to know it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ConvoStatus {
    /// No known problem.
    #[default]
    Healthy,
    /// The conversation temporarily is not available for making changes. This could
    /// be due to a network sync, or other protocol requirement.
    Paused,
    /// The protocol can't bring the conversation into a healthy state. It needs to be
    /// repaired before it can be used again.
    NeedsRepair,
    /// The conversation has ended. It cannot be repaired, and will not return to
    /// a Healthy status
    Closed,
}

pub(crate) trait HasStatus {
    /// Default implementation assumes healthy.
    fn status(&self) -> ConvoStatus {
        ConvoStatus::Healthy
    }
}

pub(crate) trait Debuggable {
    /// What the conversation reports about itself for debugging, under its own names.
    fn debug_data(&self) -> DebugData;
}

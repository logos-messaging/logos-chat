//! What each `StateOps` call does unless a state overrides it.
use crate::conversation::MessageId;
use crate::service_context::ServiceContext;
use crate::{ChatError, ExternalServices, SignerKey, SignerRef};

use super::super::{Frame, GroupV3ConvoData};
use super::StateUpdate;

pub(super) fn add_signer<S: ExternalServices>(
    data: &mut GroupV3ConvoData,
    cx: &mut ServiceContext<S>,
    signers: &[SignerKey],
) -> Result<StateUpdate<()>, ChatError> {
    let Some(invites) = data.stage_add(cx, signers)? else {
        return Ok(StateUpdate::stay(()));
    };
    data.defer_pending_commit(cx, invites)?;
    Ok(StateUpdate::stay(()))
}

pub(super) fn remove_signer<S: ExternalServices>(
    data: &mut GroupV3ConvoData,
    cx: &mut ServiceContext<S>,
    signers: &[SignerRef],
) -> Result<StateUpdate<()>, ChatError> {
    let leaves: Vec<_> = data
        .mls_group
        .members()
        .filter(|m| signers.iter().any(|s| m.signature_key == s.as_bytes()))
        .map(|m| m.index)
        .collect();
    if leaves.is_empty() {
        return Err(ChatError::NotAGroupMember);
    }

    let (commit_msg, _welcome, _) = data
        .mls_group
        .remove_members(&cx.mls_provider, &cx.mls_identity, &leaves)
        .map_err(ChatError::generic)?;

    data.send_pending_commit(cx, commit_msg)?;
    data.defer_pending_commit(cx, vec![])?;
    Ok(StateUpdate::stay(()))
}

pub(super) fn send_content<S: ExternalServices>(
    data: &mut GroupV3ConvoData,
    cx: &mut ServiceContext<S>,
    content: &[u8],
) -> Result<StateUpdate<MessageId>, ChatError> {
    let frame = Frame::from_content(content);
    let message_id = data.send_frame(cx, frame)?;
    Ok(StateUpdate::stay(message_id))
}

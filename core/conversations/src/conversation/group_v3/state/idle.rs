use tracing::info;

use crate::conversation::MessageId;
use crate::service_context::ServiceContext;
use crate::{ChatError, ExternalServices, SignerKey, SignerRef};

use super::{GroupV3ConvoData, Gv3States, StateMeta, StateOps, StateUpdate, SyncState, defaults};

#[derive(PartialEq)]
pub(in super::super) struct IdleState;

impl StateMeta for IdleState {
    fn name(&self) -> &'static str {
        "Idle"
    }

    fn on_enter(&self, _data: &mut GroupV3ConvoData) {
        info!(state = self.name(), "Enter State")
    }

    fn on_exit(&self, _data: &mut GroupV3ConvoData) {
        info!(state = self.name(), "Exit State")
    }

    fn on_sync_change(&self, _data: &mut GroupV3ConvoData, now: &SyncState) -> Option<Gv3States> {
        match now {
            SyncState::Forked { .. } => Some(Gv3States::forked()),
            _ => None,
        }
    }
}

impl<S: ExternalServices> StateOps<S> for IdleState {
    fn add_signer(
        &self,
        data: &mut GroupV3ConvoData,
        cx: &mut ServiceContext<S>,
        signers: &[SignerKey],
    ) -> Result<StateUpdate<()>, ChatError> {
        defaults::add_signer(data, cx, signers)
    }

    fn remove_signer(
        &self,
        data: &mut GroupV3ConvoData,
        cx: &mut ServiceContext<S>,
        signers: &[SignerRef],
    ) -> Result<StateUpdate<()>, ChatError> {
        defaults::remove_signer(data, cx, signers)
    }

    fn send_content(
        &self,
        data: &mut GroupV3ConvoData,
        cx: &mut ServiceContext<S>,
        content: &[u8],
    ) -> Result<StateUpdate<MessageId>, ChatError> {
        defaults::send_content(data, cx, content)
    }
}

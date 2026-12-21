use tracing::info;

use crate::ExternalServices;

use super::{GroupV3ConvoData, Gv3States, StateMeta, StateOps, SyncStatus};

#[derive(PartialEq)]
pub(in super::super) struct ForkedState;

impl StateMeta for ForkedState {
    fn name(&self) -> &'static str {
        "Forked"
    }

    fn on_enter(&self, _data: &mut GroupV3ConvoData) {
        info!(state = self.name(), "Enter State")
    }

    fn on_exit(&self, _data: &mut GroupV3ConvoData) {
        info!(state = self.name(), "Exit State")
    }

    fn on_sync_change(&self, _data: &mut GroupV3ConvoData, _now: &SyncStatus) -> Option<Gv3States> {
        None
    }
}

/// Refuses every op until one is overridden here.
impl<S: ExternalServices> StateOps<S> for ForkedState {}

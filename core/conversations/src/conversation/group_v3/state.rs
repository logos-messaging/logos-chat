//! What the member is doing, as a state machine.
//!
//! ```text
//! state.rs      Gv3States, StateOps, StateMeta, StateUpdate
//! state/
//!   defaults.rs what each op does unless a state overrides it
//!   idle.rs     nothing in the way
//!   forked.rs   verified peers hold another branch
//! ```
//!
//! - `Gv3States::dispatch` is the only way to run an op.
//! - Sync is not a state: it is read from `GroupV3ConvoData::sync`, and a change
//!   is offered to the current state after every op.
//! - No state overrides an op yet, so every call behaves as it did before.

mod defaults;
mod forked;
mod idle;

use forked::ForkedState;
use idle::IdleState;
use tracing::debug;

use crate::conversation::MessageId;
use crate::service_context::ServiceContext;
use crate::{ChatError, ExternalServices, SignerKey, SignerRef};

use super::{GroupV3ConvoData, SyncState};

pub(super) trait StateOps<S: ExternalServices>: StateMeta {
    fn add_signer(
        &self,
        data: &mut GroupV3ConvoData,
        _cx: &mut ServiceContext<S>,
        _signers: &[SignerKey],
    ) -> Result<StateUpdate<()>, ChatError> {
        Err(ChatError::NotAllowedInState {
            convo_id: data.convo_id.clone(),
            op: "add_signer",
            state: self.name(),
        })
    }

    fn remove_signer(
        &self,
        data: &mut GroupV3ConvoData,
        _cx: &mut ServiceContext<S>,
        _signers: &[SignerRef],
    ) -> Result<StateUpdate<()>, ChatError> {
        Err(ChatError::NotAllowedInState {
            convo_id: data.convo_id.clone(),
            op: "remove_signer",
            state: self.name(),
        })
    }

    fn send_content(
        &self,
        data: &mut GroupV3ConvoData,
        _cx: &mut ServiceContext<S>,
        _content: &[u8],
    ) -> Result<StateUpdate<MessageId>, ChatError> {
        Err(self.refuse(data, "send_content"))
    }

    /// The error for an op this state does not support.
    fn refuse(&self, data: &GroupV3ConvoData, op: &'static str) -> ChatError {
        ChatError::NotAllowedInState {
            convo_id: data.convo_id.clone(),
            op,
            state: self.name(),
        }
    }
}

/// What the state machine itself needs from a state.
///
/// - `on_exit` undoes what `on_enter` set up; both run on every move, however it was caused.
/// - Neither can fail or reach services: anything that publishes belongs in an op.
pub(super) trait StateMeta {
    fn name(&self) -> &'static str;
    fn on_enter(&self, data: &mut GroupV3ConvoData);
    fn on_exit(&self, data: &mut GroupV3ConvoData);

    /// The sync state changed during an op; the state to move to, if any.
    fn on_sync_change(&self, data: &mut GroupV3ConvoData, now: &SyncState) -> Option<Gv3States>;
}

/// An operation's result, and the state to move to, if any.
pub(super) struct StateUpdate<T> {
    value: T,
    next: Option<Gv3States>,
}

impl<T> StateUpdate<T> {
    fn stay(value: T) -> Self {
        Self { value, next: None }
    }

    // No op moves the state yet; only sync changes do.
    #[allow(dead_code)]
    fn to(next: Gv3States, value: T) -> Self {
        Self {
            value,
            next: Some(next),
        }
    }
}

#[derive(PartialEq)]
pub(super) enum Gv3States {
    Idle(IdleState),
    // Nothing moves here yet: Idle does not react to a fork.
    #[allow(dead_code)]
    Forked(ForkedState),
}

impl Gv3States {
    /// The state a conversation starts in.
    pub(super) fn initial(data: &mut GroupV3ConvoData) -> Self {
        let state = Self::idle();
        state.meta().on_enter(data);
        state
    }

    fn ops<S: ExternalServices>(&self) -> &dyn StateOps<S> {
        match self {
            Gv3States::Idle(s) => s,
            Gv3States::Forked(s) => s,
        }
    }

    fn meta(&self) -> &dyn StateMeta {
        match self {
            Gv3States::Idle(s) => s,
            Gv3States::Forked(s) => s,
        }
    }

    fn name(&self) -> &'static str {
        self.meta().name()
    }

    fn set_state(&mut self, data: &mut GroupV3ConvoData, state: Gv3States) {
        if *self != state {
            let from = self.name();
            self.meta().on_exit(data);
            *self = state;
            debug!(from, to = self.name(), "groupv3 state changed");
            self.meta().on_enter(data);
        }
    }

    /// Runs `op` on the current state, then applies any move it or a sync change asks for.
    pub(super) fn dispatch<S: ExternalServices, T>(
        &mut self,
        data: &mut GroupV3ConvoData,
        op: impl FnOnce(&dyn StateOps<S>, &mut GroupV3ConvoData) -> Result<StateUpdate<T>, ChatError>,
    ) -> Result<T, ChatError> {
        let before = data.sync.state().clone();

        let result = op(self.ops(), data).map(|update| {
            if let Some(next) = update.next {
                self.set_state(data, next);
            }
            update.value
        });

        // Checked even when the op failed: it may have changed the sync state first.
        let now = data.sync.state().clone();
        if now != before
            && let Some(next) = self.meta().on_sync_change(data, &now)
        {
            self.set_state(data, next);
        }

        result
    }
}

impl Gv3States {
    pub(super) fn idle() -> Self {
        Self::Idle(IdleState)
    }

    pub(super) fn forked() -> Self {
        Self::Forked(ForkedState)
    }
}

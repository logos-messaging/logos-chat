//! Bundles the services a conversation operation needs into one [`ServiceContext`], and adds the
//! conversation's scope in the store to them for one operation as a [`ConvoContext`]. The
//! conversation opens its transactions over that scope, and works inside each one with a
//! [`TxContext`].

use std::collections::HashMap;
use std::time::Duration;

use openmls_libcrux_crypto::CryptoProvider as LibcruxCryptoProvider;

use crate::IdentityProvider;
use crate::causal_history::CausalHistoryStore;
use crate::clock::Clock;
use crate::conversation::mls_storage::{MlsAdapter, MlsPersistentPqProvider};
use crate::errors::ChatError;
use crate::inbox_v2::MlsIdentityProvider;
use crate::kv::{KvTransaction, ScopedKvStore};
use crate::service_traits::AuthService;
use crate::service_traits::WakeupService;
use crate::storage::{ConversationMeta, Namespace};
use crate::tracked_delivery::TrackedDelivery;
use crate::{ConversationStore, DeliveryService, KvStore, RegistrationService};

/// Bundles the external service types (`DS`, `RS`, `CS`) behind one `S`. The
/// `(DS, RS, CS)` tuple impl lets them still be supplied separately.
pub trait ExternalServices {
    type IP: IdentityProvider;
    type AS: AuthService;
    type DS: DeliveryService;
    type RS: RegistrationService;
    type WS: WakeupService;
    type CS: KvStore + ConversationStore;
}

impl<IP, AS, DS, RS, WS, CS> ExternalServices for (IP, AS, DS, RS, WS, CS)
where
    IP: IdentityProvider,
    AS: AuthService,
    DS: DeliveryService,
    RS: RegistrationService,
    WS: WakeupService,
    CS: KvStore + ConversationStore,
{
    type IP = IP;
    type AS = AS;
    type DS = DS;
    type RS = RS;
    type WS = WS;
    type CS = CS;
}

/// Bundles every service a conversation operation may need.
pub(crate) struct ServiceContext<S: ExternalServices> {
    pub(crate) ds: TrackedDelivery<S::DS>,
    pub(crate) registry: S::RS,
    pub(crate) mls_identity: MlsIdentityProvider<S::IP>,
    pub(crate) auth: S::AS,
    pub(crate) crypto: LibcruxCryptoProvider,
    pub(crate) causal: CausalHistoryStore,
    pub(crate) wakeup_service: S::WS,
    /// Time source for conversation timers.
    pub(crate) clock: Clock,
    /// Timing/policy for GroupV2 (de-mls) conversations, applied at
    /// create/join. The creator's phase durations reach joiners inside the
    /// welcome's `ConversationSync`.
    pub(crate) demls_config: de_mls::ConversationConfig,
    /// GroupV3 conversations that asked to be re-added, by convo id; only
    /// these accept a replacing Welcome.
    pub(crate) readd_pending: HashMap<String, ReAddTarget>,
}

impl<S: ExternalServices> ServiceContext<S> {
    /// Bundles the given services with the state a core starts with.
    pub(crate) fn new(
        delivery: S::DS,
        registry: S::RS,
        mls_identity: MlsIdentityProvider<S::IP>,
        auth: S::AS,
        wakeup_service: S::WS,
    ) -> Result<Self, ChatError> {
        Ok(Self {
            ds: TrackedDelivery::new(delivery),
            registry,
            mls_identity,
            auth,
            crypto: LibcruxCryptoProvider::new().map_err(ChatError::generic)?,
            causal: CausalHistoryStore::new(),
            wakeup_service,
            clock: Clock::default(),
            demls_config: de_mls::ConversationConfig::default(),
            readd_pending: HashMap::new(),
        })
    }

    /// The OpenMLS provider for one call, reaching the MLS state `storage` names.
    pub(crate) fn mls<'a>(&'a self, storage: MlsAdapter<'a>) -> MlsPersistentPqProvider<'a> {
        MlsPersistentPqProvider::new(&self.crypto, storage)
    }

    /// The context of one operation on `convo_id`, whose state lives under `namespace` in `store`.
    pub(crate) fn for_convo<'a>(
        &'a mut self,
        store: &'a mut S::CS,
        namespace: Namespace,
        convo_id: &'a str,
    ) -> ConvoContext<'a, S> {
        ConvoContext {
            services: self,
            store,
            namespace,
            convo_id,
            record: None,
        }
    }
}

/// What one operation on a conversation works with: the services, and its scope in the store, which
/// the conversation opens its transactions over.
pub(crate) struct ConvoContext<'a, S: ExternalServices> {
    pub(crate) services: &'a mut ServiceContext<S>,
    store: &'a mut S::CS,
    namespace: Namespace,
    convo_id: &'a str,
    /// The type name a new conversation is recorded under once its first transaction lands.
    record: Option<&'static str>,
}

impl<S: ExternalServices> ConvoContext<'_, S> {
    /// Records the new conversation under `type_name` once its first transaction lands, so it is
    /// listed before anything it publishes.
    pub(crate) fn recording(mut self, type_name: &'static str) -> Self {
        self.record = Some(type_name);
        self
    }

    /// Runs `op` in a transaction over the conversation's scope, and commits it if `op` succeeds.
    /// A frame `op` produces goes out only after this returns.
    pub(crate) fn transaction<T>(
        &mut self,
        op: impl FnOnce(&mut TxContext<'_, S>) -> Result<T, ChatError>,
    ) -> Result<T, ChatError> {
        let tx = KvTransaction::begin(&*self.store)?;
        let kv = tx.scope(self.namespace, self.convo_id);
        let value = op(&mut TxContext {
            services: self.services,
            kv,
        })?;
        tx.commit()?;
        if let Some(type_name) = self.record.take() {
            self.store.save_conversation(&ConversationMeta {
                local_convo_id: self.convo_id.to_string(),
                convo_type: type_name.into(),
            })?;
        }
        Ok(value)
    }

    /// Runs `op`, which only reads, in a transaction over the conversation's scope, and drops it. A
    /// load goes through here, so it works on a store that refuses a commit.
    pub(crate) fn read<T>(
        &mut self,
        op: impl FnOnce(&mut TxContext<'_, S>) -> Result<T, ChatError>,
    ) -> Result<T, ChatError> {
        let tx = KvTransaction::begin(&*self.store)?;
        let kv = tx.scope(self.namespace, self.convo_id);
        op(&mut TxContext {
            services: self.services,
            kv,
        })
    }
}

/// What a conversation works with inside one of its transactions: the services, and its scope in
/// the open transaction.
pub(crate) struct TxContext<'a, S: ExternalServices> {
    pub(crate) services: &'a mut ServiceContext<S>,
    /// Bound to the conversation's scope for this transaction alone.
    pub(crate) kv: ScopedKvStore<'a>,
}

impl<'a, S: ExternalServices> TxContext<'a, S> {
    /// The conversation's id, the instance its scope is bound to.
    pub(crate) fn convo_id(&self) -> &'a str {
        self.kv.instance()
    }

    /// The OpenMLS provider for one call, over this conversation's MLS state.
    pub(crate) fn mls(&self) -> MlsPersistentPqProvider<'_> {
        self.services.mls(MlsAdapter::Convo(self.kv))
    }
}

/// The branch a re-add request was sealed to.
#[derive(Debug)]
pub(crate) struct ReAddTarget {
    pub epoch: u64,
    /// Leaf signature keys of the members who vouched for it.
    pub vouchers: Vec<Vec<u8>>,
    /// When we stop waiting for the Welcome.
    pub until: Duration,
}

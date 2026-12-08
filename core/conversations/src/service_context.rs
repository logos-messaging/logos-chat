//! Bundles the services a conversation operation needs into one [`ServiceContext`], and adds the
//! conversation's scope to them for one operation as a [`ConvoContext`].

use std::collections::HashMap;
use std::time::Duration;

use openmls_libcrux_crypto::CryptoProvider as LibcruxCryptoProvider;

use crate::IdentityProvider;
use crate::causal_history::CausalHistoryStore;
use crate::clock::Clock;
use crate::conversation::mls_storage::{MlsAdapter, MlsPersistentPqProvider};
use crate::errors::ChatError;
use crate::inbox_v2::MlsIdentityProvider;
use crate::kv::ScopedKvStore;
use crate::service_traits::AuthService;
use crate::service_traits::WakeupService;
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

    /// The context of one operation on the conversation whose scope `kv` is.
    pub(crate) fn for_convo<'a>(&'a mut self, kv: ScopedKvStore<'a>) -> ConvoContext<'a, S> {
        ConvoContext { services: self, kv }
    }
}

/// What one operation on a conversation works with: the services, and its scope in the open
/// transaction.
pub(crate) struct ConvoContext<'a, S: ExternalServices> {
    pub(crate) services: &'a mut ServiceContext<S>,
    /// Bound to the conversation's scope for this operation alone.
    pub(crate) kv: ScopedKvStore<'a>,
}

impl<S: ExternalServices> ConvoContext<'_, S> {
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

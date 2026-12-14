mod conversation_list;

use crate::causal_history::{DeliveryAck, MissingMessage};
use crate::conversation::{
    ConversationIdRef, ConvoStatus, DirectV1Convo, DirectV2Convo, GroupV1Convo, GroupV2Convo,
    GroupV3Convo, HasStatus, Identified, MessageId, PayloadTag,
};
use crate::identity::{AuthenticatedSigner, ParticipantId, Signer, SignerKey, SignerRef};
use crate::kv::KvTransaction;
use crate::service_context::{ConvoContext, ExternalServices, ServiceContext};
use crate::service_traits::AuthService;
use crate::storage::Namespace;
use crate::tracked_delivery::TrackedMessage;
use crate::types::{ConvoMetadata, DebugData};
use crate::{
    Clock, DeliveryInfo, DeliveryService, GroupV2Config, IdentityProvider, KvStore, Observation,
    PublishReceipt, RegistrationService, WakeupService,
};
use crate::{
    conversation::{Convo, ConvoBase, Debuggable, GroupConvo, Typed, mls_trace::record},
    errors::ChatError,
    inbox_v2::{InboxV2, Joined, MlsIdentityProvider},
    outcomes::{ConversationClass, ConvoOutcome, InboxOutcome, PayloadOutcome},
    proto::{EnvelopeV1, Message},
};
use conversation_list::ConversationList;
use std::collections::HashMap;
use std::fmt::Debug;
use tracing::{instrument, trace, warn};

pub use crate::conversation::ConversationId;

// This is the main entry point to the conversations api.
// `Core` manages lifetimes of objects to process and generate payloads.
//
// Fully synchronous and single-threaded: it owns its services outright (no
// interior mutability, no shared ownership) and drives the inbox/conversation
// primitives with plain `&mut self`.
pub struct Core<S: ExternalServices> {
    store: S::CS,
    services: ServiceContext<S>,
    pq_inbox: InboxV2,
    // Cache of loaded conversations
    cached_convos: HashMap<String, ScopedConvo<S>>,
    /// Additional convo ids a convo registered for.
    additional_convo_ids: HashMap<ConversationId, (ConversationId, PayloadTag)>,
}

// Constructors live on the `(DS, RS, CS)` form: `S` can't be inferred backwards
// through `S::DS`, so the bundle is built from the three args here.
impl<IP, AS, DS, RS, WS, CS> Core<(IP, AS, DS, RS, WS, CS)>
where
    IP: IdentityProvider + 'static,
    AS: AuthService + Send + 'static,
    DS: DeliveryService + 'static,
    RS: RegistrationService + 'static,
    WS: WakeupService + 'static,
    CS: KvStore + 'static,
{
    /// Opens or creates a `Core` over the given store.
    pub fn new_from_store(
        ident: IP,
        auth: AS,
        delivery: DS,
        registration: RS,
        wakeup_service: WS,
        store: CS,
    ) -> Result<Self, ChatError> {
        Self::assemble(ident, auth, delivery, registration, wakeup_service, store)
    }

    /// Creates a new in-memory `Core` (for testing).
    ///
    /// Uses in-memory SQLite database. Each call creates a new isolated database.
    pub fn new_with_name(
        ident: IP,
        auth: AS,
        delivery: DS,
        registration: RS,
        wakeup_service: WS,
        store: CS,
    ) -> Result<Self, ChatError> {
        let mut core = Self::assemble(ident, auth, delivery, registration, wakeup_service, store)?;

        core.register_keypackage()?;
        Ok(core)
    }

    /// Sets the time source conversations measure their timers against. A GroupV2 conversation
    /// keeps the clock it was created or joined with.
    pub fn set_clock(&mut self, clock: Clock) {
        self.services.clock = clock;
    }

    /// Overrides the GroupV2 (de-mls) timing/policy config. Applies to
    /// conversations created/joined after the call; a creator's phase
    /// durations reach joiners inside the welcome's `ConversationSync`.
    pub fn set_group_v2_config(&mut self, config: GroupV2Config) {
        self.services.demls_config = config;
    }

    /// Builds the inbox/account/MLS/causal state, subscribes both inbound
    /// addresses, and assembles the service bundle — shared by both constructors.
    fn assemble(
        ident: IP,
        auth: AS,
        mut delivery: DS,
        registration: RS,
        wakeup_service: WS,
        store: CS,
    ) -> Result<Self, ChatError> {
        let pq_inbox = InboxV2::new(&ident, &mut delivery).map_err(ChatError::generic)?;
        let mls_identity = MlsIdentityProvider::new(ident);
        record::run(mls_identity.signer_key(), &mls_identity.participant_id());

        let mut core = Self {
            store,
            services: ServiceContext::new(
                delivery,
                registration,
                mls_identity,
                auth,
                wakeup_service,
            )?,
            pq_inbox,
            cached_convos: HashMap::new(),
            additional_convo_ids: HashMap::new(),
        };
        core.load_listed()?;
        Ok(core)
    }
}

impl<'a, S: ExternalServices + 'static> Core<S> {
    pub fn ds(&mut self) -> &mut S::DS {
        self.services.ds.get_mut()
    }

    pub fn store(&self) -> &S::CS {
        &self.store
    }

    /// Closes the core and hands back its store.
    #[cfg(feature = "test-support")]
    pub fn into_store(self) -> S::CS {
        self.store
    }

    /// The signer id this core operates under
    pub fn signer_key(&'a self) -> SignerRef<'a> {
        self.services.mls_identity.signer_key()
    }

    pub fn participant_id(&self) -> ParticipantId {
        self.services.mls_identity.participant_id()
    }

    /// Submit the local account's MLS KeyPackage to the registration service.
    /// Idempotent on the server side (registries that retain history will keep
    /// the most recent N submissions; older entries are pruned).
    ///
    /// Submitted only once the transaction holding its private keys has landed, so the registry
    /// never serves a package whose welcome this installation could not open.
    pub fn register_keypackage(&mut self) -> Result<(), ChatError> {
        let tx = KvTransaction::begin(&self.store)?;
        let minted = self.pq_inbox.mint_keypackage(&self.services, &tx);
        let key_package = Self::commit(tx, minted)?;
        self.services
            .registry
            .register(&self.services.mls_identity, key_package)
            .map_err(ChatError::generic)
    }

    pub fn create_direct_convo(
        &mut self,
        participants: ParticipantId,
    ) -> Result<ConversationId, ChatError> {
        self.create_direct_convo_v1(participants)
    }

    pub fn create_direct_convo_v2(
        &mut self,
        participant: ParticipantId,
    ) -> Result<ConversationId, ChatError> {
        if participant == self.services.mls_identity.participant_id() {
            return Err(ChatError::CannotMessageSelf);
        }
        let signers = self.get_signers_for_participants(&[participant])?;

        let convo_id = GroupV3Convo::mint_id(&self.services.crypto);

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(Namespace::new(DirectV2Convo::TYPE_NAME), &convo_id);
        let created = DirectV2Convo::create(&mut self.services.for_convo(kv), &convo_id, &signers);
        let convo = self.discard_if_failed(Self::commit_new(tx, created))?;
        let registered = self.register_convo(
            Namespace::new(DirectV2Convo::TYPE_NAME),
            ConvoTypeOwned::Direct(Box::new(convo)),
        );
        self.discard_if_failed(registered)?;
        self.publish()?;

        Ok(convo_id)
    }

    pub fn create_direct_convo_v1(
        &mut self,
        participant: ParticipantId,
    ) -> Result<ConversationId, ChatError> {
        if participant == self.services.mls_identity.participant_id() {
            return Err(ChatError::CannotMessageSelf);
        }
        let signers = self.get_signers_for_participants(&[participant])?;

        let convo_id = GroupV1Convo::mint_id(&self.services.crypto);

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(Namespace::new(DirectV1Convo::TYPE_NAME), &convo_id);
        let created =
            DirectV1Convo::new(&mut self.services.for_convo(kv), convo_id.clone(), &signers);
        let convo = self.discard_if_failed(Self::commit_new(tx, created))?;
        let registered = self.register_convo(
            Namespace::new(DirectV1Convo::TYPE_NAME),
            ConvoTypeOwned::Direct(Box::new(convo)),
        );
        self.discard_if_failed(registered)?;
        self.publish()?;

        Ok(convo_id)
    }

    pub fn create_group_convo(
        &mut self,
        participants: &[ParticipantId],
    ) -> Result<ConversationId, ChatError> {
        self.create_group_convo_v2(participants, "", "")
    }

    pub fn create_group_convo_v1(
        &mut self,
        participants: &[ParticipantId],
    ) -> Result<ConversationId, ChatError> {
        // TODO: (P1) Ensure errors are handled properly. This is a high chance for
        // desynchronized state: MlsGroup persistence, conversation persistence, and
        // invite delivery all happen separately.
        let signers = self.get_signers_for_participants(participants)?;
        let convo_id = GroupV1Convo::mint_id(&self.services.crypto);

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(Namespace::new(GroupV1Convo::TYPE_NAME), &convo_id);
        let created = GroupV1Convo::new(&mut self.services.for_convo(kv), convo_id.clone())
            .and_then(|mut convo| {
                convo.add_signer(&mut self.services.for_convo(kv), &signers)?;
                Ok(convo)
            });
        let convo = self.discard_if_failed(Self::commit_new(tx, created))?;
        let registered = self.register_convo(
            Namespace::new(GroupV1Convo::TYPE_NAME),
            ConvoTypeOwned::Group(Box::new(convo)),
        );
        self.discard_if_failed(registered)?;
        self.publish()?;

        Ok(convo_id)
    }

    pub fn create_group_convo_v2(
        &mut self,
        participants: &[ParticipantId],
        name: &str,
        desc: &str,
    ) -> Result<ConversationId, ChatError> {
        // TODO: (P1) Ensure errors are handled properly. This is a high chance for
        // desynchronized state: MlsGroup persistence, conversation persistence, and
        // invite delivery all happen separately.

        let signers = self.get_signers_for_participants(participants)?;
        let tx = KvTransaction::begin(&self.store)?;
        let created = GroupV2Convo::new(&mut self.services, name, desc, &signers);
        let convo = self.discard_if_failed(Self::commit_new(tx, created))?;
        let convo_id = convo.id().to_string();

        let registered = self.register_convo(
            Namespace::new(GroupV2Convo::TYPE_NAME),
            ConvoTypeOwned::Group(Box::new(convo)),
        );
        self.discard_if_failed(registered)?;
        self.publish()?;

        Ok(convo_id)
    }

    pub fn create_group_convo_v3(
        &mut self,
        participants: &[ParticipantId],
        name: &str,
        desc: &str,
    ) -> Result<ConversationId, ChatError> {
        let signers = self.get_signers_for_participants(participants)?;
        let convo_id = GroupV3Convo::mint_id(&self.services.crypto);

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(Namespace::new(GroupV3Convo::TYPE_NAME), &convo_id);
        let created = GroupV3Convo::new(
            &mut self.services.for_convo(kv),
            &convo_id,
            name,
            desc,
            &signers,
        );
        let convo = self.discard_if_failed(Self::commit_new(tx, created))?;
        let registered = self.register_convo(
            Namespace::new(GroupV3Convo::TYPE_NAME),
            ConvoTypeOwned::Group(Box::new(convo)),
        );
        self.discard_if_failed(registered)?;
        self.publish()?;

        Ok(convo_id)
    }

    /// Add signers to an existing group conversation.
    pub fn group_add_participants(
        &mut self,
        convo_id: &str,
        participants: &[ParticipantId],
    ) -> Result<(), ChatError> {
        let signers = self.get_signers_for_participants(participants)?;
        self.group_add_signers(convo_id, &signers)
    }

    pub fn group_add_signers(
        &mut self,
        convo_id: &str,
        members: &[SignerKey],
    ) -> Result<(), ChatError> {
        let scoped = self
            .cached_convos
            .get_mut(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, convo_id);
        let added = match &mut scoped.convo {
            ConvoTypeOwned::Group(group_convo) => {
                group_convo.add_signer(&mut self.services.for_convo(kv), members)
            }
            ConvoTypeOwned::Direct(convo) => Err(ChatError::UnsupportedFunction(
                convo.id().into(),
                "Add Member".into(),
            )),
        };
        self.settle(convo_id, Self::commit(tx, added))
    }

    /// Ask a forked group to re-add us. Returns how many requests went out: 0
    /// when no branch outranks the others, no other member vouched for it, or
    /// we no longer remember our state at its epoch. Repeating it asks the
    /// same member.
    pub fn group_request_readd(&mut self, convo_id: &str) -> Result<usize, ChatError> {
        self.request_readd(convo_id, false)
    }

    /// Ask the next member instead. Only once a repair would have landed: two
    /// members asked at once both repair and fork the group again.
    pub fn group_retry_readd(&mut self, convo_id: &str) -> Result<usize, ChatError> {
        self.request_readd(convo_id, true)
    }

    /// Have this client remove and re-add `signer` unasked, as an attacker in
    /// the group could.
    #[cfg(feature = "test-support")]
    pub fn group_force_readd(
        &mut self,
        convo_id: &str,
        signer: SignerRef,
    ) -> Result<(), ChatError> {
        let Some(ScopedConvo {
            namespace,
            convo: ConvoTypeOwned::Group(group_convo),
        }) = self.cached_convos.get_mut(convo_id)
        else {
            return Err(ChatError::NoConvo(convo_id.to_string()));
        };

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(*namespace, convo_id);
        let forced = group_convo.force_readd(&mut self.services.for_convo(kv), signer);
        self.settle(convo_id, Self::commit(tx, forced))
    }

    fn request_readd(&mut self, convo_id: &str, next_answerer: bool) -> Result<usize, ChatError> {
        let scoped = self
            .cached_convos
            .get_mut(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, convo_id);
        let requested = match &mut scoped.convo {
            ConvoTypeOwned::Group(group_convo) => {
                group_convo.request_readd(&mut self.services.for_convo(kv), next_answerer)
            }
            ConvoTypeOwned::Direct(convo) => Err(ChatError::UnsupportedFunction(
                convo.id().into(),
                "Re-add".into(),
            )),
        };
        self.settle(convo_id, Self::commit(tx, requested))
    }

    /// Remove members from an existing group conversation, naming them by
    /// signer (installation) id exactly as [`Self::group_add_member`] does.
    pub fn group_remove_signers(
        &mut self,
        convo_id: &str,
        signers: &[SignerRef],
    ) -> Result<(), ChatError> {
        let scoped = self
            .cached_convos
            .get_mut(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, convo_id);
        let removed = match &mut scoped.convo {
            ConvoTypeOwned::Group(group_convo) => {
                group_convo.remove_signer(&mut self.services.for_convo(kv), signers)
            }
            ConvoTypeOwned::Direct(convo) => Err(ChatError::UnsupportedFunction(
                convo.id().into(),
                "Remove Member".into(),
            )),
        };
        self.settle(convo_id, Self::commit(tx, removed))
    }

    /// Remove every installation of the given participants from a group conversation.
    pub fn group_remove_participants(
        &mut self,
        convo_id: &str,
        participants: &[ParticipantId],
    ) -> Result<(), ChatError> {
        let convo = self
            .cached_convos
            .get(convo_id)
            .map(|scoped| &scoped.convo)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;
        let seated: Vec<SignerKey> = convo
            .signers()?
            .into_iter()
            .filter(|s| participants.contains(&s.participant_id))
            .map(|s| s.signer)
            .collect();
        let seated: Vec<SignerRef> = seated.iter().collect();
        self.group_remove_signers(convo_id, &seated)
    }

    /// Committed members that pass auth, for a direct conversation as for a
    /// group. Auth is checked on each call; a member that fails is left out.
    pub fn group_signers(&self, convo_id: &str) -> Result<Vec<AuthenticatedSigner>, ChatError> {
        let convo = self
            .cached_convos
            .get(convo_id)
            .map(|scoped| &scoped.convo)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let auth = &self.services.auth;
        Ok(convo
            .signers()?
            .into_iter()
            .filter_map(|member| member.require_valid(auth))
            .collect())
    }

    /// How the conversation is doing, as an app needs to know it.
    pub fn convo_status(&self, convo_id: &str) -> Result<ConvoStatus, ChatError> {
        let convo = self
            .cached_convos
            .get(convo_id)
            .map(|scoped| &scoped.convo)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        Ok(convo.status())
    }

    /// What the conversation reports about itself for debugging, such as a GroupV3 group's epoch.
    pub fn debug_data(&self, convo_id: ConversationIdRef) -> Result<DebugData, ChatError> {
        self.cached_convos
            .get(convo_id)
            .map(|scoped| scoped.convo.debug_data())
            .ok_or_else(|| ChatError::NoConvo(convo_id.into()))
    }

    /// Invites sent here whose commit has not landed. A direct conversation has
    /// none.
    pub fn group_pending_signers(&self, convo_id: &str) -> Result<Vec<Signer>, ChatError> {
        let convo = self
            .cached_convos
            .get(convo_id)
            .map(|scoped| &scoped.convo)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let ConvoTypeOwned::Group(group_convo) = convo else {
            return Ok(Vec::new());
        };
        // An installation whose commit has landed is a member, not pending.
        let committed = convo.signers()?;
        Ok(group_convo
            .pending_signers()?
            .into_iter()
            .filter(|p| !committed.iter().any(|c| c.signer == p.signer))
            .collect())
    }

    /// Every conversation this client knows — persisted or loaded this session.
    /// Membership in this list means the conversation *exists*; it says nothing
    /// about whether content can be sent or retrieved (see [`Self::can_send`] /
    /// [`Self::can_receive`] and [`Self::list_sendable_conversations`]).
    pub fn list_all_conversations(&self) -> Result<Vec<ConversationId>, ChatError> {
        let tx = KvTransaction::begin(&self.store)?;
        Ok(ConversationList::new(&tx).ids()?)
    }

    /// The subset of [`Self::list_all_conversations`] that content can currently
    /// be sent to — the "sendable" roster a UI usually wants.
    pub fn list_sendable_conversations(&self) -> Result<Vec<ConversationId>, ChatError> {
        Ok(self
            .list_all_conversations()?
            .into_iter()
            .filter(|id| self.can_send(id))
            .collect())
    }

    /// Whether content can currently be submitted to `convo_id`: it is loaded
    /// this session and the local identity is still a member with send rights.
    ///
    /// Distinct from "the conversation exists" — a known conversation
    /// ([`Self::list_all_conversations`]) may not be sendable, e.g. one restored
    /// from a previous session that has not been reloaded, or one we were
    /// removed from.
    pub fn can_send(&self, convo_id: &str) -> bool {
        self.cached_convos
            .get(convo_id)
            .map(|scoped| scoped.convo.can_send())
            .unwrap_or(false)
    }

    /// Whether `convo_id` can be read/received from: it is known to this client,
    /// either loaded this session or persisted in the store. Broader than
    /// [`Self::can_send`] — a conversation can be received from yet not sent to.
    pub fn can_receive(&self, convo_id: &str) -> bool {
        self.cached_convos.contains_key(convo_id) || self.is_listed(convo_id).unwrap_or(false)
    }

    pub fn take_missing_messages(&self) -> Vec<MissingMessage> {
        self.services.causal.take_missing()
    }

    /// Drain the acknowledgements observed since the last call: peers that
    /// referenced one of our messages, and so demonstrably hold it.
    pub fn take_acks(&self) -> Vec<DeliveryAck> {
        self.services.causal.take_acks()
    }

    /// Encrypt and publish `content` to an existing conversation, returning the
    /// id assigned to the message so later acknowledgements can be matched to
    /// it.
    pub fn send_content(&mut self, convo_id: &str, content: &[u8]) -> Result<MessageId, ChatError> {
        let scoped = self
            .cached_convos
            .get_mut(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, convo_id);
        let sent = scoped
            .convo
            .send_content(&mut self.services.for_convo(kv), content);
        self.settle(convo_id, Self::commit(tx, sent))
    }

    // Decode bytes and send to protocol for processing.
    #[instrument(name = "core.handle_frame", skip_all, fields(user_id = %self.services.mls_identity.display_name()))]
    pub fn handle_payload(
        &mut self,
        payload: &[u8],
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<PayloadOutcome, ChatError> {
        let env = EnvelopeV1::decode(payload)?;

        // TODO: Impl Conversation hinting
        let convo_id = env.conversation_hint;

        match convo_id {
            c if c == self.pq_inbox.id() => self.dispatch_to_inbox2(&env.payload),
            c if self.cached_convos.contains_key(&c) => self
                .dispatch_to_convo(&c, &env.payload, delivery_info)
                .map(Into::into),
            c if self.additional_convo_ids.contains_key(&c) => {
                self.dispatch_additional(&c, &env.payload).map(Into::into)
            }
            _ => Ok(PayloadOutcome::Empty),
        }
    }

    // Dispatch encrypted payload to the post-quantum inbox.
    fn dispatch_to_inbox2(&mut self, payload: &[u8]) -> Result<PayloadOutcome, ChatError> {
        let tx = KvTransaction::begin(&self.store)?;
        let cached = &self.cached_convos;
        let held = |convo_id: &str| cached.get(convo_id).map(|scoped| scoped.namespace);
        let handled = self
            .pq_inbox
            .handle_frame(&mut self.services, &tx, &held, payload)
            .and_then(|joined| self.refuse_held(joined))
            .and_then(|joined| {
                if let Some(joined) = &joined
                    && !joined.replaces
                {
                    Self::record(&tx, joined.convo.type_name(), joined.convo.id())?;
                }
                Ok(joined)
            });
        let Some(Joined {
            convo,
            class,
            namespace,
            replaces,
        }) = self.discard_if_failed(Self::commit(tx, handled))?
        else {
            return Ok(PayloadOutcome::Empty);
        };
        let convo_id = convo.id().to_string();
        // Cache convos created by InboxV2
        let convo = match class {
            ConversationClass::Dm => ConvoTypeOwned::Direct(convo),
            ConversationClass::Group => ConvoTypeOwned::Group(convo),
        };
        // A re-add we asked for: the same conversation, rejoined.
        let outcome = if replaces {
            self.cached_convos
                .insert(convo_id.clone(), ScopedConvo { namespace, convo });
            PayloadOutcome::Convo(ConvoOutcome {
                convo_id,
                observations: vec![
                    Observation::Rejoined,
                    Observation::SignersChanged,
                    // The rejoined group reports its own status from here.
                    Observation::StatusChanged(ConvoStatus::Healthy),
                ],
            })
        } else {
            let registered = self.register_convo(namespace, convo);
            self.discard_if_failed(registered)?;
            PayloadOutcome::Inbox(InboxOutcome {
                new_conversation: crate::NewConversation { convo_id, class },
                initial: None,
            })
        };
        self.publish()?;
        Ok(outcome)
    }

    // Dispatch encrypted payload to its corresponding conversation.
    fn dispatch_to_convo(
        &mut self,
        convo_id: &str,
        enc_payload_bytes: &[u8],
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<ConvoOutcome, ChatError> {
        let scoped = self
            .cached_convos
            .get_mut(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, convo_id);
        let handled = scoped.convo.handle_payload(
            &mut self.services.for_convo(kv),
            enc_payload_bytes,
            delivery_info,
        );
        self.settle(convo_id, Self::commit(tx, handled))
    }

    // Dispatch a payload sent under an additional convo id to the conversation that declared it.
    fn dispatch_additional(
        &mut self,
        additional_id: &str,
        payload: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        let (convo_id, tag) = self
            .additional_convo_ids
            .get(additional_id)
            .cloned()
            .ok_or_else(|| ChatError::NoConvo(additional_id.to_string()))?;
        let scoped = self
            .cached_convos
            .get_mut(&convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.clone()))?;

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, &convo_id);
        let handled =
            scoped
                .convo
                .handle_additional_payload(&mut self.services.for_convo(kv), tag, payload);
        self.settle(&convo_id, Self::commit(tx, handled))
    }

    /// Hands what the delivery service reported under the `receipt` its `publish` returned to the
    /// conversation that published the payload: the payload's id, or `None` once the service gave
    /// up on it. A receipt no conversation waits on is ignored, so a service can report every
    /// payload, and more than once.
    pub fn handle_delivery_report(
        &mut self,
        receipt: &PublishReceipt,
        info: Option<&DeliveryInfo>,
    ) -> Result<(), ChatError> {
        let Some(TrackedMessage {
            convo_id,
            message_id,
        }) = self.services.ds.take_tracked(receipt)
        else {
            return Ok(());
        };
        self.report(&convo_id, &message_id, info)
    }

    pub fn wakeup(&mut self, convo_id: ConversationIdRef) -> Result<PayloadOutcome, ChatError> {
        trace!(convos = ?self.cached_convos.keys().collect::<Vec<_>>(), id = ?self.services.mls_identity.signer_key(), "Cached Convos");

        match convo_id {
            // InboxV2 registers no timer, so a wakeup naming it comes from a
            // conversation that took the inbox's id.
            c if c == self.pq_inbox.id() => {
                Err(ChatError::UnsupportedFunction(c.into(), "wakeup".into()))
            }
            c if self.cached_convos.contains_key(c) => self.wakeup_convo(c).map(Into::into),
            _ => Ok(PayloadOutcome::Empty),
        }
    }

    // Dispatch encrypted payload to its corresponding conversation
    fn wakeup_convo(&mut self, convo_id: ConversationIdRef) -> Result<ConvoOutcome, ChatError> {
        let Some(scoped) = self.cached_convos.get_mut(convo_id) else {
            return Err(ChatError::generic("No Convo Found"));
        };

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, convo_id);
        let woken = scoped.convo.wakeup(&mut self.services.for_convo(kv));
        let woken = self.reload_if_dropped(convo_id, Self::commit(tx, woken))?;
        // A wakeup keeps what it observed when a frame it published fails. It has no caller to
        // retry the frame, and the clients only log a failed wakeup.
        if let Err(e) = self.publish() {
            warn!(convo = %convo_id, error = %e, "failed to publish");
        }
        Ok(woken)
    }

    /// Refuses a join for a conversation core holds, unless the join replaces it. A conversation
    /// listed only, whose type core cannot load yet, joins afresh.
    fn refuse_held(&self, joined: Option<Joined<S>>) -> Result<Option<Joined<S>>, ChatError> {
        if let Some(joined) = &joined
            && !joined.replaces
            && self.is_id_taken(joined.convo.id())
        {
            return Err(ChatError::generic(
                "a welcome for a conversation this client already holds",
            ));
        }
        Ok(joined)
    }

    /// Lands the operation's transaction, or drops it when the operation failed.
    fn commit<T>(tx: KvTransaction<'_>, outcome: Result<T, ChatError>) -> Result<T, ChatError> {
        outcome.and_then(|value| {
            tx.commit()?;
            Ok(value)
        })
    }

    /// Lands a new conversation's transaction with the conversation's record in it, or drops both
    /// when the create failed.
    fn commit_new<C: Identified + Typed>(
        tx: KvTransaction<'_>,
        created: Result<C, ChatError>,
    ) -> Result<C, ChatError> {
        let created = created.and_then(|convo| {
            Self::record(&tx, convo.type_name(), convo.id())?;
            Ok(convo)
        });
        Self::commit(tx, created)
    }

    /// Finishes an operation on a cached conversation once its transaction landed or was dropped:
    /// publishes what the operation held, or recovers from the drop.
    fn settle<T>(&mut self, convo_id: &str, outcome: Result<T, ChatError>) -> Result<T, ChatError> {
        let value = self.reload_if_dropped(convo_id, outcome)?;
        self.publish()?;
        Ok(value)
    }

    /// Passes an operation's outcome through. A failed operation dropped its transaction, so the
    /// cached conversation is reloaded from the store, which it may have run ahead of, and the
    /// frames it held are dropped with the transaction.
    fn reload_if_dropped<T>(
        &mut self,
        convo_id: &str,
        outcome: Result<T, ChatError>,
    ) -> Result<T, ChatError> {
        if outcome.is_err() {
            match self.load_stored(convo_id) {
                Ok(scoped) => {
                    self.services.ds.discard();
                    self.cached_convos.insert(convo_id.to_string(), scoped);
                }
                // Core cannot load this type yet, so it keeps the cached instance. The drop did not
                // undo what that instance holds, so its frames still go out.
                Err(ChatError::UnsupportedConvoType(_)) => {
                    if let Err(e) = self.publish() {
                        warn!(convo = %convo_id, error = %e, "failed to publish");
                    }
                }
                Err(e) => {
                    self.services.ds.discard();
                    warn!(convo = %convo_id, error = %e, "evicting a conversation the store cannot reload");
                    self.cached_convos.remove(convo_id);
                }
            }
        }
        outcome
    }

    /// Drops what a create or join held when it fails, so no frame outlives its operation.
    fn discard_if_failed<T>(&mut self, outcome: Result<T, ChatError>) -> Result<T, ChatError> {
        if outcome.is_err() {
            self.services.ds.discard();
        }
        outcome
    }

    /// Publishes what the operation held, now that its transaction has landed, and hands each
    /// tracked result to its conversation. Fails when an envelope no conversation tracks failed:
    /// the operation's state has landed, but that frame did not go out.
    fn publish(&mut self) -> Result<(), ChatError> {
        let flushed = self.services.ds.flush();
        for (message, info) in flushed.reports {
            if let Err(e) = self.report(&message.convo_id, &message.message_id, info.as_ref()) {
                warn!(convo = %message.convo_id, error = %e, "delivery report failed");
            }
        }
        let mut failures = flushed.failures.into_iter();
        let Some(first) = failures.next() else {
            return Ok(());
        };
        for e in failures {
            warn!(error = %e, "failed to publish");
        }
        Err(ChatError::Delivery(first.to_string()))
    }

    /// Hands the result of publishing `message_id` to its conversation, in a transaction of its
    /// own.
    fn report(
        &mut self,
        convo_id: &str,
        message_id: &str,
        info: Option<&DeliveryInfo>,
    ) -> Result<(), ChatError> {
        let scoped = self
            .cached_convos
            .get_mut(convo_id)
            .ok_or_else(|| ChatError::NoConvo(convo_id.to_string()))?;

        let tx = KvTransaction::begin(&self.store)?;
        let kv = tx.scope(scoped.namespace, convo_id);
        let reported =
            scoped
                .convo
                .handle_delivery_report(&mut self.services.for_convo(kv), message_id, info);
        self.reload_if_dropped(convo_id, Self::commit(tx, reported))
    }

    /// Lists a conversation under its type's name, on the transaction writing its state.
    fn record(
        tx: &KvTransaction<'_>,
        type_name: &'static str,
        convo_id: &str,
    ) -> Result<(), ChatError> {
        ConversationList::new(tx).insert(convo_id, type_name)?;
        Ok(())
    }

    /// Whether `convo_id` has a record, read on a transaction of its own.
    fn is_listed(&self, convo_id: &str) -> Result<bool, ChatError> {
        let tx = KvTransaction::begin(&self.store)?;
        Ok(ConversationList::new(&tx).contains(convo_id)?)
    }

    /// Caches a conversation with the namespace its state lives in, once the transaction creating
    /// it has landed.
    fn register_convo(
        &mut self,
        namespace: Namespace,
        convo: ConvoTypeOwned<S>,
    ) -> Result<(), ChatError> {
        let convo_id = convo.id().to_string();
        if self.is_id_taken(&convo_id) {
            return Err(ChatError::generic("Convo already exists. Cannot save"));
        }
        self.register_additional_ids(&convo_id, convo.additional_convo_ids())?;
        self.cached_convos
            .insert(convo_id, ScopedConvo { namespace, convo });
        Ok(())
    }

    /// Routes each of `additional` to `convo_id`. Routes none if any is taken.
    fn register_additional_ids(
        &mut self,
        convo_id: &str,
        additional: Vec<(ConversationId, PayloadTag)>,
    ) -> Result<(), ChatError> {
        if additional.iter().any(|(id, _)| self.is_id_taken(id)) {
            return Err(ChatError::generic(
                "Additional convo id already taken. Cannot save",
            ));
        }
        for (id, tag) in additional {
            self.additional_convo_ids
                .insert(id, (convo_id.to_string(), tag));
        }
        Ok(())
    }

    /// Convo ids and additional convo ids share one id space.
    fn is_id_taken(&self, id: &str) -> bool {
        self.cached_convos.contains_key(id) || self.additional_convo_ids.contains_key(id)
    }

    /// Caches every listed conversation core can rebuild from the store. One whose type core cannot
    /// load yet, or whose state the store does not hold, stays listed only.
    fn load_listed(&mut self) -> Result<(), ChatError> {
        for convo_id in self.list_all_conversations()? {
            match self.load_stored(&convo_id) {
                Ok(ScopedConvo { namespace, convo }) => self.register_convo(namespace, convo)?,
                Err(e @ (ChatError::UnsupportedConvoType(_) | ChatError::NoConvo(_))) => {
                    warn!(convo = %convo_id, error = %e, "listed, but not loaded");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Rebuilds `convo_id` from what the store last committed.
    fn load_stored(&mut self, convo_id: &str) -> Result<ScopedConvo<S>, ChatError> {
        let tx = KvTransaction::begin(&self.store)?;
        Self::load_convo(&mut self.services, &tx, convo_id)
    }

    /// Rebuilds a conversation from storage: the one site that branches on the type name a record
    /// stores.
    fn load_convo(
        cx: &mut ServiceContext<S>,
        tx: &KvTransaction<'_>,
        convo_id: &str,
    ) -> Result<ScopedConvo<S>, ChatError> {
        let type_name = ConversationList::new(tx)
            .type_name(convo_id)?
            .ok_or_else(|| ChatError::NoConvo(convo_id.into()))?;
        match type_name.as_str() {
            GroupV1Convo::TYPE_NAME => {
                let namespace = Namespace::new(GroupV1Convo::TYPE_NAME);
                let kv = tx.scope(namespace, convo_id);
                let convo = GroupV1Convo::load(&mut cx.for_convo(kv), convo_id.into())?;
                Ok(ScopedConvo {
                    namespace,
                    convo: ConvoTypeOwned::Group(Box::new(convo)),
                })
            }
            DirectV1Convo::TYPE_NAME => {
                let namespace = Namespace::new(DirectV1Convo::TYPE_NAME);
                let kv = tx.scope(namespace, convo_id);
                let convo = DirectV1Convo::load(&mut cx.for_convo(kv), convo_id.into())?;
                Ok(ScopedConvo {
                    namespace,
                    convo: ConvoTypeOwned::Direct(Box::new(convo)),
                })
            }
            // GroupV3 and DirectV2 until their state is all in the store, GroupV2, whose MLS state
            // stays in memory, and unknown types.
            other => Err(ChatError::UnsupportedConvoType(other.into())),
        }
    }

    pub fn convo_metadata(&self, convo_id: ConversationIdRef) -> Result<ConvoMetadata, ChatError> {
        match self.cached_convos.get(convo_id).map(|scoped| &scoped.convo) {
            Some(ConvoTypeOwned::Group(group_convo)) => {
                group_convo
                    .metadata()
                    .ok_or(ChatError::UnsupportedConvoType(
                        "metadata is not available for this legacy convo_type".into(),
                    ))
            }
            Some(ConvoTypeOwned::Direct(_)) => Err(ChatError::UnsupportedFunction(
                convo_id.into(),
                "implementation coming".into(),
            )),
            None => Err(ChatError::NoConvo(convo_id.into())),
        }
    }

    /// The name of the protocol a loaded conversation runs, such as `GroupV3`.
    pub fn convo_type(&self, convo_id: ConversationIdRef) -> Result<&'static str, ChatError> {
        self.cached_convos
            .get(convo_id)
            .map(|scoped| scoped.convo.type_name())
            .ok_or_else(|| ChatError::NoConvo(convo_id.into()))
    }

    fn get_signers_for_participants(
        &self,
        participants: &[ParticipantId],
    ) -> Result<Vec<SignerKey>, ChatError> {
        let signers = participants
            .iter()
            .map(|eid| self.services.auth.signers_for_participant(eid))
            .collect::<Result<Vec<Vec<SignerKey>>, _>>()
            .map_err(|e| ChatError::ParticipantResolution(e.to_string()))?
            .into_iter()
            .flatten()
            .collect();

        Ok(signers)
    }
}

/// A cached conversation and the namespace its state lives in. The namespace outlasts a re-add:
/// a DirectV2 creator rejoins as a GroupV3 conversation and keeps DirectV2's scope.
struct ScopedConvo<S: ExternalServices> {
    namespace: Namespace,
    convo: ConvoTypeOwned<S>,
}

enum ConvoTypeOwned<S: ExternalServices> {
    Direct(Box<dyn Convo<S>>),
    Group(Box<dyn GroupConvo<S>>),
}

impl<S: ExternalServices> Debug for ConvoTypeOwned<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct(arg0) => f.debug_tuple("Pairwise").field(&arg0.id()).finish(),
            Self::Group(arg0) => f.debug_tuple("Group").field(&arg0.id()).finish(),
        }
    }
}

impl<S: ExternalServices> Identified for ConvoTypeOwned<S> {
    fn id(&self) -> ConversationIdRef<'_> {
        match self {
            ConvoTypeOwned::Direct(convo) => convo.id(),
            ConvoTypeOwned::Group(group_convo) => group_convo.id(),
        }
    }
}

impl<S: ExternalServices> Typed for ConvoTypeOwned<S> {
    fn type_name(&self) -> &'static str {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.type_name(),
            ConvoTypeOwned::Direct(convo) => convo.type_name(),
        }
    }
}

impl<S: ExternalServices> HasStatus for ConvoTypeOwned<S> {
    fn status(&self) -> ConvoStatus {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.status(),
            ConvoTypeOwned::Direct(convo) => convo.status(),
        }
    }
}

impl<S: ExternalServices> Debuggable for ConvoTypeOwned<S> {
    fn debug_data(&self) -> DebugData {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.debug_data(),
            ConvoTypeOwned::Direct(convo) => convo.debug_data(),
        }
    }
}

impl<S: ExternalServices> Convo<S> for ConvoTypeOwned<S> {
    fn send_content(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        content: &[u8],
    ) -> Result<MessageId, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.send_content(cx, content),
            ConvoTypeOwned::Direct(convo) => convo.send_content(cx, content),
        }
    }

    fn handle_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        payload: &[u8],
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<ConvoOutcome, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => {
                group_convo.handle_payload(cx, payload, delivery_info)
            }
            ConvoTypeOwned::Direct(convo) => convo.handle_payload(cx, payload, delivery_info),
        }
    }

    fn wakeup(&mut self, cx: &mut ConvoContext<'_, S>) -> Result<ConvoOutcome, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.wakeup(cx),
            ConvoTypeOwned::Direct(convo) => convo.wakeup(cx),
        }
    }

    fn handle_delivery_report(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        message_id: &str,
        info: Option<&DeliveryInfo>,
    ) -> Result<(), ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => {
                group_convo.handle_delivery_report(cx, message_id, info)
            }
            ConvoTypeOwned::Direct(convo) => convo.handle_delivery_report(cx, message_id, info),
        }
    }

    fn additional_convo_ids(&self) -> Vec<(ConversationId, PayloadTag)> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.additional_convo_ids(),
            ConvoTypeOwned::Direct(convo) => convo.additional_convo_ids(),
        }
    }

    fn handle_additional_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        tag: PayloadTag,
        payload: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => {
                group_convo.handle_additional_payload(cx, tag, payload)
            }
            ConvoTypeOwned::Direct(convo) => convo.handle_additional_payload(cx, tag, payload),
        }
    }
}

impl<S: ExternalServices> ConvoBase for ConvoTypeOwned<S> {
    fn signers(&self) -> Result<Vec<Signer>, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.signers(),
            ConvoTypeOwned::Direct(convo) => convo.signers(),
        }
    }

    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.pending_signers(),
            ConvoTypeOwned::Direct(convo) => convo.pending_signers(),
        }
    }

    fn can_send(&self) -> bool {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.can_send(),
            ConvoTypeOwned::Direct(convo) => convo.can_send(),
        }
    }

    fn metadata(&self) -> Option<ConvoMetadata> {
        match self {
            ConvoTypeOwned::Group(group_convo) => group_convo.metadata(),
            ConvoTypeOwned::Direct(convo) => convo.metadata(),
        }
    }
}

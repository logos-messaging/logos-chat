// This Implementation is a Quick and Dirty Integration of DeMLS into libchat.
// DeMLS and Libchat have different execution models, trait definitions and ownership/lifetimes of objects.
// The easies path is to do a Spike to see what it would take, gather the friction points and then iterate.

mod trace;

use crate::conversation::mls_extensions::{
    ConvoMetaInfo, GROUP_METADATA_EXTENSION_TYPE, capabilities_with_group_metadata,
};
use crate::identity::{Signer, SignerKey, SignerRef};
use crate::types::{AddressedEncryptedPayload, ConvoMetadata, DebugData};
use crate::{Clock, Content, WakeupService};
use alloy::signers::local::PrivateKeySigner;
use blake2::{Blake2b, Digest, digest::consts::U6};
use chat_proto::logoschat::encryption::{EncryptedPayload, Plaintext, encrypted_payload};
use chat_proto::logoschat::reliability::ReliablePayload;
use de_mls::protos::de_mls::messages::v1::{
    AppMessage as AppMessageProto, MemberWelcome, app_message,
};
use de_mls::{
    Conversation, ConversationError, ConversationEvent, MemberId, PeerScoringService,
    ScoringConfig, WallClock, default_score_deltas,
    defaults::{DefaultConsensusPlugin, DefaultPeerScoring, InMemoryPeerScoreStorage},
};
use hashgraph_like_consensus::signing::EthereumConsensusSigner;
use openmls::extensions::{Extension, Extensions, UnknownExtension};
use openmls::group::MlsGroupCreateConfig;
use openmls::prelude::tls_codec::{Deserialize as _, DeserializeBytes as _};
use openmls::prelude::{
    KeyPackageBundle, KeyPackageIn, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider as _,
    ProtocolVersion,
};
use openmls_traits::storage::StorageProvider as _;
use prost::Message;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tracing::field::{Empty, display};
use tracing::{Span, info, instrument};

use crate::IdentityProvider;
use crate::conversation::mls_storage::KeyPackages;
use crate::conversation::mls_trace::record::{ConvoId, Short};
use crate::conversation::{
    ConversationIdRef, ConvoContext, ExternalServices, MessageId, ServiceContext,
};
use crate::inbox_v2::MlsEphemeralPqProvider;
use crate::{
    ConvoOutcome, DeliveryInfo, DeliveryService, Observation, RegistrationService,
    conversation::{
        ChatError, Convo, ConvoBase, Debuggable, GroupConvo, HasStatus, Identified, Typed,
    },
};

/// de-mls measures every conversation deadline (freeze windows, consensus timeouts, auto-votes)
/// and consensus wire timestamp against the core's clock.
impl WallClock for Clock {
    fn now(&self) -> Duration {
        Clock::now(self)
    }
}

/// `app_id` for outbound packets / echo-dedup — random per conversation.
fn rand_app_id() -> Arc<[u8]> {
    Arc::from(rand_string(5).as_bytes())
}

/// The signer we name a member by — its MLS signature key, the same id
/// `add_member` takes and, hex-encoded, what the registry is keyed on.
fn signer_of(member: &de_mls::Member) -> SignerKey {
    SignerKey::from(member.signature_key.as_slice())
}

/// Peer-scoring plug-in: the library default over in-memory storage.
fn make_scoring() -> DefaultPeerScoring {
    PeerScoringService::new(
        InMemoryPeerScoreStorage::default(),
        default_score_deltas(),
        ScoringConfig::default(),
    )
}

/// Consensus service: the library default over a fresh in-memory store and a
/// random Ethereum consensus signer.
fn make_consensus() -> DefaultConsensusPlugin {
    // Not `PrivateKeySigner::random`: on Linux its rand 0.8 seeds from a raw
    // getrandom syscall, where `rand` calls the process's `getrandom`.
    let signer = loop {
        if let Ok(signer) = PrivateKeySigner::from_bytes(&rand::random::<[u8; 32]>().into()) {
            break signer;
        }
    };
    DefaultConsensusPlugin::new(EthereumConsensusSigner::new(signer))
}

pub struct GroupV2Convo {
    convo_id: String,
    /// This conversation's MLS state, which stays in memory.
    provider: MlsEphemeralPqProvider,
    conversation: Conversation<DefaultConsensusPlugin, InMemoryPeerScoreStorage, Clock>,
    /// Map of invited members: signature key to credential.
    pending_invites: HashMap<Vec<u8>, Vec<u8>>,
    /// Keeps track of current group members: maps de-mls `MemberId` handles to signer ids.
    /// We update this list when members are added or removed.
    member_directory: HashMap<MemberId, SignerKey>,
}

impl std::fmt::Debug for GroupV2Convo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupV2Convo")
            .field("convo_id", &self.convo_id)
            .finish_non_exhaustive()
    }
}

fn rand_string(n: usize) -> String {
    let bytes: Vec<u8> = (0..n).map(|_| rand::random::<u8>()).collect();
    hex::encode(bytes)
}

fn group_config(name: &str, desc: &str) -> MlsGroupCreateConfig {
    let meta = ConvoMetaInfo::new(name, desc);

    let extensions = Extensions::from_vec(vec![Extension::Unknown(
        GROUP_METADATA_EXTENSION_TYPE,
        UnknownExtension(meta.to_extension_bytes()),
    )])
    .expect("failed to create extensions");

    MlsGroupCreateConfig::builder()
        .ciphersuite(crate::inbox_v2::CIPHER_SUITE)
        .capabilities(capabilities_with_group_metadata())
        .use_ratchet_tree_extension(true) // Embed the ratchet tree in the Welcome so joiners can build the group
        .with_group_context_extensions(extensions)
        .build()
}

/// Info about a member to add:
/// `signature_key` points to their welcome message,
/// and `credential` will show in the group member.
struct FetchedMember {
    signature_key: Vec<u8>,
    credential: Vec<u8>,
    key_package: Vec<u8>,
}

/// Fetch each signer's key package, deduped, reading the two ids off the leaf.
/// Fails if anyone lacks one, before any member is admitted.
fn fetch_key_packages<S: ExternalServices>(
    service_ctx: &ServiceContext<S>,
    signers: &[SignerKey],
) -> Result<Vec<FetchedMember>, ChatError> {
    let mut seen = HashSet::new();
    signers
        .iter()
        .filter(|s| seen.insert(s.as_bytes()))
        .map(|signer| {
            let key_package = service_ctx
                .registry
                .retrieve(&signer.to_string())
                .map_err(ChatError::generic)?
                .ok_or_else(|| ChatError::generic("No key package"))?;
            let validated = KeyPackageIn::tls_deserialize(&mut key_package.as_slice())?
                .validate(&service_ctx.crypto, ProtocolVersion::Mls10)?;
            // RUSTSEC-2026-0331: a short init_key panics libcrux-kem once openmls
            // encrypts the Welcome to it. Delete when libcrux-kem >= 0.0.10.
            super::mls_utils::check_hpke_public_key(validated.hpke_init_key().as_slice())?;
            // SECURITY: a valid KeyPackage proves only that it is well-formed and
            // self-signed, not that it belongs to the signer we requested — a
            // compromised registry could hand back an attacker's package under a
            // victim's id. The signer id is hex(the leaf's Ed25519 verifying key),
            // so bind the leaf's signature_key to it; the credential is
            // self-asserted and can't be trusted for this.
            let signature_key = validated.leaf_node().signature_key().as_slice().to_vec();
            if signature_key != signer.as_bytes() {
                return Err(ChatError::generic(format!(
                    "key package for {signer} is bound to a different signing key ({})",
                    hex::encode(&signature_key)
                )));
            }
            let credential = validated
                .leaf_node()
                .credential()
                .serialized_content()
                .to_vec();

            Signer::from_leaf(&signature_key, &credential)
                .require_valid(&service_ctx.auth)
                .ok_or(ChatError::BadBundleValue("invalid credential".into()))?;

            Ok(FetchedMember {
                signature_key,
                credential,
                key_package,
            })
        })
        .collect()
}

impl GroupV2Convo {
    /// `convo` is known once its id is drawn, and recorded on the span then.
    #[instrument(name = "groupv2.new", skip_all, fields(user_id = %service_ctx.mls_identity.display_name(), signer = %Short(service_ctx.mls_identity.signer_key().as_bytes()), convo = Empty))]
    pub fn new<S: ExternalServices>(
        service_ctx: &mut ServiceContext<S>,
        name: &str,
        desc: &str,
        signers: &[SignerKey],
    ) -> Result<Self, ChatError> {
        let convo_id = rand_string(5);
        Span::current().record("convo", display(ConvoId(&convo_id)));
        let group_config = group_config(name, desc);
        let invites = fetch_key_packages(service_ctx, signers)?;
        let initial_members: Vec<&[u8]> =
            invites.iter().map(|m| m.key_package.as_slice()).collect();
        let provider = MlsEphemeralPqProvider::new().map_err(ChatError::generic)?;
        let conversation = Conversation::create(
            &convo_id,
            &provider,
            service_ctx.mls_identity.get_credential(),
            &group_config,
            &service_ctx.mls_identity,
            &make_consensus(),
            make_scoring(),
            service_ctx.clock.clone(),
            rand_app_id(),
            service_ctx.demls_config.clone(),
            &initial_members,
        )?;
        let pending_invites = invites
            .into_iter()
            .map(|m| (m.signature_key, m.credential))
            .collect();

        let mut convo = GroupV2Convo {
            convo_id,
            provider,
            conversation,
            pending_invites,
            member_directory: HashMap::new(),
        };
        // Genesis members are seeded inside `create` and never surface as a
        // `MembersChanged`, so read the initial set straight from the group.
        convo.rebuild_member_directory();

        convo.init(service_ctx)?;
        convo.after_op(service_ctx, None)?;
        Ok(convo)
    }

    /// Joiner side: ingest a de-mls welcome handed over the InboxV2 1-1
    /// channel. `from_welcome` attaches MLS and applies the bundled
    /// `ConversationSync` in one call; we then subscribe to the
    /// conversation address and flush the join broadcast. `convo` is known
    /// once the welcome is opened, and recorded on the span then.
    #[instrument(name = "groupv2.new_from_welcome", skip_all, fields(user_id = %service_ctx.mls_identity.display_name(), signer = %Short(service_ctx.mls_identity.signer_key().as_bytes()), convo = Empty))]
    pub fn new_from_welcome<S: ExternalServices>(
        service_ctx: &mut ServiceContext<S>,
        key_packages: KeyPackages<'_>,
        welcome: &MemberWelcome,
    ) -> Result<Self, ChatError> {
        let provider = MlsEphemeralPqProvider::new().map_err(ChatError::generic)?;
        Self::copy_key_package(&provider, key_packages, &welcome.welcome_bytes)?;
        let Some(conv) = Conversation::join(
            &provider,
            &service_ctx.mls_identity,
            &welcome.welcome_bytes,
            &welcome.conversation_sync_bytes,
            &make_consensus(),
            make_scoring(),
            service_ctx.clock.clone(),
            rand_app_id(),
            service_ctx.demls_config.clone(),
        )?
        else {
            return Err(ChatError::generic("welcome not addressed to this member"));
        };

        let mut convo = GroupV2Convo {
            convo_id: conv.id().to_string(),
            provider,
            conversation: conv,
            pending_invites: HashMap::new(),
            member_directory: HashMap::new(),
        };
        Span::current().record("convo", display(ConvoId(&convo.convo_id)));
        // The welcome already carries the full member set; the members present
        // before we joined never arrive as a `MembersChanged`, so seed from the
        // group we just built.
        convo.rebuild_member_directory();

        convo.init(service_ctx)?; // subscribe
        convo.after_op(service_ctx, None)?; // flush join broadcast + schedule wakeup

        Ok(convo)
    }

    /// Copies the key package a welcome names from the store into the conversation's in-memory MLS
    /// state, where de-mls looks for it. A welcome naming none of ours copies nothing, and the join then
    /// reports it.
    fn copy_key_package(
        provider: &MlsEphemeralPqProvider,
        key_packages: KeyPackages<'_>,
        welcome_bytes: &[u8],
    ) -> Result<(), ChatError> {
        let (msg_in, _rest) = MlsMessageIn::tls_deserialize_bytes(welcome_bytes)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
            return Err(ChatError::ProtocolExpectation(
                "something else",
                "Welcome".into(),
            ));
        };
        for secrets in welcome.secrets() {
            let hash_ref = secrets.new_member();
            if let Some(bundle) = key_packages
                .get::<KeyPackageBundle>(&hash_ref)
                .map_err(ChatError::generic)?
            {
                provider
                    .storage()
                    .write_key_package(&hash_ref, &bundle)
                    .map_err(ChatError::generic)?;
            }
        }
        Ok(())
    }

    fn delivery_address_from_id(convo_id: &str) -> String {
        let hash = Blake2b::<U6>::new()
            .chain_update("delivery_addr|")
            .chain_update(convo_id)
            .finalize();
        hex::encode(hash)
    }

    fn init<S: ExternalServices>(
        &self,
        service_ctx: &mut ServiceContext<S>,
    ) -> Result<(), ChatError> {
        // Configure the delivery service to listen for the required delivery addresses.
        service_ctx
            .ds
            .subscribe(&Self::delivery_address_from_id(&self.convo_id))
            .map_err(ChatError::generic)?;
        Ok(())
    }

    pub fn id(&self) -> ConversationIdRef<'_> {
        &self.convo_id
    }

    /// Our own signer id, read off the leaf we occupy — `None` once a removal
    /// commit has ejected us. A de-mls member id is the big-endian u32 of the
    /// member's ratchet-tree leaf index; `member_id_bytes` is our own.
    fn own_signer(&self) -> Option<SignerKey> {
        let me = self.conversation.member_id_bytes();
        self.conversation
            .members_view()
            .iter()
            .find(|m| m.index.u32().to_be_bytes().as_slice() == me)
            .map(signer_of)
    }

    /// False if it's not a member.
    fn is_member(&self) -> bool {
        self.own_signer().is_some()
    }

    /// The seat each named signer holds, in group order, skipping those with no
    /// leaf. A signer id is the hex of its MLS signature key.
    fn seats_of(&self, members: &[SignerRef]) -> Vec<MemberId> {
        let wanted: HashSet<&[u8]> = members.iter().map(|m| m.as_bytes()).collect();
        self.conversation
            .members_view()
            .iter()
            .filter(|m| wanted.contains(signer_of(m).as_bytes()))
            .map(MemberId::from)
            .collect()
    }

    /// Rebuild the member directory from the group's current members. Used to
    /// seed the set at construction, where no `MembersChanged` is emitted.
    fn rebuild_member_directory(&mut self) {
        self.member_directory = self
            .conversation
            .members_view()
            .iter()
            .map(|m| {
                (
                    MemberId::from(m),
                    SignerKey::from(m.signature_key.as_slice()),
                )
            })
            .collect();
    }
}

impl Identified for GroupV2Convo {
    fn id(&self) -> ConversationIdRef<'_> {
        &self.convo_id
    }
}

impl GroupV2Convo {
    pub(crate) const TYPE_NAME: &'static str = "GroupV2";
}

impl Typed for GroupV2Convo {
    fn type_name(&self) -> &'static str {
        Self::TYPE_NAME
    }
}

impl HasStatus for GroupV2Convo {}

impl Debuggable for GroupV2Convo {
    fn debug_data(&self) -> DebugData {
        DebugData::default()
    }
}

impl<S> Convo<S> for GroupV2Convo
where
    S: ExternalServices,
{
    #[instrument(name = "groupv2.send_content", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = trace::epoch(self), content))]
    fn send_content(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        content: &[u8],
    ) -> Result<MessageId, ChatError> {
        let reliable = cx.services.causal.on_send(
            &self.convo_id,
            cx.services.mls_identity.signer_key(),
            content,
        );

        let own_epoch = trace::own_epoch(self, cx.services.mls_identity.signer_key());
        self.conversation.send_message(
            &self.provider,
            &cx.services.mls_identity,
            reliable.encode_to_vec(),
        )?;
        let (_, post) = self.after_op(cx.services, own_epoch)?;
        trace::sent(own_epoch, post.as_deref());
        Ok(reliable.message_id)
    }

    #[instrument(name = "groupv2.handle_frame", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = trace::epoch(self)))]
    fn handle_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        payload: &[u8],
        _delivery_info: Option<&DeliveryInfo>,
    ) -> Result<ConvoOutcome, ChatError> {
        let encrypted_payload = EncryptedPayload::decode(payload)?;

        let bytes = match encrypted_payload.encryption {
            Some(encrypted_payload::Encryption::Plaintext(pt)) => pt.payload,
            _ => {
                return Err(ChatError::generic("Expected plaintext"));
            }
        };

        if !self.is_member() {
            return Ok(ConvoOutcome::empty(self.convo_id.clone()));
        }

        let frame = GroupV2Frame::decode(bytes.as_ref()).map_err(ChatError::generic)?;
        let inner = match frame.payload {
            Some(GroupV2Payload::DeMlsWrapper(b)) => b.to_vec(),
            _ => return Ok(ConvoOutcome::empty(self.convo_id.clone())),
        };

        let own_epoch = trace::own_epoch(self, cx.services.mls_identity.signer_key());
        let processed = self.conversation.process_inbound(
            &self.provider,
            &cx.services.mls_identity,
            &frame.sender_app_id,
            &inner,
        );
        let heard = trace::inbound(self, own_epoch, &bytes, &inner, &processed);
        processed?;
        self.conversation
            .poll(&self.provider, &cx.services.mls_identity);
        let (events, _) = self.after_op(cx.services, own_epoch)?; // route + publish + re-arm, returns events
        let outcome = self.outcome_from_events(cx.services, &events)?;
        trace::read(heard, &events, &outcome.observations);
        Ok(outcome)
    }

    #[instrument(name = "groupv2.wakeup", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = trace::epoch(self)))]
    fn wakeup(&mut self, cx: &mut ConvoContext<'_, S>) -> Result<ConvoOutcome, ChatError> {
        info!(convo = %self.convo_id, "Wakeup");

        let own_epoch = trace::own_epoch(self, cx.services.mls_identity.signer_key());
        let poll_outcome = self
            .conversation
            .poll(&self.provider, &cx.services.mls_identity);
        if poll_outcome.leave_requested {
            // Commit ejected us (or join expired). Real handling - drops
            // this convo from its map;
            tracing::warn!(convo = %self.convo_id, "conversation requested teardown");
        }
        let (events, _) = self.after_op(cx.services, own_epoch)?; // publish what poll produced + re-arm alarm
        self.outcome_from_events(cx.services, &events)
    }

    fn handle_delivery_report(
        &mut self,
        _cx: &mut ConvoContext<'_, S>,
        _message_id: &str,
        _info: Option<&DeliveryInfo>,
    ) -> Result<(), ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().into(),
            "Delivery Report".into(),
        ))
    }
}

impl<S> GroupConvo<S> for GroupV2Convo
where
    S: ExternalServices,
{
    #[instrument(name = "groupv2.add_member", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = trace::epoch(self)))]
    fn add_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        members: &[SignerKey],
    ) -> Result<(), ChatError> {
        // Fetch every signer's key package + joiner credential up front (deduped),
        // failing before any proposal opens if one has no key package.
        let members_to_add = fetch_key_packages(cx.services, members)?;
        // Skip installations already seated. The signature key names one.
        let existing: HashSet<Vec<u8>> = self
            .conversation
            .members_view()
            .iter()
            .map(|m| m.signature_key.clone())
            .collect();

        let own_epoch = trace::own_epoch(self, cx.services.mls_identity.signer_key());
        let mut result = Ok(());
        let mut added = false;
        for FetchedMember {
            signature_key,
            credential,
            key_package,
        } in members_to_add
        {
            if existing.contains(&signature_key) {
                continue;
            }
            self.pending_invites
                .insert(signature_key.clone(), credential);
            match self.conversation.add_member(
                &self.provider,
                &cx.services.mls_identity,
                &key_package,
            ) {
                Ok(()) => added = true,
                // Already seated — it raced the check above. Nothing to invite,
                // and no reason to drop the rest of the batch.
                Err(ConversationError::AlreadyMember) => {
                    self.pending_invites.remove(&signature_key);
                }
                Err(e) => {
                    self.pending_invites.remove(&signature_key);
                    result = Err(e.into());
                    break;
                }
            }
        }
        // A member alone in the group decides an add with its own vote, and
        // de-mls applies a decided outcome only when polled. An add goes
        // through only in Working; in Freezing a poll can merge a commit,
        // whose events this method would drop.
        if added {
            self.conversation
                .poll(&self.provider, &cx.services.mls_identity);
        }
        // Flush even on a mid-loop failure: proposals already opened must be
        // published and the wakeup re-armed, or they sit dormant until an
        // unrelated frame drives the conversation.
        let flushed = self.after_op(cx.services, own_epoch).map(drop);
        result.and(flushed)
    }

    /// Opens one de-mls removal round per named member: the group votes, so a
    /// member is still seated when this returns and the commit ejecting them
    /// surfaces later as a `MembersChanged`.
    #[instrument(name = "groupv2.remove_member", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = trace::epoch(self)))]
    fn remove_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        members: &[SignerRef],
    ) -> Result<(), ChatError> {
        if let Some(me) = self.own_signer()
            && members.contains(&&me)
        {
            return Err(ChatError::CannotRemoveSelf);
        }

        // Resolve up front so a request naming nobody seated opens no round.
        let targets = self.seats_of(members);
        if targets.is_empty() {
            return Err(ChatError::NotAGroupMember);
        }

        let own_epoch = trace::own_epoch(self, cx.services.mls_identity.signer_key());
        let mut result = Ok(());
        for target in &targets {
            match self
                .conversation
                .remove_member(&self.provider, &cx.services.mls_identity, target)
            {
                Ok(()) => {}
                // Left or leaf reused since we resolved the seats; skip it.
                Err(ConversationError::MemberGone) => {}
                Err(e) => {
                    result = Err(e.into());
                    break;
                }
            }
        }
        let flushed = self.after_op(cx.services, own_epoch).map(drop);
        result.and(flushed)
    }

    // fn conversation_state(&self) -> Result<ConversationState, ChatError> {
    //     Ok(self
    //         .conversation
    //         .as_ref()
    //         .map(|c| c.state())
    //         .unwrap_or(ConversationState::PendingJoin))
    // }
}

impl GroupV2Convo {
    /// Returns the op's events and `post`, the last frame it published: the
    /// post, when the op sent one. `before` is the epoch [`trace::own_epoch`]
    /// read ahead of the op, `None` for a conversation just created or joined.
    fn after_op<S: ExternalServices>(
        &mut self,
        service_ctx: &mut ServiceContext<S>,
        before: Option<u64>,
    ) -> Result<(Vec<ConversationEvent>, Option<Bytes>), ChatError> {
        // Pull everything first (these are &self, take-all):
        let events = self.conversation.drain_events();
        let outbound = self.conversation.drain_outbound(); // Vec<de_mls::session::Outbound>
        let wakeup = self.conversation.next_wakeup_in();

        // Ahead of the sends below: one that fails must not cost the record.
        trace::after_op(self, service_ctx.mls_identity.signer_key(), before, &events);

        // 1. Route welcomes for joiners WE invited: every member sees the
        //    WelcomeReady, and the welcome travels to the joiner's signer id —
        //    its InboxV2 transport address. In the same pass, keep the member
        //    directory current from the membership deltas de-mls reports.
        for evt in &events {
            match evt {
                ConversationEvent::WelcomeReady { welcome, .. } => {
                    for joiner in &welcome.joiner_identities {
                        if self.pending_invites.remove(joiner).is_some() {
                            let signer = SignerKey::from(joiner.as_slice());
                            crate::inbox_v2::invite_user_v2(&mut service_ctx.ds, &signer, welcome)?;
                        }
                    }
                }
                ConversationEvent::MembersChanged { added, removed } => {
                    for m in added {
                        self.member_directory.insert(
                            MemberId::from(m),
                            SignerKey::from(m.signature_key.as_slice()),
                        );
                    }
                    for mid in removed {
                        self.member_directory.remove(mid);
                    }
                }
                _ => {}
            }
        }

        // 2. Publish, keeping the last frame as `post`: de-mls queues a post
        //    last and `send_message` hands back nothing. Hacky, but updating
        //    de-mls for it does not make sense, as new group versions will
        //    not use de-mls.
        let mut post = None;
        for out in outbound {
            let frame = GroupV2Frame {
                payload: Some(GroupV2Payload::DeMlsWrapper(out.payload.into())),
                sender_app_id: out.sender, // was pkt.app_id
            };
            let encoded = Bytes::from(frame.encode_to_vec());
            let payload = AddressedEncryptedPayload {
                delivery_address: Self::delivery_address_from_id(&out.conversation_id),
                data: EncryptedPayload {
                    encryption: Some(encrypted_payload::Encryption::Plaintext(Plaintext {
                        payload: encoded.clone(),
                    })),
                },
            };
            service_ctx
                .ds
                .publish(payload.into_envelope(out.conversation_id))
                .map_err(ChatError::generic)?;
            post = Some(encoded);
        }

        // 3. Re-arm the alarm with the conversation's earliest deadline.
        if let Some(d) = wakeup {
            service_ctx
                .wakeup_service
                .wakeup_in(d, self.convo_id.clone());
        }
        Ok((events, post))
    }

    /// Turn drained de-mls events into a [`ConvoOutcome`], unwrapping the
    /// message from its causal-history envelope.
    ///
    /// de-mls emits at most one message per frame. A roster change anywhere in
    /// the drain is observed after it.
    fn outcome_from_events<S: ExternalServices>(
        &self,
        service_ctx: &ServiceContext<S>,
        events: &[ConversationEvent],
    ) -> Result<ConvoOutcome, ChatError> {
        let content = events
            .iter()
            .find_map(|evt| match evt {
                ConversationEvent::ConversationMessage {
                    message:
                        AppMessageProto {
                            payload: Some(app_message::Payload::ConversationMessage(cm)),
                        },
                    sender,
                } => Some((cm, sender)),
                _ => None,
            })
            .map(|(cm, sender)| -> Result<Option<Content>, ChatError> {
                let reliable =
                    ReliablePayload::decode(cm.message.as_slice()).map_err(ChatError::generic)?;
                service_ctx.causal.on_receive(&self.convo_id, &reliable);
                // `sender` is the MLS-verified signer of the frame.
                let member = Signer::from_leaf(
                    &sender.signature_key,
                    sender.credential.serialized_content(),
                );
                Ok(member
                    .require_valid(&service_ctx.auth)
                    .map(|sender| Content {
                        bytes: reliable.content.to_vec(),
                        sender,
                        message_id: reliable.message_id.clone(),
                    }))
            })
            .transpose()?
            .flatten();

        // A commit that only removes comes with no `CommitApplied`: the members
        // who stay get `MembersChanged`, and the removed one `Leaving`.
        let signers_changed = events.iter().any(|evt| {
            matches!(
                evt,
                ConversationEvent::CommitApplied(_)
                    | ConversationEvent::WelcomeReady { .. }
                    | ConversationEvent::MembersChanged { .. }
                    | ConversationEvent::Leaving
            )
        });
        let mut observations: Vec<Observation> =
            content.into_iter().map(Observation::Content).collect();
        if signers_changed {
            observations.push(Observation::SignersChanged);
        }
        Ok(ConvoOutcome {
            convo_id: self.convo_id.clone(),
            observations,
        })
    }
}

use prost::{Oneof, bytes::Bytes};

#[derive(Clone, PartialEq, Message)]
pub struct GroupV2Frame {
    #[prost(oneof = "GroupV2Payload", tags = "2, 3")]
    pub payload: Option<GroupV2Payload>,
    #[prost(bytes = "vec", tag = "4")]
    pub sender_app_id: Vec<u8>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum GroupV2Payload {
    #[prost(message, tag = "2")]
    DeMlsWrapper(Bytes),
    #[prost(message, tag = "3")]
    MlsCommitMessage(Bytes),
}

impl ConvoBase for GroupV2Convo {
    fn signers(&self) -> Result<Vec<Signer>, ChatError> {
        Ok(self
            .conversation
            .members_view()
            .into_iter()
            .map(|m| Signer::from_leaf(&m.signature_key, m.credential.serialized_content()))
            .collect())
    }

    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError> {
        Ok(self
            .pending_invites
            .iter()
            .map(|(signature_key, credential)| Signer::from_leaf(signature_key, credential))
            .collect())
    }

    fn can_send(&self) -> bool {
        self.is_member()
    }

    fn metadata(&self) -> Option<ConvoMetadata> {
        let res = self.conversation.extensions().iter().find_map(|ext| {
            if let Extension::Unknown(ext_type, UnknownExtension(bytes)) = ext
                && *ext_type == GROUP_METADATA_EXTENSION_TYPE
            {
                return ConvoMetaInfo::from_extension_bytes(bytes).ok();
            };
            None
        });

        res.map(Into::into)
    }
}

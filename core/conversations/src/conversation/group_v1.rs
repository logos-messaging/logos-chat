/// GroupV1 is a conversationType which provides effecient handling of multiple participants
/// Properties:
///     - Harvest Now Decrypt Later (HNDL) protection provided by XWING
///     - Multiple
use blake2::{Blake2b, Digest, digest::consts::U6};
use chat_proto::logoschat::encryption::{EncryptedPayload, Plaintext, encrypted_payload};
use chat_proto::logoschat::reliability::ReliablePayload;
use openmls::prelude::tls_codec::Deserialize;
use openmls::prelude::*;
use prost::Message as _;
use std::collections::{HashSet, VecDeque};
use tracing::{debug, warn};

use crate::conversation::mls_storage::{KeyPackages, MlsAdapter};
use crate::conversation::{ConversationId, ConversationIdRef, MessageId};
use crate::identity::{Signer, SignerKey, SignerRef};
use crate::inbox_v2::create_invite;
use crate::service_context::{ConvoContext, ConvoTx, ExternalServices, ServiceContext};
use crate::service_traits::AuthService;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;

use crate::types::{ConvoMetadata, DebugData};
use crate::utils::{blake2b_hex, hash_size};
use crate::{
    AddressedEnvelope, DeliveryInfo, DeliveryService, IdentityProvider,
    conversation::{
        ChatError, Convo, ConvoBase, Debuggable, GroupConvo, HasStatus, Identified, Typed,
    },
    outcomes::{Content, ConvoOutcome, Observation},
    service_traits::KeyPackageProvider,
    types::AddressedEncryptedPayload,
};

const OUTBOUND_HASH_CACHE_SIZE: usize = 25;
// A message stays readable until one this many newer from its sender is
// decrypted. Covers logos-delivery's reconnect backfill: up to 20 missed
// messages, handed over after newer live ones.
const OUT_OF_ORDER_TOLERANCE: u32 = 32;

pub struct GroupV1Convo {
    mls_group: MlsGroup,
    convo_id: String,
    // Cache outbound message Id's to filter out re-entrant messages
    outbound_msgs: VecDeque<String>,
}

impl std::fmt::Debug for GroupV1Convo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupV1Convo")
            .field("convo_id", &self.convo_id)
            .field("mls_epoch", &self.mls_group.epoch())
            .finish_non_exhaustive()
    }
}

impl GroupV1Convo {
    /// A fresh conversation id, the hex of a random MLS group id, minted before the group so the
    /// scope holding it can be bound first.
    pub fn mint_id(rand: &impl OpenMlsRand) -> ConversationId {
        Self::convo_id_for(&GroupId::random(rand))
    }

    /// The conversation id an MLS group id spells.
    pub fn convo_id_for(group_id: &GroupId) -> ConversationId {
        hex::encode(group_id.as_slice())
    }

    /// The MLS group id a conversation id carries.
    fn group_id_for(convo_id: &str) -> Result<GroupId, ChatError> {
        let bytes = hex::decode(convo_id).map_err(ChatError::generic)?;
        Ok(GroupId::from_slice(&bytes))
    }

    /// Creates the group with `members` added, and sends their welcomes and the commit once the
    /// group has landed.
    pub fn create<S: ExternalServices>(
        cx: &mut ConvoContext<'_, S>,
        convo_id: ConversationId,
        members: &[SignerKey],
    ) -> Result<Self, ChatError> {
        let (convo, frames) = cx.transaction(|cx| {
            let mut convo = Self::new(cx, convo_id)?;
            let frames = convo.add(cx, members)?;
            Ok((convo, frames))
        })?;
        Self::publish(cx.services, frames)?;
        Ok(convo)
    }

    // Create a new conversation with the creator as the only participant.
    fn new<S: ExternalServices>(
        cx: &mut ConvoTx<'_, S>,
        convo_id: ConversationId,
    ) -> Result<Self, ChatError> {
        let config = Self::mls_create_config();
        let mls_group = MlsGroup::new_with_group_id(
            &cx.mls(),
            &cx.services.mls_identity,
            &config,
            Self::group_id_for(&convo_id)?,
            cx.services.mls_identity.get_credential(),
        )
        .map_err(ChatError::generic)?;
        Self::subscribe(&mut cx.services.ds, &convo_id)?;

        Ok(Self {
            mls_group,
            convo_id,
            outbound_msgs: VecDeque::new(),
        })
    }

    /// Decrypts a welcome far enough to name the group it admits us to. Only key packages are
    /// read, so the group's own scope is not needed yet and can be bound from the id this returns.
    pub fn process_welcome<S: ExternalServices>(
        cx: &ServiceContext<S>,
        key_packages: KeyPackages<'_>,
        welcome: Welcome,
    ) -> Result<ProcessedWelcome, ChatError> {
        ProcessedWelcome::new_from_welcome(
            &cx.mls(MlsAdapter::KeyPackages(key_packages)),
            &Self::mls_join_config(),
            welcome,
        )
        .map_err(ChatError::generic)
    }

    // Constructs a new conversation upon receiving a MlsWelcome message.
    pub fn new_from_welcome<S: ExternalServices>(
        cx: &mut ConvoTx<'_, S>,
        processed: ProcessedWelcome,
    ) -> Result<Self, ChatError> {
        let provider = cx.mls();
        let mls_group = processed
            .into_staged_welcome(&provider, None)
            .map_err(ChatError::generic)?
            .into_group(&provider)
            .map_err(ChatError::generic)?;

        let convo_id = Self::convo_id_for(mls_group.group_id());
        Self::subscribe(&mut cx.services.ds, &convo_id)?;

        Ok(Self {
            mls_group,
            convo_id,
            outbound_msgs: VecDeque::new(),
        })
    }

    pub fn load<S: ExternalServices>(
        cx: &mut ConvoTx<'_, S>,
        convo_id: ConversationId,
    ) -> Result<Self, ChatError> {
        let group_id = Self::group_id_for(&convo_id)?;
        let mls_group = MlsGroup::load(&MlsAdapter::Convo(cx.kv), &group_id)
            .map_err(ChatError::generic)?
            .ok_or_else(|| ChatError::NoConvo("mls group not found".into()))?;

        Self::subscribe(&mut cx.services.ds, &convo_id)?;

        Ok(GroupV1Convo {
            mls_group,
            convo_id,
            outbound_msgs: VecDeque::new(),
        })
    }

    // Configure the delivery service to listen for the required delivery addresses.
    fn subscribe(ds: &mut impl DeliveryService, convo_id: &str) -> Result<(), ChatError> {
        ds.subscribe(&Self::delivery_address_from_id(convo_id))
            .map_err(ChatError::generic)?;

        Ok(())
    }

    fn mls_create_config() -> MlsGroupCreateConfig {
        MlsGroupCreateConfig::builder()
            .ciphersuite(crate::inbox_v2::CIPHER_SUITE)
            .use_ratchet_tree_extension(true) // This is handy for now, until there is central store for this data
            .sender_ratchet_configuration(Self::sender_ratchet_config())
            .build()
    }

    fn mls_join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .sender_ratchet_configuration(Self::sender_ratchet_config())
            .build()
    }

    fn sender_ratchet_config() -> SenderRatchetConfiguration {
        let default = SenderRatchetConfiguration::default();
        SenderRatchetConfiguration::new(OUT_OF_ORDER_TOLERANCE, default.maximum_forward_distance())
    }

    fn delivery_address_from_id(convo_id: &str) -> String {
        let hash = Blake2b::<U6>::new()
            .chain_update("delivery_addr|")
            .chain_update(convo_id)
            .finalize();
        hex::encode(hash)
    }

    fn delivery_address(&self) -> String {
        Self::delivery_address_from_id(&self.convo_id)
    }

    /// Fetch a signer's KeyPackage from the registry. Members are signer
    /// (installation) ids; resolving an account to its signers is the caller's
    /// concern, above the core.
    fn key_package_for_signer(
        &self,
        signer: SignerRef,
        crypto: &impl OpenMlsCrypto,
        registry: &impl KeyPackageProvider,
        auth: &impl AuthService,
    ) -> Result<KeyPackage, ChatError> {
        let retrieved = registry
            .retrieve(&signer.to_string())
            .map_err(|e| ChatError::Generic(e.to_string()))?;
        let Some(keypkg_bytes) = retrieved else {
            return Err(ChatError::Protocol(format!(
                "no keypackage for signer {signer}"
            )));
        };

        let key_package_in = KeyPackageIn::tls_deserialize(&mut keypkg_bytes.as_slice())?;
        let keypkg = key_package_in.validate(crypto, ProtocolVersion::Mls10)?; //TODO: P3 - Hardcoded Protocol Version
        // RUSTSEC-2026-0331: a short init_key panics libcrux-kem once openmls
        // encrypts the Welcome to it. Delete when libcrux-kem >= 0.0.10.
        super::mls_utils::check_hpke_public_key(keypkg.hpke_init_key().as_slice())?;
        // SECURITY: validate() only proves the package is well-formed and self-signed
        // — NOT that it belongs to the signer we asked the registry for. Bind the
        // fetched leaf's signature_key to the requested id (a signer id is
        // hex(Ed25519 verifying key)); reject a mismatch so a malicious/compromised
        // registry cannot insert an attacker's leaf under a victim's identity
        // (confidentiality break + sender-attribution spoof). Bind to the key, not the
        // spoofable credential bytes.
        let leaf_key = keypkg.leaf_node().signature_key();
        if leaf_key.as_slice() != signer.as_bytes() {
            return Err(ChatError::Protocol(format!(
                "keypackage for signer {signer} is bound to a different signing key ({})",
                hex::encode(leaf_key.as_slice())
            )));
        }

        // Ensure that a Keypackage contains a valid member
        Signer::from_leaf(
            leaf_key.as_slice(),
            keypkg.leaf_node().credential().serialized_content(),
        )
        .require_valid(auth)
        .ok_or(ChatError::BadBundleValue("invalid credential".into()))?;
        Ok(keypkg)
    }

    /// Adds `members` in a merged commit, and returns their welcomes and the commit to send once
    /// it lands.
    fn add<S: ExternalServices>(
        &mut self,
        cx: &mut ConvoTx<'_, S>,
        members: &[SignerKey],
    ) -> Result<Vec<AddressedEnvelope>, ChatError> {
        if members.len() > 50 {
            // This is a temporary limit that originates from the De-MLS epoch time.
            return Err(ChatError::Protocol(
                "Cannot add more than 50 Members at a time".into(),
            ));
        }

        // Skip signers already seated, ours included, or named twice: MLS
        // refuses a second leaf for one signature key.
        let mut seated: HashSet<SignerKey> = self
            .mls_group
            .members()
            .map(|m| SignerKey::from(m.signature_key.as_slice()))
            .collect();
        let members: Vec<&SignerKey> = members
            .iter()
            .filter(|&signer| {
                let fresh = seated.insert(signer.clone());
                if !fresh {
                    tracing::warn!(
                        convo = %self.convo_id,
                        %signer,
                        "skipping a seated or repeated signer"
                    );
                }
                fresh
            })
            .collect();
        if members.is_empty() {
            return Ok(Vec::new());
        }

        // Members are signer (installation) ids: one KeyPackage each, one MLS
        // leaf each. A caller inviting an account passes every signer id the
        // account's directory bundle lists.
        let mut keypkgs = Vec::with_capacity(members.len());
        for ident in &members {
            keypkgs.push(self.key_package_for_signer(
                ident,
                &cx.services.crypto,
                &cx.services.registry,
                &cx.services.auth,
            )?);
        }

        let (commit, welcome, _group_info) = self
            .mls_group
            .add_members(
                &cx.mls(),
                &cx.services.mls_identity,
                keypkgs.iter().as_slice(),
            )
            .map_err(ChatError::generic)?;

        self.mls_group
            .merge_pending_commit(&cx.mls())
            .map_err(ChatError::generic)?;

        // TODO: (P3) Evaluate privacy/performance implications of an aggregated Welcome for multiple users
        let mut frames = members
            .into_iter()
            .map(|signer| create_invite(signer, &welcome))
            .collect::<Result<Vec<_>, _>>()?;
        frames.push(self.envelope(commit.to_bytes()?));
        Ok(frames)
    }

    /// Encrypts `content`, and returns its id and the frame to send once the advanced ratchet
    /// lands.
    fn seal_message<S: ExternalServices>(
        &mut self,
        content: &[u8],
        cx: &mut ConvoTx<'_, S>,
    ) -> Result<(MessageId, AddressedEnvelope), ChatError> {
        let reliable = cx.services.causal.on_send(
            &self.convo_id,
            cx.services.mls_identity.signer_key(),
            content,
        );
        let wire = reliable.encode_to_vec();

        let mls_message_out = self
            .mls_group
            .create_message(&cx.mls(), &cx.services.mls_identity, &wire)
            .map_err(ChatError::generic)?;

        let msg_bytes = mls_message_out.to_bytes()?;
        Ok((reliable.message_id, self.envelope(msg_bytes)))
    }

    /// Wraps an MLS message for the delivery service, and remembers it so its echo is dropped.
    fn envelope(&mut self, msg_bytes: Vec<u8>) -> AddressedEnvelope {
        // Hash and Cache to detect inbound messages
        let msg_hash = blake2b_hex::<hash_size::MessageId>(&[&msg_bytes]);
        self.outbound_msgs.push_back(msg_hash);
        if self.outbound_msgs.len() > OUTBOUND_HASH_CACHE_SIZE {
            let _ = self.outbound_msgs.remove(0);
        }

        // Wrap in Payload frames
        let aep = AddressedEncryptedPayload {
            delivery_address: self.delivery_address(),
            data: EncryptedPayload {
                encryption: Some(encrypted_payload::Encryption::Plaintext(Plaintext {
                    payload: msg_bytes.into(),
                })),
            },
        };
        aep.into_envelope(self.convo_id.clone())
    }

    /// Publishes frames whose state has landed.
    fn publish<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        frames: impl IntoIterator<Item = AddressedEnvelope>,
    ) -> Result<(), ChatError> {
        for frame in frames {
            cx.ds
                .publish(frame)
                .map_err(|e| ChatError::Delivery(e.to_string()))?;
        }
        Ok(())
    }
}

impl Identified for GroupV1Convo {
    fn id(&self) -> ConversationIdRef<'_> {
        &self.convo_id
    }
}

impl GroupV1Convo {
    pub(crate) const TYPE_NAME: &'static str = "GroupV1";
}

impl Typed for GroupV1Convo {
    fn type_name(&self) -> &'static str {
        Self::TYPE_NAME
    }
}

impl HasStatus for GroupV1Convo {}

impl Debuggable for GroupV1Convo {
    fn debug_data(&self) -> DebugData {
        DebugData::default()
    }
}

impl<S: ExternalServices> Convo<S> for GroupV1Convo {
    fn send_content(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        content: &[u8],
    ) -> Result<MessageId, ChatError> {
        let (message_id, frame) = cx.transaction(|cx| self.seal_message(content, cx))?;
        Self::publish(cx.services, [frame])?;
        Ok(message_id)
    }

    fn handle_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        payload: &[u8],
        _delivery_info: Option<&DeliveryInfo>,
    ) -> Result<ConvoOutcome, ChatError> {
        cx.transaction(|cx| {
            let encrypted_payload = EncryptedPayload::decode(payload)?;

            let bytes = match encrypted_payload.encryption {
                Some(encrypted_payload::Encryption::Plaintext(pt)) => pt.payload,
                _ => {
                    return Err(ChatError::ProtocolExpectation(
                        "None",
                        "Some(Encryption::Plaintext)".into(),
                    ));
                }
            };

            if !self.mls_group.is_active() {
                return Ok(ConvoOutcome::empty(self.id().to_string()));
            }

            // Bail early if we sent this message
            let msg_hash = blake2b_hex::<hash_size::MessageId>(&[bytes.as_ref()]);
            if self.outbound_msgs.contains(&msg_hash) {
                debug!("Dropping message, sent from self");
                return Ok(ConvoOutcome::empty(self.convo_id.to_string()));
            }

            let mls_message: MlsMessageIn =
                MlsMessageIn::tls_deserialize_exact_bytes(&bytes).map_err(ChatError::generic)?;

            let protocol_message: ProtocolMessage = mls_message
                .try_into_protocol_message()
                .map_err(ChatError::generic)?;

            if protocol_message.epoch() < self.mls_group.epoch() {
                // TODO: (P1) Add logging for messages arriving from past epoch.
                return Ok(ConvoOutcome::empty(self.id().to_string()));
            }

            // OpenMLS stores the advanced message secrets before it validates a message, so a message
            // it refuses is dropped with Ok and the transaction keeps them.
            let processed = match self.mls_group.process_message(&cx.mls(), protocol_message) {
                Ok(processed) => processed,
                Err(
                    e @ (ProcessMessageError::StorageError(_)
                    | ProcessMessageError::LibraryError(_)),
                ) => {
                    return Err(ChatError::generic(e));
                }
                Err(e) => {
                    warn!(convo = %self.convo_id, error = %e, "dropping refused message");
                    return Ok(ConvoOutcome::empty(self.id().to_string()));
                }
            };

            // Resolved before `into_content` consumes the message. An application
            // message does not change the tree, so its sender's leaf is current.
            let sender = match processed.sender() {
                Sender::Member(index) => self.mls_group.member_at(*index),
                _ => None,
            };
            let content = match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(msg) => {
                    let Ok(reliable) = ReliablePayload::decode(msg.into_bytes().as_slice()) else {
                        warn!(convo = %self.convo_id, "dropping message without a payload");
                        return Ok(ConvoOutcome::empty(self.id().to_string()));
                    };
                    cx.services.causal.on_receive(&self.convo_id, &reliable);
                    sender
                        .map(|leaf| {
                            Signer::from_leaf(
                                &leaf.signature_key,
                                leaf.credential.serialized_content(),
                            )
                        })
                        .and_then(|member| member.require_valid(&cx.services.auth))
                        .map(|sender| Content {
                            bytes: reliable.content.to_vec(),
                            sender,
                            message_id: reliable.message_id.clone(),
                        })
                }
                ProcessedMessageContent::StagedCommitMessage(commit) => {
                    self.mls_group
                        .merge_staged_commit(&cx.mls(), *commit)
                        .map_err(ChatError::generic)?;
                    None
                }
                _ => {
                    // TODO: (P2) Log unknown message type
                    None
                }
            };
            Ok(ConvoOutcome {
                convo_id: self.id().to_string(),
                observations: content.into_iter().map(Observation::Content).collect(),
            })
        })
    }

    fn wakeup(&mut self, _: &mut ConvoContext<'_, S>) -> Result<ConvoOutcome, ChatError> {
        Ok(ConvoOutcome::empty(self.id().to_string()))
    }

    fn handle_delivery_report(
        &mut self,
        _message_id: &str,
        _info: &DeliveryInfo,
    ) -> Result<(), ChatError> {
        Err(ChatError::UnsupportedFunction(
            self.id().into(),
            "Delivery Report".into(),
        ))
    }
}

impl<S: ExternalServices> GroupConvo<S> for GroupV1Convo {
    // add_members returns:
    //   commit      — the Commit message Alice broadcasts to all members
    //   welcome     — the Welcome message sent privately to each new joiner
    //   _group_info — used for external joins; ignore for now
    fn add_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        members: &[SignerKey],
    ) -> Result<(), ChatError> {
        let frames = cx.transaction(|cx| self.add(cx, members))?;
        Self::publish(cx.services, frames)
    }

    /// Commits the removal in-call, the mirror of `add_member`: the named
    /// members are off the roster by the time this returns.
    fn remove_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        members: &[SignerRef],
    ) -> Result<(), ChatError> {
        let frame = cx.transaction(|cx| {
            // A signer id is the hex of the member's MLS signature key; MLS names a
            // member to remove by the leaf it occupies.
            // let wanted: HashSet<SignerKey> =
            let wanted: HashSet<SignerKey> = members.iter().map(|&m| m.clone()).collect();
            let leaves: Vec<LeafNodeIndex> = self
                .mls_group
                .members()
                .filter(|m| wanted.contains(&SignerKey::from(m.signature_key.as_slice())))
                .map(|m| m.index)
                .collect();

            // MLS does not let a member commit its own removal. Checked before the
            // empty case so naming yourself is reported as such either way.
            if leaves.contains(&self.mls_group.own_leaf_index()) {
                return Err(ChatError::CannotRemoveSelf);
            }
            if leaves.is_empty() {
                return Err(ChatError::NotAGroupMember);
            }

            let (commit, _welcome, _group_info) = self
                .mls_group
                .remove_members(&cx.mls(), &cx.services.mls_identity, &leaves)
                .map_err(ChatError::generic)?;

            self.mls_group
                .merge_pending_commit(&cx.mls())
                .map_err(ChatError::generic)?;

            Ok(self.envelope(commit.to_bytes()?))
        })?;
        // The commit was sealed at the pre-removal epoch, so the members it
        // ejects can still read it and learn they are out.
        Self::publish(cx.services, [frame])
    }
}

impl ConvoBase for GroupV1Convo {
    fn signers(&self) -> Result<Vec<Signer>, ChatError> {
        Ok(self
            .mls_group
            .members()
            .map(|m| Signer::from_leaf(&m.signature_key, m.credential.serialized_content()))
            .collect())
    }

    /// Always empty: `add_member` merges its own commit, so an added member is
    /// on the roster by the time the call returns.
    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError> {
        Ok(Vec::new())
    }

    fn can_send(&self) -> bool {
        // OpenMLS marks a group inactive once our own leaf is removed by a
        // commit, so an inactive group is one we can no longer send to.
        self.mls_group.is_active()
    }

    fn metadata(&self) -> Option<ConvoMetadata> {
        None
    }
}

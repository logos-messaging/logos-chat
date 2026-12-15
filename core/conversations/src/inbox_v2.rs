mod identity;
mod mls_provider;

use crate::conversation::mls_storage::{KeyPackages, MlsAdapter};
use crate::errors::SendError;
use crate::kv::{KvTransaction, ScopedKvStore};
use crate::storage::{Namespace, Scope};
use chat_proto::logoschat::envelope::EnvelopeV1;
use de_mls::protos::de_mls::messages::v1::MemberWelcome;
use openmls::prelude::tls_codec::Serialize;
use openmls::prelude::*;
use prost::{Message, Oneof};
use sds::StartPoint;
use tracing::info;
use tracing::instrument;

pub use identity::MlsIdentityProvider;
pub(crate) use mls_provider::MlsEphemeralPqProvider;

use crate::ChatError;
use crate::DeliveryService;
use crate::conversation::GroupV1Convo;
use crate::conversation::GroupV2Convo;
use crate::conversation::mls_extensions::GROUP_METADATA_EXTENSION_TYPE;
use crate::conversation::{GroupConvo, GroupV3Convo, Identified as _};
use crate::outcomes::ConversationClass;
use crate::service_context::{ExternalServices, ServiceContext};
use crate::utils::{blake2b_hex, hash_size};
use crate::{AddressedEnvelope, IdentityProvider, SignerRef};

pub(crate) const CIPHER_SUITE: Ciphersuite =
    Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

// Define unique Identifiers derivations used in InboxV2
fn delivery_address_for(signer: SignerRef) -> String {
    let id = signer.to_string();
    blake2b_hex::<hash_size::DeliveryAddr>(&["InboxV2|", "delivery_address|", &id])
}

fn conversation_id_for(signer: SignerRef) -> String {
    let id = signer.to_string();
    blake2b_hex::<hash_size::ConvoId>(&["InboxV2|", "conversation_id|", &id])
}

/// A GroupV1 welcome for `signer`, addressed to its InboxV2 1-1 channel.
pub fn create_invite(
    signer: SignerRef,
    welcome: &MlsMessageOut,
) -> Result<AddressedEnvelope, ChatError> {
    let frame = InboxV2Frame {
        payload: Some(InviteType::GroupV1(GroupV1HeavyInvite {
            welcome_bytes: welcome.to_bytes()?,
        })),
    };
    let envelope = EnvelopeV1 {
        conversation_hint: conversation_id_for(signer),
        salt: 0,
        payload: frame.encode_to_vec().into(),
    };
    Ok(AddressedEnvelope {
        delivery_address: delivery_address_for(signer),
        data: envelope.encode_to_vec(),
    })
}

/// Deliver a de-mls welcome to `signer` over its InboxV2 1-1 channel.
/// Mirrors the GroupV1 `create_invite`, but carries a de-mls `MemberWelcome` and publishes it.
pub fn invite_user_v2<DS: DeliveryService>(
    ds: &mut DS,
    signer: SignerRef,
    welcome: &MemberWelcome,
) -> Result<(), ChatError> {
    let frame = InboxV2Frame {
        payload: Some(InviteType::GroupV2(welcome.encode_to_vec())),
    };
    let envelope = EnvelopeV1 {
        conversation_hint: conversation_id_for(signer),
        salt: 0,
        payload: frame.encode_to_vec().into(),
    };
    ds.publish(AddressedEnvelope {
        delivery_address: delivery_address_for(signer),
        data: envelope.encode_to_vec(),
    })
    .map_err(ChatError::generic)
    .map(drop)
}

pub fn create_invite_v3(
    signer: SignerRef,
    welcome: &MlsMessageOut,
    commit: &StartPoint,
) -> Result<AddressedEnvelope, SendError> {
    let frame = InboxV2Frame {
        payload: Some(InviteType::GroupV3(GroupV3Invite {
            welcome_bytes: welcome.to_bytes()?,
            commit_message_id: commit.message_id.clone(),
            commit_lamport_timestamp: commit.lamport_timestamp,
        })),
    };
    let envelope = EnvelopeV1 {
        conversation_hint: conversation_id_for(signer),
        salt: 0,
        payload: frame.encode_to_vec().into(),
    };

    Ok(AddressedEnvelope {
        delivery_address: delivery_address_for(signer),
        data: envelope.encode_to_vec(),
    })
}

/// The scope a welcome for `convo_id` joins into. A conversation core holds keeps its namespace.
/// Any other join starts from an empty scope under `fresh`, so state no held conversation uses,
/// such as a group a restart left behind, can't pass for a group the join replaces.
fn join_scope<'a>(
    tx: &'a KvTransaction<'_>,
    held: &dyn Fn(&str) -> Option<Namespace>,
    fresh: Namespace,
    convo_id: &'a str,
) -> Result<(Namespace, ScopedKvStore<'a>), ChatError> {
    let namespace = match held(convo_id) {
        Some(namespace) => namespace,
        None => {
            tx.delete_scope(&Scope {
                ns: fresh,
                instance: convo_id,
            })?;
            fresh
        }
    };
    Ok((namespace, tx.scope(namespace, convo_id)))
}

/// A conversation an InboxV2 invite admitted this installation to.
pub(crate) struct Joined<S: ExternalServices> {
    pub(crate) convo: Box<dyn GroupConvo<S>>,
    /// The display class its invite type implies.
    pub(crate) class: ConversationClass,
    /// The namespace its state lives in.
    pub(crate) namespace: Namespace,
    /// Whether it replaces one we hold (a GroupV3 re-add).
    pub(crate) replaces: bool,
}

/// A conversation an invite joins, kept as its own type until the transaction holding it lands.
struct Joining {
    convo: JoiningConvo,
    class: ConversationClass,
    namespace: Namespace,
    replaces: bool,
}

enum JoiningConvo {
    GroupV1(Box<GroupV1Convo>),
    GroupV2(Box<GroupV2Convo>),
    GroupV3(Box<GroupV3Convo>),
}

impl Joining {
    fn convo_id(&self) -> &str {
        match &self.convo {
            JoiningConvo::GroupV1(convo) => convo.id(),
            JoiningConvo::GroupV2(convo) => convo.id(),
            JoiningConvo::GroupV3(convo) => convo.id(),
        }
    }

    /// The joined conversation, once the transaction holding it has landed. A GroupV3 group
    /// publishes what its join queued, its beacon.
    fn landed<S: ExternalServices>(self, cx: &mut ServiceContext<S>) -> Joined<S> {
        let convo: Box<dyn GroupConvo<S>> = match self.convo {
            JoiningConvo::GroupV1(convo) => convo,
            JoiningConvo::GroupV2(convo) => convo,
            JoiningConvo::GroupV3(mut convo) => {
                convo.publish_queued(cx);
                convo
            }
        };
        Joined {
            convo,
            class: self.class,
            namespace: self.namespace,
            replaces: self.replaces,
        }
    }
}

/// A PQ focused Conversation initializer.
/// InboxV2 is signer-scoped: it receives invites under this installation's
/// signer id (the hex of the signer's verifying key), supporting PQ based
/// conversation protocols such as MLS.
pub struct InboxV2 {
    id: String,
    signer_id: String,
}

impl InboxV2 {
    pub fn new<DS: DeliveryService>(
        ident: &impl IdentityProvider,
        delivery: &mut DS,
    ) -> Result<Self, DS::Error> {
        let signer_key = ident.signer_key();

        // Subscribe to the InboxV2 rendezvous address.
        delivery.subscribe(&delivery_address_for(signer_key))?;

        Ok(Self {
            id: conversation_id_for(signer_key),
            signer_id: signer_key.to_string(),
        })
    }

    /// This installation's MLS KeyPackage, returned serialized once the transaction storing the
    /// private keys it commits to has landed, so the package is never registered before them.
    // TODO: publishes a single key package per installation. The intended
    // design is a pool of one-time key packages (the registry pops one per
    // fetch, the client replenishes) with the last-resort key package as the
    // exhaustion fallback rather than the primary; that needs pop/claim
    // semantics in the registry service. Tracked in #169.
    pub fn mint_keypackage<S: ExternalServices>(
        &self,
        cx: &ServiceContext<S>,
        store: &S::CS,
    ) -> Result<Vec<u8>, ChatError> {
        let tx = KvTransaction::begin(store)?;
        let key_package = self.create_keypackage(cx, &tx)?.tls_serialize_detached()?;
        tx.commit()?;
        Ok(key_package)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The convo built from an invite, paired with the display class its invite
    /// type implies: `InviteType::GroupV1` carries the pairwise DirectV1 welcome,
    /// so it is `Dm`; `InviteType::GroupV2` is a real group.
    ///
    /// `held` names the namespace of a conversation this installation already holds under an id,
    /// so a re-add joins in the scope of the conversation it replaces. `admit` gets the joined
    /// conversation's id and whether it replaces one held, and may refuse the join, which then
    /// lands nothing.
    #[instrument(name = "inboxV2.handle_frame", skip_all, fields(user_id = %service_ctx.mls_identity.display_name()))]
    pub fn handle_frame<S: ExternalServices>(
        &self,
        service_ctx: &mut ServiceContext<S>,
        store: &S::CS,
        held: &dyn Fn(&str) -> Option<Namespace>,
        admit: &dyn Fn(&str, bool) -> Result<(), ChatError>,
        payload_bytes: &[u8],
    ) -> Result<Option<Joined<S>>, ChatError> {
        let tx = KvTransaction::begin(store)?;
        let Some(joining) = self.join(service_ctx, &tx, held, payload_bytes)? else {
            return Ok(None);
        };
        admit(joining.convo_id(), joining.replaces)?;
        tx.commit()?;
        Ok(Some(joining.landed(service_ctx)))
    }

    fn join<S: ExternalServices>(
        &self,
        service_ctx: &mut ServiceContext<S>,
        tx: &KvTransaction<'_>,
        held: &dyn Fn(&str) -> Option<Namespace>,
        payload_bytes: &[u8],
    ) -> Result<Option<Joining>, ChatError> {
        // On a broadcast transport the inbox address also receives traffic
        // that isn't an invite (or that prost decodes into an empty frame).
        // Treat anything we can't interpret as "not for us" and skip it,
        // rather than failing the whole poll cycle.
        let Ok(inbox_frame) = InboxV2Frame::decode(payload_bytes) else {
            return Ok(None);
        };
        let Some(payload) = inbox_frame.payload else {
            return Ok(None);
        };

        match payload {
            InviteType::GroupV1(inv) => {
                let (convo, namespace) = self.handle_heavy_invite(service_ctx, tx, held, inv)?;
                Ok(Some(Joining {
                    convo: JoiningConvo::GroupV1(Box::new(convo)),
                    class: ConversationClass::Dm,
                    namespace,
                    replaces: false,
                }))
            }
            InviteType::GroupV2(welcome_bytes) => {
                info!("Process WelcomeMessage");
                let mw =
                    MemberWelcome::decode(welcome_bytes.as_slice()).map_err(ChatError::generic)?;
                let convo =
                    GroupV2Convo::new_from_welcome(service_ctx, self.key_packages(tx), &mw)?;
                Ok(Some(Joining {
                    convo: JoiningConvo::GroupV2(Box::new(convo)),
                    class: ConversationClass::Group,
                    namespace: Namespace::new(GroupV2Convo::TYPE_NAME),
                    replaces: false,
                }))
            }
            InviteType::GroupV3(invite) => {
                info!("Process V3 WelcomeMessage");
                let welcome = self.parse_heavy_welcome(&invite.welcome_bytes)?;
                let start = StartPoint {
                    message_id: invite.commit_message_id,
                    lamport_timestamp: invite.commit_lamport_timestamp,
                };
                let processed =
                    GroupV3Convo::process_welcome(service_ctx, self.key_packages(tx), welcome)?;
                let convo_id =
                    GroupV3Convo::convo_id_for(processed.unverified_group_info().group_id());
                let (namespace, kv) =
                    join_scope(tx, held, Namespace::new(GroupV3Convo::TYPE_NAME), &convo_id)?;
                let (convo, replaces) = GroupV3Convo::new_from_welcome(
                    &mut service_ctx.in_transaction(kv),
                    processed,
                    start,
                )?;
                Ok(Some(Joining {
                    convo: JoiningConvo::GroupV3(Box::new(convo)),
                    class: ConversationClass::Group,
                    namespace,
                    replaces,
                }))
            }
        }
    }

    /// The key packages of this installation's signer.
    fn key_packages<'a>(&'a self, tx: &'a KvTransaction<'_>) -> KeyPackages<'a> {
        KeyPackages::for_signer(tx, &self.signer_id)
    }

    fn handle_heavy_invite<S: ExternalServices>(
        &self,
        cx: &mut ServiceContext<S>,
        tx: &KvTransaction<'_>,
        held: &dyn Fn(&str) -> Option<Namespace>,
        invite: GroupV1HeavyInvite,
    ) -> Result<(GroupV1Convo, Namespace), ChatError> {
        let (msg_in, _rest) = MlsMessageIn::tls_deserialize_bytes(invite.welcome_bytes.as_slice())?;

        let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
            return Err(ChatError::ProtocolExpectation(
                "something else",
                "Welcome".into(),
            ));
        };

        let processed = GroupV1Convo::process_welcome(cx, self.key_packages(tx), welcome)?;
        let convo_id = GroupV1Convo::convo_id_for(processed.unverified_group_info().group_id());
        let (namespace, kv) =
            join_scope(tx, held, Namespace::new(GroupV1Convo::TYPE_NAME), &convo_id)?;
        Ok((
            GroupV1Convo::new_from_welcome(&mut cx.in_transaction(kv), processed)?,
            namespace,
        ))
    }

    fn parse_heavy_welcome(&self, welcome_bytes: &[u8]) -> Result<Welcome, ChatError> {
        let (msg_in, _rest) = MlsMessageIn::tls_deserialize_bytes(welcome_bytes)?;

        let MlsMessageBodyIn::Welcome(welcome) = msg_in.extract() else {
            return Err(ChatError::ProtocolExpectation(
                "something else",
                "Welcome".into(),
            ));
        };

        Ok(welcome)
    }

    fn create_keypackage<S: ExternalServices>(
        &self,
        cx: &ServiceContext<S>,
        tx: &KvTransaction<'_>,
    ) -> Result<KeyPackage, ChatError> {
        // Last-resort key package. openmls consumes (deletes) a normal key
        // package's init key on the first welcome that uses it; since each
        // installation publishes just one, a second group inviting it would find
        // no matching key package and reject the welcome ("welcome not addressed
        // to this member"). Last-resort key packages are retained, so one admits
        // the installation to any number of groups. Every key-package extension
        // must be advertised in the leaf capabilities, hence LastResort there.
        let capabilities = Capabilities::builder()
            .ciphersuites(vec![CIPHER_SUITE])
            .extensions(vec![
                ExtensionType::ApplicationId,
                ExtensionType::LastResort,
                ExtensionType::Unknown(GROUP_METADATA_EXTENSION_TYPE),
            ])
            .build();
        let a = KeyPackage::builder()
            .mark_as_last_resort()
            .leaf_node_capabilities(capabilities)
            .build(
                CIPHER_SUITE,
                &cx.mls(MlsAdapter::KeyPackages(self.key_packages(tx))),
                &cx.mls_identity,
                cx.mls_identity.get_credential(),
            )
            .map_err(ChatError::generic)?;

        Ok(a.key_package().clone())
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct InboxV2Frame {
    #[prost(oneof = "InviteType", tags = "1, 2, 3")]
    pub payload: Option<InviteType>,
}

#[derive(Clone, PartialEq, Oneof)]
pub enum InviteType {
    #[prost(message, tag = "1")]
    GroupV1(GroupV1HeavyInvite),
    #[prost(bytes, tag = "2")]
    GroupV2(Vec<u8>),
    #[prost(message, tag = "3")]
    GroupV3(GroupV3Invite),
}

#[derive(Clone, PartialEq, Message)]
pub struct GroupV1HeavyInvite {
    #[prost(bytes, tag = "1")]
    pub welcome_bytes: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct GroupV3Invite {
    #[prost(bytes, tag = "1")]
    pub welcome_bytes: Vec<u8>,
    /// The SDS id and Lamport timestamp of the commit that adds the joiner, whose channel starts
    /// there.
    #[prost(string, tag = "2")]
    pub commit_message_id: String,
    #[prost(uint64, tag = "3")]
    pub commit_lamport_timestamp: u64,
}

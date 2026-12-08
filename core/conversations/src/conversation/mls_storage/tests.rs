use crate::storage::{MemStore, Namespace, Scope};
use crypto::Ed25519SigningKey;
use openmls::prelude::*;
use openmls_libcrux_crypto::CryptoProvider as LibcruxCryptoProvider;
use openmls_traits::OpenMlsProvider;
use openmls_traits::storage::{CURRENT_VERSION, Entity, Key, StorageProvider, traits};
use serde::{Deserialize, Serialize};

use crate::IdentityProvider;
use crate::identity::{ParticipantId, SignerKey, SignerRef};

use crate::kv::KvTransaction;

use super::{KeyPackages, MlsAdapter, MlsPersistentPqProvider, MlsStorageError};
use crate::conversation::mls_extensions::GROUP_METADATA_EXTENSION_TYPE;
use crate::conversation::{DirectV1Convo, GroupV1Convo, GroupV3Convo};
use crate::inbox_v2::{CIPHER_SUITE, MlsIdentityProvider};

const DIRECT_V1: Namespace = Namespace::new(DirectV1Convo::TYPE_NAME);
const GROUP_V1: Namespace = Namespace::new(GroupV1Convo::TYPE_NAME);
const GROUP_V3: Namespace = Namespace::new(GroupV3Convo::TYPE_NAME);

struct TestIdentity {
    name: String,
    signer: SignerKey,
    signing_key: Ed25519SigningKey,
}

impl TestIdentity {
    fn new(name: &str) -> MlsIdentityProvider<Self> {
        let signing_key = Ed25519SigningKey::generate();
        MlsIdentityProvider::new(Self {
            name: name.to_string(),
            signer: SignerKey::from(signing_key.verifying_key()),
            signing_key,
        })
    }
}

impl IdentityProvider for TestIdentity {
    fn signer_key(&self) -> SignerRef<'_> {
        &self.signer
    }

    fn participant_id(&self) -> ParticipantId {
        self.name.as_bytes().into()
    }

    fn display_name(&self) -> String {
        self.name.clone()
    }

    fn sign(&self, payload: &[u8]) -> crypto::Ed25519Signature {
        self.signing_key.sign(payload)
    }
}

const SIGNER: &str = "5167";

/// The key packages of the test signer.
fn key_packages<'a>(tx: &'a KvTransaction<'_>) -> KeyPackages<'a> {
    KeyPackages::for_signer(tx, SIGNER)
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHER_SUITE)
        .use_ratchet_tree_extension(true)
        .build()
}

/// Builds a last-resort key package with the capabilities libchat publishes.
fn build_key_package_in(
    provider: &impl OpenMlsProvider,
    identity: &MlsIdentityProvider<TestIdentity>,
) -> Result<KeyPackageBundle, KeyPackageNewError> {
    let capabilities = Capabilities::builder()
        .ciphersuites(vec![CIPHER_SUITE])
        .extensions(vec![
            ExtensionType::ApplicationId,
            ExtensionType::LastResort,
            ExtensionType::Unknown(GROUP_METADATA_EXTENSION_TYPE),
        ])
        .build();

    KeyPackage::builder()
        .mark_as_last_resort()
        .leaf_node_capabilities(capabilities)
        .build(CIPHER_SUITE, provider, identity, identity.get_credential())
}

/// Creates a group with a random id in a scope of namespace `ns`. Commits the storage transaction.
fn create_group(store: &MemStore, crypto: &LibcruxCryptoProvider, ns: Namespace) -> GroupId {
    let identity = TestIdentity::new("creator");
    let tx = KvTransaction::begin(store).unwrap();
    let group_id = GroupId::random(crypto);
    let instance = hex::encode(group_id.as_slice());
    let provider = MlsPersistentPqProvider::new(crypto, MlsAdapter::Convo(tx.scope(ns, &instance)));

    MlsGroup::new_with_group_id(
        &provider,
        &identity,
        &create_config(),
        group_id.clone(),
        identity.get_credential(),
    )
    .unwrap();
    tx.commit().unwrap();

    group_id
}

#[test]
fn a_group_created_through_the_adapter_loads_back_from_its_scope() {
    let store = MemStore::new();
    let crypto = LibcruxCryptoProvider::new().unwrap();
    let group_id = create_group(&store, &crypto, GROUP_V1);

    let tx = KvTransaction::begin(&store).unwrap();
    let instance = hex::encode(group_id.as_slice());
    let adapter = MlsAdapter::Convo(tx.scope(GROUP_V1, &instance));

    let loaded = MlsGroup::load(&adapter, &group_id).unwrap();
    assert_eq!(loaded.unwrap().group_id(), &group_id);
}

#[test]
fn an_adapter_without_a_conversation_reports_an_error_for_group_state() {
    let store = MemStore::new();
    let tx = KvTransaction::begin(&store).unwrap();
    let adapter = MlsAdapter::KeyPackages(key_packages(&tx));

    let err = MlsGroup::load(&adapter, &GroupId::from_slice(b"absent")).unwrap_err();
    assert!(matches!(err, MlsStorageError::Unscoped(_)), "{err:?}");
}

#[test]
fn an_adapter_without_key_packages_reports_an_error_for_one() {
    let store = MemStore::new();
    let crypto = LibcruxCryptoProvider::new().unwrap();
    let identity = TestIdentity::new("minter");
    let tx = KvTransaction::begin(&store).unwrap();
    let provider =
        MlsPersistentPqProvider::new(&crypto, MlsAdapter::Convo(tx.scope(GROUP_V1, "absent")));

    let err = build_key_package_in(&provider, &identity).unwrap_err();
    assert!(matches!(err, KeyPackageNewError::StorageError), "{err:?}");
}

#[test]
fn two_conversations_hold_the_same_keys_and_purging_one_leaves_the_other() {
    let store = MemStore::new();
    let crypto = LibcruxCryptoProvider::new().unwrap();
    let direct = create_group(&store, &crypto, DIRECT_V1);
    let group = create_group(&store, &crypto, GROUP_V3);

    let direct_instance = hex::encode(direct.as_slice());
    let group_instance = hex::encode(group.as_slice());
    let direct_scope = Scope {
        ns: DIRECT_V1,
        instance: &direct_instance,
    };

    let tx = KvTransaction::begin(&store).unwrap();
    let keys = |scope: Scope| -> Vec<Vec<u8>> {
        tx.scope(scope.ns, scope.instance)
            .scan_prefix(b"mls/")
            .unwrap()
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    };
    let group_scope = Scope {
        ns: GROUP_V3,
        instance: &group_instance,
    };
    let direct_keys = keys(direct_scope);
    assert!(!direct_keys.is_empty());
    assert_eq!(direct_keys, keys(group_scope));

    tx.delete_scope(&direct_scope).unwrap();

    assert!(keys(direct_scope).is_empty());
    let adapter = MlsAdapter::Convo(tx.scope(GROUP_V3, &group_instance));
    assert!(MlsGroup::load(&adapter, &group).unwrap().is_some());
}

/// A proposal ref whose value the test chooses. Real OpenMLS refs are hashes.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Ref(u8);
impl Key<CURRENT_VERSION> for Ref {}
impl Entity<CURRENT_VERSION> for Ref {}
impl traits::ProposalRef<CURRENT_VERSION> for Ref {}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Proposal(u8);
impl Entity<CURRENT_VERSION> for Proposal {}
impl traits::QueuedProposal<CURRENT_VERSION> for Proposal {}

#[test]
fn queued_proposals_come_back_in_the_order_they_were_queued() {
    let store = MemStore::new();
    let tx = KvTransaction::begin(&store).unwrap();
    let adapter = MlsAdapter::Convo(tx.scope(GROUP_V3, "group"));
    let group_id = GroupId::from_slice(b"group");

    for n in [3, 1, 2] {
        adapter
            .queue_proposal(&group_id, &Ref(n), &Proposal(n))
            .unwrap();
    }
    adapter.remove_proposal(&group_id, &Ref(1)).unwrap();

    let queued: Vec<(Ref, Proposal)> = adapter.queued_proposals(&group_id).unwrap();
    assert_eq!(queued, [(Ref(3), Proposal(3)), (Ref(2), Proposal(2))]);
    let refs: Vec<Ref> = adapter.queued_proposal_refs(&group_id).unwrap();
    assert_eq!(refs, [Ref(3), Ref(2)]);

    adapter
        .clear_proposal_queue::<GroupId, Ref>(&group_id)
        .unwrap();
    let scope = tx.scope(GROUP_V3, "group");
    assert!(scope.scan_prefix(b"mls/").unwrap().is_empty());
}

#[test]
fn a_welcome_finds_its_key_package_outside_any_conversation_and_joins_into_one() {
    let saro_store = MemStore::new();
    let raya_store = MemStore::new();
    let crypto = LibcruxCryptoProvider::new().unwrap();
    let saro = TestIdentity::new("saro");
    let raya = TestIdentity::new("raya");

    // Raya has no conversation yet. Her key package goes into the key package scope.
    let raya_tx = KvTransaction::begin(&raya_store).unwrap();
    let raya_key_package = {
        let provider =
            MlsPersistentPqProvider::new(&crypto, MlsAdapter::KeyPackages(key_packages(&raya_tx)));
        build_key_package_in(&provider, &raya)
            .unwrap()
            .key_package()
            .clone()
    };
    raya_tx.commit().unwrap();

    let saro_tx = KvTransaction::begin(&saro_store).unwrap();
    let group_id = GroupId::random(&crypto);
    let instance = hex::encode(group_id.as_slice());
    let provider = MlsPersistentPqProvider::new(
        &crypto,
        MlsAdapter::Convo(saro_tx.scope(GROUP_V1, &instance)),
    );
    let mut group = MlsGroup::new_with_group_id(
        &provider,
        &saro,
        &create_config(),
        group_id.clone(),
        saro.get_credential(),
    )
    .unwrap();
    let (_commit, welcome, _group_info) = group
        .add_members(&provider, &saro, &[raya_key_package])
        .unwrap();
    group.merge_pending_commit(&provider).unwrap();
    saro_tx.commit().unwrap();

    let raya_tx = KvTransaction::begin(&raya_store).unwrap();
    let provider =
        MlsPersistentPqProvider::new(&crypto, MlsAdapter::KeyPackages(key_packages(&raya_tx)));
    let (welcome, _rest) =
        MlsMessageIn::tls_deserialize_bytes(&welcome.to_bytes().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("adding a member produces a welcome");
    };
    let processed = ProcessedWelcome::new_from_welcome(
        &provider,
        &MlsGroupJoinConfig::builder().build(),
        welcome,
    )
    .unwrap();

    assert_eq!(processed.unverified_group_info().group_id(), &group_id);

    // The group id names the scope the join then writes into.
    let provider = MlsPersistentPqProvider::new(
        &crypto,
        MlsAdapter::Convo(raya_tx.scope(GROUP_V1, &instance)),
    );
    processed
        .into_staged_welcome(&provider, None)
        .unwrap()
        .into_group(&provider)
        .unwrap();
    raya_tx.commit().unwrap();

    let raya_tx = KvTransaction::begin(&raya_store).unwrap();
    let adapter = MlsAdapter::Convo(raya_tx.scope(GROUP_V1, &instance));
    assert!(MlsGroup::load(&adapter, &group_id).unwrap().is_some());
    // The key package scope holds only the last-resort key package.
    let key_package_prefix = format!("mls/{CURRENT_VERSION}/key_package/");
    let key_package_scope = raya_tx.scope(super::key_packages::NAMESPACE, SIGNER);
    let kept = key_package_scope.scan_prefix(b"mls/").unwrap();
    assert!(!kept.is_empty());
    assert!(
        kept.iter()
            .all(|(key, _)| key.starts_with(key_package_prefix.as_bytes()))
    );
}

/// The reason GroupV1 keeps the transaction of a message OpenMLS refuses.
#[test]
fn a_message_refused_after_decryption_has_already_stored_its_secrets() {
    let (saro_store, raya_store) = (MemStore::new(), MemStore::new());
    let crypto = LibcruxCryptoProvider::new().unwrap();
    let saro = TestIdentity::new("saro");
    let raya = TestIdentity::new("raya");

    let raya_tx = KvTransaction::begin(&raya_store).unwrap();
    let raya_key_package = {
        let provider =
            MlsPersistentPqProvider::new(&crypto, MlsAdapter::KeyPackages(key_packages(&raya_tx)));
        build_key_package_in(&provider, &raya)
            .unwrap()
            .key_package()
            .clone()
    };
    raya_tx.commit().unwrap();

    let saro_tx = KvTransaction::begin(&saro_store).unwrap();
    let group_id = GroupId::random(&crypto);
    let instance = hex::encode(group_id.as_slice());
    let provider = MlsPersistentPqProvider::new(
        &crypto,
        MlsAdapter::Convo(saro_tx.scope(GROUP_V1, &instance)),
    );
    let mut saro_group = MlsGroup::new_with_group_id(
        &provider,
        &saro,
        &create_config(),
        group_id.clone(),
        saro.get_credential(),
    )
    .unwrap();
    let (_commit, welcome, _group_info) = saro_group
        .add_members(&provider, &saro, &[raya_key_package])
        .unwrap();
    saro_group.merge_pending_commit(&provider).unwrap();
    // Signed with a key that is not Saro's leaf's: Raya can decrypt it, then refuses it.
    let forged = saro_group
        .create_message(&provider, &TestIdentity::new("pax"), b"forged")
        .unwrap();
    saro_tx.commit().unwrap();

    let raya_tx = KvTransaction::begin(&raya_store).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) =
        MlsMessageIn::tls_deserialize_exact_bytes(&welcome.to_bytes().unwrap())
            .unwrap()
            .extract()
    else {
        panic!("adding a member produces a welcome");
    };
    let provider =
        MlsPersistentPqProvider::new(&crypto, MlsAdapter::KeyPackages(key_packages(&raya_tx)));
    let processed = ProcessedWelcome::new_from_welcome(
        &provider,
        &MlsGroupJoinConfig::builder().build(),
        welcome,
    )
    .unwrap();
    let scope = raya_tx.scope(GROUP_V1, &instance);
    let provider = MlsPersistentPqProvider::new(&crypto, MlsAdapter::Convo(scope));
    let mut raya_group = processed
        .into_staged_welcome(&provider, None)
        .unwrap()
        .into_group(&provider)
        .unwrap();

    let before = scope.scan_prefix(b"").unwrap();
    let message = MlsMessageIn::tls_deserialize_exact_bytes(&forged.to_bytes().unwrap())
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    let refused = raya_group.process_message(&provider, message);

    assert!(
        matches!(refused, Err(ProcessMessageError::ValidationError(_))),
        "{refused:?}"
    );
    assert_ne!(scope.scan_prefix(b"").unwrap(), before);
}

#[test]
fn key_packages_for_one_signer_are_shared_and_another_signer_sees_none() {
    let store = MemStore::new();
    let crypto = LibcruxCryptoProvider::new().unwrap();
    let identity = TestIdentity::new("raya");
    let tx = KvTransaction::begin(&store).unwrap();

    let minted = {
        let provider =
            MlsPersistentPqProvider::new(&crypto, MlsAdapter::KeyPackages(key_packages(&tx)));
        build_key_package_in(&provider, &identity).unwrap()
    };
    let hash_ref = minted.key_package().hash_ref(&crypto).unwrap();

    let found: Option<KeyPackageBundle> =
        KeyPackages::for_signer(&tx, SIGNER).get(&hash_ref).unwrap();
    assert_eq!(
        found.map(|bundle| bundle.key_package().clone()),
        Some(minted.key_package().clone())
    );
    let other: Option<KeyPackageBundle> =
        KeyPackages::for_signer(&tx, "7a3e").get(&hash_ref).unwrap();
    assert!(other.is_none());
}

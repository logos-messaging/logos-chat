// TESTING ONLY
// A Group Conversation that uses SDS for message ordering
//
// Invariants:
//  - Signers are not allowed change their SigningKey.
//  - Everyone is an "Admin"
//

mod beacons;
mod commits;
mod debug_data;
mod debug_events;
mod external;
mod finality;
mod handlers;
#[cfg(any(test, feature = "test-support"))]
pub mod inspect;
mod payloads;
mod readd;
mod sds_channel;
mod sds_fs;
mod sds_store;
mod sealed;
mod send;
mod state_store;
mod sync_state;
mod trace;

use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use openmls::ciphersuite::hash_ref::ProposalRef;
use openmls::framing::ProtocolMessage;
use openmls::group::{JoinBuilder, MlsGroup, ProcessedWelcome, StagedWelcome};
use openmls::key_packages::KeyPackage;
use openmls::messages::Welcome;
use openmls::prelude::GroupId;
use openmls_traits::storage::StorageProvider as _;
use prost::Message;
use sds::StartPoint;
use tracing::field::{Empty, display};
use tracing::{Span, debug, info, instrument, warn};

use crate::AddressedEnvelope;
use crate::conversation::mls_groups::{self, create_group, group_join_config};
use crate::conversation::mls_storage::{KeyPackages, MlsAdapter};
use crate::conversation::mls_trace::record::{ConvoId, Short};
use crate::conversation::mls_utils::EpochFingerprint;
use crate::conversation::{
    ConversationId, ConversationIdRef, Convo, ConvoBase, ConvoStatus, Debuggable, GroupConvo,
    HasStatus, Identified, PayloadTag, Typed,
};
use crate::kv::ScopedKvStore;
use crate::service_context::{ConvoContext, ServiceContext, TxContext};
use crate::utils::{blake2b_hex, hash_size};
use crate::{
    ChatError, ConvoMetadata, ConvoOutcome, DebugData, DeliveryInfo, DeliveryService,
    ExternalServices, IdentityProvider, Observation, Signer, SignerKey, WakeupService,
};

use super::mls_utils::{fetch_key_packages, member_diff, unique};

use self::beacons::Beacons;
use self::commits::DeferredCommit;
use self::debug_data::DebugState;
use self::payloads::{EncryptedSdsMessage, EpochData};
use self::sds_channel::{MAX_GROUP_ID_LEN, SDS_TICK_INTERVAL, SdsChannel};
use self::sds_fs::{ReliabilityKeys, WelcomeKeys};
use self::send::Outgoing;
use self::sync_state::SyncState;
use self::sync_state::SyncTracker;

// Type Aliases
type Frame = payloads::GroupV3Frame;

// How long this member waits, from the first commit it defers, sent or received, before it
// finalizes one. The `test-fast-commits` feature puts it under one SDS tick, so a commit lands
// on the next tick.
#[cfg(not(feature = "test-fast-commits"))]
const COMMIT_FINALIZE_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(feature = "test-fast-commits")]
const COMMIT_FINALIZE_TIMEOUT: Duration = Duration::from_millis(100);
// Max messages deferred for a later epoch. Copy value from SDS's incoming buffer.
// TODO: Derive the value from SDS library or based on storage size.
const MAX_LATER_EPOCH_MSGS: usize = 500;

fn delivery_address_from_id(convo_id: &str) -> String {
    blake2b_hex::<hash_size::DeliveryAddr>(&["delivery_addr|", convo_id])
}

/// Payloads sent under the recovery convo id.
const RECOVERY: PayloadTag = PayloadTag(1);

/// Derived from the convo id alone: a forked member holds no epoch secrets.
fn recovery_convo_id(convo_id: &str) -> String {
    blake2b_hex::<hash_size::RecoveryConvoId>(&["recovery_convo_id|", convo_id])
}

pub struct GroupV3Convo {
    convo_id: String,
    mls_group: MlsGroup,
    channel: SdsChannel,
    /// Frames the open transaction produced, published once it lands. Empty between operations.
    outbox: Vec<Outgoing>,
    deferred_commits: HashMap<EpochFingerprint, DeferredCommit>,
    finality: finality::Timeout,
    beacons: Beacons,
    /// Signers re-added in a commit we merged, with the epoch it started. Kept
    /// by every member, so a later request can't remove the fresh leaf.
    readds: VecDeque<(Vec<u8>, u64)>,
    /// Our last re-add request's attempt; it picks the answerer.
    readd_attempt: u32,
    sync: SyncTracker,
    /// The convo status last reported to the app.
    reported_status: ConvoStatus,
    epoch_data: EpochData,
    later_epoch_msgs: Vec<(super::MessageId, ProtocolMessage)>,
    debug_data: DebugState,
}

// `sds::Channel` implements no `Debug`.
impl fmt::Debug for GroupV3Convo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupV3Convo")
            .field("convo_id", &self.convo_id)
            .field("mls_group", &self.mls_group)
            .finish_non_exhaustive()
    }
}

impl GroupV3Convo {
    // `convo` is recorded on the span once the group exists.
    #[instrument(name = "groupv3.new", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = Empty))]
    pub fn new<S: ExternalServices>(
        cx: &mut ConvoContext<'_, S>,
        name: &str,
        desc: &str,
        signers: &[SignerKey],
    ) -> Result<Self, ChatError> {
        let mut convo = cx.transaction(|cx| {
            let mut convo = Self::initialize_group(cx, name, desc)?;
            convo.add_founding_signers(cx, signers)?;
            convo.store(cx.kv)?;
            Ok(convo)
        })?;
        convo.publish_queued(cx.services);
        Ok(convo)
    }

    /// Decrypts a Welcome far enough to name the group it admits us to. Only key packages are
    /// read, so the scope the group lands in can be bound from the id this returns.
    pub fn process_welcome<S: ExternalServices>(
        cx: &ServiceContext<S>,
        key_packages: KeyPackages<'_>,
        welcome: Welcome,
    ) -> Result<ProcessedWelcome, ChatError> {
        ProcessedWelcome::new_from_welcome(
            &cx.mls(MlsAdapter::KeyPackages(key_packages)),
            &group_join_config(),
            welcome,
        )
        .map_err(ChatError::generic)
    }

    /// Joins the group a processed Welcome names, starting our SDS channel at `start`, the commit
    /// that added us. With `replace`, the Welcome must replace the group the scope holds: one we
    /// were removed from, or one a re-add we asked for answers. Any other join starts from an empty
    /// scope, so state no conversation lists, such as a group a restart left behind, can't pass for
    /// a group the join replaces.
    #[instrument(name = "groupv3.new_from_welcome", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = Empty))]
    pub fn new_from_welcome<S: ExternalServices>(
        cx: &mut ConvoContext<'_, S>,
        processed: ProcessedWelcome,
        start: StartPoint,
        replace: bool,
    ) -> Result<Self, ChatError> {
        let mut convo = cx.transaction(|cx| {
            if !replace {
                cx.kv.clear()?;
            }
            let provider = cx.mls();
            let join = JoinBuilder::new(&provider, processed);
            // Read before `build` consumes the builder. Unverified until `build` succeeds, and
            // `for_joiner` checks the epoch against the built group.
            let group_info = join.processed_welcome().unverified_group_info();
            // A longer one would make every encrypted header too big to send.
            let group_id_len = group_info.group_id().as_slice().len();
            if group_id_len > MAX_GROUP_ID_LEN {
                return Err(ChatError::generic(format!(
                    "group id of {group_id_len} bytes, longer than {MAX_GROUP_ID_LEN}"
                )));
            }
            let carried =
                WelcomeKeys::from_group_info(group_info.extensions(), group_info.epoch().as_u64())
                    .map_err(ChatError::generic)?;
            let staged = join
                .replace_old_group()
                .build()
                .map_err(ChatError::generic)?;
            let held = held_group_to_replace(cx, &staged)?;
            if replace && held.is_none() {
                return Err(ChatError::generic(
                    "a Welcome for a conversation we hold, with no group to replace",
                ));
            }
            let mls_group = staged.into_group(&provider).map_err(ChatError::generic)?;
            let keys = ReliabilityKeys::for_joiner(&mls_group, &cx.services.crypto, carried)
                .map_err(ChatError::generic)?;

            let mut convo = Self::from_group(cx.services, mls_group, Some(start), keys)?;
            Span::current().record("convo", display(ConvoId(&convo.convo_id)));
            trace::epoch(&convo);

            // A replaced group's subscription and tick carry over.
            if held.is_none() {
                convo.init(cx.services)?;
            }
            if let Some(held) = &held {
                forget_held_group(cx.kv, held, &convo.mls_group)?;
                cx.services.readd_pending.remove(&convo.convo_id);
                info!(convo = %convo.convo_id, "a Welcome replaced a group we held");
            }
            convo.enter_epoch(cx.services);
            convo.store(cx.kv)?;
            Ok(convo)
        })?;
        // The join queued its beacon.
        convo.publish_queued(cx.services);
        Ok(convo)
    }

    /// Rebuilds the group from its scope, as its last transaction left it. Subscribes to nothing
    /// and arms no tick: a group reloaded in this process keeps both, and core starts one it opens
    /// with [`Self::init`].
    pub fn load<S: ExternalServices>(cx: &mut ConvoContext<'_, S>) -> Result<Self, ChatError> {
        cx.read(|cx| {
            let convo_id = cx.convo_id().to_string();
            let group_id =
                GroupId::from_slice(&hex::decode(&convo_id).map_err(ChatError::generic)?);
            let mls_group = MlsGroup::load(&MlsAdapter::Convo(cx.kv), &group_id)
                .map_err(ChatError::generic)?
                .ok_or_else(|| ChatError::NoConvo(convo_id.clone()))?;
            let channel = SdsChannel::load(cx.services, cx.kv, &convo_id)?;
            state_store::load(cx.services, cx.kv, mls_group, channel)
        })
    }

    fn initialize_group<S: ExternalServices>(
        cx: &mut TxContext<'_, S>,
        name: &str,
        desc: &str,
    ) -> Result<Self, ChatError> {
        // Create MlsGroup
        let mls_group = create_group(cx, name, desc)?;
        let keys = ReliabilityKeys::genesis(&mls_group, &cx.services.crypto)
            .map_err(ChatError::generic)?;
        let convo = Self::from_group(cx.services, mls_group, None, keys)?;
        Span::current().record("convo", display(ConvoId(&convo.convo_id)));
        trace::epoch(&convo);

        convo.init(cx.services)?;
        Ok(convo)
    }

    /// Adds `signers` to a group without deferring the commit.
    /// This is used during startup to initialize the ratchet tree without waiting for consensus.
    fn add_founding_signers<S: ExternalServices>(
        &mut self,
        cx: &mut TxContext<'_, S>,
        signers: &[SignerKey],
    ) -> Result<(), ChatError> {
        if self.mls_group.members().count() != 1 || self.mls_group.pending_commit().is_some() {
            return Err(ChatError::generic("founding signers need a group of one"));
        }
        let Some(invites) = self.stage_add(cx, signers)? else {
            return Ok(());
        };
        let fingerprint = self
            .mls_group
            .pending_commit()
            .and_then(EpochFingerprint::from_staged_commit)
            .ok_or_else(|| ChatError::generic("no pending commit"))?;

        // Skip `defer_commit` and add the commit directly
        // use the `finalize_deferred_commit` to maintain logging and extra handling.
        self.deferred_commits
            .insert(fingerprint.clone(), DeferredCommit::Pending(invites));
        self.finalize_deferred_commit(cx, &fingerprint)?;
        Ok(())
    }

    /// Stages an add of `signers` and sends its commit. Returns the invites to send once the
    /// commit is merged, or `None` when no one is new.
    fn stage_add<S: ExternalServices>(
        &mut self,
        cx: &mut TxContext<'_, S>,
        signers: &[SignerKey],
    ) -> Result<Option<Vec<AddressedEnvelope>>, ChatError> {
        // filter for duplicates and existing signers
        let existing = self.signers()?.into_iter();
        let signers = unique(member_diff(signers, existing));

        let key_packages: Vec<KeyPackage> = fetch_key_packages(cx.services, signers)?;
        if key_packages.is_empty() {
            warn!("no members to add to mls::group, ignoring");
            return Ok(None);
        }

        // `add_members`, built by hand so the Welcome's GroupInfo can carry extensions. The builder
        // skips `add_members`' state check, and would replace a pending commit.
        if self.mls_group.pending_commit().is_some() {
            return Err(ChatError::generic(
                "cannot add members: a commit is pending",
            ));
        }
        if !self.mls_group.is_active() {
            return Err(ChatError::generic(
                "cannot add members: not a member of this group",
            ));
        }
        let joiner_keys = self.channel.joiner_keys_extension(&self.mls_group)?;
        let bundle = self
            .mls_group
            .commit_builder()
            .propose_adds(key_packages.iter().cloned())
            .force_self_update(true)
            .load_psks(&MlsAdapter::Convo(cx.kv))
            .map_err(ChatError::generic)?
            .create_group_info_with_extensions([joiner_keys])
            .map_err(ChatError::generic)?
            // Only the Welcome's encrypted GroupInfo: an exported one would carry the keys.
            .create_group_info(false)
            .build(
                &cx.services.crypto,
                &cx.services.crypto,
                &cx.services.mls_identity,
                |_| true,
            )
            .map_err(ChatError::generic)?
            .stage_commit(&cx.mls())
            .map_err(ChatError::generic)?;
        let (commit_msg, welcome, _) = bundle.into_messages();
        let welcome = welcome.ok_or_else(|| ChatError::generic("an add produced no Welcome"))?;

        // Commit sent prior to deferring, as the `StartPoint` must be known prior to creating invites
        let commit = self.send_pending_commit(cx, commit_msg)?;

        let invites = key_packages
            .iter()
            .map(|key_package| {
                crate::inbox_v2::create_invite_v3(
                    &SignerKey::from(key_package.leaf_node()),
                    &welcome,
                    &commit,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(invites))
    }

    fn from_group<S: ExternalServices>(
        cx: &ServiceContext<S>,
        mls_group: MlsGroup,
        start: Option<StartPoint>,
        keys: ReliabilityKeys,
    ) -> Result<Self, ChatError> {
        let convo_id = hex::encode(mls_group.group_id().as_slice());
        let channel = SdsChannel::new(cx, &convo_id, start, keys)?;
        Ok(Self {
            epoch_data: EpochData::from_group(&mls_group),
            convo_id,
            mls_group,
            channel,
            outbox: Vec::new(),
            deferred_commits: HashMap::default(),
            finality: finality::Timeout::new(COMMIT_FINALIZE_TIMEOUT),
            beacons: Beacons::default(),
            readds: VecDeque::new(),
            readd_attempt: 0,
            sync: SyncTracker::default(),
            reported_status: ConvoStatus::Paused,
            later_epoch_msgs: Vec::with_capacity(MAX_LATER_EPOCH_MSGS),
            debug_data: DebugState::default(),
        })
    }
}

/// How long an asker waits for the Welcome that answers it: the repair is
/// finalized a commit timeout after it is sent, with room for a retry. Fixed,
/// so fast test commits don't shrink it under an SDS tick.
const READD_WELCOME_WAIT: Duration = Duration::from_secs(360);

/// A Welcome for a group we hold. Once we were removed from it, any later
/// Welcome adds us again: a Welcome for a group we don't hold is accepted from
/// anyone too. Otherwise it is a re-add: accept it only while we wait for one,
/// only from a member of that group who vouched for the branch we asked, and
/// only past that branch's epoch.
/// Not proof of descent: a member we still list could build a lookalike group.
/// Read-only, so a Welcome that fails to install leaves the held group and the
/// pending re-add as they were.
fn held_group_to_replace<S: ExternalServices>(
    cx: &TxContext<'_, S>,
    staged: &StagedWelcome,
) -> Result<Option<MlsGroup>, ChatError> {
    let group_id = staged.group_context().group_id();
    let Some(held) =
        MlsGroup::load(&MlsAdapter::Convo(cx.kv), group_id).map_err(ChatError::generic)?
    else {
        return Ok(None);
    };
    let epoch = staged.group_context().epoch();
    if !held.is_active() {
        if epoch <= held.epoch() {
            return Err(ChatError::generic(
                "a Welcome no later than our removal from the group",
            ));
        }
        return Ok(Some(held));
    }
    let Some(target) = cx
        .services
        .readd_pending
        .get(&hex::encode(group_id.as_slice()))
    else {
        return Err(ChatError::generic(
            "a Welcome for a group we hold, and we did not ask to be re-added",
        ));
    };
    if cx.services.clock.now() > target.until {
        return Err(ChatError::generic(
            "a Welcome for a re-add we stopped waiting for",
        ));
    }
    // Any old member could build a group under this id. Only one who vouched
    // for the branch we asked could be answering us, and its repair lands on
    // a later epoch.
    let sender = staged.welcome_sender().map_err(ChatError::generic)?;
    let sender = sender.signature_key().as_slice();
    if !held.members().any(|m| m.signature_key == sender) {
        return Err(ChatError::generic(
            "a Welcome for a group we hold, from outside it",
        ));
    }
    if !target.vouchers.iter().any(|v| v == sender) {
        return Err(ChatError::generic(
            "a Welcome from a member who did not vouch for the branch we asked",
        ));
    }
    if epoch.as_u64() <= target.epoch {
        return Err(ChatError::generic(
            "a Welcome no later than the branch we asked",
        ));
    }
    Ok(Some(held))
}

/// Drop what the new group, stored under the same id, did not overwrite.
fn forget_held_group(
    kv: ScopedKvStore<'_>,
    held: &MlsGroup,
    new: &MlsGroup,
) -> Result<(), ChatError> {
    let storage = &MlsAdapter::Convo(kv);
    let group_id = held.group_id();
    let (epoch, leaf) = (held.epoch(), held.own_leaf_index());
    if (epoch, leaf) != (new.epoch(), new.own_leaf_index()) {
        storage
            .delete_encryption_epoch_key_pairs(group_id, &epoch, leaf.u32())
            .map_err(ChatError::generic)?;
    }
    // The leaf's own HPKE key pair is stored by public key, not by group.
    if let (Some(old), Some(fresh)) = (held.own_leaf_node(), new.own_leaf_node())
        && old.encryption_key() != fresh.encryption_key()
    {
        storage
            .delete_encryption_key_pair(old.encryption_key())
            .map_err(ChatError::generic)?;
    }
    storage
        .delete_own_leaf_nodes(group_id)
        .map_err(ChatError::generic)?;
    storage
        .clear_proposal_queue::<GroupId, ProposalRef>(group_id)
        .map_err(ChatError::generic)
}

impl GroupV3Convo {
    /// Subscribes to the group's address and arms its tick, once per process: a group replaced or
    /// reloaded in it keeps both.
    pub(crate) fn init<S: ExternalServices>(
        &self,
        cx: &mut ServiceContext<S>,
    ) -> Result<(), ChatError> {
        // Configure the delivery service to listen for the required delivery addresses.
        cx.ds
            .subscribe(&delivery_address_from_id(&self.convo_id))
            .map_err(ChatError::generic)?;
        cx.wakeup_service
            .wakeup_in(SDS_TICK_INTERVAL, self.convo_id.clone());
        Ok(())
    }

    fn default_outcome(&self) -> ConvoOutcome {
        ConvoOutcome::empty(self.convo_id.clone())
    }

    /// Writes what the group keeps outside OpenMLS into its scope. Every transaction ends with it,
    /// so the scope holds the group as the transaction left it.
    fn store(&mut self, kv: ScopedKvStore<'_>) -> Result<(), ChatError> {
        self.channel.store(kv)?;
        state_store::store(kv, self)
    }

    /// Reports the status once it differs from what the app last heard.
    fn report_status(&mut self, outcome: &mut ConvoOutcome) {
        let status = self.sync.state().status();
        if status != self.reported_status {
            self.reported_status = status;
            outcome
                .observations
                .push(Observation::StatusChanged(status));
        }
    }
}

impl GroupV3Convo {
    /// Call after merging any commit, ours or a peer's.
    fn enter_epoch<S: ExternalServices>(&mut self, cx: &mut ServiceContext<S>) {
        self.channel.advance_keys(cx, &self.mls_group);
        self.sync.enter_epoch();
        self.beacons
            .enter_epoch(cx, &self.mls_group, &self.convo_id);
        let roster: Vec<_> = self.mls_group.members().map(|m| m.signature_key).collect();
        self.sync.forget_departed(&self.beacons, &roster);
        // Peers who got here first signed this epoch while it was ahead of us.
        let epoch = self.mls_group.epoch().as_u64();
        for peer in self.beacons.peers_at(epoch) {
            self.observe_beacon(peer);
        }
    }

    fn receive_external<S: ExternalServices>(
        &mut self,
        cx: &mut TxContext<'_, S>,
        frame: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        match external::admit_frame(frame) {
            Some(external::Inbound::Beacon(beacon)) => {
                let crypto = &cx.services.crypto;
                let keys = self.mls_group.members().map(|m| m.signature_key);
                if let Some(peer) =
                    self.beacons
                        .receive_frame(crypto, &self.convo_id, keys, beacon, frame)
                {
                    self.observe_beacon(peer);
                }
                Ok(self.default_outcome())
            }
            Some(external::Inbound::Sealed(msg)) => self.receive_sealed(cx, msg),
            None => {
                debug!(convo = %self.convo_id, "refused a malformed external frame");
                Ok(self.default_outcome())
            }
        }
    }

    /// A verified peer beacon: the only evidence that concludes or clears a
    /// fork. Detection only: nothing here asks for a re-add.
    fn observe_beacon(&mut self, peer: external::Branch) {
        let before = self.sync.state().clone();
        let epoch = self.mls_group.epoch().as_u64();
        self.sync.observe(&self.beacons, epoch, peer);
        let now = self.sync.state();
        if now != &before && matches!(now, SyncState::Forked { .. }) {
            warn!(convo = %self.convo_id, state = ?now, "fork detected");
        }
    }
}

impl<S> GroupConvo<S> for GroupV3Convo
where
    S: ExternalServices,
{
    #[instrument(name = "groupv3.add_member", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = self.mls_group.epoch().as_u64()))]
    fn add_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        signers: &[SignerKey],
    ) -> Result<(), ChatError> {
        let added = cx.transaction(|cx| {
            if let Some(invites) = self.stage_add(cx, signers)? {
                self.defer_pending_commit(cx.services, invites)?;
            }
            self.store(cx.kv)
        });
        self.publish_landed(cx.services, added)
    }

    /// Removes a list of signers from the group.
    ///
    /// Caveats:
    ///   - a signer cannot remove themselves from the conversation.
    ///     Attempting to do so results in the entire call failing,
    ///     and no state being changed.
    #[instrument(name = "groupv3.remove_member", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = self.mls_group.epoch().as_u64()))]
    fn remove_signer(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        signers: &[crate::SignerRef],
    ) -> Result<(), ChatError> {
        let leaves: Vec<_> = self
            .mls_group
            .members()
            .filter(|m| signers.iter().any(|s| m.signature_key == s.as_bytes()))
            .map(|m| m.index)
            .collect();
        if leaves.is_empty() {
            return Err(ChatError::NotAGroupMember);
        }

        let removed = cx.transaction(|cx| {
            let (commit_msg, _welcome, _) = self
                .mls_group
                .remove_members(&cx.mls(), &cx.services.mls_identity, &leaves)
                .map_err(ChatError::generic)?;

            self.send_pending_commit(cx, commit_msg)?;
            self.defer_pending_commit(cx.services, vec![])?;
            self.store(cx.kv)
        });
        self.publish_landed(cx.services, removed)
    }

    fn request_readd(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        next_answerer: bool,
    ) -> Result<usize, ChatError> {
        GroupV3Convo::request_readd(self, cx.services, next_answerer)
    }

    #[cfg(feature = "test-support")]
    fn force_readd(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        signer: crate::SignerRef,
    ) -> Result<(), ChatError> {
        let forced = cx.transaction(|cx| {
            GroupV3Convo::force_readd(self, cx, signer)?;
            self.store(cx.kv)
        });
        self.publish_landed(cx.services, forced)
    }

    #[cfg(feature = "test-support")]
    fn forge_content(&self, data: &[u8]) -> Result<crate::AddressedEnvelope, ChatError> {
        let envelope = crate::proto::EnvelopeV1::decode(data).map_err(ChatError::generic)?;
        let message = EncryptedSdsMessage::decode(envelope.payload.as_ref())?;
        self.channel.forge_content(message)
    }
}

impl<S> Convo<S> for GroupV3Convo
where
    S: ExternalServices,
{
    #[instrument(name = "groupv3.send_content", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = self.mls_group.epoch().as_u64()))]
    fn send_content(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        content: &[u8],
    ) -> Result<super::MessageId, ChatError> {
        let frame = Frame::from_content(content);
        let sent = cx.transaction(|cx| {
            let sent = self.send_frame(cx, frame)?;
            self.store(cx.kv)?;
            Ok(sent)
        });
        self.publish_landed(cx.services, sent)
    }

    /// Unwrap Envelope -> SDS -> MlsDecrypt -> DecodeFrame
    #[instrument(name = "groupv3.handle_frame", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = self.mls_group.epoch().as_u64()))]
    fn handle_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        payload: &[u8],
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<ConvoOutcome, ChatError> {
        let message = EncryptedSdsMessage::decode(payload)?;
        let handled = cx.transaction(|cx| {
            let output = self.channel.receive(cx.services, message, delivery_info)?;
            let observations = self.handle_sds_output(cx, output);
            let mut outcome = ConvoOutcome {
                observations,
                ..self.default_outcome()
            };
            self.report_status(&mut outcome);
            self.store(cx.kv)?;
            Ok(outcome)
        });
        self.publish_landed(cx.services, handled)
    }

    #[instrument(name = "groupv3.wakeup", skip_all, fields(user_id = %cx.services.mls_identity.display_name(), signer = %Short(cx.services.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.convo_id), epoch = self.mls_group.epoch().as_u64()))]
    fn wakeup(&mut self, cx: &mut ConvoContext<'_, S>) -> Result<ConvoOutcome, ChatError> {
        cx.services
            .wakeup_service
            .wakeup_in(SDS_TICK_INTERVAL, self.convo_id.clone());
        let woken = cx.transaction(|cx| {
            let output = self.channel.tick(cx.services);
            let mut observations = self.handle_sds_output(cx, output);

            let epoch = self.mls_group.epoch().as_u64();
            if let Some(fingerprint) =
                self.finality
                    .finalized(cx.services.clock.now(), epoch, &self.debug_data)
            {
                match self.finalize_deferred_commit(cx, &fingerprint) {
                    Ok(outcome) => {
                        observations.extend(outcome.observations);
                        observations.extend(self.handle_later_epoch_msgs(cx));
                    }
                    Err(e) => {
                        warn!(convo = %self.convo_id, error = %e, "failed to finalize deferred commit")
                    }
                }
            }

            let mut outcome = ConvoOutcome {
                observations,
                ..self.default_outcome()
            };
            self.report_status(&mut outcome);
            self.store(cx.kv)?;
            Ok(outcome)
        });
        self.publish_landed(cx.services, woken)
    }

    fn handle_delivery_report(
        &mut self,
        message_id: &str,
        info: &DeliveryInfo,
    ) -> Result<(), ChatError> {
        self.channel.handle_delivery_report(message_id, info)
    }

    fn additional_convo_ids(&self) -> Vec<(ConversationId, PayloadTag)> {
        vec![(recovery_convo_id(&self.convo_id), RECOVERY)]
    }

    /// Unwrap Envelope -> GroupV3External
    fn handle_additional_payload(
        &mut self,
        cx: &mut ConvoContext<'_, S>,
        tag: PayloadTag,
        payload: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        match tag {
            RECOVERY => {
                let handled = cx.transaction(|cx| {
                    let mut outcome = self.receive_external(cx, payload)?;
                    self.report_status(&mut outcome);
                    self.store(cx.kv)?;
                    Ok(outcome)
                });
                self.publish_landed(cx.services, handled)
            }
            _ => Err(ChatError::generic("unknown payload tag")),
        }
    }
}

impl Identified for GroupV3Convo {
    fn id(&self) -> ConversationIdRef<'_> {
        &self.convo_id
    }
}

impl GroupV3Convo {
    pub(crate) const TYPE_NAME: &'static str = "GroupV3";
}

impl Typed for GroupV3Convo {
    fn type_name(&self) -> &'static str {
        Self::TYPE_NAME
    }
}

impl HasStatus for GroupV3Convo {
    fn status(&self) -> ConvoStatus {
        self.sync.state().status()
    }
}

impl Debuggable for GroupV3Convo {
    fn debug_data(&self) -> DebugData {
        let group = &self.mls_group;
        DebugData::from_iter([
            ("epoch".to_owned(), group.epoch().as_u64().into()),
            (
                "epoch_fingerprint".to_owned(),
                EpochFingerprint::from_group(group).to_string().into(),
            ),
            (
                "members".to_owned(),
                self.debug_data.members(group, &self.beacons).into(),
            ),
        ])
    }
}

impl ConvoBase for GroupV3Convo {
    fn signers(&self) -> Result<Vec<Signer>, ChatError> {
        mls_groups::signers(&self.mls_group)
    }

    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError> {
        mls_groups::pending_signers(&self.mls_group)
    }

    fn can_send(&self) -> bool {
        mls_groups::can_send(&self.mls_group)
    }

    fn metadata(&self) -> Option<ConvoMetadata> {
        mls_groups::metadata(&self.mls_group)
    }
}

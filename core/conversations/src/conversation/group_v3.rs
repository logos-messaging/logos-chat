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
mod sealed;
mod send;
mod state;
mod sync_state;
mod trace;

use std::collections::HashMap;
use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use openmls::ciphersuite::hash_ref::ProposalRef;
use openmls::framing::ProtocolMessage;
use openmls::group::{MlsGroup, StagedWelcome};
use openmls::key_packages::KeyPackage;
use openmls::messages::Welcome;
use openmls::prelude::GroupId;
use openmls_traits::OpenMlsProvider;
use openmls_traits::storage::StorageProvider as _;
use prost::Message as _;
use sds::StartPoint;
use tracing::field::{Empty, display};
use tracing::{Span, debug, info, instrument, warn};

use crate::AddressedEnvelope;
use crate::conversation::group_v3::state::Gv3States;
use crate::conversation::mls_groups::{self, create_group, group_join_config};
use crate::conversation::mls_trace::record::{ConvoId, Short};
use crate::conversation::mls_utils::EpochFingerprint;
use crate::conversation::{
    ConversationId, ConversationIdRef, Convo, ConvoBase, ConvoStatus, Debuggable, GroupConvo,
    HasStatus, Identified, PayloadTag, Typed,
};
use crate::service_context::ServiceContext;
use crate::utils::{blake2b_hex, hash_size};
use crate::{
    ChatError, ConvoMetadata, ConvoOutcome, DebugData, DeliveryInfo, DeliveryService,
    ExternalServices, IdentityProvider, Observation, Signer, SignerKey, WakeupService,
};

use super::mls_utils::{fetch_key_packages, member_diff, unique};

use self::beacons::Beacons;
use self::commits::DeferredCommit;
use self::debug_data::DebugState;
use self::payloads::EncryptedSdsMessage;
use self::sds_channel::{MAX_GROUP_ID_LEN, SDS_TICK_INTERVAL, SdsChannel};
use self::sds_fs::{ReliabilityKeys, WelcomeKeys};
use self::sync_state::{GroupSyncState, SyncStatus};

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
    data: GroupV3ConvoData,
    state: Gv3States,
}

impl GroupV3Convo {
    // `convo` is recorded on the span once the group exists.
    #[instrument(name = "groupv3.new", skip_all, fields(user_id = %cx.mls_identity.display_name(), signer = %Short(cx.mls_identity.signer_key().as_bytes()), convo = Empty))]
    pub fn new<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        name: &str,
        desc: &str,
        signers: &[SignerKey],
    ) -> Result<Self, ChatError> {
        let mut data = GroupV3ConvoData::initialize_group(cx, name, desc)?;
        data.add_founding_signers(cx, signers)?;
        let state = Gv3States::initial(&mut data);
        Ok(Self { data, state })
    }

    /// Joins from a Welcome, starting our SDS channel at `start`, the commit that added us. Also
    /// returns whether it replaced a group we held: one we were removed from, or one a re-add we
    /// asked for answers.
    #[instrument(name = "groupv3.new_from_welcome", skip_all, fields(user_id = %cx.mls_identity.display_name(), signer = %Short(cx.mls_identity.signer_key().as_bytes()), convo = Empty))]
    pub fn new_from_welcome<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        welcome: Welcome,
        start: StartPoint,
    ) -> Result<(Self, bool), ChatError> {
        let join =
            StagedWelcome::build_from_welcome(&cx.mls_provider, &group_join_config(), welcome)
                .map_err(ChatError::generic)?;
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
        let mls_group = staged
            .into_group(&cx.mls_provider)
            .map_err(ChatError::generic)?;
        let keys = ReliabilityKeys::for_joiner(&mls_group, &cx.mls_provider, carried)
            .map_err(ChatError::generic)?;

        let mut data = GroupV3ConvoData::from_group(cx, mls_group, Some(start), keys)?;
        Span::current().record("convo", display(ConvoId(&data.convo_id)));
        trace::epoch(&data);

        // A replaced group's subscription and tick carry over.
        if held.is_none() {
            data.init(cx)?;
        }
        if let Some(held) = &held {
            forget_held_group(cx, held, &data.mls_group)?;
            cx.readd_pending.remove(&data.convo_id);
            info!(convo = %data.convo_id, "a Welcome replaced a group we held");
        }
        data.enter_epoch(cx);
        let state = Gv3States::initial(&mut data);
        let convo = Self { data, state };
        Ok((convo, held.is_some()))
    }
}

// `sds::Channel` implements no `Debug`.
impl fmt::Debug for GroupV3Convo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupV3Convo")
            .field("convo_id", &self.data.convo_id)
            .field("mls_group", &self.data.mls_group)
            .finish_non_exhaustive()
    }
}

/// Internal data for the GroupV3Convo type.
struct GroupV3ConvoData {
    convo_id: String,
    mls_group: MlsGroup,
    channel: SdsChannel,
    deferred_commits: HashMap<EpochFingerprint, DeferredCommit>,
    finality: finality::Timeout,
    beacons: Beacons,
    /// Signers re-added in a commit we merged, with the epoch it started. Kept
    /// by every member, so a later request can't remove the fresh leaf.
    readds: VecDeque<(Vec<u8>, u64)>,
    /// Our last re-add request's attempt; it picks the answerer.
    readd_attempt: u32,
    sync: GroupSyncState,
    /// The status last reported to the app.
    reported_status: ConvoStatus,
    later_epoch_msgs: Vec<(super::MessageId, ProtocolMessage)>,
    debug_data: DebugState,
}

impl GroupV3ConvoData {
    fn initialize_group<S: ExternalServices>(
        cx: &mut ServiceContext<S>,
        name: &str,
        desc: &str,
    ) -> Result<Self, ChatError> {
        // Create MlsGroup
        let mls_group = create_group(cx, name, desc)?;
        let keys =
            ReliabilityKeys::genesis(&mls_group, &cx.mls_provider).map_err(ChatError::generic)?;
        let convo = Self::from_group(cx, mls_group, None, keys)?;
        Span::current().record("convo", display(ConvoId(&convo.convo_id)));
        trace::epoch(&convo);

        convo.init(cx)?;
        Ok(convo)
    }

    /// Adds `signers` to a group without deferring the commit.
    /// This is used during startup to initialize the ratchet tree without waiting for consensus.
    fn add_founding_signers<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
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
        cx: &mut ServiceContext<S>,
        signers: &[SignerKey],
    ) -> Result<Option<Vec<AddressedEnvelope>>, ChatError> {
        // filter for duplicates and existing signers
        let existing = mls_groups::signers(&self.mls_group)?.into_iter();
        let signers = unique(member_diff(signers, existing));

        let key_packages: Vec<KeyPackage> = fetch_key_packages(cx, signers)?;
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
            .load_psks(cx.mls_provider.storage())
            .map_err(ChatError::generic)?
            .create_group_info_with_extensions([joiner_keys])
            .map_err(ChatError::generic)?
            // Only the Welcome's encrypted GroupInfo: an exported one would carry the keys.
            .create_group_info(false)
            .build(
                cx.mls_provider.rand(),
                cx.mls_provider.crypto(),
                &cx.mls_identity,
                |_| true,
            )
            .map_err(ChatError::generic)?
            .stage_commit(&cx.mls_provider)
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
        let sync = GroupSyncState::new(
            cx.mls_identity.signer_key().clone(),
            mls_group.epoch().as_u64(),
            EpochFingerprint::from_group(&mls_group),
        );
        Ok(Self {
            convo_id,
            mls_group,
            channel,
            deferred_commits: HashMap::default(),
            finality: finality::Timeout::new(COMMIT_FINALIZE_TIMEOUT),
            beacons: Beacons::default(),
            readds: VecDeque::new(),
            readd_attempt: 0,
            sync,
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
    cx: &ServiceContext<S>,
    staged: &StagedWelcome,
) -> Result<Option<MlsGroup>, ChatError> {
    let group_id = staged.group_context().group_id();
    let Some(held) =
        MlsGroup::load(cx.mls_provider.storage(), group_id).map_err(ChatError::generic)?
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
    let Some(target) = cx.readd_pending.get(&hex::encode(group_id.as_slice())) else {
        return Err(ChatError::generic(
            "a Welcome for a group we hold, and we did not ask to be re-added",
        ));
    };
    if cx.clock.now() > target.until {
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
fn forget_held_group<S: ExternalServices>(
    cx: &ServiceContext<S>,
    held: &MlsGroup,
    new: &MlsGroup,
) -> Result<(), ChatError> {
    let storage = cx.mls_provider.storage();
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

impl GroupV3ConvoData {
    fn init<S: ExternalServices>(&self, cx: &mut ServiceContext<S>) -> Result<(), ChatError> {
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

    /// Reports the status once it differs from what the app last heard.
    fn report_status(&mut self, outcome: &mut ConvoOutcome) {
        let status = self.sync_status().convo_status();
        if status != self.reported_status {
            self.reported_status = status;
            outcome
                .observations
                .push(Observation::StatusChanged(status));
        }
    }

    /// Our own `SyncStatus`.
    fn sync_status(&self) -> SyncStatus {
        self.sync.local_status(&self.signer_keys())
    }

    /// Each current signer's key, ours included.
    fn signer_keys(&self) -> Vec<SignerKey> {
        self.mls_group
            .members()
            .map(|member| SignerKey::from(member.signature_key.as_slice()))
            .collect()
    }
}

impl GroupV3ConvoData {
    /// Call after merging any commit, ours or a peer's.
    fn enter_epoch<S: ExternalServices>(&mut self, cx: &mut ServiceContext<S>) {
        self.channel.advance_keys(cx, &self.mls_group);
        self.sync.on_epoch_change(
            self.mls_group.epoch().as_u64(),
            EpochFingerprint::from_group(&self.mls_group),
        );
        self.beacons
            .enter_epoch(cx, &self.mls_group, &self.convo_id);
        self.send_beacon(cx);
    }

    fn receive_external<S: ExternalServices>(
        &mut self,
        cx: &mut ServiceContext<S>,
        frame: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        match external::admit_frame(frame) {
            Some(external::Inbound::Beacon(beacon)) => {
                let crypto = cx.mls_provider.crypto();
                let keys = self.mls_group.members().map(|m| m.signature_key);
                self.beacons
                    .receive_frame(crypto, &self.convo_id, keys, beacon, frame);
                Ok(self.default_outcome())
            }
            Some(external::Inbound::Sealed(msg)) => self.receive_sealed(cx, msg),
            None => {
                debug!(convo = %self.convo_id, "refused a malformed external frame");
                Ok(self.default_outcome())
            }
        }
    }
}

impl<S> GroupConvo<S> for GroupV3Convo
where
    S: ExternalServices,
{
    #[instrument(name = "groupv3.add_member", skip_all, fields(user_id = %cx.mls_identity.display_name(), signer = %Short(cx.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.data.convo_id), epoch = self.data.mls_group.epoch().as_u64()))]
    fn add_signer(
        &mut self,
        cx: &mut ServiceContext<S>,
        signers: &[SignerKey],
    ) -> Result<(), ChatError> {
        self.state.dispatch(&mut self.data, |state, data| {
            state.add_signer(data, cx, signers)
        })
    }

    /// Removes a list of signers from the group.
    ///
    /// Caveats:
    ///   - a signer cannot remove themselves from the conversation.
    ///     Attempting to do so results in the entire call failing,
    ///     and no state being changed.
    #[instrument(name = "groupv3.remove_member", skip_all, fields(user_id = %cx.mls_identity.display_name(), signer = %Short(cx.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.data.convo_id), epoch = self.data.mls_group.epoch().as_u64()))]
    fn remove_signer(
        &mut self,
        cx: &mut ServiceContext<S>,
        signers: &[crate::SignerRef],
    ) -> Result<(), ChatError> {
        self.state.dispatch(&mut self.data, |state, data| {
            state.remove_signer(data, cx, signers)
        })
    }

    fn request_readd(
        &mut self,
        cx: &mut ServiceContext<S>,
        next_answerer: bool,
    ) -> Result<usize, ChatError> {
        self.data.request_readd(cx, next_answerer)
    }

    #[cfg(feature = "test-support")]
    fn force_readd(
        &mut self,
        cx: &mut ServiceContext<S>,
        signer: crate::SignerRef,
    ) -> Result<(), ChatError> {
        self.data.force_readd(cx, signer)
    }

    #[cfg(feature = "test-support")]
    fn forge_content(&self, data: &[u8]) -> Result<crate::AddressedEnvelope, ChatError> {
        let envelope = crate::proto::EnvelopeV1::decode(data).map_err(ChatError::generic)?;
        let message = EncryptedSdsMessage::decode(envelope.payload.as_ref())?;
        self.data.channel.forge_content(message)
    }
}

impl<S> Convo<S> for GroupV3Convo
where
    S: ExternalServices,
{
    #[instrument(name = "groupv3.send_content", skip_all, fields(user_id = %cx.mls_identity.display_name(), signer = %Short(cx.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.data.convo_id), epoch = self.data.mls_group.epoch().as_u64()))]
    fn send_content(
        &mut self,
        cx: &mut ServiceContext<S>,
        content: &[u8],
    ) -> Result<super::MessageId, ChatError> {
        self.state.dispatch(&mut self.data, |state, data| {
            state.send_content(data, cx, content)
        })
    }

    /// Unwrap Envelope -> SDS -> MlsDecrypt -> DecodeFrame
    #[instrument(name = "groupv3.handle_frame", skip_all, fields(user_id = %cx.mls_identity.display_name(), signer = %Short(cx.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.data.convo_id), epoch = self.data.mls_group.epoch().as_u64()))]
    fn handle_payload(
        &mut self,
        cx: &mut ServiceContext<S>,
        payload: &[u8],
        delivery_info: Option<&DeliveryInfo>,
    ) -> Result<ConvoOutcome, ChatError> {
        let message = EncryptedSdsMessage::decode(payload)?;
        let output = self.data.channel.receive(cx, message, delivery_info)?;
        let observations = self.data.handle_sds_output(cx, output);
        let mut outcome = ConvoOutcome {
            observations,
            ..self.data.default_outcome()
        };
        self.data.report_status(&mut outcome);
        Ok(outcome)
    }

    #[instrument(name = "groupv3.wakeup", skip_all, fields(user_id = %cx.mls_identity.display_name(), signer = %Short(cx.mls_identity.signer_key().as_bytes()), convo = %ConvoId(&self.data.convo_id), epoch = self.data.mls_group.epoch().as_u64()))]
    fn wakeup(&mut self, cx: &mut ServiceContext<S>) -> Result<ConvoOutcome, ChatError> {
        cx.wakeup_service
            .wakeup_in(SDS_TICK_INTERVAL, self.data.convo_id.clone());
        let output = self.data.channel.tick(cx);
        let mut observations = self.data.handle_sds_output(cx, output);

        let epoch = self.data.mls_group.epoch().as_u64();
        if let Some(fingerprint) =
            self.data
                .finality
                .finalized(cx.clock.now(), epoch, &self.data.debug_data)
        {
            match self.data.finalize_deferred_commit(cx, &fingerprint) {
                Ok(outcome) => {
                    observations.extend(outcome.observations);
                    observations.extend(self.data.handle_later_epoch_msgs(cx));
                }
                Err(e) => {
                    warn!(convo = %self.data.convo_id, error = %e, "failed to finalize deferred commit")
                }
            }
        }

        self.data.send_beacon(cx);
        let mut outcome = ConvoOutcome {
            observations,
            ..self.data.default_outcome()
        };
        self.data.report_status(&mut outcome);
        Ok(outcome)
    }

    fn handle_delivery_report(
        &mut self,
        message_id: &str,
        info: &DeliveryInfo,
    ) -> Result<(), ChatError> {
        self.data.channel.handle_delivery_report(message_id, info)
    }

    fn additional_convo_ids(&self) -> Vec<(ConversationId, PayloadTag)> {
        vec![(recovery_convo_id(&self.data.convo_id), RECOVERY)]
    }

    /// Unwrap Envelope -> GroupV3External
    fn handle_additional_payload(
        &mut self,
        cx: &mut ServiceContext<S>,
        tag: PayloadTag,
        payload: &[u8],
    ) -> Result<ConvoOutcome, ChatError> {
        match tag {
            RECOVERY => {
                let mut outcome = self.data.receive_external(cx, payload)?;
                self.data.report_status(&mut outcome);
                Ok(outcome)
            }
            _ => Err(ChatError::generic("unknown payload tag")),
        }
    }
}

impl Identified for GroupV3Convo {
    fn id(&self) -> ConversationIdRef<'_> {
        &self.data.convo_id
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
        self.data.sync_status().convo_status()
    }
}

impl Debuggable for GroupV3Convo {
    fn debug_data(&self) -> DebugData {
        let group = &self.data.mls_group;
        DebugData::from_iter([
            ("epoch".to_owned(), group.epoch().as_u64().into()),
            (
                "epoch_fingerprint".to_owned(),
                EpochFingerprint::from_group(group).to_string().into(),
            ),
            ("members".to_owned(), self.data.members_debug_data().into()),
        ])
    }
}

impl ConvoBase for GroupV3Convo {
    fn signers(&self) -> Result<Vec<Signer>, ChatError> {
        mls_groups::signers(&self.data.mls_group)
    }

    fn pending_signers(&self) -> Result<Vec<Signer>, ChatError> {
        mls_groups::pending_signers(&self.data.mls_group)
    }

    fn can_send(&self) -> bool {
        mls_groups::can_send(&self.data.mls_group)
    }

    fn metadata(&self) -> Option<ConvoMetadata> {
        mls_groups::metadata(&self.data.mls_group)
    }
}

impl GroupV3ConvoData {
    /// Each signer's `SyncStatus`, and the newest epoch we know it at.
    fn members_debug_data(&self) -> Vec<serde_json::Value> {
        let signer_keys = self.signer_keys();
        let own_signer_key = self
            .mls_group
            .own_leaf_node()
            .map(|leaf| SignerKey::from(leaf.signature_key().as_slice()));
        let local_epoch_data = self.sync.local_epoch_data();
        signer_keys
            .iter()
            .map(|signer_key| {
                let status = self.sync.status(signer_key, &signer_keys);
                let mut member = DebugData::from_iter([
                    ("signer".to_owned(), signer_key.to_string().into()),
                    ("sync".to_owned(), status.to_string().into()),
                ]);
                let epoch_data = if own_signer_key.as_ref() == Some(signer_key) {
                    Some(&local_epoch_data)
                } else {
                    self.sync.remote_epoch_data(signer_key)
                };
                if let Some((epoch, fingerprint)) = epoch_data.and_then(|data| data.iter().next()) {
                    member.insert("epoch".to_owned(), epoch.into());
                    member.insert(
                        "epoch_fingerprint".to_owned(),
                        fingerprint.to_string().into(),
                    );
                }
                member.into()
            })
            .collect()
    }
}

//! How each signer's epoch history compares with the selected branch, read from the epoch data in
//! packet headers.
//!
//! - We store only evidence: our own epoch history, and each signer's latest header. We
//!   compute each status from it on every call.
//! - Two signers are on different branches once they report different fingerprints at an epoch
//!   both know. A signer two branches both admit is from before the split and counts for neither.
//! - Branch Selection picks the branch the group keeps: the one with the most signers, and on a
//!   tie the one holding the lowest signer key.
//! - Headers carry no signature.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;

use crate::SignerKey;
use crate::conversation::ConvoStatus;
use crate::conversation::mls_utils::EpochFingerprint;

use super::payloads::EpochData;

/// Our current epoch and the 9 before it. A signer further behind can't catch up, so we needn't
/// put it on a branch.
const MAX_LOCAL_EPOCHS: usize = 10;

/// How a signer's epoch history compares with the selected branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum SyncStatus {
    /// Not enough information available.
    #[default]
    Unknown,
    /// Up to date with the latest epoch
    Synced,
    /// Behind the selected branch's newest epoch.
    Desynced,
    /// On a branch other than the selected one.
    Forked,
}

impl SyncStatus {
    /// What we tell the app.
    pub(crate) fn convo_status(&self) -> ConvoStatus {
        match self {
            Self::Unknown | Self::Synced => ConvoStatus::Healthy,
            Self::Desynced => ConvoStatus::Paused,
            Self::Forked => ConvoStatus::NeedsRepair,
        }
    }
}

impl fmt::Display for SyncStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::Synced => "synced",
            Self::Desynced => "desynced",
            Self::Forked => "forked",
        })
    }
}

/// Our own epoch history, and each signer's latest header.
pub(crate) struct GroupSyncState {
    own: SignerKey,
    local_epoch: u64,
    /// Newest first: `local[i]` is our fingerprint from `i` epochs back. At most
    /// `MAX_LOCAL_EPOCHS`.
    local: VecDeque<EpochFingerprint>,
    /// Each signer's header with the highest SDS timestamp.
    remote: HashMap<SignerKey, WitnessedEpochData>,
}

struct WitnessedEpochData {
    epoch_data: EpochData,
    lamport_timestamp: u64,
}

impl GroupSyncState {
    pub(crate) fn new(own: SignerKey, epoch: u64, fingerprint: EpochFingerprint) -> Self {
        Self {
            own,
            local_epoch: epoch,
            local: VecDeque::from([fingerprint]),
            remote: HashMap::new(),
        }
    }

    /// The `SyncStatus` of a given `signer_key` based on received EpochData.
    pub(crate) fn status(&self, signer_key: &SignerKey, signer_keys: &[SignerKey]) -> SyncStatus {
        let histories = self.signer_epoch_histories(signer_keys);
        // We can't check a lone signer against anyone.
        if histories.len() < 2 {
            return SyncStatus::Unknown;
        }

        let Some(index) = histories.iter().position(|h| h.signer_key == signer_key) else {
            return SyncStatus::Unknown;
        };

        let signer_branches = assign_signers_to_branches(&histories);
        let Some(selected) = select_branch(&histories, &signer_branches) else {
            return SyncStatus::Unknown;
        };
        if signer_branches[index].is_some_and(|branch| branch != selected) {
            return SyncStatus::Forked;
        }
        let newest = histories
            .iter()
            .zip(&signer_branches)
            .filter(|(_, branch)| **branch == Some(selected))
            .map(|(h, _)| h.head())
            .max()
            .unwrap_or_default();

        match histories[index].head().cmp(&newest) {
            Ordering::Less => SyncStatus::Desynced,
            Ordering::Equal => SyncStatus::Synced,
            // From before the split, yet past the selected branch: it may be on either.
            Ordering::Greater => SyncStatus::Unknown,
        }
    }

    /// Our own `SyncStatus`.
    pub(crate) fn local_status(&self, signer_keys: &[SignerKey]) -> SyncStatus {
        self.status(&self.own, signer_keys)
    }

    /// What our packet headers carry.
    pub(crate) fn local_epoch_data(&self) -> EpochData {
        let mut data = EpochData::starting_at(self.local_epoch);
        for (epoch, fingerprint) in self.local_epoch_history() {
            data.advance_to(epoch, fingerprint.clone());
        }
        data
    }

    /// The latest header from `signer_key`. Debug data only.
    pub(crate) fn remote_epoch_data(&self, signer_key: &SignerKey) -> Option<&EpochData> {
        self.remote.get(signer_key).map(|remote| &remote.epoch_data)
    }

    /// We entered `epoch`. A gap in our epochs starts our epoch history over.
    pub(crate) fn on_epoch_change(&mut self, epoch: u64, fingerprint: EpochFingerprint) {
        if epoch == self.local_epoch && self.local.front() == Some(&fingerprint) {
            return;
        }
        if epoch != self.local_epoch + 1 {
            self.local.clear();
        }
        self.local_epoch = epoch;
        self.local.push_front(fingerprint);
        self.local.truncate(MAX_LOCAL_EPOCHS);
    }

    /// Our fingerprint at each epoch.
    fn local_epoch_history(&self) -> EpochHistory<'_> {
        let newest = self.local_epoch;
        self.local
            .iter()
            .enumerate()
            .map(|(back, fingerprint)| (newest - back as u64, fingerprint))
            .collect()
    }

    /// Epoch data from a header `sender` sent at SDS time `lamport_timestamp`. We keep each
    /// signer's latest.
    pub(crate) fn on_epoch_data(
        &mut self,
        sender: SignerKey,
        epoch_data: EpochData,
        lamport_timestamp: u64,
    ) {
        if sender == self.own {
            return;
        }
        if self
            .remote
            .get(&sender)
            .is_some_and(|remote| remote.lamport_timestamp > lamport_timestamp)
        {
            return;
        }
        self.remote.insert(
            sender,
            WitnessedEpochData {
                epoch_data,
                lamport_timestamp,
            },
        );
    }

    /// Each of `signer_keys` we hold an epoch history for, newest head first.
    fn signer_epoch_histories<'a>(
        &'a self,
        signer_keys: &'a [SignerKey],
    ) -> Vec<SignerEpochHistory<'a>> {
        let mut histories: Vec<_> = signer_keys
            .iter()
            .filter_map(|signer_key| {
                let epoch_history = if *signer_key == self.own {
                    self.local_epoch_history()
                } else {
                    self.remote.get(signer_key)?.epoch_data.iter().collect()
                };
                (!epoch_history.is_empty()).then_some(SignerEpochHistory {
                    signer_key,
                    epoch_history,
                })
            })
            .collect();
        histories.sort_by(|a, b| {
            b.head()
                .cmp(&a.head())
                .then_with(|| a.signer_key.as_bytes().cmp(b.signer_key.as_bytes()))
        });
        histories
    }
}

/// A fingerprint at each epoch.
type EpochHistory<'a> = BTreeMap<u64, &'a EpochFingerprint>;

struct SignerEpochHistory<'a> {
    signer_key: &'a SignerKey,
    /// Never empty.
    epoch_history: EpochHistory<'a>,
}

impl SignerEpochHistory<'_> {
    fn head(&self) -> u64 {
        self.epoch_history
            .keys()
            .next_back()
            .copied()
            .unwrap_or_default()
    }

    /// Whether the two report different fingerprints at an epoch both know.
    fn differs(&self, other: &SignerEpochHistory<'_>) -> bool {
        self.epoch_history.iter().any(|(epoch, ours)| {
            other
                .epoch_history
                .get(epoch)
                .is_some_and(|theirs| theirs != ours)
        })
    }
}

/// A signer's position in `histories`.
type SignerIndex = usize;
/// A branch's position in the list of branches.
type BranchIndex = usize;
/// The signers on one branch.
type BranchMembers = Vec<SignerIndex>;

/// Sorts `histories` into branches and returns each signer's branch, in the same order.
///
/// Each signer, joins the first branch where no member differs from it. If a signer differs
/// from all existing branches it starts a new one. A signer that fits more than one branch
/// is from before the split and gets `None`.
fn assign_signers_to_branches(histories: &[SignerEpochHistory<'_>]) -> Vec<Option<BranchIndex>> {
    let admits = |branch_members: &[SignerIndex], signer: SignerIndex| {
        branch_members
            .iter()
            .filter(|&&other| other != signer)
            .all(|&other| !histories[other].differs(&histories[signer]))
    };

    let mut branches: Vec<BranchMembers> = Vec::new();
    for signer in 0..histories.len() {
        match branches
            .iter()
            .position(|branch_members| admits(branch_members, signer))
        {
            Some(branch_index) => branches[branch_index].push(signer),
            None => branches.push(vec![signer]),
        }
    }

    let mut signer_branches = vec![None; histories.len()];
    for (branch_index, branch_members) in branches.iter().enumerate() {
        for &signer in branch_members {
            let admit_count = branches
                .iter()
                .filter(|other| admits(other, signer))
                .count();
            signer_branches[signer] = (admit_count == 1).then_some(branch_index);
        }
    }
    signer_branches
}

/// Branch Selection: the branch with the most signers, and on a tie the one holding the lowest
/// signer key. `None` only when `histories` is empty.
fn select_branch(
    histories: &[SignerEpochHistory<'_>],
    signer_branches: &[Option<BranchIndex>],
) -> Option<BranchIndex> {
    let mut sizes: BTreeMap<BranchIndex, usize> = BTreeMap::new();
    for branch in signer_branches.iter().flatten() {
        *sizes.entry(*branch).or_default() += 1;
    }
    let largest_size = sizes.values().copied().max()?;
    histories
        .iter()
        .zip(signer_branches)
        .filter_map(|(history, branch)| {
            let branch = (*branch)?;
            (sizes[&branch] == largest_size).then_some((history.signer_key.as_bytes(), branch))
        })
        .min()
        .map(|(_, branch)| branch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> SignerKey {
        SignerKey::from(name.as_bytes())
    }

    fn fingerprint(byte: u8) -> EpochFingerprint {
        EpochFingerprint::try_from([byte; 7].as_slice()).unwrap()
    }

    /// Our fingerprint at `epoch` up to `split`, the other branch's after it.
    fn at(epoch: u64, split: u64) -> EpochFingerprint {
        let byte = if epoch <= split { epoch } else { 100 + epoch };
        fingerprint(byte as u8)
    }

    /// A header for epochs `from..=to`, on our branch up to `split`.
    fn header(from: u64, to: u64, split: u64) -> EpochData {
        let mut data = EpochData::starting_at(from);
        for epoch in from..=to {
            data.advance_to(epoch, at(epoch, split));
        }
        data
    }

    /// A header for epochs `from..=to`, all on our branch.
    fn ours(from: u64, to: u64) -> EpochData {
        header(from, to, u64::MAX)
    }

    /// `name`'s view, on our branch up to `split`, through `epoch`.
    fn view(name: &str, epoch: u64, split: u64) -> GroupSyncState {
        let mut sync = GroupSyncState::new(key(name), 0, at(0, split));
        for e in 1..=epoch {
            sync.on_epoch_change(e, at(e, split));
        }
        sync
    }

    fn saro_at(epoch: u64) -> GroupSyncState {
        view("saro", epoch, u64::MAX)
    }

    fn signer_keys(names: &[&str]) -> Vec<SignerKey> {
        names.iter().map(|name| key(name)).collect()
    }

    fn status(sync: &GroupSyncState, name: &str, names: &[&str]) -> SyncStatus {
        sync.status(&key(name), &signer_keys(names))
    }

    #[test]
    fn no_headers_from_other_signers_means_unknown() {
        let sync = saro_at(4);
        assert_eq!(status(&sync, "saro", &["saro", "pax"]), SyncStatus::Unknown);
    }

    #[test]
    fn a_signer_ahead_on_our_branch_desyncs_us() {
        let mut sync = saro_at(4);
        sync.on_epoch_data(key("pax"), ours(3, 5), 1);
        let all = ["saro", "pax"];
        assert_eq!(status(&sync, "saro", &all), SyncStatus::Desynced);
        assert_eq!(status(&sync, "pax", &all), SyncStatus::Synced);
    }

    /// Raya split from Saro and Pax after epoch 1.
    #[test]
    fn both_sides_agree_the_smaller_branch_is_forked() {
        let mut saro = saro_at(2);
        saro.on_epoch_data(key("pax"), ours(2, 2), 1);
        saro.on_epoch_data(key("raya"), header(0, 2, 1), 1);
        let mut raya = view("raya", 2, 1);
        raya.on_epoch_data(key("saro"), ours(0, 2), 1);
        raya.on_epoch_data(key("pax"), ours(2, 2), 1);

        let all = ["saro", "raya", "pax"];
        for sync in [&saro, &raya] {
            assert_eq!(status(sync, "saro", &all), SyncStatus::Synced);
            assert_eq!(status(sync, "pax", &all), SyncStatus::Synced);
            assert_eq!(status(sync, "raya", &all), SyncStatus::Forked);
        }
    }

    /// Lu stopped at epoch 2, before the branches split; Mira on ours after it.
    #[test]
    fn a_signer_from_before_the_split_is_desynced() {
        let mut sync = saro_at(6);
        sync.on_epoch_data(key("pax"), ours(4, 6), 1);
        sync.on_epoch_data(key("mira"), ours(1, 3), 1);
        sync.on_epoch_data(key("raya"), header(2, 4, 2), 1);
        sync.on_epoch_data(key("kai"), header(2, 4, 2), 1);
        sync.on_epoch_data(key("lu"), ours(0, 2), 1);
        let all = ["saro", "pax", "mira", "raya", "kai", "lu"];
        assert_eq!(status(&sync, "saro", &all), SyncStatus::Synced);
        assert_eq!(status(&sync, "mira", &all), SyncStatus::Desynced);
        assert_eq!(status(&sync, "raya", &all), SyncStatus::Forked);
        assert_eq!(status(&sync, "lu", &all), SyncStatus::Desynced);
    }

    /// Mira stopped at epoch 3, and Saro's epoch history starts after it.
    #[test]
    fn a_signer_too_far_behind_to_place_is_desynced() {
        let saro_epoch = 3 + MAX_LOCAL_EPOCHS as u64;
        let mut saro = saro_at(saro_epoch);
        saro.on_epoch_data(key("mira"), ours(1, 3), 1);
        assert_eq!(
            status(&saro, "mira", &["saro", "mira"]),
            SyncStatus::Desynced
        );

        let mut mira = view("mira", 3, u64::MAX);
        mira.on_epoch_data(key("saro"), ours(saro_epoch - 2, saro_epoch), 1);
        assert_eq!(
            status(&mira, "mira", &["saro", "mira"]),
            SyncStatus::Desynced
        );
    }

    /// Raya's key sorts before Saro's, so both pick Raya's branch.
    #[test]
    fn a_tie_goes_to_the_lowest_signer_key() {
        let mut saro = saro_at(2);
        saro.on_epoch_data(key("raya"), header(0, 2, 1), 1);
        let mut raya = view("raya", 2, 1);
        raya.on_epoch_data(key("saro"), ours(0, 2), 1);

        let all = ["saro", "raya"];
        for sync in [&saro, &raya] {
            assert_eq!(status(sync, "raya", &all), SyncStatus::Synced);
            assert_eq!(status(sync, "saro", &all), SyncStatus::Forked);
        }
    }

    #[test]
    fn a_removed_signer_does_not_count() {
        let mut sync = saro_at(2);
        sync.on_epoch_data(key("pax"), ours(0, 2), 1);
        sync.on_epoch_data(key("raya"), header(0, 2, 1), 1);
        sync.on_epoch_data(key("kai"), header(0, 2, 1), 1);
        let without_rivals = ["saro", "pax"];
        assert_eq!(status(&sync, "saro", &without_rivals), SyncStatus::Synced);
        assert_eq!(status(&sync, "raya", &without_rivals), SyncStatus::Unknown);
    }

    #[test]
    fn an_older_header_does_not_replace_a_newer_one() {
        let mut sync = saro_at(2);
        sync.on_epoch_data(key("pax"), ours(0, 2), 5);
        sync.on_epoch_data(key("pax"), header(0, 2, 1), 3);
        assert_eq!(status(&sync, "pax", &["saro", "pax"]), SyncStatus::Synced);
    }

    /// Raya forked; Pax re-added her at epoch 5, and Saro has not merged that commit yet.
    #[test]
    fn a_newer_header_replaces_a_forked_one() {
        let mut sync = saro_at(4);
        sync.on_epoch_data(key("pax"), ours(2, 4), 1);
        sync.on_epoch_data(key("raya"), header(2, 4, 2), 1);
        sync.on_epoch_data(key("raya"), ours(5, 5), 2);
        let all = ["saro", "raya", "pax"];
        assert_eq!(status(&sync, "raya", &all), SyncStatus::Synced);
        assert_eq!(status(&sync, "saro", &all), SyncStatus::Desynced);
    }

    #[test]
    fn our_header_carries_our_newest_epochs() {
        let sync = saro_at(9);
        let epochs: Vec<u64> = sync.local_epoch_data().iter().map(|(e, _)| e).collect();
        assert_eq!(epochs, [9, 8, 7]);
    }

    #[test]
    fn a_gap_in_our_epochs_starts_our_epoch_history_over() {
        let mut sync = saro_at(4);
        sync.on_epoch_change(7, fingerprint(7));
        let epochs: Vec<u64> = sync.local_epoch_data().iter().map(|(e, _)| e).collect();
        assert_eq!(epochs, [7]);
    }
}

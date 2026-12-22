//! The fingerprints each member's packet headers carry, which finality reads.

use std::collections::{BTreeMap, HashMap};

use openmls::group::MlsGroup;
use tracing::warn;

use crate::SignerKey;
use crate::conversation::group_v3::payloads::{EpochData, GroupV3Packet};
use crate::conversation::mls_utils::EpochFingerprint;

/// Epochs kept from each member's packet headers.
const EPOCHS_RETAINED: usize = 8;

/// The fingerprints each member's packet headers carry. Headers are not signed.
#[derive(Debug, Default)]
pub(crate) struct DebugState {
    epoch_histories: HashMap<SignerKey, BTreeMap<u64, String>>,
}

impl DebugState {
    /// Reads the sender's epoch data from a packet header. Read on arrival, because SDS never
    /// releases a forked member's packets.
    pub(crate) fn record_epoch_data(&mut self, packet: &GroupV3Packet, group: &MlsGroup) {
        let data = match packet.epoch_data() {
            Ok(data) => data,
            Err(e) => {
                warn!(error = %e, "unreadable epoch data in a packet header");
                return;
            }
        };
        let Ok(signer) = packet.sender() else {
            return;
        };
        let is_member = group
            .members()
            .any(|member| member.signature_key == signer.as_bytes());
        if is_member && own_signer(group) != Some(signer.as_bytes()) {
            self.add_epochs(&signer, &data);
        }
    }

    fn add_epochs(&mut self, signer: &SignerKey, data: &EpochData) {
        let epochs = self.epoch_histories.entry(signer.clone()).or_default();
        for (epoch, fingerprint) in data.iter() {
            epochs.insert(epoch, fingerprint.to_string());
        }
        while epochs.len() > EPOCHS_RETAINED {
            epochs.pop_first();
        }
    }

    /// Whether another member reported `state` as its own at `epoch`.
    pub(crate) fn reported(&self, epoch: u64, state: &EpochFingerprint) -> bool {
        let state = state.to_string();
        self.epoch_histories
            .values()
            .any(|epochs| epochs.get(&epoch) == Some(&state))
    }
}

/// Our signature key in `group`.
fn own_signer(group: &MlsGroup) -> Option<&[u8]> {
    group
        .own_leaf_node()
        .map(|leaf| leaf.signature_key().as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raya() -> SignerKey {
        SignerKey::from(b"raya".as_slice())
    }

    fn header(epoch: u64, byte: u8) -> EpochData {
        let mut data = EpochData::starting_at(epoch);
        data.advance_to(
            epoch,
            EpochFingerprint::try_from([byte; 7].as_slice()).unwrap(),
        );
        data
    }

    #[test]
    fn only_the_newest_epochs_are_kept() {
        let mut state = DebugState::default();
        for epoch in 0..=EPOCHS_RETAINED as u64 {
            state.add_epochs(&raya(), &header(epoch, epoch as u8));
        }
        let epochs: Vec<u64> = state.epoch_histories[&raya()].keys().copied().collect();
        assert_eq!(epochs, (1..=EPOCHS_RETAINED as u64).collect::<Vec<_>>());
    }
}

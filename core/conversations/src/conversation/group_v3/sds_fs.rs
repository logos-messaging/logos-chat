//! SDS reliability keys, after the SDS-FS LIP.
//!
//! An SDS header names message ids, senders and retrieval hints, so the LIP seals it under a key
//! only members hold. Every epoch E has a reliability key. Epoch E's exporter derives the key for
//! E + [`LAG`], so a member at E already holds the keys a peer up to [`LAG`] epochs ahead seals
//! under, and the previous epoch's key covers a peer that has not merged yet. Older keys are
//! dropped.
//!
//! A joiner cannot derive the keys before its first epoch's, so the adder sends them in the
//! Welcome's GroupInfo, starting at the adder's epoch for messages sent while the add was in
//! flight. The joiner can therefore read the headers, not the content, of every message sealed
//! in the epoch before it joined. A new group draws its first [`LAG`] keys at random.
//!
//! A removed member keeps the keys it held, but its exporter fails once it is removed, so it
//! derives no further key.
//!
//! The keys in a Welcome are only as forward-secret as the KeyPackage it is encrypted to. Whoever
//! later learns a last-resort KeyPackage's init key reads them, as it reads the Welcome's group
//! secrets.

use std::collections::BTreeMap;
use std::fmt;

use openmls::extensions::{Extension, Extensions, UnknownExtension};
use openmls::group::MlsGroup;
use openmls::messages::group_info::GroupInfo;
use openmls_traits::OpenMlsProvider;
use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use crate::conversation::mls_extensions::SDS_KEYS_EXTENSION_TYPE;

/// How many epochs ahead a member holds keys for.
pub(super) const LAG: u64 = 4;

const EXPORTER_LABEL: &str = "logos-chat sds reliability key v1";
const KEY_LEN: usize = 32;

/// The longest joiner extension: the first epoch as a varint, then `LAG + 1` length-prefixed keys.
const MAX_JOINER_KEYS_LEN: usize = (1 + 10) + (LAG as usize + 1) * (1 + 1 + KEY_LEN);

type Key = Zeroizing<[u8; KEY_LEN]>;

#[derive(Debug, thiserror::Error)]
pub(super) enum ReliabilityKeyError {
    #[error("deriving a reliability key: {0}")]
    Derive(String),
    #[error("no reliability key held for epoch {0}")]
    NotHeld(u64),
    #[error("the Welcome carries no SDS reliability keys")]
    Missing,
    #[error("the Welcome's SDS reliability keys are malformed")]
    Malformed,
    #[error("the Welcome's SDS reliability keys start at epoch {got}, expected {expected}")]
    WrongEpoch { got: u64, expected: u64 },
    #[error("epoch {0} leaves no room for the keys LAG epochs ahead")]
    EpochOverflow(u64),
    #[error("the reliability keys are at epoch {keys}, the group at {group}")]
    OutOfStep { keys: u64, group: u64 },
}

/// The keys a joiner cannot derive, carried in the Welcome's GroupInfo.
#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
struct JoinerKeys {
    #[prost(uint64, tag = "1")]
    first_epoch: u64,
    #[prost(bytes = "vec", repeated, tag = "2")]
    keys: Vec<Vec<u8>>,
}

impl fmt::Debug for JoinerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinerKeys")
            .field("first_epoch", &self.first_epoch)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl Drop for JoinerKeys {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

/// The reliability keys a Welcome carries: from the epoch before the one it joins at, through
/// [`LAG`] - 1 after it.
pub(super) struct WelcomeKeys {
    epoch: u64,
    keys: BTreeMap<u64, Key>,
}

impl WelcomeKeys {
    /// Parses the keys from a Welcome's GroupInfo `extensions` and checks that they cover the
    /// epoch before `epoch`, the one the Welcome joins at, through `epoch + LAG - 1`. The
    /// extensions are unverified until the Welcome is built, so use the result only after that
    /// succeeds.
    pub(super) fn from_group_info(
        extensions: &Extensions<GroupInfo>,
        epoch: u64,
    ) -> Result<Self, ReliabilityKeyError> {
        let carried = extensions
            .unknown(SDS_KEYS_EXTENSION_TYPE)
            .ok_or(ReliabilityKeyError::Missing)?;
        if carried.0.len() > MAX_JOINER_KEYS_LEN {
            return Err(ReliabilityKeyError::Malformed);
        }
        let carried =
            JoinerKeys::decode(carried.0.as_slice()).map_err(|_| ReliabilityKeyError::Malformed)?;
        // The joiner derives the key LAG epochs ahead, so a Welcome near the last epoch is junk.
        epoch
            .checked_add(LAG)
            .ok_or(ReliabilityKeyError::EpochOverflow(epoch))?;
        // A Welcome comes from a commit, so it never joins at epoch 0.
        let first_epoch = epoch.checked_sub(1).ok_or(ReliabilityKeyError::Malformed)?;
        if carried.first_epoch != first_epoch {
            return Err(ReliabilityKeyError::WrongEpoch {
                got: carried.first_epoch,
                expected: first_epoch,
            });
        }
        if carried.keys.len() as u64 != LAG + 1 {
            return Err(ReliabilityKeyError::Malformed);
        }
        let keys = (first_epoch..)
            .zip(&carried.keys)
            .map(|(e, key)| {
                let key: [u8; KEY_LEN] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| ReliabilityKeyError::Malformed)?;
                Ok((e, Zeroizing::new(key)))
            })
            .collect::<Result<_, ReliabilityKeyError>>()?;
        Ok(Self { epoch, keys })
    }
}

/// One member's reliability keys: its epoch's, [`LAG`] epochs ahead, and the previous epoch's.
pub(super) struct ReliabilityKeys {
    epoch: u64,
    keys: BTreeMap<u64, Key>,
}

impl ReliabilityKeys {
    /// Keys for a group we just created: the first [`LAG`] at random, as no earlier epoch derives
    /// them.
    pub(super) fn genesis(
        group: &MlsGroup,
        provider: &impl OpenMlsProvider,
    ) -> Result<Self, ReliabilityKeyError> {
        let epoch = group.epoch().as_u64();
        let mut keys: BTreeMap<u64, Key> = (epoch..epoch + LAG)
            .map(|e| (e, Zeroizing::new(rand::random())))
            .collect();
        keys.insert(epoch + LAG, derive_key(group, provider)?);
        Ok(Self { epoch, keys })
    }

    /// Keys for a group we joined from a Welcome: the ones it carried, and our epoch's derived
    /// one.
    pub(super) fn for_joiner(
        group: &MlsGroup,
        provider: &impl OpenMlsProvider,
        carried: WelcomeKeys,
    ) -> Result<Self, ReliabilityKeyError> {
        let epoch = group.epoch().as_u64();
        if carried.epoch != epoch {
            return Err(ReliabilityKeyError::WrongEpoch {
                got: carried.epoch,
                expected: epoch,
            });
        }
        let ahead = epoch
            .checked_add(LAG)
            .ok_or(ReliabilityKeyError::EpochOverflow(epoch))?;
        let mut keys = carried.keys;
        keys.insert(ahead, derive_key(group, provider)?);
        Ok(Self { epoch, keys })
    }

    /// Moves to `group`'s epoch: derives the key [`LAG`] ahead of it and drops the keys before
    /// the previous epoch. Call once per merged commit. Once we are removed there is nothing to
    /// derive, so the keys stay as they are.
    pub(super) fn advance(
        &mut self,
        group: &MlsGroup,
        provider: &impl OpenMlsProvider,
    ) -> Result<(), ReliabilityKeyError> {
        let epoch = group.epoch().as_u64();
        if epoch <= self.epoch || !group.is_active() {
            return Ok(());
        }
        let ahead = epoch
            .checked_add(LAG)
            .ok_or(ReliabilityKeyError::EpochOverflow(epoch))?;
        let key = derive_key(group, provider)?;
        self.keys.insert(ahead, key);
        // `epoch` is above `self.epoch`, so it is at least 1.
        self.keys.retain(|&e, _| e >= epoch - 1);
        self.epoch = epoch;
        Ok(())
    }

    /// The GroupInfo extension for a Welcome into the epoch after `group_epoch`: the keys a joiner
    /// there cannot derive, from our epoch's through [`LAG`] - 1 past the next. Fails if the keys
    /// are not at `group_epoch`, as the joiner would refuse them once its add has landed.
    pub(super) fn joiner_extension(
        &self,
        group_epoch: u64,
    ) -> Result<Extension, ReliabilityKeyError> {
        if self.epoch != group_epoch {
            return Err(ReliabilityKeyError::OutOfStep {
                keys: self.epoch,
                group: group_epoch,
            });
        }
        let first_epoch = self.epoch;
        let keys = (first_epoch..=first_epoch + LAG)
            .map(|e| {
                self.keys
                    .get(&e)
                    .map(|key| key.to_vec())
                    .ok_or(ReliabilityKeyError::NotHeld(e))
            })
            .collect::<Result<_, _>>()?;
        let carried = JoinerKeys { first_epoch, keys };
        Ok(Extension::Unknown(
            SDS_KEYS_EXTENSION_TYPE,
            UnknownExtension(carried.encode_to_vec()),
        ))
    }
}

#[cfg(test)]
impl ReliabilityKeys {
    /// Keys for `range` at `epoch`, each filled with its epoch's low byte.
    pub(super) fn for_test(epoch: u64, range: std::ops::RangeInclusive<u64>) -> Self {
        Self {
            epoch,
            keys: range
                .map(|e| (e, Zeroizing::new([e as u8; KEY_LEN])))
                .collect(),
        }
    }
}

impl fmt::Debug for ReliabilityKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReliabilityKeys")
            .field("epoch", &self.epoch)
            .field("key_epochs", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The key for `LAG` epochs after `group`'s. Uses the plain exporter: `safe_export_secret`
/// ratchets per call, so members would disagree.
fn derive_key(
    group: &MlsGroup,
    provider: &impl OpenMlsProvider,
) -> Result<Key, ReliabilityKeyError> {
    let secret = Zeroizing::new(
        group
            .export_secret(provider.crypto(), EXPORTER_LABEL, &[], KEY_LEN)
            .map_err(|e| ReliabilityKeyError::Derive(e.to_string()))?,
    );
    let key: [u8; KEY_LEN] = secret
        .as_slice()
        .try_into()
        .map_err(|_| ReliabilityKeyError::Derive("exporter output length".into()))?;
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_at(epoch: u64, range: std::ops::RangeInclusive<u64>) -> ReliabilityKeys {
        ReliabilityKeys::for_test(epoch, range)
    }

    #[test]
    fn the_joiner_extension_carries_our_epoch_through_lag_past_it() {
        let keys = keys_at(10, 9..=14);
        let Extension::Unknown(ty, UnknownExtension(bytes)) = keys.joiner_extension(10).unwrap()
        else {
            panic!("not an unknown extension");
        };
        assert_eq!(ty, SDS_KEYS_EXTENSION_TYPE);
        let carried = JoinerKeys::decode(bytes.as_slice()).unwrap();
        assert_eq!(carried.first_epoch, 10);
        let expected: Vec<Vec<u8>> = (10..=14).map(|e| vec![e as u8; KEY_LEN]).collect();
        assert_eq!(carried.keys, expected);
        let shown = format!("{carried:?}");
        assert!(!shown.contains(&format!("{:?}", expected[0])), "{shown}");
    }

    #[test]
    fn an_oversized_joiner_extension_is_refused_before_decoding() {
        let largest = JoinerKeys {
            first_epoch: u64::MAX,
            keys: vec![vec![0; KEY_LEN]; LAG as usize + 1],
        };
        assert_eq!(largest.encoded_len(), MAX_JOINER_KEYS_LEN);

        let mut padded = keys_at(10, 9..=14).joiner_extension(10).unwrap();
        let Extension::Unknown(_, UnknownExtension(bytes)) = &mut padded else {
            panic!("not an unknown extension");
        };
        // An unknown field, which a decoder skips: tag 15, length-delimited, 1000 bytes.
        bytes.extend([0x7a, 0xe8, 0x07]);
        bytes.extend([0; 1000]);
        let extensions = Extensions::single(padded).unwrap();
        assert!(matches!(
            WelcomeKeys::from_group_info(&extensions, 11),
            Err(ReliabilityKeyError::Malformed)
        ));
    }

    #[test]
    fn welcome_keys_must_start_the_epoch_before_the_joined_one_and_number_lag_plus_one() {
        let keys = keys_at(10, 9..=14);
        let extensions = Extensions::single(keys.joiner_extension(10).unwrap()).unwrap();
        let carried = WelcomeKeys::from_group_info(&extensions, 11).unwrap();
        assert_eq!(
            carried.keys.keys().copied().collect::<Vec<_>>(),
            [10, 11, 12, 13, 14]
        );
        assert!(matches!(
            WelcomeKeys::from_group_info(&extensions, 12),
            Err(ReliabilityKeyError::WrongEpoch {
                got: 10,
                expected: 11
            })
        ));
        assert!(matches!(
            WelcomeKeys::from_group_info(&Extensions::default(), 11),
            Err(ReliabilityKeyError::Missing)
        ));
        let short = JoinerKeys {
            first_epoch: 10,
            keys: vec![vec![0; KEY_LEN]; LAG as usize],
        };
        let extensions = Extensions::single(Extension::Unknown(
            SDS_KEYS_EXTENSION_TYPE,
            UnknownExtension(short.encode_to_vec()),
        ))
        .unwrap();
        assert!(matches!(
            WelcomeKeys::from_group_info(&extensions, 11),
            Err(ReliabilityKeyError::Malformed)
        ));
    }

    #[test]
    fn the_joiner_extension_reports_a_key_it_does_not_hold() {
        let keys = keys_at(10, 9..=13);
        assert!(matches!(
            keys.joiner_extension(10),
            Err(ReliabilityKeyError::NotHeld(14))
        ));
    }

    #[test]
    fn the_joiner_extension_refuses_keys_behind_the_group() {
        let keys = keys_at(10, 9..=14);
        assert!(matches!(
            keys.joiner_extension(11),
            Err(ReliabilityKeyError::OutOfStep {
                keys: 10,
                group: 11
            })
        ));
    }

    #[test]
    fn welcome_keys_near_the_last_epoch_are_refused() {
        let epoch = u64::MAX - LAG + 1;
        let carried = JoinerKeys {
            first_epoch: epoch - 1,
            keys: vec![vec![7; KEY_LEN]; LAG as usize + 1],
        };
        let extensions = Extensions::single(Extension::Unknown(
            SDS_KEYS_EXTENSION_TYPE,
            UnknownExtension(carried.encode_to_vec()),
        ))
        .unwrap();
        assert!(matches!(
            WelcomeKeys::from_group_info(&extensions, epoch),
            Err(ReliabilityKeyError::EpochOverflow(e)) if e == epoch
        ));
    }

    /// Real groups: a joiner holds the adder's keys, and both stay equal as the group moves on.
    mod agreement {
        use openmls::framing::{
            MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, ProcessedMessageContent,
        };
        use openmls::prelude::StagedWelcome;
        use openmls::prelude::tls_codec::Deserialize as _;

        use super::*;
        use crate::conversation::group_v3::external::tests::Member;
        use crate::conversation::mls_groups::{group_create_config, group_join_config};

        fn parse(msg: MlsMessageOut) -> MlsMessageBodyIn {
            let bytes = msg.to_bytes().expect("serialize");
            MlsMessageIn::tls_deserialize_exact(&bytes)
                .expect("deserialize")
                .extract()
        }

        fn held(keys: &ReliabilityKeys) -> (u64, Vec<(u64, [u8; KEY_LEN])>) {
            let held = keys.keys.iter().map(|(&e, key)| (e, **key)).collect();
            (keys.epoch, held)
        }

        #[test]
        fn a_joiner_holds_the_adders_keys_and_both_advance_alike() {
            let (saro, pax) = (Member::new(), Member::new());
            let mut group = MlsGroup::new(
                &saro.p,
                &saro,
                &group_create_config("", ""),
                saro.credential(),
            )
            .expect("group");
            let mut saro_keys = ReliabilityKeys::genesis(&group, &saro.p).expect("genesis");
            let exported = group
                .export_secret(
                    saro.p.crypto(),
                    "logos-chat sds reliability key v1",
                    &[],
                    KEY_LEN,
                )
                .expect("exported");
            assert_eq!(saro_keys.keys[&LAG][..], exported[..]);

            let bundle = group
                .commit_builder()
                .propose_adds([pax.key_package()])
                .load_psks(saro.p.storage())
                .expect("psks")
                .create_group_info_with_extensions([saro_keys
                    .joiner_extension(0)
                    .expect("extension")])
                .expect("group info")
                .build(saro.p.rand(), saro.p.crypto(), &saro, |_| true)
                .expect("commit")
                .stage_commit(&saro.p)
                .expect("staged");
            let (_, welcome, _) = bundle.into_messages();
            group.merge_pending_commit(&saro.p).expect("merged");
            saro_keys.advance(&group, &saro.p).expect("advanced");

            let MlsMessageBodyIn::Welcome(welcome) = parse(welcome.expect("a Welcome")) else {
                panic!("a Welcome")
            };
            let join = StagedWelcome::build_from_welcome(&pax.p, &group_join_config(), welcome)
                .expect("welcome");
            let extensions = join
                .processed_welcome()
                .unverified_group_info()
                .extensions()
                .clone();
            let mut pax_group = join
                .build()
                .expect("staged")
                .into_group(&pax.p)
                .expect("joined");
            let carried = WelcomeKeys::from_group_info(&extensions, pax_group.epoch().as_u64())
                .expect("carried keys");
            let mut pax_keys =
                ReliabilityKeys::for_joiner(&pax_group, &pax.p, carried).expect("joiner keys");
            assert_eq!(held(&pax_keys), held(&saro_keys));

            let bundle = group
                .commit_builder()
                .force_self_update(true)
                .load_psks(saro.p.storage())
                .expect("psks")
                .build(saro.p.rand(), saro.p.crypto(), &saro, |_| true)
                .expect("commit")
                .stage_commit(&saro.p)
                .expect("staged");
            let (commit, _, _) = bundle.into_messages();
            group.merge_pending_commit(&saro.p).expect("merged");
            saro_keys.advance(&group, &saro.p).expect("advanced");

            let MlsMessageBodyIn::PrivateMessage(commit) = parse(commit) else {
                panic!("a private commit")
            };
            let processed = pax_group
                .process_message(&pax.p, commit)
                .expect("processed");
            let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content()
            else {
                panic!("a staged commit")
            };
            pax_group
                .merge_staged_commit(&pax.p, *staged)
                .expect("merged");
            pax_keys.advance(&pax_group, &pax.p).expect("advanced");
            assert_eq!(held(&pax_keys), held(&saro_keys));
            assert_eq!(held(&saro_keys).1.len() as u64, LAG + 2);
        }

        #[test]
        fn a_removed_member_keeps_its_keys_and_advances_without_error() {
            let (saro, pax) = (Member::new(), Member::new());
            let mut group = MlsGroup::new(
                &saro.p,
                &saro,
                &group_create_config("", ""),
                saro.credential(),
            )
            .expect("group");
            let (_, welcome, _) = group
                .add_members(&saro.p, &saro, &[pax.key_package()])
                .expect("add");
            group.merge_pending_commit(&saro.p).expect("merged");
            let MlsMessageBodyIn::Welcome(welcome) = parse(welcome) else {
                panic!("a Welcome")
            };
            let mut pax_group =
                StagedWelcome::new_from_welcome(&pax.p, &group_join_config(), welcome, None)
                    .expect("welcome")
                    .into_group(&pax.p)
                    .expect("joined");
            let mut pax_keys = ReliabilityKeys::for_test(1, 0..=5);
            let before = held(&pax_keys);

            let (commit, _, _) = group
                .remove_members(&saro.p, &saro, &[pax_group.own_leaf_index()])
                .expect("remove");
            let MlsMessageBodyIn::PrivateMessage(commit) = parse(commit) else {
                panic!("a private commit")
            };
            let processed = pax_group
                .process_message(&pax.p, commit)
                .expect("processed");
            let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content()
            else {
                panic!("a staged commit")
            };
            pax_group
                .merge_staged_commit(&pax.p, *staged)
                .expect("merged");
            assert!(!pax_group.is_active());

            pax_keys
                .advance(&pax_group, &pax.p)
                .expect("no error once removed");
            assert_eq!(held(&pax_keys), before);
        }
    }
}

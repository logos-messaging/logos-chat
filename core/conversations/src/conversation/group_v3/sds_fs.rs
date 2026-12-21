//! Forward-secret SDS headers, after the SDS-FS LIP.
//!
//! An SDS header names message ids, senders and retrieval hints, so it is encrypted under a key
//! only members hold. Every epoch E has a reliability key. Epoch E's exporter derives the key for
//! E + [`LAG`], so a member at E already holds the keys a peer up to [`LAG`] epochs ahead encrypts
//! under, and the previous epoch's key covers a peer that has not merged yet. Older keys are
//! dropped.
//!
//! A joiner cannot derive the keys before its first epoch's, so the adder sends them in the
//! Welcome's GroupInfo, starting at the adder's epoch for messages sent while the add was in
//! flight. The joiner can therefore read the headers, not the content, of every message encrypted
//! in the epoch before it joined. A new group draws its first [`LAG`] keys at random.
//!
//! Limits:
//! - The epoch is not on the wire, so a receiver tries each key it holds: at most `LAG + 2` AEAD
//!   decryptions of a header no longer than [`MAX_ENCRYPTED_HEADER_LEN`].
//! - A removed member keeps the keys it held, so it reads headers for [`LAG`] epochs after the
//!   commit that removed it.
//! - A header whose epoch key was dropped can no longer be read, so a far-behind peer's resend
//!   is not repaired.
//! - The keys in a Welcome are only as forward-secret as the KeyPackage it is encrypted to.
//!   Whoever later learns a last-resort KeyPackage's init key reads them, as it reads the
//!   Welcome's group secrets.

use std::collections::BTreeMap;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use openmls::extensions::{Extension, Extensions, UnknownExtension};
use openmls::group::MlsGroup;
use openmls::messages::group_info::GroupInfo;
use openmls_traits::crypto::OpenMlsCrypto;
use prost::Message;
use prost::bytes::Bytes;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::conversation::mls_extensions::SDS_KEYS_EXTENSION_TYPE;
use crate::utils::{blake2b_bytes, hash_size};

/// How many epochs ahead a member holds keys for.
pub(super) const LAG: u64 = 4;

/// The longest encrypted header a member decrypts. A real one is a few KiB: ten history entries
/// and a 360-byte bloom filter.
pub(super) const MAX_ENCRYPTED_HEADER_LEN: usize = 8 * 1024;

const EXPORTER_LABEL: &str = "logos-chat reliability key v1";
const AAD_LABEL: &[u8] = b"sds-hdr-v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;

/// The longest joiner extension: the first epoch as a varint, then `LAG + 1` length-prefixed keys.
const MAX_JOINER_KEYS_LEN: usize = (1 + 10) + (LAG as usize + 1) * (1 + 1 + KEY_LEN);

type Key = Zeroizing<[u8; KEY_LEN]>;

#[derive(Debug, thiserror::Error)]
pub(super) enum ReliabilityKeyError {
    #[error("deriving a reliability key: {0}")]
    Derive(String),
    #[error("no reliability key for epoch {0} to give a joiner")]
    KeyNotFound(u64),
    #[error("the Welcome carries no SDS reliability keys")]
    Missing,
    #[error("the Welcome's SDS reliability keys are malformed")]
    Malformed,
    #[error("the Welcome's SDS reliability keys start at epoch {got}, expected {expected}")]
    WrongEpoch { got: u64, expected: u64 },
    #[error("epoch {0} leaves no room for the keys LAG epochs ahead")]
    EpochOverflow(u64),
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum HeaderError {
    #[error("encrypted header of {0} bytes is over the limit")]
    TooLarge(usize),
    #[error("encrypted header is malformed")]
    Malformed,
    #[error("no reliability key decrypts the header")]
    NoKey,
}

/// The SDS-FS wire form of an encrypted header.
#[derive(Clone, PartialEq, Message)]
struct EncryptedSdsHeader {
    #[prost(bytes = "bytes", tag = "1")]
    nonce: Bytes,
    #[prost(bytes = "bytes", tag = "2")]
    ciphertext: Bytes,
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
        crypto: &impl OpenMlsCrypto,
    ) -> Result<Self, ReliabilityKeyError> {
        let epoch = group.epoch().as_u64();
        let mut keys: BTreeMap<u64, Key> = (epoch..epoch + LAG)
            .map(|e| (e, Zeroizing::new(rand::random())))
            .collect();
        keys.insert(epoch + LAG, derive_key(group, crypto)?);
        Ok(Self { epoch, keys })
    }

    /// Keys for a group we joined from a Welcome: the ones it carried, and our epoch's derived
    /// one.
    pub(super) fn for_joiner(
        group: &MlsGroup,
        crypto: &impl OpenMlsCrypto,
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
        keys.insert(ahead, derive_key(group, crypto)?);
        Ok(Self { epoch, keys })
    }

    /// Moves to `group`'s epoch: derives the key [`LAG`] ahead of it and drops the keys before
    /// the previous epoch. Call once per merged commit. Once we are removed there is nothing to
    /// derive, so the keys stay as they are.
    pub(super) fn advance(
        &mut self,
        group: &MlsGroup,
        crypto: &impl OpenMlsCrypto,
    ) -> Result<(), ReliabilityKeyError> {
        let epoch = group.epoch().as_u64();
        if epoch <= self.epoch || !group.is_active() {
            return Ok(());
        }
        let ahead = epoch
            .checked_add(LAG)
            .ok_or(ReliabilityKeyError::EpochOverflow(epoch))?;
        let key = derive_key(group, crypto)?;
        self.keys.insert(ahead, key);
        // `epoch` is above `self.epoch`, so it is at least 1.
        self.keys.retain(|&e, _| e >= epoch - 1);
        self.epoch = epoch;
        Ok(())
    }

    /// The GroupInfo extension for the Welcome that a commit at `group_epoch` sends: the keys for
    /// `group_epoch` through `group_epoch + LAG`, which the joiner can't derive itself.
    pub(super) fn joiner_extension(
        &self,
        group_epoch: u64,
    ) -> Result<Extension, ReliabilityKeyError> {
        let first_epoch = group_epoch;
        let last_epoch = first_epoch
            .checked_add(LAG)
            .ok_or(ReliabilityKeyError::EpochOverflow(first_epoch))?;
        let keys = (first_epoch..=last_epoch)
            .map(|e| {
                self.keys
                    .get(&e)
                    .map(|key| key.to_vec())
                    .ok_or(ReliabilityKeyError::KeyNotFound(e))
            })
            .collect::<Result<_, _>>()?;
        let carried = JoinerKeys { first_epoch, keys };
        Ok(Extension::Unknown(
            SDS_KEYS_EXTENSION_TYPE,
            UnknownExtension(carried.encode_to_vec()),
        ))
    }

    /// Encrypts `header` under our epoch's key, bound to `payload`.
    pub(super) fn encrypt(&self, header: &[u8], payload: &[u8]) -> Result<Vec<u8>, HeaderError> {
        // `advance` never drops the key of the epoch it moves to.
        let key = self.keys.get(&self.epoch).ok_or(HeaderError::NoKey)?;
        let nonce: [u8; NONCE_LEN] = rand::random();
        let aad = header_aad(self.epoch, payload);
        let ciphertext = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: header,
                    aad: &aad,
                },
            )
            .map_err(|_| HeaderError::Malformed)?;
        let encrypted = EncryptedSdsHeader {
            nonce: nonce.to_vec().into(),
            ciphertext: ciphertext.into(),
        }
        .encode_to_vec();
        if encrypted.len() > MAX_ENCRYPTED_HEADER_LEN {
            return Err(HeaderError::TooLarge(encrypted.len()));
        }
        Ok(encrypted)
    }

    /// Decrypts a header encrypted under any key we hold and bound to `payload`.
    pub(super) fn decrypt(&self, encrypted: &[u8], payload: &[u8]) -> Result<Vec<u8>, HeaderError> {
        if encrypted.len() > MAX_ENCRYPTED_HEADER_LEN {
            return Err(HeaderError::TooLarge(encrypted.len()));
        }
        let encrypted =
            EncryptedSdsHeader::decode(encrypted).map_err(|_| HeaderError::Malformed)?;
        if encrypted.nonce.len() != NONCE_LEN {
            return Err(HeaderError::Malformed);
        }
        let nonce = XNonce::from_slice(&encrypted.nonce);
        let payload_hash = blake2b_bytes::<hash_size::SdsPayloadHash>(&[payload]);
        self.candidates()
            .find_map(|(epoch, key)| {
                let aad = header_aad_from_hash(epoch, &payload_hash);
                XChaCha20Poly1305::new(key.as_ref().into())
                    .decrypt(
                        nonce,
                        Payload {
                            msg: &encrypted.ciphertext,
                            aad: &aad,
                        },
                    )
                    .ok()
            })
            .ok_or(HeaderError::NoKey)
    }

    /// Our epoch's key first, then the ones ahead of it, then the previous epoch's.
    fn candidates(&self) -> impl Iterator<Item = (u64, &Key)> {
        let ahead = self.keys.range(self.epoch..);
        let behind = self.keys.range(..self.epoch);
        ahead.chain(behind).map(|(&e, key)| (e, key))
    }
}

/// The keys as the group's scope holds them.
#[derive(Serialize, Deserialize)]
pub(super) struct StoredKeys {
    epoch: u64,
    keys: Vec<(u64, [u8; KEY_LEN])>,
}

impl Drop for StoredKeys {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

impl From<&ReliabilityKeys> for StoredKeys {
    fn from(keys: &ReliabilityKeys) -> Self {
        Self {
            epoch: keys.epoch,
            keys: keys.keys.iter().map(|(&e, key)| (e, **key)).collect(),
        }
    }
}

impl From<StoredKeys> for ReliabilityKeys {
    fn from(stored: StoredKeys) -> Self {
        Self {
            epoch: stored.epoch,
            keys: stored
                .keys
                .iter()
                .map(|&(e, key)| (e, Zeroizing::new(key)))
                .collect(),
        }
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
fn derive_key(group: &MlsGroup, crypto: &impl OpenMlsCrypto) -> Result<Key, ReliabilityKeyError> {
    let secret = Zeroizing::new(
        group
            .export_secret(crypto, EXPORTER_LABEL, &[], KEY_LEN)
            .map_err(|e| ReliabilityKeyError::Derive(e.to_string()))?,
    );
    let key: [u8; KEY_LEN] = secret
        .as_slice()
        .try_into()
        .map_err(|_| ReliabilityKeyError::Derive("exporter output length".into()))?;
    Ok(Zeroizing::new(key))
}

/// The SDS-FS LIP's `HeaderAAD`:
/// `uint8(len(label)) || label || uint64_be(epoch) || HASH(payload)`.
fn header_aad(epoch: u64, payload: &[u8]) -> Vec<u8> {
    header_aad_from_hash(
        epoch,
        &blake2b_bytes::<hash_size::SdsPayloadHash>(&[payload]),
    )
}

fn header_aad_from_hash(epoch: u64, payload_hash: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + AAD_LABEL.len() + 8 + payload_hash.len());
    aad.push(AAD_LABEL.len() as u8);
    aad.extend_from_slice(AAD_LABEL);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(payload_hash);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_at(epoch: u64, range: std::ops::RangeInclusive<u64>) -> ReliabilityKeys {
        ReliabilityKeys::for_test(epoch, range)
    }

    #[test]
    fn header_aad_follows_the_lip_layout() {
        let aad = header_aad(0x0102, b"payload");
        let hash = blake2b_bytes::<hash_size::SdsPayloadHash>(&[b"payload"]);
        let mut expected = vec![10];
        expected.extend_from_slice(b"sds-hdr-v1");
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 2]);
        expected.extend_from_slice(&hash);
        assert_eq!(aad, expected);
        assert_eq!(
            hex::encode(hash),
            "3cf2d09da453bbdd6b68d8a1acd5f15ba23ba46d4ff087592b3d319432500a50"
        );
    }

    #[test]
    fn a_member_up_to_lag_epochs_behind_opens_the_header() {
        let receiver = keys_at(10, 9..=14);
        for sender_epoch in 9..=14 {
            let sender = keys_at(sender_epoch, sender_epoch..=sender_epoch);
            let encrypted = sender.encrypt(b"header", b"payload").unwrap();
            assert_eq!(receiver.decrypt(&encrypted, b"payload").unwrap(), b"header");
        }
    }

    #[test]
    fn a_header_encrypted_outside_the_window_does_not_decrypt() {
        let receiver = keys_at(10, 9..=14);
        for sender_epoch in [8, 15] {
            let sender = keys_at(sender_epoch, sender_epoch..=sender_epoch);
            let encrypted = sender.encrypt(b"header", b"payload").unwrap();
            assert_eq!(
                receiver.decrypt(&encrypted, b"payload"),
                Err(HeaderError::NoKey)
            );
        }
    }

    #[test]
    fn a_header_moved_onto_another_payload_does_not_open() {
        let keys = keys_at(10, 9..=14);
        let encrypted = keys.encrypt(b"header", b"payload").unwrap();
        assert_eq!(keys.decrypt(&encrypted, b"other"), Err(HeaderError::NoKey));
    }

    #[test]
    fn encrypting_without_our_epochs_key_is_refused() {
        let keys = ReliabilityKeys::for_test(5, 1..=3);
        assert_eq!(keys.encrypt(b"header", b"payload"), Err(HeaderError::NoKey));
    }

    #[test]
    fn an_oversized_or_malformed_header_is_refused_before_any_open() {
        let keys = keys_at(10, 9..=14);
        let big = vec![0; MAX_ENCRYPTED_HEADER_LEN + 1];
        assert_eq!(
            keys.decrypt(&big, b""),
            Err(HeaderError::TooLarge(MAX_ENCRYPTED_HEADER_LEN + 1))
        );
        let short_nonce = EncryptedSdsHeader {
            nonce: vec![0; NONCE_LEN - 1].into(),
            ciphertext: vec![0; 32].into(),
        }
        .encode_to_vec();
        assert_eq!(keys.decrypt(&short_nonce, b""), Err(HeaderError::Malformed));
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
    fn the_joiner_extension_reports_a_missing_key() {
        let keys = keys_at(10, 9..=13);
        assert!(matches!(
            keys.joiner_extension(10),
            Err(ReliabilityKeyError::KeyNotFound(14))
        ));
    }

    #[test]
    fn the_joiner_extension_refuses_keys_behind_the_group() {
        let keys = keys_at(10, 9..=14);
        assert!(matches!(
            keys.joiner_extension(11),
            Err(ReliabilityKeyError::KeyNotFound(15))
        ));
    }

    #[test]
    fn the_joiner_extension_near_the_last_epoch_is_refused() {
        let epoch = u64::MAX - LAG + 1;
        let keys = keys_at(epoch, epoch..=u64::MAX);
        assert!(matches!(
            keys.joiner_extension(epoch),
            Err(ReliabilityKeyError::EpochOverflow(e)) if e == epoch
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
        use openmls_traits::OpenMlsProvider as _;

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
            let mut saro_keys = ReliabilityKeys::genesis(&group, saro.p.crypto()).expect("genesis");
            let exported = group
                .export_secret(
                    saro.p.crypto(),
                    "logos-chat reliability key v1",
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
            saro_keys
                .advance(&group, saro.p.crypto())
                .expect("advanced");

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
            let mut pax_keys = ReliabilityKeys::for_joiner(&pax_group, pax.p.crypto(), carried)
                .expect("joiner keys");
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
            saro_keys
                .advance(&group, saro.p.crypto())
                .expect("advanced");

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
            pax_keys
                .advance(&pax_group, pax.p.crypto())
                .expect("advanced");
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
                .advance(&pax_group, pax.p.crypto())
                .expect("no error once removed");
            assert_eq!(held(&pax_keys), before);
        }
    }
}

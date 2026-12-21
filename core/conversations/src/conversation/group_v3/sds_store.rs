//! A GroupV3 group's SDS channel in the group's scope, as JSON: each log entry under
//! `sds/log/<message id>`, what the channel holds outside its log under `sds/channel`, its
//! reliability keys under `sds/keys`, and our messages SDS may still resend under `sds/sent`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use prost::Message as _;
use sds::{
    ChannelState, InMemoryStorage, LogEntry, PendingDelivery, PendingSend, SDSRecord, StartPoint,
    Storage,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ChatError;
use crate::kv::ScopedKvStore;

use super::payloads::{EncryptedSdsMessage, decode_header, encode_header};
use super::sds_fs::{ReliabilityKeys, StoredKeys};

const LOG_PREFIX: &str = "sds/log/";
const CHANNEL_KEY: &[u8] = b"sds/channel";
const KEYS_KEY: &[u8] = b"sds/keys";
const SENT_KEY: &[u8] = b"sds/sent";

/// The channel's log, in memory, noting which entries changed since the scope last took them.
#[derive(Default)]
pub(super) struct ScopedLog {
    entries: InMemoryStorage,
    /// Logged, or given a retrieval hint.
    changed: BTreeSet<String>,
    /// Trimmed off the oldest end.
    removed: BTreeSet<String>,
}

impl ScopedLog {
    /// Writes the entries that changed into `kv`.
    pub(super) fn store(&mut self, kv: ScopedKvStore<'_>) -> Result<(), ChatError> {
        for message_id in &self.removed {
            kv.delete(&log_key(message_id))?;
        }
        for message_id in &self.changed {
            if let Some(entry) = self.entries.get(message_id) {
                kv.put(&log_key(message_id), &encode(&StoredEntry::from(entry))?)?;
            }
        }
        self.removed.clear();
        self.changed.clear();
        Ok(())
    }

    /// The log `kv` holds.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "nothing loads a GroupV3 group from the store yet")
    )]
    pub(super) fn load(kv: ScopedKvStore<'_>) -> Result<Self, ChatError> {
        let mut entries = InMemoryStorage::default();
        for (_, value) in kv.scan_prefix(LOG_PREFIX.as_bytes())? {
            entries.insert(decode::<StoredEntry>(&value)?.try_into()?);
        }
        Ok(Self {
            entries,
            ..Self::default()
        })
    }
}

impl Storage for ScopedLog {
    fn insert(&mut self, entry: LogEntry) {
        if self.entries.contains(&entry.message_id) {
            return;
        }
        self.removed.remove(&entry.message_id);
        self.changed.insert(entry.message_id.clone());
        self.entries.insert(entry);
    }

    fn contains(&self, message_id: &str) -> bool {
        self.entries.contains(message_id)
    }

    fn get(&self, message_id: &str) -> Option<LogEntry> {
        self.entries.get(message_id)
    }

    fn set_retrieval_hint(&mut self, message_id: &str, retrieval_hint: Vec<u8>) -> bool {
        let set = self.entries.set_retrieval_hint(message_id, retrieval_hint);
        if set {
            self.changed.insert(message_id.to_owned());
        }
        set
    }

    fn latest(&self, count: usize) -> Vec<LogEntry> {
        self.entries.latest(count)
    }

    fn message_count(&self) -> usize {
        self.entries.message_count()
    }

    fn remove_oldest(&mut self) -> Option<LogEntry> {
        let entry = self.entries.remove_oldest()?;
        self.changed.remove(&entry.message_id);
        self.removed.insert(entry.message_id.clone());
        Some(entry)
    }
}

/// Writes what the channel holds outside its log, with the point it started at.
pub(super) fn store_channel(
    kv: ScopedKvStore<'_>,
    start: Option<&StartPoint>,
    state: ChannelState,
) -> Result<(), ChatError> {
    let stored = StoredChannel {
        start: start.map(|start| StoredStart {
            message_id: start.message_id.clone(),
            lamport_timestamp: start.lamport_timestamp,
        }),
        lamport_timestamp: state.lamport_timestamp,
        bloom_filter_ids: state.bloom_filter_ids,
        pending_sends: state.pending_sends.into_iter().map(Into::into).collect(),
        pending_deliveries: state
            .pending_deliveries
            .into_iter()
            .map(Into::into)
            .collect(),
    };
    Ok(kv.put(CHANNEL_KEY, &encode(&stored)?)?)
}

/// What `store_channel` last wrote into `kv`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing loads a GroupV3 group from the store yet")
)]
pub(super) fn load_channel(
    kv: ScopedKvStore<'_>,
) -> Result<(Option<StartPoint>, ChannelState), ChatError> {
    let bytes = kv
        .get(CHANNEL_KEY)?
        .ok_or_else(|| ChatError::NoConvo("no sds channel in the group's scope".into()))?;
    let stored: StoredChannel = decode(&bytes)?;
    let start = stored.start.map(|start| StartPoint {
        message_id: start.message_id,
        lamport_timestamp: start.lamport_timestamp,
    });
    let state = ChannelState {
        lamport_timestamp: stored.lamport_timestamp,
        bloom_filter_ids: stored.bloom_filter_ids,
        pending_sends: try_collect(stored.pending_sends)?,
        pending_deliveries: try_collect(stored.pending_deliveries)?,
    };
    Ok((start, state))
}

/// Writes the reliability keys.
pub(super) fn store_keys(kv: ScopedKvStore<'_>, keys: &ReliabilityKeys) -> Result<(), ChatError> {
    let stored = Zeroizing::new(encode(&StoredKeys::from(keys))?);
    Ok(kv.put(KEYS_KEY, &stored)?)
}

/// The keys `store_keys` last wrote into `kv`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing loads a GroupV3 group from the store yet")
)]
pub(super) fn load_keys(kv: ScopedKvStore<'_>) -> Result<ReliabilityKeys, ChatError> {
    let bytes = kv
        .get(KEYS_KEY)?
        .map(Zeroizing::new)
        .ok_or_else(|| ChatError::NoConvo("no sds reliability keys in the group's scope".into()))?;
    Ok(decode::<StoredKeys>(&bytes)?.into())
}

/// Writes our messages SDS may still resend, each as it first travelled.
pub(super) fn store_sent(
    kv: ScopedKvStore<'_>,
    sent: &HashMap<String, EncryptedSdsMessage>,
) -> Result<(), ChatError> {
    let stored: BTreeMap<&str, Vec<u8>> = sent
        .iter()
        .map(|(message_id, message)| (message_id.as_str(), message.encode_to_vec()))
        .collect();
    Ok(kv.put(SENT_KEY, &encode(&stored)?)?)
}

/// What `store_sent` last wrote into `kv`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "nothing loads a GroupV3 group from the store yet")
)]
pub(super) fn load_sent(
    kv: ScopedKvStore<'_>,
) -> Result<HashMap<String, EncryptedSdsMessage>, ChatError> {
    let bytes = kv
        .get(SENT_KEY)?
        .ok_or_else(|| ChatError::NoConvo("no sent sds messages in the group's scope".into()))?;
    decode::<BTreeMap<String, Vec<u8>>>(&bytes)?
        .into_iter()
        .map(|(message_id, message)| {
            let message = EncryptedSdsMessage::decode(message.as_slice())?;
            Ok((message_id, message))
        })
        .collect()
}

fn log_key(message_id: &str) -> Vec<u8> {
    format!("{LOG_PREFIX}{message_id}").into_bytes()
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, ChatError> {
    serde_json::to_vec(value).map_err(ChatError::generic)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ChatError> {
    serde_json::from_slice(bytes).map_err(ChatError::generic)
}

fn try_collect<T, U: TryInto<T, Error = ChatError>>(stored: Vec<U>) -> Result<Vec<T>, ChatError> {
    stored.into_iter().map(TryInto::try_into).collect()
}

/// A record with its header in the clear: a log entry outlives the key its header travelled under.
#[derive(Serialize, Deserialize)]
struct StoredRecord {
    header: Vec<u8>,
    content: Option<Vec<u8>>,
}

impl From<SDSRecord> for StoredRecord {
    fn from(record: SDSRecord) -> Self {
        Self {
            header: encode_header(record.header),
            content: record.content,
        }
    }
}

impl TryFrom<StoredRecord> for SDSRecord {
    type Error = ChatError;

    fn try_from(stored: StoredRecord) -> Result<Self, ChatError> {
        Ok(Self {
            header: decode_header(&stored.header).map_err(ChatError::generic)?,
            content: stored.content,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct StoredEntry {
    message_id: String,
    lamport_timestamp: u64,
    sender_id: String,
    retrieval_hint: Option<Vec<u8>>,
    record: Option<StoredRecord>,
}

impl From<LogEntry> for StoredEntry {
    fn from(entry: LogEntry) -> Self {
        Self {
            message_id: entry.message_id,
            lamport_timestamp: entry.lamport_timestamp,
            sender_id: entry.sender_id,
            retrieval_hint: entry.retrieval_hint,
            record: entry.record.map(Into::into),
        }
    }
}

impl TryFrom<StoredEntry> for LogEntry {
    type Error = ChatError;

    fn try_from(stored: StoredEntry) -> Result<Self, ChatError> {
        Ok(Self {
            message_id: stored.message_id,
            lamport_timestamp: stored.lamport_timestamp,
            sender_id: stored.sender_id,
            retrieval_hint: stored.retrieval_hint,
            record: stored.record.map(TryInto::try_into).transpose()?,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct StoredChannel {
    start: Option<StoredStart>,
    lamport_timestamp: u64,
    bloom_filter_ids: Vec<String>,
    pending_sends: Vec<StoredSend>,
    pending_deliveries: Vec<StoredDelivery>,
}

#[derive(Serialize, Deserialize)]
struct StoredStart {
    message_id: String,
    lamport_timestamp: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredSend {
    message_id: String,
    record: StoredRecord,
    last_sent_ms: u64,
    resend_count: u32,
    bloom_ackers: BTreeSet<String>,
}

impl From<PendingSend> for StoredSend {
    fn from(send: PendingSend) -> Self {
        Self {
            message_id: send.message_id,
            record: send.record.into(),
            last_sent_ms: send.last_sent_ms,
            resend_count: send.resend_count,
            bloom_ackers: send.bloom_ackers.into_iter().collect(),
        }
    }
}

impl TryFrom<StoredSend> for PendingSend {
    type Error = ChatError;

    fn try_from(stored: StoredSend) -> Result<Self, ChatError> {
        Ok(Self {
            message_id: stored.message_id,
            record: stored.record.try_into()?,
            last_sent_ms: stored.last_sent_ms,
            resend_count: stored.resend_count,
            bloom_ackers: stored.bloom_ackers.into_iter().collect(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct StoredDelivery {
    /// The header SDS waits on, which may name less than the record's own.
    header: Vec<u8>,
    lamport_timestamp: u64,
    record: StoredRecord,
    retrieval_hint: Option<Vec<u8>>,
    received_at_ms: u64,
}

impl From<PendingDelivery> for StoredDelivery {
    fn from(delivery: PendingDelivery) -> Self {
        Self {
            header: encode_header(delivery.header),
            lamport_timestamp: delivery.lamport_timestamp,
            record: delivery.record.into(),
            retrieval_hint: delivery.retrieval_hint,
            received_at_ms: delivery.received_at_ms,
        }
    }
}

impl TryFrom<StoredDelivery> for PendingDelivery {
    type Error = ChatError;

    fn try_from(stored: StoredDelivery) -> Result<Self, ChatError> {
        Ok(Self {
            header: decode_header(&stored.header).map_err(ChatError::generic)?,
            lamport_timestamp: stored.lamport_timestamp,
            record: stored.record.try_into()?,
            retrieval_hint: stored.retrieval_hint,
            received_at_ms: stored.received_at_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use sds::{Channel, Config, Event, OutgoingMessage};

    use super::*;
    use crate::kv::KvTransaction;
    use crate::storage::{MemStore, Namespace};

    const GROUP: Namespace = Namespace::new("GroupV3");

    fn channel(participant: &str) -> Channel<ScopedLog> {
        let mut config = Config::new(participant, "convo");
        config.repair = None;
        Channel::with_storage(config, ScopedLog::default()).unwrap()
    }

    fn message(id: &str) -> OutgoingMessage {
        OutgoingMessage {
            message_id: id.into(),
            content: id.as_bytes().to_vec(),
            retrieval_hint: None,
        }
    }

    fn store(kv: ScopedKvStore<'_>, channel: &mut Channel<ScopedLog>) {
        channel.storage_mut().store(kv).unwrap();
        store_channel(kv, None, channel.state()).unwrap();
    }

    fn load(kv: ScopedKvStore<'_>, participant: &str) -> Channel<ScopedLog> {
        let (start, state) = load_channel(kv).unwrap();
        let mut config = Config::new(participant, "convo");
        config.repair = None;
        config.start = start;
        Channel::restore(config, ScopedLog::load(kv).unwrap(), state).unwrap()
    }

    fn released(events: &[Event], id: &str) -> bool {
        events
            .iter()
            .any(|e| matches!(e, Event::MessageReady { message_id, .. } if message_id == id))
    }

    /// SDS ignores its own messages when they come back, so only the stored log lets Raya release
    /// a message that names one of hers.
    #[test]
    fn a_loaded_channel_releases_a_message_naming_one_of_its_own() {
        let store_ = MemStore::new();
        let tx = KvTransaction::begin(&store_).unwrap();
        let kv = tx.scope(GROUP, "convo");
        let (mut saro, mut raya) = (channel("saro"), channel("raya"));

        let mine = raya.send(message("mine"), 0).unwrap();
        saro.receive(mine, None, 0).unwrap();
        store(kv, &mut raya);
        let reply = saro.send(message("reply"), 1).unwrap();

        let fresh = channel("raya").receive(reply.clone(), None, 1).unwrap();
        assert!(
            !released(&fresh, "reply"),
            "without the log, the reply waits"
        );
        let events = load(kv, "raya").receive(reply, None, 1).unwrap();
        assert!(released(&events, "reply"));
    }

    #[test]
    fn a_loaded_channel_holds_what_was_stored() {
        let store_ = MemStore::new();
        let tx = KvTransaction::begin(&store_).unwrap();
        let kv = tx.scope(GROUP, "convo");
        let (mut saro, mut raya) = (channel("saro"), channel("raya"));

        raya.send(message("unacked"), 0).unwrap();
        saro.send(message("first"), 0).unwrap();
        let waiting = saro.send(message("second"), 1).unwrap();
        raya.receive(waiting, Some(b"hint".to_vec()), 1).unwrap();
        store(kv, &mut raya);
        // The id the delivery service gives a sent message comes in a later operation.
        raya.set_retrieval_hint("unacked", b"sent".to_vec())
            .unwrap();
        store(kv, &mut raya);

        let mut loaded = load(kv, "raya");
        let state = loaded.state();
        assert_eq!(state.pending_sends.len(), 1);
        assert_eq!(state.pending_deliveries.len(), 1);
        assert_eq!(state, raya.state());
        assert_eq!(loaded.history(), raya.history());
        assert_eq!(
            loaded.storage_mut().get("unacked").unwrap().retrieval_hint,
            Some(b"sent".to_vec())
        );
    }

    /// Without the keys a loaded group reads no header, and without the sent messages it resends
    /// nothing.
    #[test]
    fn the_keys_and_the_sent_messages_come_back_as_stored() {
        let store_ = MemStore::new();
        let tx = KvTransaction::begin(&store_).unwrap();
        let kv = tx.scope(GROUP, "convo");
        let keys = ReliabilityKeys::for_test(3, 2..=7);
        let record = channel("raya").send(message("sent"), 0).unwrap();
        let message = EncryptedSdsMessage::encrypt(record.clone(), &keys).unwrap();
        let sent = HashMap::from([("sent".to_owned(), message)]);

        store_keys(kv, &keys).unwrap();
        store_sent(kv, &sent).unwrap();

        let loaded = load_keys(kv).unwrap();
        assert_eq!(load_sent(kv).unwrap(), sent);
        for epoch in 2..=7 {
            let peer = ReliabilityKeys::for_test(epoch, epoch..=epoch);
            let theirs = EncryptedSdsMessage::encrypt(record.clone(), &peer).unwrap();
            assert_eq!(theirs.decrypt(&loaded).unwrap(), record);
        }
        // Ours goes out under the key of the epoch the keys were stored at.
        let ours = EncryptedSdsMessage::encrypt(record.clone(), &loaded).unwrap();
        let at_stored_epoch = ReliabilityKeys::for_test(3, 3..=3);
        assert_eq!(ours.decrypt(&at_stored_epoch).unwrap(), record);
    }

    #[test]
    fn an_entry_trimmed_off_the_log_leaves_the_scope() {
        let store_ = MemStore::new();
        let tx = KvTransaction::begin(&store_).unwrap();
        let kv = tx.scope(GROUP, "convo");
        let mut config = Config::new("raya", "convo");
        config.repair = None;
        config.max_history = 2;
        let mut raya = Channel::with_storage(config, ScopedLog::default()).unwrap();

        raya.send(message("a"), 0).unwrap();
        store(kv, &mut raya);
        raya.send(message("b"), 1).unwrap();
        raya.send(message("c"), 2).unwrap();
        store(kv, &mut raya);

        let ids: Vec<_> = ScopedLog::load(kv)
            .unwrap()
            .latest(3)
            .into_iter()
            .map(|entry| entry.message_id)
            .collect();
        assert_eq!(ids, ["b", "c"]);
    }
}

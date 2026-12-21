use crate::conversation::ConversationId;
use crate::kv::{KvTransaction, ScopedKvStore};
use crate::storage::{Namespace, StorageError};

/// Owned by core, so it must not match any type's name.
const NAMESPACE: Namespace = Namespace::new("Conversations");

/// A store holds one list.
const INSTANCE: &str = "";

/// The conversations core restores after a restart, each under its type's name.
///
/// Read and written on the open transaction, so a record lands together with the state it lists.
pub(crate) struct ConversationList<'a> {
    kv: ScopedKvStore<'a>,
}

impl<'a> ConversationList<'a> {
    pub(crate) fn new(tx: &'a KvTransaction<'_>) -> Self {
        Self {
            kv: tx.scope(NAMESPACE, INSTANCE),
        }
    }

    pub(crate) fn insert(&self, convo_id: &str, type_name: &str) -> Result<(), StorageError> {
        self.kv.put(convo_id.as_bytes(), type_name.as_bytes())
    }

    /// The name of the type `convo_id` is listed under, `None` if it is not listed.
    pub(super) fn type_name(&self, convo_id: &str) -> Result<Option<String>, StorageError> {
        self.kv.get(convo_id.as_bytes())?.map(utf8).transpose()
    }

    pub(super) fn contains(&self, convo_id: &str) -> Result<bool, StorageError> {
        Ok(self.kv.get(convo_id.as_bytes())?.is_some())
    }

    pub(super) fn ids(&self) -> Result<Vec<ConversationId>, StorageError> {
        self.kv
            .scan_prefix(&[])?
            .into_iter()
            .map(|(key, _)| utf8(key))
            .collect()
    }
}

fn utf8(bytes: Vec<u8>) -> Result<String, StorageError> {
    String::from_utf8(bytes).map_err(|err| StorageError::InvalidData(err.to_string()))
}

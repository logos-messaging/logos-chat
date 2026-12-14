//! Chat-specific SQLite storage implementation.

mod common;
mod errors;
mod identity;
mod kv;
mod migrations;

use libchat::StorageError;

use crate::common::SqliteDb;

pub use common::{DbKey, StorageConfig};

/// Chat-specific storage operations.
///
/// This struct wraps a SqliteDb and provides domain-specific
/// storage operations for chat state (chat metadata).
pub struct SqliteStore {
    db: SqliteDb,
}

impl SqliteStore {
    /// Creates a new SqliteStore with the given configuration.
    pub fn new(config: StorageConfig) -> Result<Self, StorageError> {
        let db = SqliteDb::new(config)?;
        Self::run_migrations(db)
    }

    pub fn in_memory() -> Self {
        Self::new(StorageConfig::InMemory).unwrap()
    }

    /// Applies all migrations and returns the storage instance.
    fn run_migrations(mut db: SqliteDb) -> Result<Self, StorageError> {
        migrations::apply_migrations(db.connection_mut())?;
        Ok(Self { db })
    }
}

#[cfg(test)]
mod tests {
    use libchat::{KvStore, Namespace, Scope};

    use super::*;

    #[test]
    fn records_move_into_the_conversation_list() {
        let mut storage = SqliteStore::in_memory();
        let conn = storage.db.connection_mut();
        // A record saved before migration 010, in the table migration 011 drops. Deleting both
        // migrations' rows from _migrations makes apply_migrations run them again.
        conn.execute_batch(
            "CREATE TABLE conversations (local_convo_id TEXT PRIMARY KEY, convo_type TEXT NOT NULL);
             INSERT INTO conversations (local_convo_id, convo_type) VALUES ('local_1', 'group_v1');
             DELETE FROM _migrations
                 WHERE name IN ('010_conversation_type_names', '011_conversation_list_in_kv');",
        )
        .unwrap();
        migrations::apply_migrations(conn).unwrap();

        let list = Scope {
            ns: Namespace::new("Conversations"),
            instance: "",
        };
        let tx = storage.begin().unwrap();
        assert_eq!(
            tx.scan_prefix(&list, b"").unwrap(),
            vec![(b"local_1".to_vec(), b"GroupV1".to_vec())]
        );
        assert_eq!(
            tx.get(&list, b"local_1").unwrap(),
            Some(b"GroupV1".to_vec())
        );
    }
}

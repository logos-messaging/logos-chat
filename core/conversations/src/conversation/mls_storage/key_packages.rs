use crate::kv::{KvTransaction, ScopedKvStore};
use crate::storage::Namespace;
use openmls_traits::storage::{CURRENT_VERSION, Entity, Key};

use super::MlsStorageError;
use super::format::{decode, encode, sub_key};

const KEY_PACKAGE: &str = "key_package";

/// Owned by no conversation type, so it must not match any type's name.
pub(super) const NAMESPACE: Namespace = Namespace::new("KeyPackages");

/// The key packages a signer has created.
///
/// They are stored outside every conversation's scope. A welcome uses one before its conversation
/// exists.
#[derive(Clone, Copy)]
pub(crate) struct KeyPackages<'a> {
    kv: ScopedKvStore<'a>,
}

impl<'a> KeyPackages<'a> {
    /// The key packages of `signer_id`, the hex of a signer key, on the open transaction.
    pub(crate) fn for_signer(tx: &'a KvTransaction<'_>, signer_id: &'a str) -> Self {
        Self {
            kv: tx.scope(NAMESPACE, signer_id),
        }
    }

    pub(crate) fn write(
        &self,
        hash_ref: &impl Key<CURRENT_VERSION>,
        key_package: &impl Entity<CURRENT_VERSION>,
    ) -> Result<(), MlsStorageError> {
        Ok(self
            .kv
            .put(&sub_key(KEY_PACKAGE, hash_ref)?, &encode(key_package)?)?)
    }

    pub(crate) fn get<T: Entity<CURRENT_VERSION>>(
        &self,
        hash_ref: &impl Key<CURRENT_VERSION>,
    ) -> Result<Option<T>, MlsStorageError> {
        self.kv
            .get(&sub_key(KEY_PACKAGE, hash_ref)?)?
            .map(|bytes| decode(&bytes))
            .transpose()
    }

    pub(crate) fn delete(
        &self,
        hash_ref: &impl Key<CURRENT_VERSION>,
    ) -> Result<(), MlsStorageError> {
        Ok(self.kv.delete(&sub_key(KEY_PACKAGE, hash_ref)?)?)
    }
}

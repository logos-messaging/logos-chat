use openmls_libcrux_crypto::CryptoProvider as LibcruxCryptoProvider;
use openmls_memory_storage::MemoryStorage;
use openmls_traits::OpenMlsProvider;
use openmls_traits::types::CryptoError;

/// A Post-Quantum MLS provider with in-memory storage, for MLS state kept out of the store:
/// GroupV2's, unit tests' and the wire inspector's.
pub struct MlsEphemeralPqProvider {
    crypto: LibcruxCryptoProvider,
    storage: MemoryStorage,
}

impl MlsEphemeralPqProvider {
    pub fn new() -> Result<Self, CryptoError> {
        let crypto = LibcruxCryptoProvider::new()?;
        let storage = MemoryStorage::default();

        Ok(Self { crypto, storage })
    }
}

impl OpenMlsProvider for MlsEphemeralPqProvider {
    type CryptoProvider = LibcruxCryptoProvider;
    type RandProvider = LibcruxCryptoProvider;
    type StorageProvider = openmls_memory_storage::MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

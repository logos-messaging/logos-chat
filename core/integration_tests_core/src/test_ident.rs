use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crypto::Ed25519SigningKey;
use libchat::IdentityProvider;
use libchat::{ParticipantId, SignerKey, SignerRef};

/// Test identity with a human-readable name ("saro"). Stands in for an installation
/// signer so core tests can address peers by name.
///
/// The name is a label, not the signer: a signer is an Ed25519 key, so the
/// name travels as the credential and in [`display_name`] while the signer is
/// generated.
#[derive(Clone)]
pub struct TestIdent {
    name: String,
    signer: SignerKey,
    signing_key: Ed25519SigningKey,
}

impl TestIdent {
    pub fn new(name: impl Into<String>) -> Self {
        let signing_key = Ed25519SigningKey::generate();
        let signer = SignerKey::from(signing_key.verifying_key());
        Self {
            name: name.into(),
            signer,
            signing_key,
        }
    }
}

impl IdentityProvider for TestIdent {
    fn signer_key(&self) -> SignerRef<'_> {
        &self.signer
    }

    fn participant_id(&self) -> ParticipantId {
        self.name.as_bytes().into()
    }

    fn display_name(&self) -> String {
        self.name.clone()
    }

    fn sign(&self, payload: &[u8]) -> crypto::Ed25519Signature {
        self.signing_key.sign(payload)
    }
}

/// Accepts every identifier without checking it, and resolves an account to
/// the signers [registered](Self::register) under it. An account nobody
/// registered does not resolve.
///
/// Test-only: this asserts nothing about a sender, and must never stand in for
/// a real [`AuthService`](libchat::AuthService). Clones share one registry.
#[derive(Debug, Clone, Default)]
pub struct AcceptAllAuth {
    signers: Arc<Mutex<HashMap<ParticipantId, Vec<SignerKey>>>>,
}

impl AcceptAllAuth {
    /// Makes `ident`'s signer resolvable from its participant id.
    pub fn register(&self, ident: &impl IdentityProvider) {
        self.endorse(ident.participant_id(), ident.signer_key().clone());
    }

    /// Lists `signer` under `participant_id`, as an account log endorsing it
    /// would, whoever holds the signer's key.
    pub fn endorse(&self, participant_id: ParticipantId, signer: SignerKey) {
        self.signers
            .lock()
            .unwrap()
            .entry(participant_id)
            .or_default()
            .push(signer);
    }
}

impl libchat::AuthService for AcceptAllAuth {
    type Error = String;

    fn validate_signer(
        &self,
        _signer: SignerKey,
        _participant_id: libchat::ParticipantId,
    ) -> Result<libchat::AuthResult, Self::Error> {
        Ok(libchat::AuthResult::Valid)
    }

    fn signers_for_participant(
        &self,
        ident: &ParticipantId,
    ) -> Result<Vec<SignerKey>, Self::Error> {
        self.signers
            .lock()
            .unwrap()
            .get(ident)
            .cloned()
            .ok_or_else(|| format!("no signers registered for {ident}"))
    }
}

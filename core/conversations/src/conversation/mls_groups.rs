use openmls::{
    extensions::{Extension, Extensions, UnknownExtension},
    group::{GroupId, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig},
    prelude::SenderRatchetConfiguration,
};
use openmls_traits::random::OpenMlsRand;

use crate::{
    ChatError, ExternalServices, Signer,
    conversation::{
        ConversationId, ConvoBase,
        mls_extensions::{
            ConvoMetaInfo, GROUP_METADATA_EXTENSION_TYPE, capabilities_with_group_metadata,
        },
    },
    errors::TypeConversionError,
    service_context::TxContext,
};

pub trait HasMlsConvo {
    fn mls_group(&self) -> &MlsGroup;
}

impl<T: HasMlsConvo + ?Sized> ConvoBase for T {
    fn signers(&self) -> Result<Vec<crate::Signer>, ChatError> {
        let signers: Result<Vec<Signer>, TypeConversionError> = self
            .mls_group()
            .members()
            .map(|m| Signer::from_member(&m))
            .collect();

        Ok(signers?)
    }

    /// The signers added by the group's pending commit. openmls holds a pending commit only for
    /// one this member created and has not merged yet.
    fn pending_signers(&self) -> Result<Vec<crate::Signer>, super::ChatError> {
        let Some(commit) = self.mls_group().pending_commit() else {
            return Ok(Vec::new());
        };
        let signers: Result<Vec<Signer>, TypeConversionError> = commit
            .add_proposals()
            .map(|add| Signer::from_leaf_node(add.add_proposal().key_package().leaf_node()))
            .collect();

        Ok(signers?)
    }

    fn can_send(&self) -> bool {
        self.mls_group().is_active()
    }

    fn metadata(&self) -> Option<crate::ConvoMetadata> {
        let res = self.mls_group().extensions().iter().find_map(|ext| {
            if let Extension::Unknown(ext_type, UnknownExtension(bytes)) = ext
                && *ext_type == GROUP_METADATA_EXTENSION_TYPE
            {
                return ConvoMetaInfo::from_extension_bytes(bytes).ok();
            };
            None
        });

        res.map(Into::into)
    }
}

// A message stays readable until one this many newer from its sender is
// decrypted. Covers logos-delivery's reconnect backfill: up to 20 missed
// messages, handed over after newer live ones.
const OUT_OF_ORDER_TOLERANCE: u32 = 32;

pub fn group_create_config(name: &str, desc: &str) -> MlsGroupCreateConfig {
    let meta = ConvoMetaInfo::new(name, desc);

    let extensions = Extensions::from_vec(vec![Extension::Unknown(
        GROUP_METADATA_EXTENSION_TYPE,
        UnknownExtension(meta.to_extension_bytes()),
    )])
    .expect("compile time validated");

    MlsGroupCreateConfig::builder()
        .ciphersuite(crate::inbox_v2::CIPHER_SUITE)
        .capabilities(capabilities_with_group_metadata())
        .sender_ratchet_configuration(sender_ratchet_config())
        .use_ratchet_tree_extension(true) // Embed the ratchet tree in the Welcome so joiners can build the group
        .with_group_context_extensions(extensions)
        .build()
}

pub fn group_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .sender_ratchet_configuration(sender_ratchet_config())
        .use_ratchet_tree_extension(true)
        .build()
}

pub fn sender_ratchet_config() -> SenderRatchetConfiguration {
    let default = SenderRatchetConfiguration::default();
    SenderRatchetConfiguration::new(OUT_OF_ORDER_TOLERANCE, default.maximum_forward_distance())
}

/// A fresh conversation id, the hex of a random MLS group id, minted before the group so the
/// scope holding it can be bound first.
pub fn mint_convo_id(rand: &impl OpenMlsRand) -> ConversationId {
    convo_id_for(&GroupId::random(rand))
}

/// The conversation id an MLS group id spells.
pub fn convo_id_for(group_id: &GroupId) -> ConversationId {
    hex::encode(group_id.as_slice())
}

/// The MLS group id a conversation id carries.
pub fn group_id_for(convo_id: &str) -> Result<GroupId, ChatError> {
    let bytes = hex::decode(convo_id).map_err(ChatError::generic)?;
    Ok(GroupId::from_slice(&bytes))
}

/// Creates the MLS group the conversation's id names, its state in `cx.kv`.
pub fn create_group<S: ExternalServices>(
    cx: &mut TxContext<'_, S>,
    name: &str,
    desc: &str,
) -> Result<MlsGroup, ChatError> {
    MlsGroup::new_with_group_id(
        &cx.mls(),
        &cx.services.mls_identity,
        &group_create_config(name, desc),
        group_id_for(cx.convo_id())?,
        cx.services.mls_identity.get_credential(),
    )
    .map_err(|e| ChatError::GroupCreate(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creator_and_joiner_configs_match() {
        assert_eq!(
            group_create_config("", "").join_config(),
            &group_join_config()
        );
    }
}

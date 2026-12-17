use openmls::{
    extensions::{Extension, Extensions, UnknownExtension},
    group::{MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig},
    prelude::SenderRatchetConfiguration,
};

use crate::{
    ChatError, ExternalServices, Signer,
    conversation::mls_extensions::{
        ConvoMetaInfo, GROUP_METADATA_EXTENSION_TYPE, capabilities_with_group_metadata,
    },
    errors::TypeConversionError,
    service_context::ServiceContext,
};

pub(crate) fn signers(group: &MlsGroup) -> Result<Vec<crate::Signer>, ChatError> {
    let signers: Result<Vec<Signer>, TypeConversionError> =
        group.members().map(|m| Signer::from_member(&m)).collect();

    Ok(signers?)
}

/// The signers added by the group's pending commit. openmls holds a pending commit only for
/// one this member created and has not merged yet.
pub(crate) fn pending_signers(group: &MlsGroup) -> Result<Vec<crate::Signer>, super::ChatError> {
    let Some(commit) = group.pending_commit() else {
        return Ok(Vec::new());
    };
    let signers: Result<Vec<Signer>, TypeConversionError> = commit
        .add_proposals()
        .map(|add| Signer::from_leaf_node(add.add_proposal().key_package().leaf_node()))
        .collect();

    Ok(signers?)
}

pub(crate) fn can_send(group: &MlsGroup) -> bool {
    group.is_active()
}

pub(crate) fn metadata(group: &MlsGroup) -> Option<crate::ConvoMetadata> {
    let res = group.extensions().iter().find_map(|ext| {
        if let Extension::Unknown(ext_type, UnknownExtension(bytes)) = ext
            && *ext_type == GROUP_METADATA_EXTENSION_TYPE
        {
            return ConvoMetaInfo::from_extension_bytes(bytes).ok();
        };
        None
    });

    res.map(Into::into)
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

pub fn create_group<S: ExternalServices>(
    cx: &mut ServiceContext<S>,
    name: &str,
    desc: &str,
) -> Result<MlsGroup, ChatError> {
    MlsGroup::new(
        &cx.mls_provider,
        &cx.mls_identity,
        &group_create_config(name, desc),
        cx.mls_identity.get_credential(),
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

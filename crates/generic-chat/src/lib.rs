mod builder;
mod client;
mod delivery_in_process;
mod errors;
mod event;
mod installation;
mod members;

pub use builder::{ChatClientBuilder, Unset};
pub use client::{ChatClient, DeliveryReport, GroupMetadata, InboundPayload, Transport};
pub use delivery_in_process::{InProcessDelivery, MessageBus};
pub use errors::ClientError;
pub use event::Event;
pub use installation::{IdentityMode, Installation, PendingInstallation};
pub use members::{AuthenticatedSigner, Signer};

// Re-export types callers need to interact with ChatClient.
pub use chat_sqlite::{DbKey, SqliteStore, StorageConfig};
pub use libchat::{
    AddressedEnvelope, AuthService, ConversationClass, ConversationId, ConversationStore,
    ConvoMetadata, ConvoStatus, DeliveryInfo, DeliveryMsgId, DeliveryService, GroupV2Config,
    IdentityProvider, IdentityStore, KvStore, MessageId, PublishReceipt, PublishedId,
    RegistrationService, StorageError,
};
#[cfg(feature = "debug-data")]
pub use libchat::{DebugData, DebugEvent, IgnoreReason, LossReason, SdsDependency};
// A participant is an account, so callers name peers by their address.
pub use logos_account::AccountAddr;

// Re-export bundled registry implementations so callers can pick one without
// pulling in `components` directly.
pub use components::{
    ContactRegistry, ContactRegistryError, EphemeralRegistry, RegistryPublishMode,
};

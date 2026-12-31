//! A chat client built from parts you choose.
//!
//! [`ChatClient`] runs the chat protocol over four services: a transport, a registration
//! service, an auth service and a store. This crate supplies the client and
//! [`ChatClientBuilder`]; you supply the services. For a client already set up on the Logos
//! services, use the `logos-chat` crate.
//!
//! <div class="warning">
//!
//! A client built with this crate is not guaranteed to interoperate with other clients.
//! Clients interoperate only when their services agree, and keeping them in agreement is the
//! application's job. Clients whose services disagree can corrupt the conversations they
//! share. Use `logos-chat` unless you manage this yourself.
//!
//! </div>
//!
//! # The four services
//!
//! | Service | Trait | If you set none |
//! |---|---|---|
//! | Sends and receives payloads | [`Transport`] | required |
//! | Confirms which signers an account endorsed | [`AuthService`] | required |
//! | Publishes and finds keypackages | [`RegistrationService`] | [`EphemeralRegistry`], in memory |
//! | Stores conversations | [`ConversationStore`] | [`SqliteStore`], in memory |
//!
//! # Quick start
//!
//! ```no_run
//! use logos_generic_chat::{
//!     AuthService, ChatClientBuilder, ClientError, Event, InProcessDelivery, Installation,
//!     MessageBus,
//! };
//!
//! fn run(
//!     installation: Installation,
//!     auth: impl AuthService + Send + 'static,
//!     peer_address: &str,
//! ) -> Result<(), ClientError> {
//!     let (mut client, events) = ChatClientBuilder::new(installation)
//!         .transport(InProcessDelivery::new(MessageBus::default()))
//!         .auth(auth)
//!         .build()?;
//!
//!     let convo_id = client.create_direct_conversation(peer_address)?;
//!     client.send_message(&convo_id, b"hello")?;
//!
//!     for event in events {
//!         if let Event::MessageReceived { content, .. } = event {
//!             println!("{}", String::from_utf8_lossy(&content));
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # Installations
//!
//! A client runs as one [`Installation`]: a signing key and the account that endorsed it.
//! [`PendingInstallation`] is a new key that waits for that endorsement. `build` fails unless
//! the auth service confirms the endorsement.
//!
//! # Writing a transport
//!
//! Implement [`DeliveryService`] to publish, subscribe and fetch, then [`Transport`] to hand
//! the client its stream of [`InboundPayload`]s. A transport that learns a payload's id only
//! after it publishes reports it with a [`DeliveryReport`].
//!
//! # Running without a network
//!
//! [`InProcessDelivery`] carries payloads between clients in one process over a shared
//! [`MessageBus`]. The tests and the `message-exchange` example use it.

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
    IdentityProvider, IdentityStore, MessageId, PublishReceipt, PublishedId, RegistrationService,
    StorageError,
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

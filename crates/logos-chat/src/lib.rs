//! The Logos chat client for applications.
//!
//! [`open`] returns a working client on the Logos services: an installation endorsed by an
//! account, the account and keypackage registry, an embedded logos-delivery node, and an
//! encrypted database. An application depends on this crate alone.
//!
//! # Quick start
//!
//! ```no_run
//! use logos_chat::{DbKey, Event, GroupMetadata, LogosConfig};
//!
//! # fn main() -> Result<(), logos_chat::ClientError> {
//! # let key = [0u8; 32];
//! # let peer_address = "";
//! // `key` is 32 bytes of key material, from a keychain or a KDF. It is not a passphrase.
//! let config = LogosConfig::new("chat.db", DbKey::from_encryption_key(key));
//! let (mut client, events) = logos_chat::open(config)?;
//!
//! // Peers reach this client at its account address.
//! println!("my address: {}", client.addr());
//!
//! let convo_id =
//!     client.create_group_conversation(&[peer_address], GroupMetadata::new("Team", ""))?;
//! client.send_message(&convo_id, b"hello")?;
//!
//! for event in events {
//!     match event {
//!         Event::MessageReceived { convo_id, content, .. } => { /* show the message */ }
//!         Event::ConversationStatusChanged { convo_id, status } => { /* see `ConvoStatus` */ }
//!         _ => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Opening a client
//!
//! - [`open`] starts an embedded logos-delivery node and uses it as the transport.
//! - [`open_with_transport`] takes any [`Transport`] in its place.
//! - [`LogosConfig`] holds the database path and key, and every optional setting.
//! - [`IdentityMode`] decides whether the client reuses its stored installation or runs as a
//!   new one that it never stores.
//!
//! # Conversations and messages
//!
//! - [`ChatClient`] has every call an application makes: create a conversation, add and remove
//!   participants, send a message, list conversations and their members.
//! - Message content is bytes. The application encodes and decodes it.
//! - A call returns once the client has accepted it. What follows arrives as an [`Event`] on
//!   the receiver that [`open`] returns: a message received, a message acknowledged, a change
//!   of members.
//! - [`ConvoStatus`] says whether a conversation is usable. A conversation that reports
//!   `NeedsRepair` stays that way until the application calls
//!   [`ChatClient::repair_conversation`].
//!
//! # Accounts, installations and signers
//!
//! - An account is who a person is to their peers. [`AccountAddr`] names it.
//! - An [`Installation`] is one copy of an application, with its own signing key. An account
//!   endorses each of its installations.
//! - A [`Signer`] is one installation as a member of a conversation. An
//!   [`AuthenticatedSigner`] is a signer the auth service vouched for.
//!
//! # Replacing a service
//!
//! [`ChatClientBuilder`] builds a client from parts. Implement [`Transport`],
//! [`RegistrationService`], [`AuthService`] or [`ConversationStore`] to supply your own.

mod logos;

pub use logos::{
    LogosChatClient, LogosConfig, REGISTRY_ENDPOINT, client_with, open, open_with_transport,
};
// Facade re-exports so callers need no direct dependency on the transport
// crate.
pub use embedded_logos_delivery::{EmbeddedLogosDelivery, P2pConfig};

// Re-export the transport-generic client surface so callers depend on this
// crate alone.
pub use logos_generic_chat::*;

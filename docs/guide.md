λChat client library: authenticated, end-to-end encrypted chat for
applications, with a focus on privacy and censorship-resistance.

> **Status: pre-1.0.** Every crate is `0.1.0` and the protocol is not frozen.
> Expect breaking changes.

This page is the guide. The full API reference follows it: [`ChatClient`],
[`Event`], [`LogosConfig`], [`open`], and everything else this crate re-exports.

# Which crate to use

| Crate | Use it when |
|---|---|
| `logos-chat` (this crate) | You want the Logos stack as-is: an embedded Logos Delivery node, the Logos account and keypackage registry, and SQLCipher storage. Clients that call [`open`] interoperate by construction. |
| `logos-generic-chat` | You bring your own transport, registry, auth or store. The same [`ChatClient`], with each service as a type parameter. `logos-chat` re-exports all of it. |
| `message-types` | You want a ready-made content format (text, replies) for message bodies. The client itself only moves opaque bytes. |
| `message-store` | You want somewhere to keep a chat's message history across restarts without writing a store first. |

`logos-chat` links the native `liblogosdelivery`. Build inside the repo's Nix
dev shell (`nix develop`), which builds the library and exports
`LOGOS_DELIVERY_LIB_DIR`, or point that variable at a build of your own.

# Quick start

```rust,ignore
use logos_chat::{DbKey, Event, GroupMetadata, LogosConfig, open};

// 32 bytes the database is encrypted with. Deriving them (passphrase, OS
// keychain, hardware token) is the application's job.
let config = LogosConfig::new("/path/to/chat.db", DbKey::from(db_key_bytes));
let (mut client, events) = open(config)?;

// Share this with peers: it is how they reach you.
println!("my address: {}", client.addr());

// Start a group with a peer and say something.
let convo_id = client.create_group_conversation(
    &[peer_address.as_str()],
    GroupMetadata::new("weekend", "trip planning"),
)?;
let message_id = client.send_message(&convo_id, b"who's driving?")?;

// Everything that happens afterwards arrives on the event channel.
for event in events.iter() {
    match event {
        Event::MessageReceived { convo_id, content, sender, .. } => {
            println!("[{convo_id}] {}: {}", sender.account(), String::from_utf8_lossy(&content));
        }
        Event::ConversationStarted { convo_id, .. } => println!("joined {convo_id}"),
        _ => {}
    }
}
```

# Concepts

**Account.** A participant's long-lived identity. Its address
([`AccountAddr`]) is what you share with peers and what you pass to
`create_*_conversation` and `add_group_participants`. The account publishes a
signed log that endorses the installations allowed to act for it.

**Installation.** One device or app instance acting for an account, with its own
signing key ([`Installation`]). Conversations are joined per installation:
inviting an account invites every installation it has endorsed. A client always
runs as exactly one installation, and [`ChatClientBuilder::build`] fails unless
the auth service confirms the account endorsed it.

**Conversation.** A direct conversation between two accounts, or a group.
Conversations are named by a [`ConversationId`] string.

**Group protocols.**

- **GroupV3**, the default ([`ChatClient::create_group_conversation`]). Detects
  forks and reports them through its [`ConvoStatus`].
- **GroupV2** ([`ChatClient::create_group_conversation_v2`]), de-MLS: members
  are admitted and removed by vote.

**Layers.** Your calls go down to the client and then to a strictly synchronous
core. Results come back up as [`Event`]s on a channel. Outbound calls
(`send_message`, `create_*`) run on your thread and return directly. Inbound
traffic is handled by a background worker the client owns, which stops when the
client is dropped.

# Opening a client

[`open`] starts an embedded Logos Delivery node and returns the client together
with the `Receiver<Event>` you drain on your own schedule.

[`LogosConfig::new`] requires only a database path and key. Everything else has
a default:

| Setter | Default |
|---|---|
| [`set_identity_mode`](LogosConfig::set_identity_mode) | [`IdentityMode::LoadOrCreate`]: reopening the same database reopens the same installation. [`IdentityMode::Ephemeral`] keeps everything in memory and ignores `db_path`. |
| [`set_registry_url`](LogosConfig::set_registry_url) | [`REGISTRY_ENDPOINT`] |
| [`set_registry_publish_mode`](LogosConfig::set_registry_publish_mode) | [`RegistryPublishMode`] HTTP POST. Alternatively, publish over the delivery network. Reads always use HTTP. |
| [`set_p2p_config`](LogosConfig::set_p2p_config) | [`P2pConfig::default`]: the `logos.test` network on an OS-assigned port. |

On first open the library mints an installation, creates an account for it,
publishes the endorsement to the registry, and stores the installation. Later
opens reuse the stored one and publish nothing. A stored record this build
cannot read fails with [`ClientError::MalformedInstallationRecord`]. It is never
silently replaced, because that would orphan every conversation joined under it.

To run over your own transport but keep the rest of the Logos stack, use
[`open_with_transport`].

# Conversations

```rust,ignore
// Direct conversation with one account.
let dm = client.create_direct_conversation(&peer)?;

// Group with every installation of each listed account. An empty slice creates
// a group containing only you, to grow later.
let group = client.create_group_conversation(&[&alice, &bob], GroupMetadata::new("team", ""))?;

client.add_group_participants(&group, &[&carol])?;
client.remove_group_participants(&group, &[&bob])?;
```

Adding members is asynchronous. The commit lands later, and each joiner's
welcome goes out when it does. Until then the invitees appear in
[`pending_members`](ChatClient::pending_members), and
[`Event::ConversationMembersChanged`] fires once the commit lands.

Inspecting conversations:

| Method | Returns |
|---|---|
| [`list_all_conversations`](ChatClient::list_all_conversations) | Every conversation this client knows of. |
| [`list_sendable_conversations`](ChatClient::list_sendable_conversations) | The subset you can send to now. Usually what a UI wants. |
| [`can_send`](ChatClient::can_send) / [`can_receive`](ChatClient::can_receive) | Whether a conversation is currently writable or readable. A known conversation may be neither, e.g. one you were removed from. |
| [`members`](ChatClient::members) | Committed members that pass auth, one [`Signer`] per installation. |
| [`participants`](ChatClient::participants) | The accounts with at least one member. |
| [`group_metadata`](ChatClient::group_metadata) | The name and description set at creation. |
| [`convo_type`](ChatClient::convo_type) | The protocol name, e.g. `GroupV3`. |
| [`conversation_status`](ChatClient::conversation_status) | The conversation's [`ConvoStatus`] (see below). |

# Sending messages

[`ChatClient::send_message`] encrypts and publishes the given bytes and returns
a [`MessageId`]. The client never interprets message content: encode it before
sending and decode it from [`Event::MessageReceived`]. The `message-types`
crate is one ready-made format:

```rust,ignore
use message_types::{ContentId, MessageContent, decode, encode_reply, encode_text};

let id = client.send_message(&convo_id, &encode_text("hello")?)?;

// Reply to a received message by naming its id.
client.send_message(&convo_id, &encode_reply(&ContentId::new(received_id), "hi back")?)?;

// On receive:
let msg = decode(&content);
match msg.content {
    MessageContent::Text(text) => println!("{text}"),
    // Every other variant is still something you can render, never an error.
    other => println!("{other:?}"),
}
```

Keep the returned `MessageId` to match it against later delivery events.

# Events

[`Event`] is `#[non_exhaustive]`, so always include a `_` arm.

| Event | Meaning |
|---|---|
| [`ConversationStarted`](Event::ConversationStarted) | A new conversation appeared: one you created, or a welcome you received. |
| [`MessageReceived`](Event::MessageReceived) | Content arrived. `sender` is an [`AuthenticatedSigner`], already vouched for by the auth service. `message_id` is the cross-peer id to reply to. |
| [`MessageDelivered`](Event::MessageDelivered) | At least one other signer received a message you sent. |
| [`MessageAcked`](Event::MessageAcked) | A specific signer acknowledged one of your messages. |
| [`MessageMissing`](Event::MessageMissing) | The causal history of an arriving message revealed one you never received. Detection only: nothing is fetched. Reported once per gap. |
| [`ConversationMembersChanged`](Event::ConversationMembersChanged) | A commit changed membership. Re-read [`members`](ChatClient::members). |
| [`ConversationStatusChanged`](Event::ConversationStatusChanged) | A conversation's [`ConvoStatus`] changed. |
| [`ConversationRejoined`](Event::ConversationRejoined) | A re-add you requested landed. The group is readable again. |
| [`InboundError`](Event::InboundError) | An inbound payload failed to process. |

# Conversation health

[`ChatClient::conversation_status`] and [`Event::ConversationStatusChanged`]
report a [`ConvoStatus`]:

- `Healthy`: no known problem.
- `Paused`: temporarily not accepting changes, e.g. during a network sync.
- `NeedsRepair`: the protocol cannot recover on its own. For a GroupV3 group
  this means it forked, and this member can no longer read part of it.
- `Closed`: the conversation has ended and will not become healthy again.

`ConvoStatus` is `#[non_exhaustive]`.

On `NeedsRepair`, call [`request_readd`](ChatClient::request_readd). It returns
how many requests went out: `0` means no other branch outranks ours. If nothing
happens, call [`retry_readd`](ChatClient::retry_readd) to ask a different
member. [`Event::ConversationRejoined`] follows when the re-add lands. Messages
sent on the other branch in the meantime are not recovered.

# Identity, installations and storage

With [`open`] you rarely touch identity directly. With the generic builder you
mint and endorse the installation yourself:

```rust,ignore
use logos_chat::{ChatClientBuilder, PendingInstallation, StorageConfig};

let pending = PendingInstallation::generate();
// The account endorses this signer key on its account log.
let key = pending.endorsement_request();
// ... publish the endorsement ...
let installation = pending.complete(account_addr);

let (client, events) = ChatClientBuilder::new(installation)
    .transport(my_transport)
    .registration(my_registry)
    .auth(my_auth)
    .storage_config(StorageConfig::EncryptedWithKey { path, key: db_key })
    .build()?;
```

[`Installation::load`], [`Installation::save`] and
[`Installation::load_or_create`] persist an installation in any
[`IdentityStore`]. [`SqliteStore`] implements both [`IdentityStore`] and
[`ConversationStore`], so one encrypted database holds the identity and its
conversations. [`StorageConfig`] selects in-memory, plain file, or SQLCipher
keyed by 32 raw bytes (`EncryptedWithKey`). The passphrase-keyed `Encrypted`
variant is being phased out.

# Bringing your own services

[`ChatClient<T, R, A, S>`](ChatClient) takes four services:

| Parameter | Trait | Bundled implementations |
|---|---|---|
| `T` transport | [`Transport`] (a [`DeliveryService`] plus an inbound stream) | [`EmbeddedLogosDelivery`]; [`InProcessDelivery`] over a [`MessageBus`] for tests |
| `R` registry | [`RegistrationService`] | [`ContactRegistry`] (HTTP); [`EphemeralRegistry`] (in memory) |
| `A` auth | [`AuthService`] | `CachedAuth<HttpAuthClient>` from the `components` crate |
| `S` store | [`ConversationStore`] | [`SqliteStore`] |

[`ChatClientBuilder`] fills in an in-memory store and an [`EphemeralRegistry`]
when you leave them unset. The transport and auth service are always required.

To implement [`Transport`]: `publish` sends an [`AddressedEnvelope`],
`subscribe` starts listening on a delivery address, and `inbound` hands the
client a channel of [`InboundPayload`]s once, at construction. Optionally,
`delivery_reports` reports the network id of each published payload, which lets
peers fetch messages they missed.

# Errors

Every fallible call returns [`ClientError`], which wraps core
(`ChatError`), account ([`AccountError`](logos_account::AccountError)) and
storage ([`StorageError`]) errors, plus transport start-up failures,
malformed account addresses, and endorsement failures.

# Further reading

- Architecture decision records in the repository's `docs/adr/`: the client
  event system, storage architecture, and identity model.
- `bin/chat-cli`: a complete terminal chat application built on this crate.
- Logos specifications: <https://lip.logos.co/>

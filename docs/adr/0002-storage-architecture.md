# Storage Architecture

| Field | Value |
|---|---|
| Status | Accepted |
| Issue | https://github.com/logos-messaging/libchat/issues/112 |
| Discussion | https://github.com/logos-messaging/libchat/discussions/218 |
| Date | 2026-08-25 |
| Last revised | 2026-12-15 |

## Context and Problem

Conversation types are the unit of change in libchat and the expected cadence is high, plausibly a new type every few weeks. Each arrives with storage requirements of its own: GroupV2 brings peer scores, a consensus signer key, `app_id`, pending invites, and its config on top of MLS group state. Whenever such requirements reach the store contract, a release breaks every store implemented outside this repo and hands each author a migration for state they do not own.

Issue #112 is the trigger: MLS group state lives in an in-memory `MemoryStorage`, so no conversation survives a restart. The question it forces is not how to persist MLS, but where a type's schema lives, so that shipping one stays a libchat-only change.

## Decision Drivers

- **A new type must not move the boundary:** no trait change, no DDL, nothing to do for a store written a year earlier.
- **State is scoped to the protocol that produced it and the conversation it belongs to,** so sandboxing one, purging one, or retiring one is mechanical.

## Architecture

The app builds one store and hands it to the client, which passes it to the core. The store carries two independent contracts: a `KvStore` substrate for everything a conversation type owns, and typed contracts for everything else, today `ConversationStore`, the core's conversation list. Local identity storage is outside this ADR.

The line between them follows how often the state changes shape. Conversation types arrive every few weeks, so what they own goes through the substrate, where a new type changes no contract. Everything else changes rarely, so it gets a typed contract a store can index and query: `ConversationStore` is the first, and state of that kind libchat persists later gets a typed contract beside it. A typed contract is not a schema mandate, so a store may back it with rows or with its own key-value layout.

A conversation gets a `ScopedKvStore`, the substrate's verbs with its own scope already bound; a type keeps its typed accessors and its adapters for foreign storage traits in one module, the typed layer in the diagram.

```mermaid
flowchart TB
    App["<b>app</b>"]
    Client["<b>client</b>"]
    Core["<b>core</b><br/>conversation list"]
    Types["<b>conversation types</b><br/>GroupV1 · DirectV1 · GroupV3 · InboxV2"]

    subgraph Typed["typed layer"]
        KV["<b>ScopedKvStore</b><br/>(key, value)"]
    end

    subgraph Store["injected store: two independent contracts"]
        CS["<b>ConversationStore</b><br/>the conversation list, typed"]
        NKV["<b>KvStore</b><br/>(scope, key, value)"]
    end

    App --> Client
    Client --> Core
    Core --> Types
    Core -- "typed calls" --> CS
    Types -- "typed calls" --> Typed
    KV -- "scope + key" --> NKV
```

## Decisions

1. **The injected substrate addresses bytes by scope, inside a transaction.** A scope is the namespace of the owner plus the instance the value belongs to, a conversation for a conversation protocol, and every verb takes it. `begin()` opens the transaction the verbs live in, one at a time; `commit` lands it and a drop discards it. Nothing swaps transaction types at runtime, so the box `begin` returns is not polymorphism: it keeps the store's transaction type out of the types above it, so libchat's transaction, the scope handle and the MLS provider carry a lifetime and no store parameter. The price is one allocation per transaction and a virtual call per verb; an associated type moves that price onto every one of those types instead. Neither contract knows about the other.

    ```rust
    /// Where a value lives: the namespace of its owner, and the instance of that owner the value belongs to.
    struct Scope<'a> { ns: Namespace, instance: &'a str }

    trait KvStore {
        /// Opens a transaction; a second one while it is open is an error.
        fn begin(&self) -> Result<Box<dyn KvTx + '_>, StorageError>;
    }

    /// The verbs take `&self`: several scopes over one transaction are alive at once, and OpenMLS
    /// writes through `&self`, so a store mutates through interior mutability.
    trait KvTx {
        fn get(&self, scope: &Scope, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;
        fn put(&self, scope: &Scope, key: &[u8], value: &[u8]) -> Result<(), StorageError>;
        fn delete(&self, scope: &Scope, key: &[u8]) -> Result<(), StorageError>;
        fn scan_prefix(&self, scope: &Scope, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError>;
        fn delete_prefix(&self, scope: &Scope, prefix: &[u8]) -> Result<(), StorageError>;

        /// Empties one scope, which is how a conversation is removed.
        fn delete_scope(&self, scope: &Scope) -> Result<(), StorageError>;

        /// Drops every scope under a namespace, its conversations included.
        fn delete_namespace(&self, ns: Namespace) -> Result<(), StorageError>;

        /// Lands the transaction; reads inside see its own writes, and a drop without commit discards them.
        fn commit(self: Box<Self>) -> Result<(), StorageError>;
    }
    ```

2. **A namespace is the name of the conversation type that owns the state.** Each type names itself with a constant, `TYPE_NAME`, such as `"GroupV1"`. `Typed::type_name` returns it. The substrate stores the name as an opaque `Namespace` and never reads it. Each name carries its version. Retiring a type is one `delete_namespace` call. A conversation's record stores the same name, as a string. Core turns a stored name back into its type in one place. Neither store contract lists the conversation types, so a new type changes neither. Two types must not share a name: they would share a namespace, and retiring one would drop the other's state. Key packages belong to no conversation type. They live under a namespace of their own, `KeyPackages`, with the signer id as the instance, so no type may take that name.

3. **A conversation addresses storage through a `ScopedKvStore`, never through the substrate, and opens its own transactions.** A `ScopedKvStore` is the key verbs with one scope already bound (`tx.scope(ns, convo_id)` builds it), so a type composes whatever key layout it wants inside its scope and can name neither another protocol's state nor a sibling conversation's. Core binds the scope, since only core knows which namespace a conversation's state lives in: a DirectV2 creator who is re-added comes back as a GroupV3 conversation and keeps DirectV2's. The scope arrives in the operation's `ConvoContext`, beside the services. The conversation knows when its logic needs a transaction, so it opens one over that scope with `ConvoContext::transaction`, as many times as an operation needs. A load only reads, so it goes through `ConvoContext::read`, which commits nothing. A `ScopedKvStore` exists only inside one, so a write outside an open unit is unrepresentable. One transaction is open at a time, and the substrate refuses a second, so a type commits its own before another type opens one: InboxV2 commits the transaction it opens a Welcome in before the group the Welcome names joins in its own. `ServiceContext` does not carry the substrate; state outside the conversation's scope is reachable only through a typed handle to it, such as `KeyPackages`.

    ```rust
    // core.rs, build_convo: the one site that loads a record as the conversation type it names
    let convo = match record.convo_type.as_str() {
        GroupV1Convo::TYPE_NAME => {
            let mut cx = cx.for_convo(store, Namespace::new(GroupV1Convo::TYPE_NAME), convo_id);
            ConvoTypeOwned::Group(Box::new(GroupV1Convo::load(&mut cx)?))
        }
        DirectV1Convo::TYPE_NAME => {
            let mut cx = cx.for_convo(store, Namespace::new(DirectV1Convo::TYPE_NAME), convo_id);
            ConvoTypeOwned::Direct(Box::new(DirectV1Convo::load(&mut cx)?))
        }
        // GroupV2, whose MLS state stays in memory, and unknown types.
        other => return Err(ChatError::UnsupportedConvoType(other.into())),
    };
    Ok(convo)

    // conversation/group_v1.rs, load: the type shapes every key inside its own scope
    let group_id = Self::group_id_for(&convo_id)?;
    let mls_group = MlsGroup::load(&MlsAdapter::Convo(cx.kv), &group_id)?
        .ok_or_else(|| ChatError::NoConvo("mls group not found".into()))?;
    ```

    Conversation logic never composes a key inline; keys stay behind the type's accessors. Isolation runs in both directions and neither rests on a type shaping its keys correctly: a protocol cannot read its neighbour's state, and a conversation cannot read its sibling's.
4. **Code shared between types is written once and constructed with the owner's scope.** A component several types reuse takes its `ScopedKvStore` at construction, so one implementation lands state in whichever scope owns the conversation. The MLS `StorageProvider` adapter is today's case: GroupV1 and GroupV3 groups get identical key shapes from the same code and still land in separate scopes. GroupV2 keeps its MLS state in memory, outside this design. Its join copies the key package its Welcome names out of `KeyPackages`. The conversation is the scope, so it is one handle to load through and one call to purge.

    ```
    (GroupV1, <convo_id>)       mls/tree, mls/context, mls/epoch/<epoch>/<leaf>/enc_keys
    (GroupV3, <convo_id>)       mls/...                 same shapes, same code, separate scope
    (KeyPackages, <signer id>)  key_package/<hash_ref>  minted once, consumed on Welcome
    ```

    A cross-type entry is stored once, outside every conversation's scope, and offered to the types as a service, never as a scope. Today that is the key package. InboxV2 mints it, and a Welcome for a group of any type consumes it unless it is last resort. `KeyPackages` is that service. It is built on the open transaction over the signer's scope in the `KeyPackages` namespace, so every handle for one signer sees the same key packages.

    An adapter for a foreign trait that spans both takes the destination an operation needs at construction and routes per method, not per instance:

    ```rust
    enum MlsAdapter<'a> {
        Convo(ScopedKvStore<'a>),      // a group operation, in this conversation's scope
        KeyPackages(KeyPackages<'a>),  // before a conversation exists, the signer's key packages
    }
    ```

    | `StorageProvider` methods | Destination |
    |---|---|
    | 3 key package | the shared service |
    | every other | the conversation's scope |
5. **A frame is published only after the transaction holding the state it came from commits,** so a crash loses at worst an unsent message, never sent-but-forgotten state.

    ```rust
    // conversation/group_v1.rs, send_content: the shape every operation that publishes follows
    let (message_id, frame) = cx.transaction(|cx| self.seal_message(content, cx))?; // the advanced ratchet lands
    Self::publish(cx.services, [frame])?;                                            // only now does the frame reach the wire
    ```

    The conversation publishes its own frames after its own commit, since it knows which state each frame comes from; nothing holds frames for it. A type whose frames arise deep in its logic queues them itself and publishes the queue once the commit lands, as GroupV3 does with what SDS sends. A conversation may commit more than once in one operation, where each commit leaves a state it can load and go on from, and each commit's frames go out after it. A join takes two transactions, one per owner: InboxV2 opens the Welcome with the signer's key package in its own, and the group then joins in the one it opens over its scope. Every key package is last resort today and only read, so the first writes nothing. Once a Welcome consumes a one-time key package, a join whose group fails to land has spent it, and the member is invited again. The record in `ConversationStore` cannot join the transaction, so a new conversation's `ConvoContext` writes it once the first transaction commits, before the conversation publishes anything, and it is deleted before the scope: a crash in between leaves state no record lists, which a purge can sweep, never a record without state.

6. **App features are the app's concern.** libchat persists the state it owns; whatever the app builds on top of the client, the app stores.

## Consequences

Shipping a conversation type takes a name constant, an arm in core's `build_convo`, and the type's own storage module, all inside libchat. The price is that type-owned state is opaque to the store: listing is scan-and-decode, inspection sees blobs, and schema discipline moves into serialization conventions. What a store does see is the address, so it can index or partition by conversation without knowing what a single key means.

`ConversationStore` changes remain breaking for stores, and that is the bet: types keep arriving, while a conversation list is close to complete. If the bet proves wrong, folding the list into a namespace converges this design onto a pure substrate.


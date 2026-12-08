use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use arboard::Clipboard;
use crossbeam_channel::Receiver;
use logos_chat::{
    AccountAddr, AuthService, ChatClient, ConversationClass, ConversationStore, Event,
    GroupMetadata, KvStore, RegistrationService, SyncState, Transport,
};
use message_types::ContentId;
use serde::{Deserialize, Serialize};

use crate::utils::now;

/// One-line snippet of a message body, for the reply preview.
fn snippet_of(body: &str) -> String {
    let line = body.lines().next().unwrap_or("");
    let short: String = line.chars().take(24).collect();
    if line.chars().count() > 24 {
        format!("{short}…")
    } else {
        short
    }
}

/// A group's sync state, for `/sync` and the status line.
fn describe_sync(state: &SyncState) -> String {
    match state {
        SyncState::Synced => "in sync".into(),
        SyncState::Lagging { peer_epoch } => format!("behind: a peer is at epoch {peer_epoch}"),
        SyncState::Suspect { epoch } => {
            format!("possibly forked: a commit for epoch {epoch} did not apply")
        }
        SyncState::Forked { at_or_before } => {
            format!("forked at or before epoch {at_or_before}; /readd to rejoin")
        }
        _ => "unknown: no peer beacon heard yet".into(),
    }
}

/// A reply's display body: the `↩ preview` line above the reply text. The one
/// place this shape is built, so inbound render and outbound echo match.
fn reply_body(preview: &str, body: &str) -> String {
    format!("↩ {preview}\n{body}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayMessage {
    pub from_self: bool,
    pub content: String,
    pub timestamp: u64,
    pub message_id: Option<String>,
    #[serde(default)]
    pub delivered_to: Vec<String>,
    /// Who this message is attributed to: our own account vs. a peer (by account
    /// address). The display name is resolved from the account at render time.
    pub origin: MessageOrigin,
}

impl DisplayMessage {
    fn new(from_self: bool, content: String, origin: MessageOrigin) -> Self {
        Self {
            from_self,
            content,
            timestamp: now(),
            message_id: None,
            delivered_to: Vec::new(),
            origin,
        }
    }
}

/// Attribution of a displayed message. `Own` is our own account (any of its
/// installations); `Foreign` carries the sender's account address, which the
/// app maps to a display name. (The client decodes participant → account; the
/// app resolves account → name.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MessageOrigin {
    Own,
    Foreign(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatSession {
    pub chat_id: String,
    pub nickname: Option<String>,
    pub kind: ConversationClass,
    pub messages: Vec<DisplayMessage>,
}

impl ChatSession {
    /// Human-readable label: nickname if set, otherwise the first 8 chars of the chat ID.
    pub fn display_name(&self) -> &str {
        self.nickname
            .as_deref()
            .unwrap_or_else(|| &self.chat_id[..8.min(self.chat_id.len())])
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AppState {
    /// Keyed by chat_id (conversation ID).
    pub chats: HashMap<String, ChatSession>,
    /// Holds the active chat_id.
    pub active_chat: Option<String>,
}

pub struct ChatApp<T, R, A, S>
where
    T: Transport,
    R: RegistrationService + Clone + Send + 'static,
    A: AuthService + Send + 'static,
    S: KvStore + ConversationStore + Send + 'static,
{
    pub client: ChatClient<T, R, A, S>,
    events: Receiver<Event>,
    pub state: AppState,
    /// Whether the active chat can accept outbound content this session. Mirrors
    /// [`ChatClient::can_send`] for the active chat; `false` for a chat
    /// restored from a previous session that the MLS client can't reload yet.
    is_active: bool,
    /// Ephemeral command output — not persisted, cleared on chat switch.
    command_output: Vec<DisplayMessage>,
    pub input: String,
    pub status: String,
    pub user_name: String,
    state_path: PathBuf,
}

impl<T, R, A, S> ChatApp<T, R, A, S>
where
    T: Transport,
    R: RegistrationService + Clone + Send + 'static,
    A: AuthService + Send + 'static,
    S: KvStore + ConversationStore + Send,
{
    pub fn new(
        client: ChatClient<T, R, A, S>,
        events: Receiver<Event>,
        user_name: &str,
        data_dir: &Path,
    ) -> Result<Self> {
        fs::create_dir_all(data_dir)?;
        let state_path = data_dir.join(format!("{user_name}_state.json"));
        let state = Self::load_state(&state_path);

        let chat_count = state.chats.len();
        let status = if chat_count == 0 {
            format!("Welcome, {user_name}! Type /help for commands.")
        } else {
            format!(
                "Welcome back, {user_name}! {chat_count} chat(s) loaded — read-only from a previous \
                 session; start a new /dm or /new to chat. Type /help."
            )
        };

        let mut app = Self {
            client,
            events,
            state,
            is_active: false,
            command_output: Vec::new(),
            input: String::new(),
            status,
            user_name: user_name.to_string(),
            state_path,
        };
        // Restored chats can't be reloaded into the MLS client yet, so open on the
        // roster (with read-only flags) rather than a dead active chat.
        app.state.active_chat = None;
        app.show_chats_list();
        Ok(app)
    }

    fn load_state(path: &Path) -> AppState {
        if path.exists()
            && let Ok(contents) = fs::read_to_string(path)
            && let Ok(state) = serde_json::from_str(&contents)
        {
            return state;
        }
        AppState::default()
    }

    fn save_state(&self) -> Result<()> {
        let json = serde_json::to_string_pretty(&self.state)?;
        fs::write(&self.state_path, json)?;
        Ok(())
    }

    pub fn current_session(&self) -> Option<&ChatSession> {
        self.state
            .active_chat
            .as_ref()
            .and_then(|name| self.state.chats.get(name))
    }

    pub fn messages(&self) -> Vec<&DisplayMessage> {
        let chat = self
            .current_session()
            .map(|s| s.messages.as_slice())
            .unwrap_or(&[]);
        chat.iter().chain(self.command_output.iter()).collect()
    }

    fn set_active_chat(&mut self, chat_id: Option<String>) {
        self.is_active = chat_id
            .as_deref()
            .map(|id| self.client.can_send(id))
            .unwrap_or(false);
        self.state.active_chat = chat_id;
        self.command_output.clear();
    }

    /// Whether the active chat can accept outbound content this session.
    pub fn is_active(&self) -> bool {
        self.is_active
    }

    /// Render the chat list; chats restored from a previous session that the MLS
    /// client can't reload are flagged read-only.
    fn show_chats_list(&mut self) {
        self.command_output.clear();
        let sessions: Vec<_> = self.state.chats.values().cloned().collect();
        if sessions.is_empty() {
            self.add_system_message("No chats yet. Use /dm or /new to start one.");
            return;
        }
        self.add_system_message(&format!("── Your Chats ({}) ──", sessions.len()));
        for s in &sessions {
            let active = self.state.active_chat.as_deref() == Some(&s.chat_id);
            let read_only = !self.client.can_send(&s.chat_id);
            let mut tags = String::new();
            if active {
                tags.push_str(" (active)");
            }
            if read_only {
                tags.push_str(" (read-only)");
            }
            let label = format!(
                "  • [{:?}] {} ({}){tags}",
                s.kind,
                s.display_name(),
                &s.chat_id[..8.min(s.chat_id.len())]
            );
            self.add_system_message(&label);
        }
    }

    /// Insert a freshly created conversation and make it active.
    fn start_session(
        &mut self,
        chat_id: String,
        kind: ConversationClass,
        nickname: Option<String>,
    ) {
        self.state.chats.insert(
            chat_id.clone(),
            ChatSession {
                chat_id: chat_id.clone(),
                nickname,
                kind,
                messages: Vec::new(),
            },
        );
        self.set_active_chat(Some(chat_id));
    }

    /// Find a chat_id by nickname (exact) or chat_id prefix.
    fn resolve_chat_id(&self, query: &str) -> Option<&str> {
        // Exact nickname match first.
        if let Some((id, _)) = self
            .state
            .chats
            .iter()
            .find(|(_, s)| s.nickname.as_deref() == Some(query))
        {
            return Some(id.as_str());
        }
        // Fall back to chat_id prefix.
        self.state
            .chats
            .keys()
            .find(|id| id.starts_with(query))
            .map(String::as_str)
    }

    pub fn process_incoming(&mut self) -> Result<()> {
        let mut received = false;
        while let Ok(event) = self.events.try_recv() {
            self.handle_event(event);
            received = true;
        }
        if received {
            self.save_state()?;
        }
        Ok(())
    }

    fn handle_event(&mut self, event: Event) {
        match event {
            Event::ConversationStarted { convo_id, class } => {
                let chat_id = convo_id.to_string();
                if self.state.chats.contains_key(&chat_id) {
                    return;
                }
                let label = chat_id[..8.min(chat_id.len())].to_string();
                self.status = format!("New {class:?} ({label})! Use /nickname to name it.");
                self.start_session(chat_id, class, None);
            }
            Event::MessageReceived {
                convo_id,
                content: bytes,
                sender,
                message_id,
                ..
            } => {
                let chat_id = convo_id.to_string();
                // The client resolved the credential to an account; classify by it.
                let account = sender.account().to_string();
                let origin = if account == self.client.addr() {
                    MessageOrigin::Own
                } else {
                    MessageOrigin::Foreign(account)
                };
                // The client hands us opaque bytes; the content format is ours
                // to apply. Decoding never fails — every body renders as
                // something.
                let decoded = message_types::decode(&bytes);
                let Some(session) = self.state.chats.get_mut(&chat_id) else {
                    return;
                };
                let mut body = decoded.content.to_string();
                // Resolve the replied-to message to a preview; the app owns this,
                // the id is opaque to the core.
                if let Some(target) = decoded.in_reply_to {
                    let target = target.as_str();
                    let preview = session
                        .messages
                        .iter()
                        .find(|m| m.message_id.as_deref() == Some(target))
                        .map(|m| snippet_of(&m.content))
                        .unwrap_or_else(|| format!("re: {}", &target[..8.min(target.len())]));
                    body = reply_body(&preview, &body);
                }
                let mut message = DisplayMessage::new(false, body, origin);
                message.message_id = Some(message_id);
                session.messages.push(message);
            }
            Event::MessageAcked {
                convo_id,
                message_id,
                acked_by,
            } => {
                let Some(session) = self.state.chats.get_mut(convo_id.as_ref()) else {
                    return;
                };
                let Some(message) = session
                    .messages
                    .iter_mut()
                    .find(|m| m.message_id.as_deref() == Some(message_id.as_str()))
                else {
                    return; // sent before this session, or not ours
                };
                let id = acked_by.to_string();
                let peer = format!("{}…", &id[..8.min(id.len())]);
                if !message.delivered_to.contains(&peer) {
                    message.delivered_to.push(peer);
                }
            }
            Event::MessageMissing {
                convo_id,
                sender_hint,
                ..
            } => {
                let Some(session) = self.state.chats.get(convo_id.as_ref()) else {
                    return;
                };
                // The hint is not authenticated (see `Event::MessageMissing`),
                // so name the author loosely rather than as an established fact.
                let id = sender_hint.to_string();
                let author = format!("{}…", &id[..8.min(id.len())]);
                self.status = format!(
                    "A message from {author} never arrived in '{}'.",
                    session.display_name()
                );
            }
            Event::ConversationMembersChanged { convo_id } => {
                let chat_id = convo_id.to_string();
                if let Some(session) = self.state.chats.get(&chat_id) {
                    self.status = format!("Membership changed in {}.", session.display_name());
                }
                // The commit may be the one that removed us; `is_active` is
                // otherwise only recomputed on a chat switch.
                if self.state.active_chat.as_deref() == Some(&chat_id) {
                    self.is_active = self.client.can_send(&chat_id);
                }
            }
            Event::GroupSyncChanged { convo_id, state } => {
                let Some(session) = self.state.chats.get(convo_id.as_ref()) else {
                    return;
                };
                // Only a fork needs the user; the rest is for /sync.
                if matches!(state, SyncState::Forked { .. }) {
                    self.status =
                        format!("'{}' is {}.", session.display_name(), describe_sync(&state));
                }
            }
            Event::ConversationRejoined { convo_id } => {
                let chat_id = convo_id.to_string();
                if let Some(session) = self.state.chats.get(&chat_id) {
                    self.status = format!("Rejoined '{}' after a fork.", session.display_name());
                }
                if self.state.active_chat.as_deref() == Some(&chat_id) {
                    self.is_active = self.client.can_send(&chat_id);
                }
            }
            Event::InboundError { message } => {
                self.status = format!("Could not process incoming message: {message}");
            }
            _ => {}
        }
    }

    /// Send a plain-text message to the active chat.
    pub fn send_message(&mut self, content: &str) -> Result<()> {
        let chat_id = self.active_sendable_chat()?;
        let bytes = message_types::encode_text(content)?;
        let message_id = self
            .client
            .send_message(&chat_id, &bytes)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        self.echo_sent(&chat_id, message_id, content.to_string())
    }

    /// Reply to `in_reply_to` in the active chat.
    fn send_reply(&mut self, in_reply_to: &ContentId, content: &str, preview: &str) -> Result<()> {
        let chat_id = self.active_sendable_chat()?;
        let bytes = message_types::encode_reply(in_reply_to, content)?;
        let message_id = self
            .client
            .send_message(&chat_id, &bytes)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        self.echo_sent(&chat_id, message_id, reply_body(preview, content))
    }

    /// The active chat, if there is one and it can still be sent to.
    fn active_sendable_chat(&self) -> Result<String> {
        let chat_id = self
            .state
            .active_chat
            .clone()
            .ok_or_else(|| anyhow::anyhow!("No active chat. Use /dm or /new first."))?;

        if !self.is_active {
            anyhow::bail!(
                "Not an active conversation — it may be a stale one from a previous session, \
                 or you're no longer a member."
            );
        }
        Ok(chat_id)
    }

    /// Put our own message in our own view; the wire carries no copy back.
    fn echo_sent(&mut self, chat_id: &str, message_id: String, body: String) -> Result<()> {
        if let Some(session) = self.state.chats.get_mut(chat_id) {
            let mut message = DisplayMessage::new(true, body, MessageOrigin::Own);
            message.message_id = Some(message_id);
            session.messages.push(message);
        }
        self.save_state()?;
        Ok(())
    }

    fn add_system_message(&mut self, content: &str) {
        self.command_output.push(DisplayMessage::new(
            true,
            content.to_string(),
            MessageOrigin::Own,
        ));
    }

    pub fn handle_command(&mut self, cmd: &str) -> Result<Option<String>> {
        let parts: Vec<&str> = cmd.splitn(2, ' ').collect();
        let command = parts[0];
        let args = parts.get(1).copied().unwrap_or("");

        match command {
            "/help" => {
                self.add_system_message("── Commands ──");
                self.add_system_message("/account - Show your account address");
                self.add_system_message("/dm <address> - Start a direct (1:1) chat");
                self.add_system_message("/new <name> [address...] - Create a group chat");
                self.add_system_message("/add <address> - Add someone to the active group");
                self.add_system_message("/remove <address> - Remove someone from the active group");
                self.add_system_message("/members - List members of the active conversation");
                self.add_system_message("/sync - Is the active group in sync, behind or forked");
                self.add_system_message(
                    "/readd [next] - Ask a forked group to re-add you; next asks another member",
                );
                self.add_system_message("/reply <text> - Reply to the latest message");
                self.add_system_message("/nickname <name> - Name the active chat");
                self.add_system_message("/chats - List all chats");
                self.add_system_message("/switch <name|id> - Switch active chat");
                self.add_system_message("/delete <name|id> - Delete a chat");
                self.add_system_message("/status - Show connection status");
                self.add_system_message("/clear - Clear current chat messages");
                self.add_system_message("/quit or Esc or Ctrl+C - Exit");
                Ok(Some("Help displayed".to_string()))
            }
            "/account" => {
                let address = self.client.addr().to_string();
                let signer = self.client.installation_name();
                self.add_system_message("── Your Account Address ──");
                self.add_system_message(&address);
                self.add_system_message(&signer);
                let clipboard_msg = match Clipboard::new().and_then(|mut cb| cb.set_text(&address))
                {
                    Ok(()) => "Address copied to clipboard. Share it so others can reach you.",
                    Err(_) => "Share this address so others can reach you.",
                };
                self.add_system_message(clipboard_msg);
                Ok(Some("Account address shown".to_string()))
            }
            "/dm" => {
                let address = args.trim();
                if address.is_empty() {
                    return Ok(Some("Usage: /dm <address>".to_string()));
                }
                let chat_id = self
                    .client
                    .create_direct_conversation(address)
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                let label = chat_id[..8.min(chat_id.len())].to_string();
                self.start_session(chat_id, ConversationClass::Dm, None);
                self.save_state()?;
                self.status = format!("Direct chat started ({label}). Say hello!");
                Ok(Some(format!("DM started ({label})")))
            }
            "/new" => {
                // First token is the group name (required); any remaining tokens
                // are addresses to invite at creation.
                let mut tokens = args.split_whitespace();
                let Some(name) = tokens.next().map(str::to_string) else {
                    return Ok(Some("Usage: /new <name> [address...]".to_string()));
                };
                // The creator is already a member; drop self and any repeats so we
                // don't propose a duplicate signature key (which MLS rejects).
                let my_addr = self.client.addr().to_string();
                let mut members: Vec<&str> = tokens.filter(|a| *a != my_addr).collect();
                members.sort_unstable();
                members.dedup();
                let chat_id = self
                    .client
                    .create_group_conversation(&members, GroupMetadata::new(name.clone(), ""))
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                let label = chat_id[..8.min(chat_id.len())].to_string();
                self.start_session(chat_id, ConversationClass::Group, Some(name));
                self.save_state()?;
                let msg = if members.is_empty() {
                    format!("Group created ({label}).")
                } else {
                    format!(
                        "Group created ({label}); {} invite(s) pending.",
                        members.len()
                    )
                };
                self.status = msg.clone();
                Ok(Some(msg))
            }
            "/add" => {
                let address = args.trim();
                if address.is_empty() {
                    return Ok(Some("Usage: /add <address>".to_string()));
                }
                let chat_id = self.state.active_chat.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("No active conversation. Use /new to create a group.")
                })?;
                // DMs are 1:1 and reject adds at the protocol level; refuse early
                // with a friendly hint rather than surfacing UnsupportedFunction.
                if self.state.chats.get(chat_id).map(|s| s.kind) == Some(ConversationClass::Dm) {
                    return Ok(Some(
                        "DMs are 1:1 — start a group with /new to add people.".to_string(),
                    ));
                }
                // Adding a signature key already in the group (yourself, or a
                // member/pending invite) makes MLS reject the commit with
                // DuplicateSignatureKey. Catch it here as a friendly no-op.
                if address == self.client.addr() {
                    return Ok(Some(
                        "That's your own address — you're already in the group.".to_string(),
                    ));
                }
                let already_present = self
                    .client
                    .members(chat_id)
                    .into_iter()
                    .chain(self.client.pending_members(chat_id))
                    .flatten()
                    .any(|m| m.account.to_string() == address);
                if already_present {
                    return Ok(Some(
                        "That account is already in the group (or its invite is pending)."
                            .to_string(),
                    ));
                }
                self.client
                    .add_group_participants(chat_id, &[address])
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                self.status = "Invite pending — the group will commit it shortly.".to_string();
                Ok(Some("Invite pending".to_string()))
            }
            "/remove" => {
                let address = args.trim();
                if address.is_empty() {
                    return Ok(Some("Usage: /remove <address>".to_string()));
                }
                let chat_id = self
                    .state
                    .active_chat
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("No active conversation."))?;
                self.client
                    .remove_group_participants(&chat_id, &[address])
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                // The group votes on the removal; the member stays on the
                // roster until the commit ejecting them lands.
                let msg = "Removal pending — the group will commit it shortly.".to_string();
                self.status = msg.clone();
                Ok(Some(msg))
            }
            "/members" => {
                let chat_id = self
                    .state
                    .active_chat
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("No active conversation."))?;
                let participants = self
                    .client
                    .participants(&chat_id)
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                let pending = self
                    .client
                    .pending_members(&chat_id)
                    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
                // One row per account; an account with a committed installation is not
                // also listed as pending.
                let joined: BTreeSet<String> =
                    participants.iter().map(AccountAddr::to_string).collect();
                let invited: BTreeSet<String> = pending
                    .iter()
                    .map(|m| m.account.to_string())
                    .filter(|account| !joined.contains(account))
                    .collect();
                let total = joined.len() + invited.len();
                let my_addr = self.client.addr().to_string();
                self.add_system_message(&format!("── Members ({total}) ──"));
                let rows = joined
                    .iter()
                    .map(|account| (account, false))
                    .chain(invited.iter().map(|account| (account, true)));
                for (id, is_pending) in rows {
                    let short = &id[..16.min(id.len())];
                    let mut tags = String::new();
                    if *id == my_addr {
                        tags.push_str(" (you)");
                    }
                    if is_pending {
                        tags.push_str(" (pending)");
                    }
                    self.add_system_message(&format!("  • {short}…{tags}"));
                }
                Ok(Some(format!("{total} member(s)")))
            }
            "/sync" => {
                let chat_id = self
                    .state
                    .active_chat
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("No active conversation."))?;
                let state = self
                    .client
                    .group_sync_state(&chat_id)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let msg = format!("Sync: {}", describe_sync(&state));
                self.add_system_message(&msg);
                Ok(Some(msg))
            }
            "/readd" => {
                let chat_id = self
                    .state
                    .active_chat
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("No active conversation."))?;
                let sent = match args.trim() {
                    "" => self.client.request_readd(&chat_id),
                    "next" => self.client.retry_readd(&chat_id),
                    _ => return Err(anyhow::anyhow!("Usage: /readd [next]")),
                }
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                let msg = format!("Re-add requests sent: {sent}");
                self.add_system_message(&msg);
                Ok(Some(msg))
            }
            "/reply" => {
                let text = args.trim();
                if text.is_empty() {
                    return Ok(Some("Usage: /reply <text>".to_string()));
                }
                let chat_id = self
                    .state
                    .active_chat
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("No active chat. Use /dm or /new first."))?;
                // Reply to the most recent message with an id — a TUI has no
                // cursor to pick another.
                let target = self
                    .state
                    .chats
                    .get(&chat_id)
                    .and_then(|s| s.messages.iter().rev().find(|m| m.message_id.is_some()))
                    .map(|m| {
                        (
                            ContentId::new(m.message_id.clone().expect("filtered on Some")),
                            snippet_of(&m.content),
                        )
                    });
                let Some((target, preview)) = target else {
                    return Ok(Some("Nothing to reply to yet.".to_string()));
                };
                self.send_reply(&target, text, &preview)?;
                Ok(Some("Reply sent".to_string()))
            }
            "/nickname" => {
                if args.is_empty() {
                    return Ok(Some("Usage: /nickname <name>".to_string()));
                }
                let chat_id = self
                    .state
                    .active_chat
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("No active chat."))?;
                let session = self
                    .state
                    .chats
                    .get_mut(&chat_id)
                    .ok_or_else(|| anyhow::anyhow!("Chat session not found."))?;
                session.nickname = Some(args.to_string());
                self.save_state()?;
                self.status = format!("Chat named '{args}'.");
                Ok(Some(format!("Nickname set to '{args}'")))
            }
            "/chats" => {
                self.show_chats_list();
                let n = self.state.chats.len();
                Ok(Some(if n == 0 {
                    "No chats yet".to_string()
                } else {
                    format!("{n} chat(s)")
                }))
            }
            "/switch" => {
                if args.is_empty() {
                    return Ok(Some("Usage: /switch <nickname|id-prefix>".to_string()));
                }
                let chat_id = self
                    .resolve_chat_id(args)
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("No chat matching '{args}'."))?;
                let label = self.state.chats[&chat_id].display_name().to_string();
                self.set_active_chat(Some(chat_id));
                self.save_state()?;
                self.status = format!("Switched to '{label}'.");
                Ok(Some(format!("Switched to '{label}'")))
            }
            "/delete" => {
                if args.is_empty() {
                    return Ok(Some("Usage: /delete <nickname|id-prefix>".to_string()));
                }
                let chat_id = self
                    .resolve_chat_id(args)
                    .map(str::to_string)
                    .ok_or_else(|| anyhow::anyhow!("No chat matching '{args}'."))?;
                let label = self.state.chats[&chat_id].display_name().to_string();
                self.state.chats.remove(&chat_id);
                if self.state.active_chat.as_deref() == Some(&chat_id) {
                    self.state.active_chat = self.state.chats.keys().next().cloned();
                }
                self.save_state()?;
                self.status = format!("Deleted '{label}'.");
                Ok(Some(format!("Deleted '{label}'")))
            }
            "/status" => {
                let active_label = self
                    .state
                    .active_chat
                    .as_ref()
                    .and_then(|id| self.state.chats.get(id))
                    .map(|s| {
                        format!(
                            "{} ({})",
                            s.display_name(),
                            &s.chat_id[..8.min(s.chat_id.len())]
                        )
                    })
                    .unwrap_or_else(|| "none".to_string());
                let status = format!(
                    "User: {}\nIdentity: {}\nChats: {}\nActive: {}",
                    self.user_name,
                    self.client.installation_name(),
                    self.state.chats.len(),
                    active_label,
                );
                Ok(Some(status))
            }
            "/clear" => {
                if let Some(active) = &self.state.active_chat.clone()
                    && let Some(session) = self.state.chats.get_mut(active)
                {
                    session.messages.clear();
                    self.save_state()?;
                }
                Ok(Some("Messages cleared".to_string()))
            }
            "/quit" => Ok(None),
            _ => Ok(Some(format!(
                "Unknown command: {command}. Type /help for commands."
            ))),
        }
    }
}

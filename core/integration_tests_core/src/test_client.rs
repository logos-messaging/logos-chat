use crate::test_ident::{AcceptAllAuth, TestIdent};
use libchat::test_support::MemStore;
use libchat::{Clock, GroupV2Config};
use libchat::{
    ConversationId, Core, IdentityProvider, KvPair, KvTransaction, Namespace, PayloadOutcome,
};
use libchat::{ParticipantId, SignerKey};
use std::collections::HashMap;
use std::fmt::Debug;
use std::ops::{Deref, DerefMut};
use std::time::Duration;
use tracing::{debug, info, warn};

use components::{EphemeralRegistry, LocalBroadcaster};

use crate::wakeup::{TestWakeupProvider, TestWakeupService, WakeupRecord};

type OnMessageCallback = dyn Fn(&TestClient, PayloadOutcome);

type WS = TestWakeupService;
type WP = TestWakeupProvider;

const SARO: usize = 0;
const RAYA: usize = 1;
const PAX: usize = 2;
const MIRA: usize = 3;

// type ClientType = CoreClient<TestIdent, LocalBroadcaster, EphemeralRegistry, WP, MemStore>;
type ClientType = Core<(
    TestIdent,
    AcceptAllAuth,
    LocalBroadcaster,
    EphemeralRegistry,
    WP,
    MemStore,
)>;

#[derive(Debug)]
pub struct ReceivedMessage<T> {
    pub convo_id: ConversationId,
    pub contents: T,
}

pub struct TestClient {
    inner: ClientType,
    account: ParticipantId,
    received_messages: Vec<ReceivedMessage<Vec<u8>>>,
    inbound_errors: Vec<String>,
    tolerate_inbound_errors: bool,
}

impl TestClient {
    fn init(client: ClientType, account: ParticipantId) -> Self {
        Self {
            inner: client,
            account,
            received_messages: vec![],
            inbound_errors: vec![],
            tolerate_inbound_errors: false,
        }
    }

    // Override the Deref to Inner, so that it gets cloned every time.
    pub fn signer_key(&self) -> SignerKey {
        self.inner.signer_key().clone()
    }

    /// The account group creation resolves to this client's signer.
    pub fn account(&self) -> ParticipantId {
        self.account.clone()
    }

    /// Inbound payloads this client rejected, in arrival order. Only recorded
    /// once the harness tolerates them.
    pub fn inbound_errors(&self) -> &[String] {
        &self.inbound_errors
    }

    fn drain_outcomes(&mut self) -> Vec<PayloadOutcome> {
        self.handle_delivery_reports();
        let mut messages = vec![];
        while let Some(data) = self.inner.ds().poll() {
            messages.push(data);
        }

        let mut outcomes = vec![];
        for (data, info) in messages {
            let outcome = match self.inner.handle_payload(&data, Some(&info)) {
                Ok(outcome) => outcome,
                Err(e) if self.tolerate_inbound_errors => {
                    warn!(id = ?self.signer_key(), error = ?e, "INBOUND ERROR");
                    self.inbound_errors.push(format!("{e:?}"));
                    continue;
                }
                Err(e) => panic!("{:?} rejected an inbound payload: {e:?}", self.signer_key()),
            };
            warn!(id= ?self.signer_key(),?outcome, "DRAIN CLIENT");
            // Copy Convo Messages to received buffer

            match &outcome {
                PayloadOutcome::Empty => continue,
                PayloadOutcome::Convo(convo_outcome) => self.record_content(convo_outcome),
                PayloadOutcome::Inbox(_) => {}
            }

            if !matches!(outcome, PayloadOutcome::Empty) {
                outcomes.push(outcome);
            }
        }
        outcomes
    }

    /// Copy released content to the received buffer.
    fn record_content(&mut self, convo_outcome: &libchat::ConvoOutcome) {
        for observation in &convo_outcome.observations {
            let libchat::Observation::Content(data) = observation else {
                continue;
            };
            info!(
                content = String::from_utf8_lossy(&data.bytes).to_string(),
                "COT"
            );
            self.received_messages.push(ReceivedMessage {
                convo_id: convo_outcome.convo_id.clone(),
                contents: data.bytes.clone(),
            });
        }
    }

    /// Poll and discard every payload waiting for this client — simulates
    /// frames the transport never delivered.
    pub fn drop_pending_payloads(&mut self) {
        let ds = self.inner.ds();
        while ds.poll().is_some() {}
    }

    /// Makes this client's delivery service learn each id after `publish` returns, as a delivery
    /// node does; [`Self::handle_delivery_reports`] hands the ids to the client.
    pub fn report_delivery_ids_late(&mut self) {
        self.inner.ds().report_ids_late();
    }

    /// Hands the client every id its delivery service learned after `publish` returned.
    pub fn handle_delivery_reports(&mut self) {
        while let Some((receipt, info)) = self.inner.ds().poll_report() {
            self.inner
                .handle_delivery_report(&receipt, Some(&info))
                .expect("delivery report");
        }
    }

    pub fn received_messages(&self) -> &[ReceivedMessage<Vec<u8>>] {
        &self.received_messages
    }

    pub fn check(&self, convo_id: &str, content: &[u8]) -> bool {
        for msg in &self.received_messages {
            if msg.convo_id == convo_id && msg.contents == content {
                return true;
            }
        }
        false
    }

    pub fn convo_count(&self) -> usize {
        self.list_all_conversations().map_or(0, |v| v.len())
    }

    /// What this client stores in one scope.
    pub fn stored(&self, namespace: &'static str, instance: &str) -> Vec<KvPair> {
        let tx = KvTransaction::begin(self.store()).expect("no transaction is open");
        tx.scope(Namespace::new(namespace), instance)
            .scan_prefix(b"")
            .expect("scan")
    }
}

impl Deref for TestClient {
    type Target = ClientType;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for TestClient {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

#[allow(unused)]
pub struct Observation {
    ident: SignerKey,
    outcome: PayloadOutcome,
}

#[allow(unused)]
pub struct TestHarness<const N: usize> {
    addresses: HashMap<usize, SignerKey>,
    clients: Vec<TestClient>,
    idents: Vec<TestIdent>,
    auth: AcceptAllAuth,
    ds: LocalBroadcaster,
    rs: EphemeralRegistry,
    wakeup_service: WS,
    cb: Box<OnMessageCallback>,
    // List of outcomes that were detected across all clients.
    pub observed_outcomes: Vec<Observation>,
}

impl<const N: usize> TestHarness<N> {
    pub fn new(cb: impl Fn(&TestClient, PayloadOutcome) + 'static) -> Self {
        const { assert!(N > 0, "TestHarness requires at least one client") };
        const { assert!(N <= 64, "TestHarness supports at most 64 clients") };

        let mut clients = vec![];
        let mut idents = vec![];
        let mut addresses = HashMap::new();

        let ds = LocalBroadcaster::new();
        let rs = EphemeralRegistry::new();
        let ws = TestWakeupService::new();
        let auth = AcceptAllAuth::default();

        for i in 0..N {
            let wp = ws.new_provider(i);
            let ident = TestIdent::new(Self::names(i));

            addresses.insert(i, ident.signer_key().clone());
            auth.register(&ident);
            let account = ident.participant_id();
            idents.push(ident.clone());
            let core_client = open_core(ident, &auth, ds.clone(), &rs, wp, &ws, MemStore::new());

            let client = TestClient::init(core_client, account);

            clients.push(client);
        }

        debug!(?rs, "registry");

        Self {
            addresses,
            clients,
            idents,
            auth,
            ds,
            rs,
            wakeup_service: ws,
            cb: Box::new(cb),
            observed_outcomes: vec![],
        }
    }

    pub fn client(&mut self, i: usize) -> &TestClient {
        &self.clients[i]
    }

    /// Restarts client `i` as an app restart would: the same identity over the same store, in a
    /// new core that holds what it loads from the store. It hears nothing published before, and
    /// the old core's wakeups are gone.
    pub fn restart(&mut self, i: usize) {
        self.wakeup_service.forget(i);
        let old = self.clients.remove(i);
        let account = old.account();
        let tolerate_inbound_errors = old.tolerate_inbound_errors;
        let core_client = open_core(
            self.idents[i].clone(),
            &self.auth,
            self.ds.new_consumer(),
            &self.rs,
            self.wakeup_service.new_provider(i),
            &self.wakeup_service,
            old.inner.into_store(),
        );
        let mut client = TestClient::init(core_client, account);
        client.tolerate_inbound_errors = tolerate_inbound_errors;
        self.clients.insert(i, client);
    }

    pub fn client_mut(&mut self, i: usize) -> &mut TestClient {
        &mut self.clients[i]
    }

    /// The auth every client shares; what it resolves, all of them resolve.
    pub fn auth(&self) -> &AcceptAllAuth {
        &self.auth
    }

    /// Lets a client keep running when it rejects an inbound payload, the way
    /// a production client does with `Event::InboundError`, and records what
    /// it rejected. Without this a rejection fails the test where it happens.
    pub fn tolerate_inbound_errors(&mut self) {
        for client in &mut self.clients {
            client.tolerate_inbound_errors = true;
        }
    }

    /// Wakeups client `i` has pending for `convo_id`.
    pub fn pending_wakeups(&self, i: usize, convo_id: &str) -> usize {
        self.wakeup_service.pending(i, convo_id)
    }

    fn names(i: usize) -> String {
        match i {
            SARO => "saro".into(),
            RAYA => "raya".into(),
            PAX => "pax".into(),
            MIRA => "mira".into(),
            n => format!("member{n:02}"),
        }
    }

    pub fn process(&mut self, duration: Duration) {
        self.process_payloads();

        let records = self.wakeup_service.advance_time(duration);
        self.process_records(records);
    }

    pub fn process_until(&mut self, predicate: impl Fn(&mut TestHarness<N>) -> bool) {
        self.process_until_label("none", predicate);
    }

    pub fn process_until_label(
        &mut self,
        label: &str,
        predicate: impl Fn(&mut TestHarness<N>) -> bool,
    ) {
        self.process_until_within(label, Duration::from_mins(5), predicate);
    }

    pub fn process_until_within(
        &mut self,
        label: &str,
        timeout: Duration,
        predicate: impl Fn(&mut TestHarness<N>) -> bool,
    ) {
        info!(label, "Process Until");
        let step = Duration::from_millis(50);
        let mut elapsed = Duration::ZERO;

        while !predicate(self) {
            if elapsed >= timeout {
                panic!(
                    "processing timed out after {:?} with label {:?}",
                    timeout, label
                );
            }
            self.process(step);
            elapsed += step;
        }
    }

    fn process_payloads(&mut self) {
        // Process existing payloads for all clients.
        for client in self.clients.iter_mut() {
            for outcome in client.drain_outcomes() {
                info!(id = ?client.signer_key(), ?outcome, "Process drain");
                self.observed_outcomes.push(Observation {
                    ident: client.signer_key().clone(),
                    outcome: outcome.clone(),
                });
                info!(id = ?client.signer_key(), ?outcome, "Process drain");
                (self.cb)(client, outcome)
            }
        }
    }

    fn process_records(&mut self, records: Vec<WakeupRecord>) {
        for record in records {
            let client = &mut self.clients[record.client_index];
            let outcome = client
                .wakeup(&record.convo_id)
                .expect("Error During wakeup");
            // A wakeup can release content too.
            if let PayloadOutcome::Convo(convo_outcome) = &outcome {
                client.record_content(convo_outcome);
            }
        }
    }
}

// Avoid Developer confusion by gating access functions
// based on the number of clients in the harness

impl TestHarness<1> {
    pub fn saro(&mut self) -> &mut TestClient {
        &mut self.clients[SARO]
    }
}

impl TestHarness<2> {
    pub fn saro(&mut self) -> &mut TestClient {
        &mut self.clients[SARO]
    }

    pub fn raya(&mut self) -> &mut TestClient {
        &mut self.clients[RAYA]
    }
}

impl TestHarness<3> {
    pub fn saro(&mut self) -> &mut TestClient {
        &mut self.clients[SARO]
    }

    pub fn raya(&mut self) -> &mut TestClient {
        &mut self.clients[RAYA]
    }

    pub fn pax(&mut self) -> &mut TestClient {
        &mut self.clients[PAX]
    }
}

impl TestHarness<4> {
    pub fn saro(&mut self) -> &mut TestClient {
        &mut self.clients[SARO]
    }

    pub fn raya(&mut self) -> &mut TestClient {
        &mut self.clients[RAYA]
    }

    pub fn pax(&mut self) -> &mut TestClient {
        &mut self.clients[PAX]
    }

    pub fn mira(&mut self) -> &mut TestClient {
        &mut self.clients[MIRA]
    }
}

/// Opens a client's core over `store`, on the harness's shared services and clock.
fn open_core(
    ident: TestIdent,
    auth: &AcceptAllAuth,
    ds: LocalBroadcaster,
    rs: &EphemeralRegistry,
    wp: WP,
    ws: &WS,
    store: MemStore,
) -> ClientType {
    let mut core_client =
        ClientType::new_with_name(ident, auth.clone(), ds, rs.clone(), wp, store).unwrap();
    core_client.set_clock(Clock::Mock(ws.clock()));
    core_client.set_group_v2_config(fast_group_v2_config());
    core_client
}

/// Millisecond GroupV2 timers for virtual-time tests — the production
/// defaults converge too slowly for the harness's step sizes.
/// [`TestHarness::new`] installs them on every client.
pub fn fast_group_v2_config() -> GroupV2Config {
    GroupV2Config {
        voting_delay: Duration::from_millis(50),
        consensus_timeout: Duration::from_millis(250),
        commit_batch_window: Duration::from_millis(500),
        freeze_duration: Duration::from_millis(500),
        proposal_expiration: Duration::from_millis(4000),
        ..GroupV2Config::default()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_() {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_test_writer()
            .try_init();

        let mut harness = TestHarness::<2>::new(|client, outcome| {
            info!( id=?&client.signer_key(), outcome = ?outcome, "Result");
        });

        //Create Convo
        let particpants = &[harness.raya().account()];
        let convo_id = harness
            .saro()
            .create_group_convo(particpants)
            .expect("saro create group");

        harness.process_until_label("Raya Join", |h| h.raya().convo_count() == 1);

        assert_eq!(harness.raya().convo_count(), 1, "raya did not join");

        harness
            .saro()
            .send_content(convo_id.as_str(), b"Hello")
            .expect("raya send");

        harness.process(Duration::from_millis(200));

        assert!(harness.raya().check(&convo_id, b"Hello"))
    }
}

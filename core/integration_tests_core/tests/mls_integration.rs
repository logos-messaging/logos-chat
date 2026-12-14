use integration_tests_core::TestHarness;
use libchat::{ChatError, ConvoOutcome, KvTransaction, Namespace, Observation, PayloadOutcome};
use std::time::Duration;

#[test]
fn create_group() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    let mut harness = TestHarness::<3>::new(|_, _| {});

    let raya_account = harness.raya().account();
    let pax_id = harness.pax().account();

    const M_R1: &[u8; 12] = b"Hi From Raya";
    const M_P1: &[u8; 13] = b"Hey it's Pax!";

    // Step: Saro Create Convo with Raya

    let convo_id = harness
        .saro()
        .create_group_convo_v1(&[raya_account])
        .expect("Saro invite Raya ");
    harness.process_until(|h| h.raya().list_all_conversations().unwrap().len() == 1);

    // Step: Raya Send Content

    harness
        .raya()
        .send_content(&convo_id, M_R1)
        .expect("Raya send Msg");

    harness.process_until(|h| h.saro().received_messages().len() == 1);

    // Step: Saro add Pax

    harness
        .saro()
        .group_add_participants(&convo_id, &[pax_id])
        .expect("Saro invite pax");
    harness.process_until(|h| h.pax().list_all_conversations().unwrap().len() == 1);

    // Step: Pax send Content

    harness
        .pax()
        .send_content(&convo_id, M_P1)
        .expect("Pax send");
    harness.process(Duration::from_millis(500));

    assert!(harness.saro().check(&convo_id, M_R1));
    assert!(harness.saro().check(&convo_id, M_P1));

    assert!(!harness.raya().check(&convo_id, M_R1));
    assert!(harness.raya().check(&convo_id, M_P1));

    assert!(!harness.pax().check(&convo_id, M_R1));
    assert!(!harness.pax().check(&convo_id, M_P1));
}

/// Saro's store refuses the commit of his add. Nothing the add made goes out: Pax gets no
/// welcome, and Raya no commit. Saro's core reloads the group from the store, so his next message
/// is at the epoch Raya is at.
#[test]
fn a_dropped_add_publishes_nothing() {
    const MSG: &[u8] = b"after the dropped add";

    let mut harness = TestHarness::<3>::new(|_, _| {});
    let raya_account = harness.raya().account();
    let pax_account = harness.pax().account();

    let convo_id = harness
        .saro()
        .create_group_convo_v1(&[raya_account])
        .expect("saro create group");
    harness.process_until(|h| h.raya().list_all_conversations().unwrap().len() == 1);

    harness.saro().store().refuse_commits(true);
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax_account])
        .expect_err("the store refuses the commit");
    harness.saro().store().refuse_commits(false);

    harness
        .saro()
        .send_content(&convo_id, MSG)
        .expect("saro send");
    harness.process_until(|h| h.raya().check(&convo_id, MSG));
    assert_eq!(harness.raya().group_signers(&convo_id).unwrap().len(), 2);
    assert!(harness.pax().list_all_conversations().unwrap().is_empty());
}

/// Saro's store refuses the commit of his message, and Saro restarts. His next message takes the
/// message key the store kept unused. The dropped message never went out under it, so Raya reads
/// the next one.
#[test]
fn a_dropped_send_reuses_no_message_key_after_a_restart() {
    const SARO: usize = 0;
    const MSG: &[u8] = b"after the restart";

    let mut harness = TestHarness::<2>::new(|_, _| {});
    let raya_account = harness.raya().account();
    let convo_id = harness
        .saro()
        .create_group_convo_v1(&[raya_account])
        .expect("saro create group");
    harness.process_until(|h| h.raya().list_all_conversations().unwrap().len() == 1);

    harness.saro().store().refuse_commits(true);
    harness
        .saro()
        .send_content(&convo_id, b"dropped")
        .expect_err("the store refuses the commit");
    harness.saro().store().refuse_commits(false);
    harness.restart(SARO);

    harness
        .saro()
        .send_content(&convo_id, MSG)
        .expect("saro send");
    harness.process_until(|h| h.raya().check(&convo_id, MSG));
}

/// The welcome to Pax fails to publish, after the add has landed. The add reports the failure,
/// and its commit still reaches Raya.
#[test]
fn a_failed_welcome_still_lets_the_commit_out() {
    let mut harness = TestHarness::<3>::new(|_, _| {});
    let raya_account = harness.raya().account();
    let pax_account = harness.pax().account();

    let convo_id = harness
        .saro()
        .create_group_convo_v1(&[raya_account])
        .expect("saro create group");
    harness.process_until(|h| h.raya().list_all_conversations().unwrap().len() == 1);

    // The welcome is the add's first publish.
    let published = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = published.clone();
    harness.saro().ds().reject_publishes(move |_| {
        count.set(count.get() + 1);
        count.get() == 1
    });
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax_account])
        .expect_err("the welcome is not published");
    harness.saro().ds().accept_all_publishes();

    harness.process_until(|h| h.raya().group_signers(&convo_id).unwrap().len() == 3);
    assert_eq!(published.get(), 2);
}

/// Saro restarts. Every conversation he created is listed, and only the ones core loads from the
/// store can send.
#[test]
fn every_conversation_is_listed_after_a_restart() {
    const SARO: usize = 0;

    let mut harness = TestHarness::<2>::new(|_, _| {});
    let raya = harness.raya().account();

    let saro = harness.saro();
    let group_v1 = saro
        .create_group_convo_v1(std::slice::from_ref(&raya))
        .unwrap();
    let direct_v1 = saro.create_direct_convo_v1(raya.clone()).unwrap();
    let group_v2 = saro
        .create_group_convo_v2(std::slice::from_ref(&raya), "", "")
        .unwrap();
    let group_v3 = saro
        .create_group_convo_v3(std::slice::from_ref(&raya), "", "")
        .unwrap();
    let direct_v2 = saro.create_direct_convo_v2(raya).unwrap();
    harness.restart(SARO);

    let mut listed = harness.saro().list_all_conversations().unwrap();
    listed.sort();
    let mut created = vec![
        group_v1.clone(),
        direct_v1.clone(),
        group_v2,
        group_v3,
        direct_v2,
    ];
    created.sort();
    assert_eq!(listed, created);
    assert_eq!(
        harness.saro().list_sendable_conversations().unwrap().len(),
        2
    );
    assert!(harness.saro().can_send(&group_v1));
    assert!(harness.saro().can_send(&direct_v1));
}

/// A store written before GroupV1's MLS state moved into it lists GroupV1 conversations with no
/// state behind them. Core still opens, and lists such a conversation without loading it.
#[test]
fn a_record_without_stored_state_is_listed_but_not_loaded() {
    const SARO: usize = 0;
    const CONVO_ID: &str = "00c0ffee";

    let mut harness = TestHarness::<1>::new(|_, _| {});
    let tx = KvTransaction::begin(harness.saro().store()).unwrap();
    tx.scope(Namespace::new("Conversations"), "")
        .put(CONVO_ID.as_bytes(), b"GroupV1")
        .unwrap();
    tx.commit().unwrap();
    harness.restart(SARO);

    assert_eq!(
        harness.saro().list_all_conversations().unwrap(),
        vec![CONVO_ID.to_string()]
    );
    assert!(!harness.saro().can_send(CONVO_ID));
}

#[test]
fn remove_group_signers() {
    // GroupV1 commits in-call: Pax is off Saro's roster as soon as
    // `group_remove_member` returns, and learns it is out when the commit —
    // sealed at the pre-removal epoch — reaches it.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    const MSG: &[u8; 11] = b"Saro to all";

    let mut harness = TestHarness::<3>::new(|_, _| {});

    let (raya_account, pax_account) = (harness.raya().account(), harness.pax().account());

    let convo_id = harness
        .saro()
        .create_group_convo_v1(&[raya_account, pax_account.clone()])
        .expect("Saro create with Raya and Pax");
    harness.process_until(|h| h.raya().convo_count() == 1 && h.pax().convo_count() == 1);

    harness
        .saro()
        .group_remove_participants(&convo_id, &[pax_account])
        .expect("Saro remove Pax");
    assert_eq!(
        harness
            .saro()
            .group_signers(&convo_id)
            .expect("members")
            .len(),
        2
    );

    // Pax applies the commit that ejects it and stops being able to send.
    harness.process_until(|h| !h.pax().can_send(&convo_id));
    assert!(harness.pax().send_content(&convo_id, MSG).is_err());

    // The members left behind are at the same epoch and still exchanging.
    harness.saro().send_content(&convo_id, MSG).expect("send");
    harness.process_until(|h| h.raya().check(&convo_id, MSG));
    assert!(!harness.pax().check(&convo_id, MSG));
}

#[test]
fn remove_group_signer_rejects_a_non_signer() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    let mut harness = TestHarness::<3>::new(|_, _| {});

    let raya_id = harness.raya().account().clone();
    let pax_id = harness.pax().account().clone();
    let saro_id = harness.saro().account().clone();
    let raya_account = harness.raya().account();

    let convo_id = harness
        .saro()
        .create_group_convo_v1(&[raya_account])
        .expect("Saro create with Raya");
    harness.process_until(|h| h.raya().convo_count() == 1);

    let err = harness
        .saro()
        .group_remove_participants(&convo_id, &[pax_id])
        .expect_err("Pax is not a member");
    assert!(matches!(err, ChatError::NotAGroupMember), "{err:?}");

    // MLS has no way to commit your own removal.
    let err = harness
        .saro()
        .group_remove_participants(&convo_id, std::slice::from_ref(&saro_id))
        .expect_err("cannot remove self");
    assert!(matches!(err, ChatError::CannotRemoveSelf), "{err:?}");

    // Naming yourself alongside a removable member removes nobody.
    let err = harness
        .saro()
        .group_remove_participants(&convo_id, &[saro_id, raya_id])
        .expect_err("cannot remove self");
    assert!(matches!(err, ChatError::CannotRemoveSelf), "{err:?}");
    assert_eq!(
        harness
            .saro()
            .group_signers(&convo_id)
            .expect("members")
            .len(),
        2
    );
}

#[test]
fn adding_seated_signers_changes_nothing() {
    let mut harness = TestHarness::<2>::new(|_, _| {});

    let (saro_account, raya_account) = (harness.saro().account(), harness.raya().account());
    let convo_id = harness
        .saro()
        .create_group_convo_v1(std::slice::from_ref(&raya_account))
        .expect("Saro create with Raya");
    harness.process_until(|h| h.raya().convo_count() == 1);

    harness
        .saro()
        .group_add_participants(&convo_id, &[saro_account, raya_account])
        .expect("everyone named is seated");
    assert_eq!(
        harness
            .saro()
            .group_signers(&convo_id)
            .expect("members")
            .len(),
        2
    );
}

#[test]
fn burst_delivered_out_of_order_is_read_whole() {
    let mut harness = TestHarness::<2>::new(|_, _| {});

    let raya_account = harness.raya().account();
    let convo_id = harness
        .saro()
        .create_group_convo_v1(&[raya_account])
        .expect("Saro create with Raya");
    harness.process_until(|h| h.raya().convo_count() == 1);

    let sent: Vec<Vec<u8>> = (0..10).map(|i| format!("m{i}").into_bytes()).collect();
    for msg in &sent {
        harness.saro().send_content(&convo_id, msg).expect("send");
    }

    // The newest message arrives first, the rest after it.
    let mut burst: Vec<_> = std::iter::from_fn(|| harness.raya().ds().poll()).collect();
    burst.rotate_right(1);

    let mut read = Vec::new();
    for (payload, info) in &burst {
        let outcome = harness
            .raya()
            .handle_payload(payload, Some(info))
            .expect("raya reads");
        let PayloadOutcome::Convo(ConvoOutcome { observations, .. }) = &outcome else {
            panic!("expected content, got {outcome:?}");
        };
        let [Observation::Content(content)] = observations.as_slice() else {
            panic!("expected content, got {outcome:?}");
        };
        read.push(content.bytes.clone());
    }
    read.sort();
    assert_eq!(read, sent);
}

use std::collections::HashSet;
use std::time::Duration;

use integration_tests_core::TestHarness;
use libchat::DeliveryService as _;
use libchat::test_support::group_v3_wire;
use libchat::{KvTransaction, Namespace};
use tracing::info;

#[test]
fn groupv3_2way_roundtrip() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();

    const S_M1: &[u8] = b"aaaaa";
    const R_M1: &[u8] = b"Hello";

    // Initialize TestHarness with 2 clients
    let mut harness = TestHarness::<2>::new(|_, _| {});

    //Saro Create Convo
    let particpants = &[harness.raya().account()];
    let convo_id = harness
        .saro()
        .create_group_convo_v3(particpants, "", "")
        .expect("saro create group");

    // Carry the invite through (commit, WelcomeReady, routing to Raya's inbox,
    // accept_welcome); settle until Raya has joined.
    harness.process_until_label("Saro Send", |h| h.raya().convo_count() == 1);

    // Saro sends a message; settle until Raya receives it.
    info!(target: "chat", "Saro -> sending: {S_M1:?}");
    harness
        .saro()
        .send_content(&convo_id, S_M1)
        .expect("saro send");

    harness.process_until(|h| h.raya().check(&convo_id, S_M1));

    // Raya replies; settle until Saro receives it.
    info!(target: "chat", "Raya -> sending:{R_M1:?}");
    harness.raya().send_content(&convo_id, R_M1).unwrap();
    harness.process_until(|h| h.saro().check(&convo_id, R_M1));
}

/// Saro creates a group with Raya and settles until Raya has joined.
fn create_group(harness: &mut TestHarness<2>) -> String {
    let participants = &[harness.raya().account()];
    let convo_id = harness
        .saro()
        .create_group_convo_v3(participants, "", "")
        .expect("saro create group");
    harness.process_until_label("Raya join", |h| h.raya().convo_count() == 1);
    convo_id
}

/// Saro's group keeps its SDS channel in the group's scope: his message in the log, and the rest of
/// the channel beside it.
#[test]
fn groupv3_keeps_its_sds_channel_in_the_groups_scope() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);
    let message_id = harness.saro().send_content(&convo_id, b"logged").unwrap();

    let tx = KvTransaction::begin(harness.saro().store()).unwrap();
    let kv = tx.scope(Namespace::new("GroupV3"), &convo_id);
    assert!(kv.get(b"sds/channel").unwrap().is_some());
    let entry = format!("sds/log/{message_id}");
    assert!(kv.get(entry.as_bytes()).unwrap().is_some());
}

/// Saro's store refuses the commit of his send. Core reloads his group from the store, which never
/// logged the message. Raya does not hear it, and Saro's next message does not wait on it.
#[test]
fn groupv3_a_dropped_send_does_not_hold_up_the_next_message() {
    const DROPPED: &[u8] = b"dropped";
    const SENT: &[u8] = b"sent";

    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);

    harness.saro().store().refuse_commits(true);
    harness
        .saro()
        .send_content(&convo_id, DROPPED)
        .expect_err("the store refuses the commit");
    harness.saro().store().refuse_commits(false);

    harness.saro().send_content(&convo_id, SENT).unwrap();
    harness.process_until(|h| h.raya().check(&convo_id, SENT));
    assert!(!harness.raya().check(&convo_id, DROPPED));
}

/// A group core reloads after a dropped transaction keeps the one tick it had.
#[test]
fn groupv3_a_reloaded_group_keeps_one_tick() {
    const SARO: usize = 0;

    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);

    harness.saro().store().refuse_commits(true);
    harness
        .saro()
        .send_content(&convo_id, b"dropped")
        .expect_err("the store refuses the commit");
    harness.saro().store().refuse_commits(false);

    assert_eq!(harness.pending_wakeups(SARO, &convo_id), 1);
}

/// Raya restarts. Her new core loads the group from the store and arms its tick, and she and Saro
/// still hear each other.
#[test]
fn groupv3_a_restarted_member_hears_and_is_heard() {
    const RAYA: usize = 1;

    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);
    harness.restart(RAYA);
    assert_eq!(harness.pending_wakeups(RAYA, &convo_id), 1);

    harness
        .saro()
        .send_content(&convo_id, b"after the restart")
        .unwrap();
    harness.process_until(|h| h.raya().check(&convo_id, b"after the restart"));
    harness
        .raya()
        .send_content(&convo_id, b"heard you")
        .unwrap();
    harness.process_until(|h| h.saro().check(&convo_id, b"heard you"));
}

/// Raya sends, Saro hears her, and Raya restarts. Saro's answer names her message, which SDS
/// ignores when it comes back to her. Her new core holds it in the SDS log, so she hears the answer.
#[test]
fn groupv3_a_restarted_member_hears_an_answer_to_her_own_message() {
    const RAYA: usize = 1;

    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);
    harness.raya().send_content(&convo_id, b"question").unwrap();
    harness.process_until(|h| h.saro().check(&convo_id, b"question"));
    harness.restart(RAYA);

    harness.saro().send_content(&convo_id, b"answer").unwrap();
    harness.process_until(|h| h.raya().check(&convo_id, b"answer"));
}

#[test]
fn groupv3_repeated_content_gets_distinct_ids() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);

    let ids = [
        harness
            .saro()
            .send_content(&convo_id, b"ok")
            .expect("saro send"),
        harness
            .raya()
            .send_content(&convo_id, b"ok")
            .expect("raya send"),
        harness
            .saro()
            .send_content(&convo_id, b"ok")
            .expect("saro send again"),
    ];
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), 3, "{ids:?}");

    // SDS drops a message whose id is already in its log, so with equal ids none would arrive.
    harness.process_until_label("all delivered", |h| {
        h.raya().received_messages().len() == 2 && h.saro().received_messages().len() == 1
    });
}

#[test]
fn groupv3_resend_heals_a_lost_message() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);

    harness
        .saro()
        .send_content(&convo_id, b"m1")
        .expect("saro send m1");
    harness.raya().drop_pending_payloads();
    harness
        .saro()
        .send_content(&convo_id, b"m2")
        .expect("saro send m2");

    // Raya holds m2 until m1 arrives; Saro resends m1 after 60 s without an acknowledgement.
    harness.process(Duration::from_secs(61));
    harness.process_until_label("raya gets both", |h| {
        h.raya().received_messages().len() == 2
    });
    let contents: Vec<&[u8]> = harness
        .raya()
        .received_messages()
        .iter()
        .map(|message| message.contents.as_slice())
        .collect();
    assert_eq!(contents, [b"m1", b"m2"]);
}

/// Saro's store refuses the commit of his message, so the message stays off the wire.
#[test]
fn groupv3_a_send_whose_commit_fails_publishes_nothing() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);
    let mut wire = harness.saro().ds().new_consumer();
    wire.subscribe(&group_v3_wire::delivery_address(&convo_id))
        .expect("subscribe");

    harness.saro().store().refuse_commits(true);
    harness
        .saro()
        .send_content(&convo_id, b"dropped")
        .expect_err("the store refuses the commit");
    assert!(wire.poll().is_none(), "a frame went out before its commit");
}

#[test]
fn groupv3_junk_under_a_real_message_id_does_not_replace_the_message() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);
    let mut wire = harness.saro().ds().new_consumer();
    wire.subscribe(&group_v3_wire::delivery_address(&convo_id))
        .expect("subscribe");

    harness
        .saro()
        .send_content(&convo_id, b"hi")
        .expect("saro send");
    let (sent, _) = wire.poll().expect("saro's message");

    // Raya gets the junk first.
    harness.raya().drop_pending_payloads();
    let junk = group_v3_wire::with_junk_content(&sent, &convo_id).expect("an sds message");
    wire.publish(junk).expect("publish junk");

    // Saro resends after 60 s, unless Raya acknowledged the junk.
    harness.process(Duration::from_secs(61));
    harness.process_until_label("raya gets the message", |h| {
        h.raya().check(&convo_id, b"hi")
    });
}

/// Saro creates a group with Raya and settles until Raya has joined.
fn create_group_for_adds(harness: &mut TestHarness<4>) -> String {
    let participants = &[harness.raya().account()];
    let convo_id = harness
        .saro()
        .create_group_convo_v3(participants, "", "")
        .expect("saro create group");
    harness.process_until_label("Raya join", |h| h.raya().convo_count() == 1);
    convo_id
}

/// Saro adds Pax and restarts before the add is finalized. His new core loads the deferred commit
/// with the Welcome it holds and finalizes it on time, so Pax joins.
#[test]
fn groupv3_an_add_deferred_before_a_restart_lands_after_it() {
    const SARO: usize = 0;

    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);
    let pax = harness.pax().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    harness.restart(SARO);

    harness.process_until_label("Pax join", |h| {
        h.pax().convo_count() == 1 && h.saro().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });
    harness
        .saro()
        .send_content(&convo_id, b"welcome")
        .expect("saro send");
    harness.process_until(|h| {
        h.pax().check(&convo_id, b"welcome") && h.raya().check(&convo_id, b"welcome")
    });
}

#[test]
fn groupv3_members_added_later_receive_the_next_message() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);
    for i in 0..3 {
        harness
            .saro()
            .send_content(&convo_id, format!("m{i}").as_bytes())
            .expect("saro send");
    }
    harness.process_until(|h| h.raya().received_messages().len() == 3);

    let pax = harness.pax().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    harness.process_until_label("Pax join", |h| {
        h.pax().convo_count() == 1 && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });
    // Pax, a joiner, sends and then invites in turn.
    harness
        .pax()
        .send_content(&convo_id, b"p1")
        .expect("pax send p1");
    harness.process_until(|h| h.saro().check(&convo_id, b"p1") && h.raya().check(&convo_id, b"p1"));
    let mira = harness.mira().account();
    harness
        .pax()
        .group_add_participants(&convo_id, &[mira])
        .expect("pax adds mira");
    harness.process_until_label("Saro and Raya apply both adds", |h| {
        h.mira().convo_count() == 1
            && h.saro().group_signers(&convo_id).map_or(0, |s| s.len()) == 4
            && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 4
    });

    // Both name m0..m2 and p1: the newcomers received none of m0..m2, and Mira not p1 either.
    harness
        .saro()
        .send_content(&convo_id, b"from saro")
        .expect("saro send");
    harness
        .raya()
        .send_content(&convo_id, b"from raya")
        .expect("raya send");
    harness.process_until_label("newcomers get both", |h| {
        h.pax().check(&convo_id, b"from saro")
            && h.pax().check(&convo_id, b"from raya")
            && h.mira().check(&convo_id, b"from saro")
            && h.mira().check(&convo_id, b"from raya")
    });
}

#[test]
fn groupv3_resend_heals_a_lost_commit() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let pax = harness.pax().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    harness.raya().drop_pending_payloads();
    harness.process_until_label("Pax join", |h| h.pax().convo_count() == 1);

    // Pax's first sync, due 30 s on, reaches Saro without naming the commit that added Pax, so
    // the commit stays unacknowledged and Saro resends it 60 s after sending it.
    harness.process(Duration::from_secs(31));
    harness.process(Duration::from_secs(31));
    harness.process_until_label("Raya applies the add", |h| {
        h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });
}

#[test]
fn groupv3_an_invite_is_pending_until_its_commit_lands() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let pax = harness.pax().account();
    let pax_signer = harness.pax().signer_key();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    let pending: Vec<_> = harness
        .saro()
        .group_pending_signers(&convo_id)
        .expect("saro pending")
        .into_iter()
        .map(|signer| signer.signer)
        .collect();
    assert_eq!(pending, [pax_signer]);

    harness.process_until_label("Saro applies the add", |h| {
        h.saro().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });
    assert!(
        harness
            .saro()
            .group_pending_signers(&convo_id)
            .expect("saro pending")
            .is_empty()
    );
}

#[test]
fn groupv3_joiner_fetches_what_was_sent_while_its_invite_was_in_flight() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let pax = harness.pax().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    // Sent before Saro applies the add, m1 would be in an epoch Pax never joins.
    harness.process_until_label("Saro and Raya apply the add", |h| {
        h.saro().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
            && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });
    // Out before Pax has the invite, so before Pax subscribes: it never reaches Pax live.
    assert_eq!(harness.pax().convo_count(), 0);
    harness
        .saro()
        .send_content(&convo_id, b"m1")
        .expect("saro send");
    harness.process_until_label("Pax join", |h| {
        h.pax().convo_count() == 1 && h.raya().check(&convo_id, b"m1")
    });
    // Raya's reply names m1, which acknowledges it, so Saro never resends it.
    harness
        .raya()
        .send_content(&convo_id, b"r1")
        .expect("raya send");
    harness.process_until_label("Pax gets both", |h| {
        h.pax().check(&convo_id, b"m1") && h.pax().check(&convo_id, b"r1")
    });
}

#[test]
fn groupv3_member_fetches_a_lost_message_another_member_names() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let pax = harness.pax().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    harness.process_until_label("Pax join", |h| {
        h.pax().convo_count() == 1 && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });

    harness
        .saro()
        .send_content(&convo_id, b"m1")
        .expect("saro send");
    harness.raya().drop_pending_payloads();
    harness.process_until_label("Pax gets m1", |h| h.pax().check(&convo_id, b"m1"));
    // Pax's reply names m1, which acknowledges it, so Saro never resends it.
    harness
        .pax()
        .send_content(&convo_id, b"p1")
        .expect("pax send");
    harness.process_until_label("Raya gets both", |h| {
        h.raya().check(&convo_id, b"m1") && h.raya().check(&convo_id, b"p1")
    });
}

#[test]
fn groupv3_member_fetches_a_lost_message_only_its_sender_names() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);

    harness
        .saro()
        .send_content(&convo_id, b"m1")
        .expect("saro send m1");
    harness.raya().drop_pending_payloads();
    // m2 names m1 by the hint Saro kept after publishing it.
    harness
        .saro()
        .send_content(&convo_id, b"m2")
        .expect("saro send m2");

    // A minute at most, which runs out before Saro's resend of m1 can arrive.
    harness.process_until_within("raya gets both", Duration::from_mins(1), |h| {
        h.raya().received_messages().len() == 2
    });
    let contents: Vec<&[u8]> = harness
        .raya()
        .received_messages()
        .iter()
        .map(|message| message.contents.as_slice())
        .collect();
    assert_eq!(contents, [b"m1", b"m2"]);
}

#[test]
fn groupv3_two_commits_for_one_epoch_do_not_fork() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    // Saro and Raya each commit before receiving the other's.
    let pax = harness.pax().account();
    let mira = harness.mira().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    harness
        .raya()
        .group_add_participants(&convo_id, &[mira])
        .expect("raya adds mira");
    harness.process_until_label("Saro and Raya apply a commit", |h| {
        h.saro().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
            && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });

    // Members that applied different commits have different signers and cannot read each other.
    assert_eq!(
        harness
            .saro()
            .group_signers(&convo_id)
            .expect("saro signers"),
        harness
            .raya()
            .group_signers(&convo_id)
            .expect("raya signers"),
    );
    harness
        .saro()
        .send_content(&convo_id, b"from saro")
        .expect("saro send");
    harness
        .raya()
        .send_content(&convo_id, b"from raya")
        .expect("raya send");
    harness.process_until_label("Saro and Raya get both", |h| {
        h.saro().check(&convo_id, b"from raya") && h.raya().check(&convo_id, b"from saro")
    });
}

#[test]
fn groupv3_member_fetches_a_lost_message_by_an_id_learned_after_its_send() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);
    harness.saro().report_delivery_ids_late();

    harness
        .saro()
        .send_content(&convo_id, b"m1")
        .expect("saro send m1");
    harness.raya().drop_pending_payloads();
    // Saro's delivery service reports m1's id after the send, and m2 names m1 by it.
    harness.saro().handle_delivery_reports();
    harness
        .saro()
        .send_content(&convo_id, b"m2")
        .expect("saro send m2");

    // A minute at most, which runs out before Saro's resend of m1 can arrive.
    harness.process_until_within("raya gets both", Duration::from_mins(1), |h| {
        h.raya().received_messages().len() == 2
    });
    let contents: Vec<&[u8]> = harness
        .raya()
        .received_messages()
        .iter()
        .map(|message| message.contents.as_slice())
        .collect();
    assert_eq!(contents, [b"m1", b"m2"]);
}

/// Raya receives Saro's second add before it finalizes the first,
/// and still ends in the same epoch key as Saro.
#[test]
fn groupv3_later_commit_finalizes_the_deferred_commit_at_once() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let pax = harness.pax().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    harness.raya().drop_pending_payloads();
    // Raya got the add from Saro's resend, 60 s late, so still defers it.
    harness.process_until_label("Pax join", |h| h.pax().convo_count() == 1);
    assert_eq!(
        harness
            .raya()
            .group_signers(&convo_id)
            .expect("raya signers")
            .len(),
        2
    );

    // Saro's next add reaches Raya while Raya still defers the first.
    let mira = harness.mira().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[mira])
        .expect("saro adds mira");
    harness.process_until_within("Raya applies the first add", Duration::from_secs(5), |h| {
        h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });
    harness.process_until_label("Raya applies the second add", |h| {
        h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 4
    });

    assert_eq!(
        harness
            .saro()
            .group_signers(&convo_id)
            .expect("saro signers"),
        harness
            .raya()
            .group_signers(&convo_id)
            .expect("raya signers"),
    );
    harness
        .saro()
        .send_content(&convo_id, b"from saro")
        .expect("saro send");
    harness
        .raya()
        .send_content(&convo_id, b"from raya")
        .expect("raya send");
    harness.process_until_label("Saro and Raya get both", |h| {
        h.saro().check(&convo_id, b"from raya") && h.raya().check(&convo_id, b"from saro")
    });
}

#[test]
fn groupv3_member_four_commits_behind_catches_up_without_waiting() {
    const SARO: usize = 0;
    const RAYA: usize = 1;
    let mut harness = TestHarness::<6>::new(|_, _| {});
    let raya = harness.client(RAYA).account();
    let convo_id = harness
        .client_mut(SARO)
        .create_group_convo_v3(&[raya], "", "")
        .expect("saro create group");
    harness.process_until_label("Raya join", |h| h.client(RAYA).convo_count() == 1);

    // Saro makes four adds, finalizing each after 120 s. Raya loses everything sent meanwhile.
    for joiner in 2..6 {
        let account = harness.client(joiner).account();
        harness
            .client_mut(SARO)
            .group_add_participants(&convo_id, &[account])
            .expect("saro adds");
        for _ in 0..121 {
            harness.client_mut(RAYA).drop_pending_payloads();
            harness.process(Duration::from_secs(1));
        }
    }
    harness.client_mut(RAYA).drop_pending_payloads();
    let signers = |h: &mut TestHarness<6>, i| {
        h.client(i)
            .group_signers(&convo_id)
            .map_or(0, |signers| signers.len())
    };
    assert_eq!(signers(&mut harness, SARO), 6);
    assert_eq!(signers(&mut harness, RAYA), 2);

    // m1 makes Raya fetch the four lost commits. It opens only after Raya finalizes all four.
    harness
        .client_mut(SARO)
        .send_content(&convo_id, b"m1")
        .expect("saro send");
    harness.process_until_within("Raya catches up", Duration::from_secs(10), |h| {
        signers(h, RAYA) == 6 && h.client(RAYA).check(&convo_id, b"m1")
    });
}

#[test]
fn groupv3_removed_member() {
    const M: &[u8] = b"after";
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let pax = harness.pax().account();
    harness
        .saro()
        .group_add_participants(&convo_id, std::slice::from_ref(&pax))
        .expect("saro adds pax");
    harness.process_until_label("Pax join", |h| {
        h.pax().convo_count() == 1 && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });

    harness
        .saro()
        .group_remove_participants(&convo_id, &[pax])
        .expect("saro removes pax");
    harness.process_until_label("Saro and Raya apply the removal", |h| {
        h.saro().group_signers(&convo_id).map_or(0, |s| s.len()) == 2
            && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 2
    });

    // The remaining members share the new epoch.
    harness
        .saro()
        .send_content(&convo_id, M)
        .expect("saro send");
    harness.process_until_label("Raya receives", |h| h.raya().check(&convo_id, M));

    assert!(!harness.pax().can_send(&convo_id));
    assert!(!harness.pax().check(&convo_id, M));
}

/// Saro adds a member and finalizes the add alone. Raya missed it and makes her own add. Then she
/// gets Saro's add, sees from header that it was finalized, and finalizes it too. Both end in
/// the same state, and Raya's add is dropped.
///
/// Before, Raya took the lowest fingerprint, which forked whenever her own add was the lower one.
#[test]
fn groupv3_two_commits_do_not_fork_when_one_was_finalized_alone() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let pax = harness.pax().account();
    let mira = harness.mira().account();
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    // Saro finalizes his add alone: Raya gets nothing from him meanwhile.
    for _ in 0..121 {
        harness.raya().drop_pending_payloads();
        harness.process(Duration::from_secs(1));
    }
    harness.raya().drop_pending_payloads();
    let saro_signers = harness.saro().group_signers(&convo_id);
    assert_eq!(saro_signers.map_or(0, |s| s.len()), 3);

    // Raya, still behind, makes her own add. Saro never gets it.
    harness
        .raya()
        .group_add_participants(&convo_id, std::slice::from_ref(&mira))
        .expect("raya adds mira");
    harness.saro().drop_pending_payloads();
    let raya_signers = harness.raya().group_signers(&convo_id);
    assert_eq!(raya_signers.map_or(0, |s| s.len()), 2);

    // Saro's message makes Raya fetch his add, and reports his state.
    harness
        .saro()
        .send_content(&convo_id, b"m1")
        .expect("saro send");
    harness.process_until_within("Raya follows Saro", Duration::from_secs(10), |h| {
        h.raya().check(&convo_id, b"m1")
    });
    assert_eq!(
        harness
            .saro()
            .group_signers(&convo_id)
            .expect("saro signers"),
        harness
            .raya()
            .group_signers(&convo_id)
            .expect("raya signers"),
    );
}

/// Each member's MLS state lands in the store under the conversation's scope,
/// and the key package Raya joined with stays under her signer.
#[test]
fn mls_state_is_stored_in_the_conversation_scope() {
    let mut h = TestHarness::<2>::new(|_, _| {});
    let raya = [h.raya().account()];
    let convo = h.saro().create_group_convo_v3(&raya, "", "").unwrap();
    h.process_until(|h| h.raya().convo_count() == 1);

    for member in 0..2 {
        assert!(!h.client(member).stored("GroupV3", &convo).is_empty());
    }
    let raya_signer = h.raya().signer_key().to_string();
    assert!(!h.raya().stored("KeyPackages", &raya_signer).is_empty());
}

use std::collections::HashSet;
use std::time::Duration;

use integration_tests_core::TestHarness;
use libchat::DeliveryService as _;
use libchat::test_support::group_v3_wire;
use libchat::{
    DebugEvent, DeliveryInfo, DeliveryMsgId, KvTransaction, Namespace, Observation, PayloadOutcome,
};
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

/// Pax, a member, re-encrypts junk under Saro's real header. Raya must drop it on the message id
/// and still get Saro's message, once.
#[test]
fn groupv3_member_junk_under_a_real_message_id_does_not_replace_the_message() {
    let mut harness = TestHarness::<3>::new(|_, _| {});
    let members = [harness.raya().account(), harness.pax().account()];
    let convo_id = harness
        .saro()
        .create_group_convo_v3(&members, "", "")
        .expect("saro create group");
    harness.process_until_label("Raya and Pax join", |h| {
        h.raya().convo_count() == 1 && h.pax().convo_count() == 1
    });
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
    let junk = harness
        .pax()
        .group_forge_content(&convo_id, &sent)
        .expect("pax forges the content");
    wire.publish(junk).expect("publish junk");

    // Saro resends after 60 s, unless Raya acknowledged the junk.
    harness.process(Duration::from_secs(61));
    harness.process_until_label("raya gets the message", |h| {
        h.raya().check(&convo_id, b"hi")
    });
    harness.process(Duration::from_secs(61));
    let received = harness
        .raya()
        .received_messages()
        .iter()
        .filter(|m| m.contents.as_slice() == b"hi" || m.contents.as_slice() == b"junk")
        .count();
    assert_eq!(received, 1, "raya gets saro's message once, and no junk");
}

/// Saro, alone in the group, sends a message nobody acknowledges, then adds Raya and Pax. Its
/// resends keep the header encrypted under the key of the epoch it was sent in, so Pax, who joins
/// two epochs later, cannot decrypt it.
#[test]
fn groupv3_a_resend_keeps_the_key_of_the_epoch_it_was_sent_in() {
    const PAX: usize = 2;
    let opened = OpenedHeaders::default();
    let record = opened.clone();
    let mut harness = TestHarness::<3>::new(move |client, outcome| {
        let PayloadOutcome::Convo(outcome) = outcome else {
            return;
        };
        for observation in outcome.observations {
            if let Observation::Debug(DebugEvent::SdsReceived { message_id, .. }) = observation {
                record
                    .borrow_mut()
                    .push((client.signer_key(), message_id.to_string()));
            }
        }
    });
    // Saro starts alone, so nobody acknowledges its message.
    let convo_id = harness
        .saro()
        .create_group_convo_v3(&[], "", "")
        .expect("saro create group");
    let mut wire = harness.saro().ds().new_consumer();
    wire.subscribe(&group_v3_wire::delivery_address(&convo_id))
        .expect("subscribe");

    let hi = harness
        .saro()
        .send_content(&convo_id, b"hi")
        .expect("saro send")
        .to_string();
    let (sent, _) = wire.poll().expect("saro's message");

    for (joiner, members) in [(1, 2), (PAX, 3)] {
        let account = harness.client(joiner).account();
        harness
            .saro()
            .group_add_participants(&convo_id, &[account])
            .expect("saro adds");
        harness.process_until_label("the joiner joins", |h| h.client(joiner).convo_count() == 1);
        harness.process_until_label("saro applies the add", |h| {
            h.saro().group_signers(&convo_id).map_or(0, |s| s.len()) == members
        });
    }
    // Only resends after Pax joined count. One step at a time, so each resend is delivered.
    while wire.poll().is_some() {}
    for _ in 0..130 {
        harness.process(Duration::from_secs(1));
    }

    let mut copies = 0;
    while let Some((data, _)) = wire.poll() {
        copies += usize::from(data == sent);
    }
    assert!(
        copies >= 1,
        "saro resent the message as first sent after pax joined"
    );
    let pax = harness.client(PAX).signer_key();
    assert!(
        !opened
            .borrow()
            .iter()
            .any(|(who, id)| *who == pax && *id == hi),
        "pax decrypted a header encrypted before it joined"
    );
}

/// Raya's delivery service names Saro's message with an 8 KiB id. Raya must not copy it into her
/// own headers, or none of her later messages would encrypt.
#[test]
fn groupv3_an_oversized_delivery_id_does_not_stop_later_sends() {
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
    harness.raya().drop_pending_payloads();
    let long_id = DeliveryInfo {
        delivery_msg_id: DeliveryMsgId::from(vec![7; 8 * 1024]),
    };
    harness
        .raya()
        .handle_payload(&sent, Some(&long_id))
        .expect("raya takes saro's message");

    harness
        .raya()
        .send_content(&convo_id, b"reply")
        .expect("raya still sends");
    harness.process_until_label("saro gets the reply", |h| {
        h.saro().check(&convo_id, b"reply")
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

/// A second add while the first awaits finalization is refused, so it cannot replace the first.
#[test]
fn groupv3_add_while_a_commit_is_pending_is_refused() {
    let mut harness = TestHarness::<4>::new(|_, _| {});
    let convo_id = create_group_for_adds(&mut harness);

    let (pax, mira) = (harness.pax().account(), harness.mira().account());
    harness
        .saro()
        .group_add_participants(&convo_id, &[pax])
        .expect("saro adds pax");
    assert!(
        harness
            .saro()
            .group_add_participants(&convo_id, &[mira])
            .is_err()
    );

    harness.process_until_label("Pax join", |h| {
        h.pax().convo_count() == 1 && h.raya().group_signers(&convo_id).map_or(0, |s| s.len()) == 3
    });
    assert_eq!(
        harness
            .saro()
            .group_signers(&convo_id)
            .expect("saro signers")
            .len(),
        3
    );
    assert_eq!(harness.mira().convo_count(), 0);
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
    let mira = harness.mira().account();
    assert!(
        harness
            .pax()
            .group_add_participants(&convo_id, &[mira])
            .is_err()
    );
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

#[test]
fn groupv3_sds_header_is_encrypted_on_the_wire() {
    let mut harness = TestHarness::<2>::new(|_, _| {});
    let convo_id = create_group(&mut harness);
    let mut wire = harness.saro().ds().new_consumer();
    wire.subscribe(&group_v3_wire::delivery_address(&convo_id))
        .expect("subscribe");

    let message_id = harness
        .saro()
        .send_content(&convo_id, b"hi")
        .expect("saro send");
    let (sent, _) = wire.poll().expect("saro's message");

    // The SDS header's own fields, as text. The GroupV3 header still carries the raw signer key.
    let signer = harness.saro().signer_key().to_string();
    let contains = |needle: &str| sent.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(!contains(&message_id.to_string()), "message id on the wire");
    assert!(!contains(&signer), "sender id on the wire");
    harness.process_until_label("raya still reads it", |h| h.raya().check(&convo_id, b"hi"));
}

/// Every `(signer, message id)` whose SDS header that signer opened.
type OpenedHeaders = std::rc::Rc<std::cell::RefCell<Vec<(libchat::SignerKey, String)>>>;

/// Pax is removed at epoch R. Keys derive LAG = 4 epochs ahead, so Pax reads the headers of
/// epochs R to R + 3 and none after.
#[test]
fn groupv3_removed_member_stops_reading_headers_lag_epochs_later() {
    const SARO: usize = 0;
    const PAX: usize = 2;
    let opened = OpenedHeaders::default();
    let record = opened.clone();
    let mut harness = TestHarness::<7>::new(move |client, outcome| {
        let PayloadOutcome::Convo(outcome) = outcome else {
            return;
        };
        for observation in outcome.observations {
            if let Observation::Debug(DebugEvent::SdsReceived { message_id, .. }) = observation {
                record
                    .borrow_mut()
                    .push((client.signer_key(), message_id.to_string()));
            }
        }
    });
    let raya = harness.client(1).account();
    let pax = harness.client(PAX).account();
    let convo_id = harness
        .client_mut(SARO)
        .create_group_convo_v3(&[raya, pax.clone()], "", "")
        .expect("saro create group");
    harness.process_until_label("Raya and Pax join", |h| {
        h.client(1).convo_count() == 1 && h.client(PAX).convo_count() == 1
    });
    let members = |h: &mut TestHarness<7>| {
        h.client(SARO)
            .group_signers(&convo_id)
            .map_or(0, |s| s.len())
    };

    harness
        .client_mut(SARO)
        .group_remove_participants(&convo_id, &[pax])
        .expect("saro removes pax");
    harness.process_until_label("Saro applies the removal", |h| members(h) == 2);

    // One message at each epoch from R to R + 4, with an add between each.
    let mut sent = Vec::new();
    for joiner in 3..=7 {
        let id = harness
            .client_mut(SARO)
            .send_content(&convo_id, format!("m{joiner}").as_bytes())
            .expect("saro send");
        harness.process(Duration::from_secs(1));
        sent.push(id.to_string());
        if joiner == 7 {
            break;
        }
        let account = harness.client(joiner).account();
        harness
            .client_mut(SARO)
            .group_add_participants(&convo_id, &[account])
            .expect("saro adds");
        harness.process_until_label("Saro applies the add", |h| members(h) == joiner);
    }

    let pax_key = harness.client(PAX).signer_key();
    let opened = opened.borrow();
    let readable: Vec<bool> = sent
        .iter()
        .map(|id| {
            opened
                .iter()
                .any(|(signer, opened)| *signer == pax_key && opened == id)
        })
        .collect();
    assert_eq!(readable, [true, true, true, true, false]);
}

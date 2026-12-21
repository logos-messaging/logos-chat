use std::time::Duration;

use components::LocalBroadcaster;
use integration_tests_core::TestHarness;
use libchat::DeliveryService as _;
use libchat::test_support::group_v3_wire;

fn group_of_saro_and_raya() -> (TestHarness<3>, String) {
    let mut h = TestHarness::<3>::new(|_, _| {});
    let raya = [h.raya().account()];
    let convo = h.saro().create_group_convo_v3(&raya, "", "").unwrap();
    h.process_until(|h| h.raya().convo_count() == 1);
    (h, convo)
}

/// A consumer of the shared wire that sees every frame published to `convo_id`
/// from now on.
fn watch<const N: usize>(h: &mut TestHarness<N>, convo_id: &str) -> LocalBroadcaster {
    let mut wire = h.client_mut(0).ds().new_consumer();
    wire.subscribe(&group_v3_wire::delivery_address(convo_id))
        .expect("subscribe");
    wire
}

fn drain(wire: &mut LocalBroadcaster) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| wire.poll().map(|(data, _)| data)).collect()
}

/// Steps virtual time past the commit finalization delay, so every pending
/// commit is merged (or dropped) and its Welcomes and beacons are out.
fn settle<const N: usize>(h: &mut TestHarness<N>) {
    for _ in 0..125 {
        h.process(Duration::from_secs(1));
    }
}

fn commits(frames: &[Vec<u8>]) -> usize {
    frames
        .iter()
        .filter(|f| group_v3_wire::is_commit(f))
        .count()
}

/// Saro and Raya each add Pax in the same epoch, and neither hears the other's
/// commit before finalizing its own, so each moves to a different next epoch
/// and neither can read the other's. Pax joins Saro's branch first.
fn fork<const N: usize>(h: &mut TestHarness<N>, convo: &str) {
    let pax = [h.client(2).account()];
    for i in 0..2 {
        h.client_mut(i)
            .ds()
            .reject_publishes(|e| group_v3_wire::is_commit(&e.data));
    }
    h.client_mut(0).group_add_participants(convo, &pax).unwrap();
    h.client_mut(1).group_add_participants(convo, &pax).unwrap();
    h.tolerate_inbound_errors();
    settle(h);
    for i in 0..2 {
        h.client_mut(i).ds().accept_all_publishes();
    }
    settle(h);
}

#[test]
fn a_forked_member_is_readded_once_and_everyone_hears_each_other() {
    let (mut h, convo) = group_of_saro_and_raya();
    fork(&mut h, &convo);

    h.saro().send_content(&convo, b"lost").unwrap();
    h.process(Duration::from_secs(1));
    assert!(
        !h.raya().check(&convo, b"lost"),
        "the group should be forked"
    );

    let mut wire = watch(&mut h, &convo);
    let asked = h.raya().group_request_readd(&convo).unwrap();
    assert!(
        asked > 0,
        "Raya heard Saro's beacon, so has a branch to ask"
    );
    h.process(Duration::from_secs(2));
    assert_eq!(commits(&drain(&mut wire)), 1, "exactly one repair");
    // Saro merges the repair before she sends, whoever answered.
    settle(&mut h);
    h.saro().send_content(&convo, b"welcome back").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"welcome back"));
    h.raya().send_content(&convo, b"thanks").unwrap();
    h.process_until(|h| h.saro().check(&convo, b"thanks"));

    // Raya's Welcome to Pax arrived second, unasked, and must not have moved
    // Pax off Saro's branch.
    h.process_until(|h| h.pax().check(&convo, b"welcome back"));
}

/// The replaced group's subscription and tick carry over to the new one.
#[test]
fn a_readd_keeps_one_tick() {
    const RAYA: usize = 1;
    let (mut h, convo) = group_of_saro_and_raya();
    fork(&mut h, &convo);
    assert_eq!(h.pending_wakeups(RAYA, &convo), 1);

    h.raya().group_request_readd(&convo).unwrap();
    // The repair is merged once finalized, before Saro sends.
    settle(&mut h);
    h.saro().send_content(&convo, b"welcome back").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"welcome back"));

    assert_eq!(h.pending_wakeups(RAYA, &convo), 1);
}

/// After the fork Mira joins Saro's branch and commits last. Raya never knew
/// her and would refuse her Welcome, so Raya names a member she does know.
#[test]
fn the_answerer_is_one_the_asker_knows() {
    const SARO: usize = 0;
    const RAYA: usize = 1;
    const MIRA: usize = 3;
    const NOOR: usize = 4;
    let mut h = TestHarness::<5>::new(|_, _| {});
    let raya = [h.client(RAYA).account()];
    let convo = h
        .client_mut(SARO)
        .create_group_convo_v3(&raya, "", "")
        .unwrap();
    h.process_until(|h| h.client(RAYA).convo_count() == 1);
    fork(&mut h, &convo);

    let mira = [h.client(MIRA).account()];
    h.client_mut(SARO)
        .group_add_participants(&convo, &mira)
        .unwrap();
    h.process_until(|h| h.client(MIRA).convo_count() == 1);
    let noor = [h.client(NOOR).account()];
    h.client_mut(MIRA)
        .group_add_participants(&convo, &noor)
        .unwrap();
    h.process_until(|h| h.client(NOOR).convo_count() == 1);
    h.process(Duration::from_secs(1));

    assert!(h.client_mut(RAYA).group_request_readd(&convo).unwrap() > 0);
    // The repair is merged once finalized, before Saro sends.
    settle(&mut h);
    h.client_mut(SARO)
        .send_content(&convo, b"welcome back")
        .unwrap();
    h.process_until(|h| h.client(RAYA).check(&convo, b"welcome back"));
}

#[test]
fn without_a_fork_there_is_no_branch_to_ask() {
    let (mut h, convo) = group_of_saro_and_raya();
    h.saro().send_content(&convo, b"hello").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"hello"));

    assert_eq!(h.raya().group_request_readd(&convo).unwrap(), 0);
}

/// Anyone who saw a beacon can seal to it, but only the named member can sign.
#[test]
fn an_unsigned_request_changes_nothing() {
    let (mut h, convo) = group_of_saro_and_raya();
    let mut wire = watch(&mut h, &convo);
    let pax = [h.pax().account()];
    h.saro().group_add_participants(&convo, &pax).unwrap();
    h.process_until(|h| h.pax().convo_count() == 1);
    h.process(Duration::from_secs(1));

    let saro = h.saro().signer_key();
    let beacon = drain(&mut wire)
        .into_iter()
        .find(|f| group_v3_wire::beacon_signed_by(f, &convo, &saro).is_some())
        .expect("Saro's beacon");
    let raya = h.raya().signer_key();
    let forged =
        group_v3_wire::unsigned_readd(&beacon, &convo, &raya, "00000000000000").expect("sealed");
    wire.publish(forged).unwrap();
    h.process(Duration::from_secs(2));

    assert_eq!(commits(&drain(&mut wire)), 0);
}

/// Saro repairs Raya, then Pax commits and so answers the next epoch. A copy of
/// Raya's old request, republished by anyone, must not remove her again.
#[test]
fn a_replayed_request_does_not_remove_a_repaired_member() {
    let mut h = TestHarness::<4>::new(|_, _| {});
    let raya = [h.raya().account()];
    let convo = h.saro().create_group_convo_v3(&raya, "", "").unwrap();
    h.process_until(|h| h.raya().convo_count() == 1);
    fork(&mut h, &convo);

    let mut wire = h.client_mut(0).ds().new_consumer();
    wire.subscribe(&group_v3_wire::delivery_address(&convo))
        .expect("subscribe");
    h.raya().group_request_readd(&convo).unwrap();
    h.process(Duration::from_secs(2));
    let request: Vec<_> = drain(&mut wire)
        .into_iter()
        .filter(|f| group_v3_wire::is_sealed(f))
        .collect();
    assert!(!request.is_empty());
    settle(&mut h);

    let mira = [h.mira().account()];
    h.pax().group_add_participants(&convo, &mira).unwrap();
    h.process_until(|h| h.mira().convo_count() == 1);
    h.process(Duration::from_secs(1));
    drain(&mut wire);

    for data in request {
        let delivery_address = group_v3_wire::delivery_address(&convo);
        wire.publish(libchat::AddressedEnvelope {
            delivery_address,
            data,
        })
        .unwrap();
    }
    h.process(Duration::from_secs(2));
    assert_eq!(commits(&drain(&mut wire)), 0, "the replay caused a repair");

    h.saro().send_content(&convo, b"still here").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"still here"));
}

/// Asking again before the first answer lands must reach the same answerer,
/// or two members repair the same epoch and fork the group again.
#[test]
fn asking_twice_before_an_answer_gets_one_repair() {
    let (mut h, convo) = group_of_saro_and_raya();
    fork(&mut h, &convo);

    let mut wire = watch(&mut h, &convo);
    assert_eq!(h.raya().group_request_readd(&convo).unwrap(), 1);
    assert_eq!(h.raya().group_request_readd(&convo).unwrap(), 1);
    h.process(Duration::from_secs(2));

    assert_eq!(commits(&drain(&mut wire)), 1, "exactly one repair");
}

/// Raya names Saro and Pax in key order. The first misses the request: asking
/// again changes nothing, and only a retry reaches the other, who repairs.
/// Pax repairs Raya unasked. The Welcome must not replace her group.
#[test]
fn an_unasked_welcome_does_not_replace_a_group() {
    let (mut h, convo) = group_of_saro_and_raya();
    fork(&mut h, &convo);
    let raya = h.raya().signer_key();
    h.pax().group_force_readd(&convo, &raya).unwrap();
    settle(&mut h);

    h.saro().send_content(&convo, b"unasked").unwrap();
    h.process(Duration::from_secs(2));
    assert!(
        !h.raya().check(&convo, b"unasked"),
        "Raya's group was replaced"
    );
}

/// Raya asks, but neither Saro nor Pax hears it. A Welcome that comes after
/// she stopped waiting must not replace her group.
#[test]
fn a_welcome_after_the_wait_is_refused() {
    let (mut h, convo) = group_of_saro_and_raya();
    fork(&mut h, &convo);
    assert_eq!(h.raya().group_request_readd(&convo).unwrap(), 1);
    h.saro().drop_pending_payloads();
    h.pax().drop_pending_payloads();
    for _ in 0..3 {
        settle(&mut h);
    }

    let raya = h.raya().signer_key();
    h.pax().group_force_readd(&convo, &raya).unwrap();
    settle(&mut h);
    h.saro().send_content(&convo, b"too late").unwrap();
    h.process(Duration::from_secs(2));
    assert!(
        !h.raya().check(&convo, b"too late"),
        "Raya's group was replaced"
    );
}

/// Saro removes and re-adds Raya, who is on his branch. She waits for the
/// commit to be finalized like any other, rather than leaving at once.
#[test]
fn a_commit_that_removes_us_waits_for_finality() {
    let (mut h, convo) = group_of_saro_and_raya();
    h.tolerate_inbound_errors();
    let raya = h.raya().signer_key();
    h.saro().group_force_readd(&convo, &raya).unwrap();
    // Delivered, with no time for any commit to be finalized.
    h.process(Duration::ZERO);

    assert!(h.raya().send_content(&convo, b"still here").is_ok());
}

#[test]
fn a_retry_reaches_the_next_member() {
    const SARO: usize = 0;
    const PAX: usize = 2;
    let (mut h, convo) = group_of_saro_and_raya();
    fork(&mut h, &convo);
    let first = if h.saro().signer_key().as_bytes() < h.pax().signer_key().as_bytes() {
        SARO
    } else {
        PAX
    };

    let mut wire = watch(&mut h, &convo);
    for _ in 0..2 {
        h.raya().group_request_readd(&convo).unwrap();
        h.client_mut(first).drop_pending_payloads();
        h.process(Duration::from_secs(2));
    }
    assert_eq!(commits(&drain(&mut wire)), 0, "only the first may answer");

    h.raya().group_retry_readd(&convo).unwrap();
    h.client_mut(first).drop_pending_payloads();
    h.process(Duration::from_secs(2));
    assert_eq!(commits(&drain(&mut wire)), 1, "the second repairs");

    // Saro hears Pax's repair, and merges it once it is finalized.
    settle(&mut h);
    h.saro().send_content(&convo, b"welcome back").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"welcome back"));
}

/// After the fork Raya adds Mira, so her branch is an epoch ahead of Saro's.
/// Saro's branch has more signers at the fork, so Raya is the one who moves:
/// asking from ahead must still reach it, and Saro's ask must not.
#[test]
fn a_fork_whose_branches_drift_apart_is_repaired() {
    let mut h = TestHarness::<4>::new(|_, _| {});
    let raya = [h.raya().account()];
    let convo = h.saro().create_group_convo_v3(&raya, "", "").unwrap();
    h.process_until(|h| h.raya().convo_count() == 1);
    fork(&mut h, &convo);
    let mira = [h.mira().account()];
    h.raya().group_add_participants(&convo, &mira).unwrap();
    settle(&mut h);

    let mut wire = watch(&mut h, &convo);
    assert_eq!(h.saro().group_request_readd(&convo).unwrap(), 1);
    h.process(Duration::from_secs(2));
    assert_eq!(commits(&drain(&mut wire)), 0, "Saro's branch stays");

    assert_eq!(h.raya().group_request_readd(&convo).unwrap(), 1);
    h.process(Duration::from_secs(2));
    assert_eq!(commits(&drain(&mut wire)), 1, "exactly one repair");

    settle(&mut h);
    h.saro().send_content(&convo, b"welcome back").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"welcome back"));
}

/// After the fork Saro's branch adds Mira, and Raya's adds two members of its
/// own. Each side knows only its own joiners: counting them, each would think
/// itself the stronger. Counting members from before the fork, both see Saro
/// and Pax against Raya, so only Raya asks and only Raya moves.
#[test]
fn branches_that_grow_after_the_fork_rank_alike() {
    const SARO: usize = 0;
    const RAYA: usize = 1;
    let mut h = TestHarness::<6>::new(|_, _| {});
    let raya = [h.client(RAYA).account()];
    let convo = h
        .client_mut(SARO)
        .create_group_convo_v3(&raya, "", "")
        .unwrap();
    h.process_until(|h| h.client(RAYA).convo_count() == 1);
    fork(&mut h, &convo);
    let mira = [h.client(3).account()];
    let joiners = [h.client(4).account(), h.client(5).account()];
    h.client_mut(SARO)
        .group_add_participants(&convo, &mira)
        .unwrap();
    h.client_mut(RAYA)
        .group_add_participants(&convo, &joiners)
        .unwrap();
    settle(&mut h);

    let mut wire = watch(&mut h, &convo);
    assert_eq!(
        h.client_mut(SARO).group_request_readd(&convo).unwrap(),
        0,
        "Saro's branch is the one the others move to"
    );
    assert_eq!(h.client_mut(RAYA).group_request_readd(&convo).unwrap(), 1);
    h.process(Duration::from_secs(2));

    assert_eq!(commits(&drain(&mut wire)), 1, "exactly one repair");
}

/// Saro, Raya and Pax each add someone in the same epoch: Saro's branch gets
/// Mira, Pax's gets the fifth client, Raya's stays alone. Both other branches
/// outrank Raya's, so sealing to each would get her repaired twice.
fn three_branches() -> (TestHarness<5>, String) {
    let mut h = TestHarness::<5>::new(|_, _| {});
    let members = [h.client(1).account(), h.client(2).account()];
    let convo = h
        .client_mut(0)
        .create_group_convo_v3(&members, "", "")
        .unwrap();
    h.process_until(|h| h.client(1).convo_count() == 1 && h.client(2).convo_count() == 1);

    let mira = [h.client(3).account()];
    let fifth = [h.client(4).account()];
    for i in 0..3 {
        h.client_mut(i)
            .ds()
            .reject_publishes(|e| group_v3_wire::is_commit(&e.data));
    }
    h.client_mut(0)
        .group_add_participants(&convo, &mira)
        .unwrap();
    h.client_mut(1)
        .group_add_participants(&convo, &mira)
        .unwrap();
    h.client_mut(2)
        .group_add_participants(&convo, &fifth)
        .unwrap();
    h.tolerate_inbound_errors();
    // Each branch's commit is finalized before the others are heard, then
    // Mira's and the fifth client's beacons go out from their joins.
    settle(&mut h);
    for i in 0..3 {
        h.client_mut(i).ds().accept_all_publishes();
    }
    settle(&mut h);
    (h, convo)
}

#[test]
fn with_three_branches_exactly_one_repairs() {
    let (mut h, convo) = three_branches();
    let mut wire = h.client_mut(0).ds().new_consumer();
    wire.subscribe(&group_v3_wire::delivery_address(&convo))
        .expect("subscribe");
    assert_eq!(h.client_mut(1).group_request_readd(&convo).unwrap(), 1);
    h.process(Duration::from_secs(2));

    assert_eq!(commits(&drain(&mut wire)), 1, "exactly one repair");

    // Saro's branch (Saro and Mira) has the most signers Raya can verify: the
    // fifth client isn't in her roster. She rejoins it, and only it.
    settle(&mut h);
    h.client_mut(0)
        .send_content(&convo, b"welcome back")
        .unwrap();
    h.process_until(|h| h.client(1).check(&convo, b"welcome back"));
    h.client_mut(1).send_content(&convo, b"thanks").unwrap();
    h.process_until(|h| {
        h.client(0).check(&convo, b"thanks") && h.client(3).check(&convo, b"thanks")
    });
    h.process(Duration::from_secs(1));
    assert!(
        !h.client(2).check(&convo, b"thanks"),
        "Pax's branch is another group"
    );
}

/// Raya asks Saro's branch, but the member she names misses it. Pax was in
/// Raya's group before the fork, but didn't vouch for Saro's branch, so his
/// Welcome to his own branch must not replace her group.
#[test]
fn a_welcome_from_outside_the_chosen_branch_is_refused() {
    const SARO: usize = 0;
    const MIRA: usize = 3;
    let (mut h, convo) = three_branches();
    let named = if h.client(SARO).signer_key().as_bytes() < h.client(MIRA).signer_key().as_bytes() {
        SARO
    } else {
        MIRA
    };
    assert_eq!(h.client_mut(1).group_request_readd(&convo).unwrap(), 1);
    h.client_mut(named).drop_pending_payloads();

    let raya = h.client(1).signer_key();
    h.client_mut(2).group_force_readd(&convo, &raya).unwrap();
    settle(&mut h);

    h.client_mut(2)
        .send_content(&convo, b"wrong group")
        .unwrap();
    h.process(Duration::from_secs(2));
    assert!(
        !h.client(1).check(&convo, b"wrong group"),
        "Raya moved to Pax's branch"
    );

    // Her request still stands, and the named member's answer is accepted.
    h.client_mut(1).group_request_readd(&convo).unwrap();
    settle(&mut h);
    h.client_mut(0)
        .send_content(&convo, b"welcome back")
        .unwrap();
    h.process_until(|h| h.client(1).check(&convo, b"welcome back"));
}

/// Raya (1) misses Saro's (0) next 17 commits and then hears only Saro's
/// beacon. Saro still knows the state it held at Raya's epoch, so Raya is
/// behind, not forked, and is not repaired.
#[test]
fn a_member_far_behind_is_not_readded() {
    let mut h = TestHarness::<19>::new(|_, _| {});
    let raya = [h.client(1).account()];
    let convo = h
        .client_mut(0)
        .create_group_convo_v3(&raya, "", "")
        .unwrap();
    h.process_until(|h| h.client(1).convo_count() == 1);
    settle(&mut h);

    let mut wire = watch(&mut h, &convo);
    for i in 2..19 {
        let joiner = [h.client(i).account()];
        h.client_mut(1).drop_pending_payloads();
        h.client_mut(0)
            .group_add_participants(&convo, &joiner)
            .unwrap();
        for _ in 0..125 {
            h.client_mut(1).drop_pending_payloads();
            h.process(Duration::from_secs(1));
        }
    }
    h.client_mut(1).drop_pending_payloads();
    let saro_key = h.client(0).signer_key();
    let beacon = drain(&mut wire)
        .into_iter()
        .rfind(|data| group_v3_wire::beacon_signed_by(data, &convo, &saro_key) == Some(18))
        .expect("Saro's beacon for epoch 18");
    let address = group_v3_wire::delivery_address(&convo);
    h.client_mut(0)
        .ds()
        .publish(libchat::AddressedEnvelope {
            delivery_address: address,
            data: beacon,
        })
        .unwrap();
    h.process(Duration::ZERO);

    assert_eq!(h.client_mut(1).group_request_readd(&convo).unwrap(), 1);
    h.process(Duration::from_secs(2));

    assert_eq!(commits(&drain(&mut wire)), 0);
}

/// Saro removes Raya, then `adder` adds her again with an ordinary add, not a
/// re-add. Raya holds the group she was removed from, inactive.
fn removed_and_added_again(adder: usize) {
    const SARO: usize = 0;
    const RAYA: usize = 1;
    const PAX: usize = 2;
    let mut h = TestHarness::<3>::new(|_, _| {});
    let (raya, pax) = (h.raya().account(), h.pax().account());
    let convo = h
        .saro()
        .create_group_convo_v3(&[raya.clone(), pax], "", "")
        .unwrap();
    h.process_until(|h| h.raya().convo_count() == 1 && h.pax().convo_count() == 1);

    h.client_mut(SARO)
        .group_remove_participants(&convo, std::slice::from_ref(&raya))
        .unwrap();
    settle(&mut h);
    assert!(!h.client(RAYA).can_send(&convo), "Raya applied her removal");

    h.tolerate_inbound_errors();
    h.client_mut(adder)
        .group_add_participants(&convo, &[raya])
        .unwrap();
    settle(&mut h);

    assert!(h.client(RAYA).can_send(&convo));
    h.client_mut(PAX)
        .send_content(&convo, b"welcome back")
        .unwrap();
    h.process_until(|h| h.client(RAYA).check(&convo, b"welcome back"));
    h.client_mut(RAYA).send_content(&convo, b"thanks").unwrap();
    h.process_until(|h| h.client(SARO).check(&convo, b"thanks"));
}

/// Raya, added back to the group, and Saro hear each other.
fn hear_each_other(h: &mut TestHarness<3>, convo: &str) {
    assert!(h.raya().can_send(convo));
    h.saro().send_content(convo, b"welcome back").unwrap();
    h.process_until(|h| h.raya().check(convo, b"welcome back"));
    h.raya().send_content(convo, b"thanks").unwrap();
    h.process_until(|h| h.saro().check(convo, b"thanks"));
}

/// Raya restarts while a member, so her group's state outlives the core that held it. Saro then
/// removes her and adds her again, and her Welcome joins afresh.
#[test]
fn a_member_who_restarted_can_be_removed_and_added_again() {
    const RAYA: usize = 1;
    let (mut h, convo) = group_of_saro_and_raya();
    let raya = h.raya().account();
    h.restart(RAYA);

    h.saro()
        .group_remove_participants(&convo, std::slice::from_ref(&raya))
        .unwrap();
    settle(&mut h);
    h.saro().group_add_participants(&convo, &[raya]).unwrap();
    settle(&mut h);

    hear_each_other(&mut h, &convo);
}

/// Raya applies her removal and restarts, then Saro adds her again. Her new core does not hold
/// the group she was removed from, so her Welcome joins afresh rather than replacing it.
#[test]
fn a_removed_member_who_restarted_can_be_added_again() {
    const RAYA: usize = 1;
    let (mut h, convo) = group_of_saro_and_raya();
    let raya = h.raya().account();
    h.saro()
        .group_remove_participants(&convo, std::slice::from_ref(&raya))
        .unwrap();
    settle(&mut h);
    assert!(!h.raya().can_send(&convo), "Raya applied her removal");
    h.tolerate_inbound_errors();
    h.restart(RAYA);

    h.saro().group_add_participants(&convo, &[raya]).unwrap();
    settle(&mut h);

    hear_each_other(&mut h, &convo);
}

#[test]
fn a_removed_member_can_be_added_again() {
    removed_and_added_again(2);
}

#[test]
fn a_removed_member_can_be_added_again_by_whoever_removed_it() {
    removed_and_added_again(0);
}

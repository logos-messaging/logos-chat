//! A concurrent commit lost at one member comes back through another member's sync.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use integration_tests_core::TestHarness;
use libchat::test_support::group_v3_wire;

/// Ten clients: eight form the group, and two more are added by the concurrent commits.
///
/// The group has eight members, not three, because a member learns what it lacks only from
/// another member's sync. The member that missed a commit received less, so its quiet timer
/// tends to run out first: it sends the first sync, and every frame it sends restarts the
/// others' timers. In a group of three it can be the only one that syncs before the finalize
/// timer fires, so no sync ever names the commit it lacks. In a larger group another member
/// is far more likely to sync in time. The chance never reaches zero.
const CLIENTS: usize = 10;
const SARO: usize = 0;
const RAYA: usize = 1;
const PAX: usize = 2;
const MEMBERS: usize = 8;
const SAROS_JOINER: usize = 8;
const RAYAS_JOINER: usize = 9;

/// Which of two concurrent commits a group finalizes depends on random keys, so a run only
/// tests the fetch when the lost commit is the one that wins. Each run has even odds.
const RUNS: usize = 20;

/// Saro and Raya each add a member, each before hearing the other's commit. Pax never
/// receives Saro's commit as it is sent or resent, though the store keeps it. Raya's commit
/// doesn't name Saro's, so only the other members' syncs show Pax what it lacks. When Saro's
/// commit wins, Pax has to fetch it to finalize the same commit as the others.
///
/// Ignored, so it does not run in CI: it is probabilistic. In a group this size some run can
/// still see no sync from a member that holds the lost commit (see `CLIENTS`). Measured: with
/// the fetch disabled it failed 20 of 20 times; with it, it passed 39 of 40. Run it with
/// `cargo test -p integration_tests_core --test test_group_v3_fetch_on_sync -- --ignored`.
#[test]
#[ignore = "probabilistic: rarely, no member that holds the lost commit syncs in time"]
fn a_concurrent_commit_lost_at_one_member_is_fetched_from_a_sync() {
    for _ in 0..RUNS {
        if lost_commit_won() {
            return;
        }
    }
    panic!("the lost commit never won in {RUNS} runs");
}

/// Runs the scenario once, checks that every member finalized the same commit, and returns
/// whether the commit Pax lost is the one the group finalized.
fn lost_commit_won() -> bool {
    let mut h = TestHarness::<CLIENTS>::new(|_, _| {});
    let raya = [h.client(RAYA).account()];
    let convo = h
        .client_mut(SARO)
        .create_group_convo_v3(&raya, "", "")
        .unwrap();
    h.process_until(|h| h.client(RAYA).convo_count() == 1);
    let others: Vec<_> = (PAX..MEMBERS).map(|i| h.client(i).account()).collect();
    h.client_mut(SARO)
        .group_add_participants(&convo, &others)
        .unwrap();
    h.process_until(|h| (PAX..MEMBERS).all(|i| h.client(i).convo_count() == 1));
    settle(&mut h);

    // The first commit Pax would receive from here on is Saro's; drop every copy of it.
    let lost: Rc<RefCell<Option<Vec<u8>>>> = Rc::default();
    h.client_mut(PAX).ds().drop_inbound(move |data| {
        if !group_v3_wire::is_commit(data) {
            return false;
        }
        lost.borrow_mut().get_or_insert_with(|| data.to_vec()) == data
    });
    let saros_joiner = [h.client(SAROS_JOINER).account()];
    let rayas_joiner = [h.client(RAYAS_JOINER).account()];
    h.client_mut(SARO)
        .group_add_participants(&convo, &saros_joiner)
        .unwrap();
    h.client_mut(RAYA)
        .group_add_participants(&convo, &rayas_joiner)
        .unwrap();
    h.tolerate_inbound_errors();
    settle(&mut h);

    let saro = fingerprint(&mut h, SARO, &convo);
    for member in RAYA..MEMBERS {
        let theirs = fingerprint(&mut h, member, &convo);
        assert_eq!(
            theirs, saro,
            "member {member} finalized another commit than Saro"
        );
    }
    h.client(SAROS_JOINER).convo_count() == 1
}

fn fingerprint(h: &mut TestHarness<CLIENTS>, member: usize, convo: &str) -> String {
    h.client(member).debug_data(convo).unwrap()["epoch_fingerprint"].to_string()
}

/// Steps virtual time past the commit finalization delay.
fn settle(h: &mut TestHarness<CLIENTS>) {
    for _ in 0..125 {
        h.process(Duration::from_secs(1));
    }
}

use std::time::Duration;

use integration_tests_core::TestHarness;

/// Steps virtual time past the commit finalization delay, so every pending
/// commit is merged and its Welcomes are out.
fn settle<const N: usize>(h: &mut TestHarness<N>) {
    for _ in 0..125 {
        h.process(Duration::from_secs(1));
    }
}

/// Saro, who created the conversation, restarts. His new core loads it from DirectV2's scope,
/// and he and Raya still hear each other.
#[test]
fn the_creator_keeps_the_conversation_across_a_restart() {
    const SARO: usize = 0;

    let mut h = TestHarness::<2>::new(|_, _| {});
    let raya = h.raya().account();
    let convo = h.saro().create_direct_convo_v2(raya).unwrap();
    h.process_until(|h| h.raya().convo_count() == 1);
    h.restart(SARO);

    h.raya().send_content(&convo, b"after the restart").unwrap();
    h.process_until(|h| h.saro().check(&convo, b"after the restart"));
    h.saro().send_content(&convo, b"heard you").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"heard you"));
}

/// Raya removes Saro, who created the conversation, and adds him again. Only
/// the creator holds a DirectV2, so his Welcome must replace the group he was
/// removed from in DirectV2's scope.
#[test]
fn a_removed_creator_can_be_added_again() {
    let mut h = TestHarness::<2>::new(|_, _| {});
    let (saro, raya) = (h.saro().account(), h.raya().account());
    let convo = h.saro().create_direct_convo_v2(raya).unwrap();
    h.process_until(|h| h.raya().convo_count() == 1);

    h.raya()
        .group_remove_participants(&convo, std::slice::from_ref(&saro))
        .unwrap();
    settle(&mut h);
    assert!(!h.saro().can_send(&convo), "Saro applied his removal");

    h.tolerate_inbound_errors();
    h.raya().group_add_participants(&convo, &[saro]).unwrap();
    settle(&mut h);

    assert!(h.saro().can_send(&convo));
    assert!(h.saro().stored("GroupV3", &convo).is_empty());
    h.raya().send_content(&convo, b"welcome back").unwrap();
    h.process_until(|h| h.saro().check(&convo, b"welcome back"));
    h.saro().send_content(&convo, b"thanks").unwrap();
    h.process_until(|h| h.raya().check(&convo, b"thanks"));
}

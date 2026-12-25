// SPDX-License-Identifier: Apache-2.0

//! What the central search's feed service hands the person's service
//! (§7: every parser boundary): its reply to `Grant` -- the datasets
//! granted, or a refusal read by its name and parameters -- and the frames
//! of events after it. Any bytes are a reply or none, and frames or a
//! frame refused for its length, never a panic; a refusal read is the
//! reply it is read from, written again.
//!
//! Checksums: none.

/// One run: the bytes read as a reply, and as frames.
fn exercise(data: &[u8]) {
    use atomos_search_feed_interface::client::datasets;
    use atomos_search_feed_interface::refusal::Refusal;
    use atomos_search_feed_interface::{BATCH, frame};
    use atomos_varlink::message::{self, Message};
    let first = data.split(|&byte| byte == 0).next().unwrap_or_default();
    if let Ok(Message::Reply(reply)) = message::read(first) {
        let _ = datasets(&reply);
        let refusal = Refusal::of(&reply);
        assert_eq!(Refusal::of(&refusal.reply()), refusal);
    }
    let mut pending = data.to_vec();
    // Each frame taken shortens what is pending by four bytes at least.
    while let Ok(Some(read)) = frame::read(&mut pending) {
        assert!(read.len() <= BATCH);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

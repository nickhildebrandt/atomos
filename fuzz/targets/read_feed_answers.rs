// SPDX-License-Identifier: Apache-2.0

//! What the central search's feed service hands the person's service
//! (§7: every parser boundary): its reply to `Grant` -- the datasets
//! granted, or a refusal read by its name and parameters -- and the frames
//! of events after it. Any bytes are a reply or none, and frames or a
//! frame refused for its length, never a panic; a refusal read is the
//! reply it is read from, written again.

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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_feed_answers: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

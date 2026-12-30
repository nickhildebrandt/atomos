// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: R18.2. Technique: fuzz. Oracle: invariant.
//! The Calculator's answers helper's answers as their one reader reads them
//! (`atomos_calculator_model::answers::answer::read`, as the one channel
//! reads it, `answerer::Answers`, through the channel's frame (`atomos_fuzz::channel`); §7: every parser boundary; decisions 0262
//! and 0350): one message, bounded, UTF-8, in its form, no descriptor beside.
//!
//! What reads is written again and reads back as itself.
//!
//! Checksums: none.

use atomos_calculator_model::answers::answerer::Answers;
use atomos_confinement::channel::Messages as _;
use atomos_fuzz::channel::framed;

/// One run: the input sent on the one channel and read as an answer.
fn exercise(data: &[u8]) {
    framed::<Answers>(data, &[], |read| {
        let Ok(received) = read else {
            return;
        };
        let read_once = &received.message;
        assert!(
            data.len() <= Answers::LONGEST,
            "no message past the longest"
        );
        assert_eq!(
            Answers::descriptors(read_once),
            [],
            "it carries no descriptor"
        );
        assert_eq!(
            Answers::read(&read_once.bytes()).ok().as_ref(),
            Some(read_once)
        );
    });
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

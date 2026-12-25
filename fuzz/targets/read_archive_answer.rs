// SPDX-License-Identifier: GPL-3.0-or-later

//! A message between the Archive Manager's engine and its reader, read by
//! `atomos_archive_manager_model::protocol` (decision 0114 as amended
//! 2026-12-20; CONTRIBUTING.md 7: every parser boundary -- a reader a
//! hostile archive took over writes what it likes). What is checked, and
//! nothing more:
//!
//! - the bytes are a message of answers or refused with a malformation
//!   that says itself, never a panic, and the answers read are written
//!   back, one after another, as exactly the bytes they were read from --
//!   one message, one way to write it;
//! - read one answer at a time where they lie (`Answer::read_at`), as the
//!   engine reads them, they are the same answers, each ending where the
//!   next starts and the last at the message's end, and the data of each
//!   is borrowed: the message's own bytes, just before where its answer
//!   ends -- never a copy, never bytes of another answer's;
//! - each answer read holds to the protocol's bounds: a name or a link
//!   carries at most `MAXIMUM_NAME` bytes and no more than its whole
//!   length, data 1 to `MAXIMUM_DATA` bytes, a stored entry's bytes end
//!   within what a place can hold;
//! - the same bytes read as a request are one, written back as they were
//!   read, or refused.
//!
//! Checksums: none.

use atomos_archive_manager_model::protocol::{Answer, MAXIMUM_DATA, MAXIMUM_NAME, Request};

/// One run.
fn exercise(data: &[u8]) {
    if let Ok(answers) = Answer::read_message(data) {
        let mut written = Vec::new();
        for answer in &answers {
            answer.write(&mut written);
            bounded(answer);
        }
        assert_eq!(written, data, "answers are written as they were read");
        let mut at = 0;
        for answer in &answers {
            let taken = Answer::read_at(data, &mut at).expect("the answer read whole");
            assert_eq!(&taken, answer, "read in place, the same answer");
            if let Answer::Data(bytes) = taken {
                assert_eq!(
                    bytes.as_ptr_range(),
                    data[at - bytes.len()..at].as_ptr_range(),
                    "data borrowed where its answer ends"
                );
            }
        }
        assert_eq!(at, data.len(), "the last answer ends the message");
    }
    if let Ok(request) = Request::read(data) {
        assert_eq!(request.bytes(), data, "a request is written as it was read");
    }
}

/// Whether `answer` holds to the protocol's bounds.
fn bounded(answer: &Answer<'_>) {
    match answer {
        Answer::Member(member) => {
            for named in [&member.name, &member.link] {
                assert!(named.bytes.len() <= MAXIMUM_NAME, "a name within a message");
                assert!(
                    u64::try_from(named.bytes.len()).is_ok_and(|carried| carried <= named.length),
                    "no more carried than the name is long"
                );
            }
        }
        Answer::Data(bytes) => {
            assert!(
                (1..=MAXIMUM_DATA).contains(&bytes.len()),
                "data within a message"
            );
        }
        Answer::Stored(record) => {
            assert!(
                record
                    .stored
                    .at
                    .checked_add(record.stored.compressed)
                    .is_some(),
                "an end a place holds"
            );
        }
        _ => {}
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
        eprintln!("read_archive_answer: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

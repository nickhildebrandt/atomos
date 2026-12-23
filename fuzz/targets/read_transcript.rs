// SPDX-License-Identifier: Apache-2.0

//! A test daemon's transcript read record by record (`docs/boot/testd.md`,
//! "Its transcript"), as the test kit, `atomos test` and the record's
//! claims read the port the daemon alone writes (§7: every parser
//! boundary): its whole records' lines and the record begun after them, or
//! why it is torn -- never a panic. What is read is held to the frame: a
//! transcript whose machine has ended reads whole only where no record is
//! begun, every line it read is a line of text without a line feed, and
//! its lines written again as records, numbered from 1, read back as
//! themselves. The frame's length and its line feed tell a record whole
//! from one cut (`atomos_test_answer::transcript`).
//!
//! Each record is its number, its length and its line, the numbers from 1
//! again at each start of the daemon. A transcript is torn by bytes that
//! are no record's head, a record its line feed does not end where its
//! length says, a record lost between two, or a line that is no text. The
//! port's one writer is the machine under test's daemon, yet every program
//! on the machine that could open the port before it may write there too.
//!
//! Its seeds are a summary, a start and a restart, a record begun, one
//! lost, and one the kernel printed into.
//!
//! Checksums: none.

use atomos_test_answer::transcript::{lines, read, record};

/// One run: the bytes read as a transcript, and what is read held to the
/// frame and written again.
fn exercise(data: &[u8]) {
    let Ok(transcript) = read(data) else {
        return;
    };
    let said = transcript.said().to_owned();
    assert!(said.is_empty() || said.ends_with('\n'), "{said:?}");
    match transcript.begun() {
        Some(begun) => {
            assert_eq!(begun.at + begun.there, data.len(), "{begun:?}");
            assert!(transcript.clone().ended().is_err());
        }
        None => assert_eq!(transcript.clone().ended().as_deref(), Ok(said.as_str())),
    }
    let written: String = lines(&said)
        .zip(1..)
        .map(|(line, number)| record(number, line))
        .collect();
    assert_eq!(
        read(written.as_bytes()).map(|again| again.said().to_owned()),
        Ok(said)
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

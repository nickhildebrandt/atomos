// SPDX-License-Identifier: Apache-2.0

//! Verifies: C-FORMATS-2. Technique: fuzz. Oracle: invariant.
//!
//! A line of a test daemon's read as whichever of its kinds it is
//! (`docs/boot/testd.md`, "What it says"), as `atomos test` and the tests
//! read the machine's daemon and the prober off their transcripts (§7:
//! every parser boundary): an answer, a summary, a round, nothing asked, a
//! line of the claims file unread, a reboot, a reply to a command, the
//! breaking run's lines, the places filled, the memory each part held, the
//! connection table, a coverage answer's frame, the prober standing, an
//! access point, what coming up took, what the machine's network holds, the
//! prober's state beside a failure, the early bound of tasks -- or none,
//! never a panic; a reading of what coming up took that does not read is
//! none; each read written again by `Said::written` and read back as
//! itself, and on one line, the early bound of tasks' reading apart, whose
//! bounds hold any text but a space.
//!
//! Its seeds are a line of each kind, an answer on a line of the journal's,
//! one with its fields escaped, the prober's, and nothing.
//!
//! Of the values, `steal` and `unaccounted` are said together or not at
//! all.
//!
//! Checksums: none.

use atomos_test_world::early::Early;
use atomos_test_world::said::Said;

/// One run: the bytes read as a line of a console, and what is read written
/// back and read again.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    if let Some(said) = Said::read(&line) {
        let written = said.written();
        if !matches!(said, Said::Early(Early::Tasks(_))) {
            assert!(!written.contains(['\n', '\r']), "{written:?}");
        }
        assert_eq!(Said::read(&written), Some(said));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

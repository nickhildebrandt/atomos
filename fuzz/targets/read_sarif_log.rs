// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-SCAN-78. Technique: fuzz, property. Oracle: invariant.
//!
//! A SARIF 2.1.0 log as atomos reads every one (decision 0281, R2; §7:
//! every parser boundary): its JSON within the reader's bounds, its entries
//! counted over its bytes before anything is built, read as a third
//! party's whatever its tool says it is; each run's results counted open
//! by their rule -- named by its identifier, by its place among the
//! driver's or an extension's rules, by its `guid`, or by several agreeing
//! -- whether its rules bear on security or correctness, and each
//! artefact's SHA-256 read as a digest; and the same bytes attached to a
//! copy read as the same log. A log is handed over by a project's
//! scanner: the reading ends in a document or in a message, never in a
//! panic. And the one form it is read into is the one atomos writes: a log
//! read, written again and read once more says the same of every run.
//!
//! Checksums: none.

use atomos_security_documents::attachment;
use atomos_security_documents::evidence::Writer;
use atomos_security_documents::sarif::{self, Log};

/// One run: the log, read, and written again and read as the same.
fn exercise(data: &[u8]) {
    let Ok(document) = sarif::read(data) else {
        return;
    };
    assert_eq!(document.origin.writer, Writer::ThirdParty);
    assert!(!document.runs.is_empty(), "a run at least");
    for run in &document.runs {
        assert!(
            run.open.values().all(|count| *count > 0),
            "a rule is counted for the results it leaves open"
        );
        assert!(
            run.suppressed <= run.open_results(),
            "what a log suppresses is among what it leaves open"
        );
        assert!(
            run.completed || run.open.is_empty(),
            "no list, nothing open"
        );
    }
    // Attached to a copy, a log is read as the same, by its `runs`.
    if let Ok(attachment::Document::Sarif(attached)) = attachment::read(data) {
        assert_eq!(*attached, document, "a log attached is read as the log");
    }
    let log: Log = atomos_json::from_slice(data).expect("a log read is a log of the one form");
    let written = log.written().expect("a log read is written");
    // Written indented, a log near the bound of bytes may pass it.
    if written.len() <= sarif::BYTES {
        let again = sarif::read(&written).expect("a log written reads");
        assert_eq!(again.runs, document.runs, "written again, the same runs");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

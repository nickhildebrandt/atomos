// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-26, REQ-PDF-28, REQ-PDF-49.
//!
//! The PDF corpus's manifest as atomos-pdf-lab reads it (decision 0254
//! section 8): the input is the three tables -- terms, sources, corpus --
//! separated by NUL bytes. Where it reads, every file names a source and
//! the source its terms, no path is there twice, every seed is of terms
//! that are redistributed, and the corpus table the survey writes of its
//! files reads back as the same files; where it does not, it is refused,
//! never by a panic.
//!
//! Checksums: none.

use atomos_pdf_lab::manifest::{Gate, Manifest};
use atomos_pdf_lab::survey::written;

/// One run: the input as the three tables.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut tables = text.splitn(3, '\0');
    let (terms, sources, corpus) = (
        tables.next().unwrap_or_default(),
        tables.next().unwrap_or_default(),
        tables.next().unwrap_or_default(),
    );
    let Ok(manifest) = Manifest::read(terms, sources, corpus) else {
        return;
    };
    let mut paths = std::collections::BTreeSet::new();
    for entry in manifest.entries() {
        assert!(paths.insert(&entry.path), "{} twice", entry.path);
        let source = manifest.source(entry.source()).expect("its source");
        let terms = manifest.terms(source).expect("its terms");
        if entry.gates.contains(&Gate::Seed) {
            assert!(terms.redistributed, "{} a seed", entry.path);
        }
    }
    let again = Manifest::read(terms, sources, &written(manifest.entries()))
        .expect("the table written reads");
    assert_eq!(again.entries(), manifest.entries());
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_pdf_lab_manifest: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

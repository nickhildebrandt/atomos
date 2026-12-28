// SPDX-License-Identifier: Apache-2.0

//! Verifies: C-FORMATS-2. Technique: fuzz. Oracle: invariant.
//!
//! A scan's report as `atomos scan --feeds <report>` reads it, to take the
//! very feeds it names again (roadmap M3.19; decision 0075): the envelope
//! `atomos scan --json` writes, of which the reader takes each feed's name,
//! address, digest, size and moments -- `atomos_scan::report::read`. A
//! person hands the report in, from wherever it was kept. The reading ends
//! in the feeds or in an error; the feeds read are written in a report of
//! no image by `Report::json`, which reads back as the same feeds.
//!
//! Its seeds are the report of a scan of two images, one of no feed, a
//! document of the envelope with no result, a feed short of its digest, a
//! feed's name written twice, and nothing.
//!
//! Checksums: none: a feed's SHA-256 names the document a scan takes, which
//! this reader does not hold, and is held to it where the scan reads the
//! document.

use atomos_scan::report::{Report, read};

/// One run: the bytes as the report.
fn exercise(data: &[u8]) {
    let Ok(feeds) = read(data) else {
        return;
    };
    let report = Report {
        feeds,
        images: Vec::new(),
    };
    let written = report.json(&[]);
    assert!(written.is_ok(), "feeds read are written: {written:?}");
    assert_eq!(
        written.ok().map(|written| read(written.as_bytes())),
        Some(Ok(report.feeds)),
        "feeds written read back as others"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

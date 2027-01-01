// SPDX-License-Identifier: Apache-2.0

//! llvm-cov's JSON export as the coverage reads its regions (CONTRIBUTING
//! section 7a rule 11; roadmap M0.132): what `cargo llvm-cov report --json`
//! writes of a run's profiles, handed to `cargo xtask __coverage` in
//! `ATOMOS_COVERAGE_REGIONS`. Whatever the export holds -- regions of any
//! numbers, of any kind, of files past a function's list, counts below zero,
//! another kind of document -- the reading ends in the regions or a refusal,
//! never in a panic; every region read is of a file named relative to the
//! root, and the regions of a critical file the lines cannot see are among
//! its unrun ones. Its seeds are what cargo-llvm-cov 0.9.1 wrote of a small
//! crate, and that export cut short.
//!
//! Checksums: none.

use std::path::Path;

use atomos_ci::coverage::regions;
use atomos_conformance::Tree;
use atomos_conformance::specification::Levels;

/// One run: the input read as an export of the tree at `/work/tree`, and
/// what a critical tree's lines, every one reached, cannot see of it.
fn exercise(data: &[u8]) {
    let Ok(read) = regions::read(data, Path::new("/work/tree"), "fuzz") else {
        return;
    };
    for path in read.keys() {
        assert!(Path::new(path).is_relative(), "{path}");
    }
    let mut book = Tree::new();
    book.insert(
        Levels::PATH,
        "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n| crates/ | critical | Q-1 | x |\n",
    );
    let levels = Levels::read(&book);
    let measured: atomos_ci::coverage::Measured = read
        .iter()
        .map(|(path, spans)| {
            (
                path.clone(),
                spans
                    .keys()
                    .flat_map(|span| [span.line, span.end_line])
                    .map(|line| (line, true))
                    .collect(),
            )
        })
        .collect();
    for (path, spans) in regions::unseen(&read, &measured, &levels) {
        for span in spans {
            assert_eq!(read[&path].get(&span), Some(&false), "{path} {span}");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

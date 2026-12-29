// SPDX-License-Identifier: Apache-2.0

//! What the selection of tests by the functions they ran reads (primitivesplan
//! R7), the first byte choosing: Git's difference of two commits, each file
//! with both its sides and its hunks; LLVM's listing of a profile's
//! functions, `llvm-profdata show --all-functions`; llvm-cov's lcov export,
//! its functions among it; a Rust file read for its functions' bodies; and
//! a per-test function map. Each is read or refused, never a panic: a
//! difference's lines that a new side holds are the hunks' lines, a
//! listing's every name is followed by its hash, every function an export
//! names lies in a file it measured, every change's place is a function the
//! file holds or none, and a map read is written and read back as itself.
//!
//! Checksums: none: a function's structural hash names what a record
//! belongs to; none is a sum over the bytes it is read from.

use atomos_ci::coverage::lcov;
use atomos_ci::repository::hunks;
use atomos_ci::selection::map::Map;
use atomos_ci::selection::measure::names_in_order;
use atomos_ci::unified::sides;
use atomos_conformance::bodies::{self, Place};

/// One run: the reader the first byte chooses, fed the rest.
fn exercise(data: &[u8]) {
    let Some((choice, input)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(input);
    match choice % 5 {
        0 => {
            let (Ok(files), Ok(lines)) = (sides(input), hunks(input)) else {
                return;
            };
            for (path, lines) in &lines {
                let held: usize = files
                    .iter()
                    .filter(|file| file.new.as_ref() == Some(path))
                    .flat_map(|file| &file.hunks)
                    .map(|hunk| hunk.new_count)
                    .sum();
                assert!(
                    lines.len() <= held,
                    "{path}: more lines than the hunks hold"
                );
            }
        }
        1 => {
            if let Some(listed) = names_in_order(&text) {
                assert!(
                    2 * listed.len() <= text.lines().count(),
                    "a name and its hash each"
                );
            }
        }
        2 => {
            let export = lcov::read(&text, std::path::Path::new("/r"), "fuzzed");
            for (path, _) in export.functions.values() {
                assert!(
                    export.files.contains_key(path),
                    "{path}: named by no SF record"
                );
            }
        }
        3 => {
            let Ok(read) = bodies::read("crates/a/src/lib.rs", input) else {
                return;
            };
            for line in 0..=text.lines().count() + 1 {
                if let Place::Body(index) = read.place(&[line], line) {
                    assert!(index < read.functions.len());
                }
                if let Some(index) = read.function_at(line) {
                    assert!(read.functions[index].lines.contains(&line));
                }
            }
        }
        _ => {
            if let Ok(map) = Map::read(input) {
                let written = map.written().expect("a map read is written");
                assert_eq!(Map::read(&written).expect("written reads back"), map);
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

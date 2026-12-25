// SPDX-License-Identifier: Apache-2.0

//! What the deps stage of the CI's driver reads (decision 0200), the first
//! byte choosing: a crate's SPDX licence expression, judged against the
//! licences allowed; `cargo metadata`'s answer; a snapshot's stamp, judged
//! at a fixed moment; the manifest of Rust's stable channel; the
//! command-line interface's manifest, its Debian assets naming the programs
//! shipped; and the table of programs, whose rows beside the command line
//! and of the Desktop the release set takes where their profile is the
//! release's. The crates' authors write the
//! expressions, Cargo the answer, anybody with the person's account the
//! stamp, the network the channel's manifest, whoever changes the checkout
//! the assets and the table. Whatever they are, each is read or refused,
//! never a panic, and what is read keeps the reader's word.

use std::collections::BTreeSet;

use atomos_ci::deps::{licences, metadata};
use atomos_ci::release::set;
use atomos_ci::snapshot::{self, Kind};
use atomos_conformance::Tree;
use jiff::Timestamp;

/// The licences allowed, as the policy might name them.
const ALLOWED: [&str; 3] = ["Apache-2.0", "MIT", "GPL-3.0-or-later"];

/// The moment a stamp is judged at: 2026-12-22T00:00:00Z.
const NOW: i64 = 1_798_243_200;

/// One run: the first byte picks the reader, the rest is its input.
fn exercise(data: &[u8]) {
    let Some((which, input)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(input);
    match which % 6 {
        0 => {
            let allowed: BTreeSet<String> = ALLOWED.iter().map(|id| (*id).to_owned()).collect();
            if licences::satisfiable(&text, &allowed) == Ok(true) {
                assert!(
                    !licences::identifiers(&text).is_disjoint(&allowed),
                    "{text:?} is satisfied by no licence allowed"
                );
            }
        }
        1 => {
            if let Ok(graph) = metadata::read(input) {
                for package in &graph.packages {
                    let _ = graph.is_member(&package.id);
                }
            }
        }
        2 => {
            let now = Timestamp::from_second(NOW).expect("a moment");
            for kind in Kind::ALL {
                match snapshot::judged(kind, Some(&text), 1, now) {
                    Ok(said) => assert!(said.starts_with(kind.named()), "{said}"),
                    Err(stale) => assert!(stale.to_string().starts_with(kind.named())),
                }
            }
        }
        3 => {
            if let Ok(version) = snapshot::stable_of(&text) {
                assert_eq!(version.split('.').count(), 3, "{version}");
                assert!(
                    version
                        .bytes()
                        .all(|byte| byte == b'.' || byte.is_ascii_digit()),
                    "{version}"
                );
            }
        }
        4 => {
            let mut tree = Tree::new();
            tree.insert(set::CLI, input);
            tree.insert("crates/atomos-cli/src/main.rs", "fn main() {}\n");
            if let Ok(programs) = set::assets(&tree) {
                assert!(!programs.is_empty(), "a program at least");
                for program in &programs {
                    assert_eq!(program.manifest, set::CLI);
                }
            }
        }
        _ => {
            if let Ok(rows) = set::released(&text) {
                for set::Listed {
                    program,
                    package,
                    profile,
                    kind,
                    ..
                } in &rows
                {
                    assert!(!kind.word().is_empty(), "{kind:?} is said");
                    for word in [program, package, profile] {
                        assert!(
                            !word.is_empty() && !word.contains(char::is_whitespace),
                            "{word:?} is a word of the table"
                        );
                    }
                }
                assert!(rows.len() <= text.lines().count(), "a row a line at most");
            }
        }
    }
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
        eprintln!("read_deps_inputs: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

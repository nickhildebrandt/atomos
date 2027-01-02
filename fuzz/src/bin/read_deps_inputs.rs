// SPDX-License-Identifier: Apache-2.0

//! What the deps stage of the CI's driver reads (decision 0200), the first
//! byte choosing: a crate's SPDX licence expression, read into its
//! alternatives and the one a program takes; `cargo metadata`'s answer; a snapshot's stamp, judged
//! at a fixed moment, and the toolchain snapshot's word on its form; the list of Rust's manifests, every stable release
//! and its day, and the toolchain snapshot's copy of them, and a release
//! of Rust's as the toolchain snapshot's verifier says it and the
//! candidate's record keeps it; the
//! command-line interface's manifest, its Debian assets naming the programs
//! shipped; and the table of programs, whose rows beside the command line
//! and of the Desktop the release set takes where their profile is the
//! release's. The crates' authors write the expressions, Cargo the answer,
//! anybody with the person's account the stamp, the copy and the record,
//! the network the list, whoever changes the checkout the assets and the
//! table. Whatever they are, each is read or refused, never a panic, and
//! what is read keeps the reader's word.
//!
//! Checksums: none.

use atomos_ci::deps::{licences, metadata};
use atomos_ci::release::set;
use atomos_ci::snapshot::{self, Kind, toolchain};
use atomos_conformance::Tree;
use jiff::Timestamp;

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
            if let Ok(alternatives) = licences::alternatives(&text) {
                assert!(
                    !alternatives.is_empty() && alternatives.iter().all(|one| !one.is_empty()),
                    "{text:?} read into an empty alternative"
                );
                for under_gpl in [false, true] {
                    if let Some(chosen) = licences::chosen(&alternatives, under_gpl) {
                        assert!(
                            alternatives.contains(chosen)
                                && chosen.iter().all(|id| licences::classed(id).is_some()),
                            "{text:?}: {chosen:?} is no alternative the table classes"
                        );
                    }
                }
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
            // A form read is read back as written by the refresh.
            if let Ok(said) = snapshot::form_read(&text) {
                assert!(!said.moment.is_empty() && said.moment.trim() == said.moment);
                let written = format!("{} {}\n", said.form, said.moment);
                assert_eq!(
                    snapshot::form_read(&written).ok(),
                    Some(said),
                    "{written:?}"
                );
            }
        }
        3 => {
            if let Ok(releases) = snapshot::published_of(&text) {
                assert!(!releases.is_empty(), "a release at least");
                for pair in releases.windows(2) {
                    assert!(
                        pair[0].version < pair[1].version,
                        "in the order of versions"
                    );
                }
                for release in &releases {
                    let version = release.version.as_str();
                    assert_eq!(version.split('.').count(), 3, "{version}");
                    assert!(
                        version
                            .bytes()
                            .all(|byte| byte == b'.' || byte.is_ascii_digit()),
                        "{version}"
                    );
                }
                // What the snapshot keeps is read back as the same releases.
                assert_eq!(
                    snapshot::releases_of(&snapshot::said(&releases)),
                    Some(releases)
                );
            }
            let _ = snapshot::releases_of(&text);
            if let Ok(release) = toolchain::read(input) {
                assert!(toolchain::differing(&release, &release).is_empty());
                let following = toolchain::next_of(&release.version);
                assert!(following.len() <= 2, "{following:?}");
                for next in &following {
                    assert_eq!(next.split('.').count(), 3, "{next}");
                    assert_ne!(*next, release.version);
                    assert!(
                        next.bytes()
                            .all(|byte| byte == b'.' || byte.is_ascii_digit()),
                        "{next}"
                    );
                }
            }
        }
        4 => {
            // The command line's crate where the tree has it, flat before
            // the move and under its place after it: the one manifest and
            // program the assets can name.
            let mut tree = Tree::new();
            let directory = set::CLI.trim_end_matches("/Cargo.toml");
            tree.insert(set::CLI, input);
            tree.insert(format!("{directory}/src/main.rs"), "fn main() {}\n");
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

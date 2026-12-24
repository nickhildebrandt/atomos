// SPDX-License-Identifier: Apache-2.0

//! What the deps stage of the CI's driver reads (decision 0200), the first
//! byte choosing: a crate's SPDX licence expression, read into its
//! alternatives and the one a program takes; `cargo metadata`'s answer; a snapshot's stamp, judged
//! at a fixed moment; the list of Rust's manifests, every stable release
//! and its day, and the toolchain snapshot's copy of them, and a release
//! of Rust's as the toolchain snapshot's verifier says it and the
//! candidate's record keeps it; and the
//! command-line interface's manifest, its Debian assets naming the programs
//! shipped. The crates' authors write the expressions, Cargo the answer,
//! anybody with the person's account the stamp, the copy and the record,
//! the network the list, whoever changes the checkout the assets. Whatever
//! they are, each is read or refused, never a panic, and what is read
//! keeps the reader's word.
//!
//! Checksums: none.

use atomos_ci::deps::{licences, metadata, shipped};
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
    match which % 5 {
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
        _ => {
            // The command line's crate where the tree has it, flat before
            // the move and under its place after it: the one manifest and
            // program the assets can name.
            let mut tree = Tree::new();
            let directory = shipped::CLI.trim_end_matches("/Cargo.toml");
            tree.insert(shipped::CLI, input);
            tree.insert(format!("{directory}/src/main.rs"), "fn main() {}\n");
            if let Ok(programs) = shipped::programs(&tree) {
                assert!(!programs.is_empty(), "a program at least");
                for program in &programs {
                    assert_eq!(program.manifest, shipped::CLI);
                }
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

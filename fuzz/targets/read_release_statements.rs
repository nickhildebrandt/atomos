// SPDX-License-Identifier: Apache-2.0

//! What the release's signer and its lane read (decision 0115 as amended
//! on 2026-12-24, D-20261224-0010; atomos-release-record and
//! `cargo xtask release`), the first byte choosing: a build's list
//! of sums, two of them compared -- the input's halves -- a build's
//! statement, the epoch generator's file the precondition reads, the
//! command line of `cargo xtask release`, a word a line, read by the
//! driver's one tree, the one statement of a release, the rest of the
//! input, checked against a fixed list and its own commit and `CHECKS.txt`
//! written from it, and the claims a release's tested run answered, as a
//! request carries them to the owner's signing command (decision 0115 as
//! amended on 2026-12-30). Whatever they are, a list read is written back
//! to the very bytes it was read from, a list of claims read too, two
//! lists agree exactly where they are the same bytes and a refusal names
//! the artefact or the list, a statement read is read back from what it
//! writes, a command line is a command or a usage error, and a statement
//! is released only where it is of the reference surroundings, names a
//! stage-3 run as a file is named, and attests exactly the list for the
//! commit it names, once -- and then its release's files are the same
//! bytes each time they are written, the list, `CHECKS.txt` naming the
//! statement's file, the commit and the run, and the statement as it
//! writes itself; the release is held to the version and lock list it names
//! and to no other version; the same statement of the changed surroundings,
//! or naming no run, is refused.
//!
//! Checksums: none.

use atomos_ci::release::compare::compare;
use atomos_ci::release::held::rooted;
use atomos_release_record::checks::{CHECKS, published, statement_name};
use atomos_release_record::claims::Claims;
use atomos_release_record::provenance::{Side, Source, Statement, Unattested, released};
use atomos_release_record::sums::{Digest, SUMS, Sums, valid_name};
use atomos_task_grammar::grammar::{PROGRAM, USAGE};

/// The list the release's statement is checked against.
const LISTED: &[u8] =
    b"1111111111111111111111111111111111111111111111111111111111111111  atomos.deb\n";

/// The fixed list, read.
fn listed() -> Sums {
    let Ok(sums) = Sums::read(LISTED) else {
        panic!("the fixed list is read");
    };
    sums
}

/// The release of `statement`, of the commit it names, checked against
/// the fixed list: where it is released, what it must say and what its
/// files are; where the same statement says the changed surroundings or no
/// run, refused.
fn release(statement: &Statement) {
    let commit = statement.commit().to_owned();
    let Ok(release) = released(listed(), statement.clone(), &commit) else {
        return;
    };
    let definition = &statement.predicate.build_definition;
    assert_eq!(
        definition.internal_parameters.environment, "reference",
        "a release is of the reference surroundings"
    );
    assert!(
        statement.tested_by().is_some_and(valid_name),
        "a release names its stage-3 run as a file is named"
    );
    let subjects: Vec<(&str, &str)> = statement
        .subject
        .iter()
        .map(|subject| (subject.name.as_str(), subject.digest.sha256.as_str()))
        .collect();
    let entries = listed();
    let entries: Vec<(&str, &str)> = entries
        .entries()
        .iter()
        .map(|entry| (entry.name.as_str(), entry.digest.as_str()))
        .collect();
    assert_eq!(subjects, entries, "a release attests exactly its list");
    let recorded: Vec<&str> = definition
        .resolved_dependencies
        .iter()
        .filter_map(|dependency| dependency.digest.git_commit.as_deref())
        .collect();
    assert_eq!(
        recorded,
        [commit.as_str()],
        "a release names its commit once"
    );

    let (files, again) = (published(&release), published(&release));
    assert_eq!(
        files, again,
        "a release's files are the same bytes each time"
    );
    let name = statement_name(statement);
    let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [SUMS, CHECKS, name.as_str()],
        "three files, in order"
    );
    assert_eq!(files[0].1, LISTED, "the list published is the list checked");
    assert_eq!(
        files[2].1,
        statement.written().into_bytes(),
        "the statement published is the one checked"
    );
    let checks = String::from_utf8_lossy(&files[1].1);
    for said in [
        name.as_str(),
        commit.as_str(),
        statement.tested_by().unwrap_or_default(),
    ] {
        assert!(checks.contains(said), "CHECKS.txt names {said:?}");
    }

    let mut changed = statement.clone();
    "changed".clone_into(
        &mut changed
            .predicate
            .build_definition
            .internal_parameters
            .environment,
    );
    assert_eq!(
        released(listed(), changed, &commit),
        Err(Unattested::Surroundings {
            side: Side::Release,
            said: "changed".to_owned()
        }),
        "a release of the changed surroundings is refused"
    );
    let mut untested = statement.clone();
    untested
        .predicate
        .build_definition
        .internal_parameters
        .tested_by = None;
    assert_eq!(
        released(listed(), untested, &commit),
        Err(Unattested::Untested {
            side: Side::Release
        }),
        "a release that names no run is refused"
    );

    let Some(lock) = statement.lock().and_then(Digest::of_text) else {
        panic!("a release names its lock list's SHA-256");
    };
    let own = Source {
        version: statement.version().to_owned(),
        lock,
    };
    assert_eq!(
        release.sourced(&own),
        Ok(()),
        "a release is held to the version and lock list it names"
    );
    let other = Source {
        version: format!("{}-other", statement.version()),
        ..own
    };
    assert!(
        matches!(
            release.sourced(&other),
            Err(Unattested::Source {
                side: Side::Release,
                what: "the version",
                ..
            })
        ),
        "a release of another version than its commit makes is refused"
    );
}

/// One run: the first byte picks the reader, the rest is its input.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 7 {
        0 => {
            if let Ok(sums) = Sums::read(rest) {
                assert_eq!(sums.bytes(), rest, "a list is its bytes");
            }
        }
        1 => {
            let (first, second) = rest.split_at(rest.len() / 2);
            match compare(first, second) {
                Ok(agreed) => {
                    assert_eq!(first, second, "agreed only on the same bytes");
                    assert_eq!(agreed.bytes(), first, "the agreement is the bytes compared");
                }
                Err(difference) => {
                    let read = Sums::read(first).is_ok() && Sums::read(second).is_ok();
                    assert_eq!(
                        difference.artefact().is_some(),
                        read,
                        "a refusal of two lists names an artefact"
                    );
                }
            }
        }
        2 => {
            if let Ok(statement) = Statement::read(&String::from_utf8_lossy(rest)) {
                assert_eq!(
                    Statement::read(&statement.written()).ok(),
                    Some(statement),
                    "a statement is read back from what it writes"
                );
            }
        }
        3 => {
            let _ = rooted(&String::from_utf8_lossy(rest));
        }
        4 => {
            // The words after `cargo xtask release`, read by the driver's
            // one tree: a command, its help, or a usage error.
            let text = String::from_utf8_lossy(rest);
            let words: Vec<std::ffi::OsString> = std::iter::once("release")
                .chain(text.split('\n'))
                .map(std::ffi::OsString::from)
                .collect();
            if let Err(error) =
                atomos_arguments::read(&PROGRAM, &words, &atomos_arguments::Environment::default())
            {
                assert_eq!(error.status, USAGE.status, "a refusal is a usage error");
            }
        }
        5 => {
            if let Ok(statement) = Statement::read(&String::from_utf8_lossy(rest)) {
                release(&statement);
            }
        }
        _ => {
            if let Ok(claims) = Claims::read(rest) {
                let written = claims.written().expect("read claims are written");
                assert_eq!(
                    Claims::read(&written).as_ref(),
                    Ok(&claims),
                    "claims are read back from what they write"
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

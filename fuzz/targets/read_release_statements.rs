// SPDX-License-Identifier: Apache-2.0

//! What the release's signer and its lane read (decision 0115), the first
//! byte choosing: a builder's list of sums, two of them compared -- the
//! input's halves -- a builder's statement, the epoch generator's file the
//! precondition reads, the command line of `cargo xtask release`, a word a
//! line, and two statements, split at the first NUL, that `CHECKS.txt` is
//! written from. Whatever they are, a list read is written back to the very
//! bytes it was read from, two lists agree exactly where they are the same
//! bytes and a refusal names the artefact or the list, a statement read is
//! read back from what it writes, a command line is a command or a usage
//! error, and `CHECKS.txt` is the same bytes whichever statement comes
//! first, names both, and is written exactly where the two are one tested
//! package and one rebuild.

use atomos_ci::release::checks::published;
use atomos_ci::release::compare::compare;
use atomos_ci::release::held::rooted;
use atomos_ci::release::provenance::{Unattested, roles};
use atomos_ci::release::read_command;
use atomos_release_record::checks::statement_name;
use atomos_release_record::statement::Statement;
use atomos_release_record::sums::{Digest, Sums};

/// The list both builders wrote, for the `CHECKS.txt` reader.
const AGREED: &[u8] =
    b"1111111111111111111111111111111111111111111111111111111111111111  atomos.deb\n";

/// A stand-in for a file's SHA-256: its length, as 64 hexadecimal digits.
fn length(bytes: &[u8]) -> Digest {
    let Some(digest) = Digest::of_text(&format!("{:064x}", bytes.len())) else {
        panic!("64 hexadecimal digits are a digest");
    };
    digest
}

/// One run: the first byte picks the reader, the rest is its input.
fn exercise(data: &[u8]) {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 6 {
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
            let text = String::from_utf8_lossy(rest);
            let words: Vec<String> = text.split('\n').map(str::to_owned).collect();
            let _ = read_command(&words);
        }
        _ => {
            let at = rest
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(rest.len());
            let (first, second) = (&rest[..at], rest.get(at + 1..).unwrap_or_default());
            let (Ok(first), Ok(second)) = (
                Statement::read(&String::from_utf8_lossy(first)),
                Statement::read(&String::from_utf8_lossy(second)),
            ) else {
                return;
            };
            let Ok(agreed) = compare(AGREED, AGREED) else {
                panic!("the fixed list is read");
            };
            let sum = |bytes: &[u8]| Ok::<_, Unattested>(length(bytes));
            let one = published(&agreed, &first, &second, sum).ok();
            let other = published(&agreed, &second, &first, sum).ok();
            assert_eq!(one, other, "CHECKS.txt is the same whichever comes first");
            assert_eq!(
                one.is_some(),
                roles(&first, &second).is_ok(),
                "written exactly for one tested package and one rebuild"
            );
            if let Some(files) = one {
                let checks = String::from_utf8_lossy(&files[1].1);
                for statement in [&first, &second] {
                    assert!(
                        checks.contains(&statement_name(statement)),
                        "CHECKS.txt names each statement"
                    );
                }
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
        eprintln!("read_release_statements: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

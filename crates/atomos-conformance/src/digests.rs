// SPDX-License-Identifier: Apache-2.0

//! §13's one framing of a name: a thing named by its parts is named by
//! atomos-cryptography's framed digest, `digest::Framed` -- a domain, then
//! each field framed by its length -- and nowhere else.
//!
//! A length fed to a digest by hand, `.update(&(x.len() as u64)
//! .to_le_bytes())`, is that framing written once more: the rule finds it in
//! every Rust file of the crates and the fuzz targets but the framing's own,
//! `atomos-cryptography`'s `src/digest.rs`. Every other digest is held by
//! construction, not by this rule: `atomos_cryptography::digest` makes a
//! SHA-256 only by the constructor of what it is of -- content, a named
//! standard, a name another program shares, or the framing -- and Clippy
//! refuses OpenSSL's SHA-256 everywhere else (`ci/owners.tsv`, decision
//! 0159). What no type can tell apart is a length written into a content
//! digest's bytes, which this rule finds.
//!
//! A Rust file is read by the compiler's lexer, as the rules of the
//! helpers read theirs ([`crate::helpers`]). What the rule cannot see,
//! said: a length fed by a shape of another kind -- a cast bound to a name
//! first, a length of another integer -- which review holds.

use crate::helpers::{Kind, Lexeme, every_lexeme};
use crate::syntax::is_rust;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DIGEST-1";

/// The one framing, which feeds lengths to a digest itself.
const FRAMING: &str = "crates/atomos-cryptography/src/digest.rs";

/// The places the rule reads: the crates and the fuzz targets.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// Whether the lexemes of `lexemes` from `index` on are `name` or one of
/// `names`.
fn is_name(lexemes: &[Lexeme], index: usize, names: &[&str]) -> bool {
    matches!(lexemes.get(index).map(|lexeme| &lexeme.kind), Some(Kind::Name(name)) if names.contains(&name.as_str()))
}

/// Whether the lexeme at `index` is the punctuation `character`.
fn is_punct(lexemes: &[Lexeme], index: usize, character: char) -> bool {
    matches!(lexemes.get(index).map(|lexeme| &lexeme.kind), Some(Kind::Punct(found, _)) if *found == character)
}

/// Whether the lexeme at `index` is where a group opens or closes.
fn is_edge(lexemes: &[Lexeme], index: usize) -> bool {
    lexemes
        .get(index)
        .is_some_and(|lexeme| lexeme.kind == Kind::Edge)
}

/// The index of every lexeme that begins a length fed to a digest by hand:
/// `.update(&( ... .len() as u64).to_le_bytes())`, or `to_be_bytes` -- the
/// `update`, where the cast's bytes are what its group holds and the `&(`
/// opens it, within the same statement.
fn hand_framed(lexemes: &[Lexeme]) -> Vec<usize> {
    let mut found = Vec::new();
    for (index, _) in lexemes.iter().enumerate() {
        // `.len() as u64 ).to_le_bytes()`, read back from the bytes' name.
        let tail = is_name(lexemes, index, &["to_le_bytes", "to_be_bytes"])
            && index >= 8
            && is_punct(lexemes, index - 1, '.')
            && is_edge(lexemes, index - 2)
            && is_name(lexemes, index - 3, &["u64"])
            && is_name(lexemes, index - 4, &["as"])
            && is_edge(lexemes, index - 5)
            && is_edge(lexemes, index - 6)
            && is_name(lexemes, index - 7, &["len"])
            && is_punct(lexemes, index - 8, '.');
        if !tail {
            continue;
        }
        // The `.update(&(` that opens the cast, before it in the statement.
        let start = (0..index - 8)
            .rev()
            .take_while(|at| !is_punct(lexemes, *at, ';'))
            .find(|at| {
                is_punct(lexemes, *at, '.')
                    && is_name(lexemes, at + 1, &["update"])
                    && is_edge(lexemes, at + 2)
                    && is_punct(lexemes, at + 3, '&')
                    && is_edge(lexemes, at + 4)
            });
        if let Some(start) = start {
            found.push(start + 1);
        }
    }
    found
}

/// §13: every length fed to a digest by hand outside the framing.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree
        .under(PLACES)
        .filter(|(path, _)| is_rust(path) && *path != FRAMING)
    {
        let every = match every_lexeme(path, bytes, ID) {
            Ok(every) => every,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        for index in hand_framed(&every) {
            let lexeme = &every[index];
            findings.push(Finding {
                path: path.to_owned(),
                line: lexeme.line,
                column: lexeme.column,
                rule: ID,
                message: "feeds a length to a digest by hand: \
                          atomos_cryptography::digest::Framed -- a domain, then each field \
                          framed by its length, the one way a name is made"
                    .to_owned(),
            });
        }
    }
    findings
}

/// §13's framed digest.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a thing named by its parts is named by atomos-cryptography's one framing: no length \
            is fed to a digest by hand outside it",
    verifies: &["REQ-CI-55"],
    // A construction (decision 0279): the framing is the one place a name
    // is made, and this holds every other source to it.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a length fed to a digest by hand, in a fuzz target",
            files: &[(
                "fuzz/targets/a.rs",
                "fn f(h: &mut H, x: &[u8]) { h.update(&(x.len() as u64).to_le_bytes()); }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/a.rs",
                line: 1,
                says: "feeds a length to a digest by hand",
            }]),
        },
        Breaker {
            name: "a length fed big-endian, its value a call's",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn f(h: &mut H) { h.update(&(name().len() as u64).to_be_bytes()); }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "feeds a length to a digest by hand",
            }]),
        },
        Breaker {
            name: "a length fed to a content digest by hand, in a crate's code",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(x: &[u8]) -> [u8; 32] {\n    let mut d = atomos_cryptography::digest::Hashing::content();\n    d.update(&(x.len() as u64).to_le_bytes());\n    d.finish()\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 3,
                says: "feeds a length to a digest by hand: atomos_cryptography::digest::Framed -- a domain, then each field framed by its length, the one way a name is made",
            }]),
        },
        Breaker {
            name: "a source the lexer refuses",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the framing's own lengths, a digest of each class and a length that feeds no digest",
        files: &[
            (
                FRAMING,
                "fn frame(h: &mut H, x: &[u8]) { h.update(&(x.len() as u64).to_le_bytes()); }\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "use atomos_cryptography::digest::{self, Standard};\n\
                 fn f(out: &mut Vec<u8>, x: &[u8]) { out.extend((x.len() as u64).to_le_bytes()); }\n\
                 fn g(x: &[u8]) -> [u8; 32] { digest::standard(Standard::DmVerity, x) }\n",
            ),
            (
                "fuzz/targets/a.rs",
                "fn g(x: &[u8]) { let _ = atomos_cryptography::digest::content(x); }\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, check};
    use crate::Tree;

    /// Each breaker, and the places and messages it is found for.
    fn found(case: &str) -> Vec<(String, usize, String)> {
        let case = RULE
            .breakers
            .all()
            .iter()
            .find(|breaker| breaker.name == case)
            .expect("a breaker");
        let mut tree = Tree::new();
        for (path, text) in case.files {
            tree.insert(*path, *text);
        }
        check(&tree)
            .into_iter()
            .map(|finding| {
                let first = finding
                    .message
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                (finding.path, finding.line, first)
            })
            .collect()
    }

    /// Verifies: REQ-CI-55. Technique: equivalence partitioning (a length
    /// by hand in a fuzz target, in a test, in a crate's code into a
    /// content digest). Oracle: specification -- each finding at its file
    /// and line.
    #[test]
    fn each_length_fed_by_hand_outside_the_framing_is_found_at_its_line() {
        let by_hand = "feeds a length to a digest by hand".to_owned();
        assert_eq!(
            found("a length fed to a digest by hand, in a fuzz target"),
            [("fuzz/targets/a.rs".to_owned(), 1, by_hand.clone())]
        );
        assert_eq!(
            found("a length fed big-endian, its value a call's"),
            [(
                "crates/atomos-alpha/tests/a.rs".to_owned(),
                1,
                by_hand.clone()
            )]
        );
        assert_eq!(
            found("a length fed to a content digest by hand, in a crate's code"),
            [("crates/atomos-alpha/src/lib.rs".to_owned(), 3, by_hand)]
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! §13's one framing of a name: a thing named by its parts is named by
//! atomos-cryptography's framed digest, `digest::Framed` -- a domain, then
//! each field framed by its length -- and nowhere else.
//!
//! - A length fed to a digest by hand, `.update(&(x.len() as u64)
//!   .to_le_bytes())`, is that framing written once more: the rule finds it
//!   in every Rust file of the crates and the fuzz targets but the framing's
//!   own, `atomos-cryptography`'s `src/digest.rs`.
//! - And every digest a build compiles goes through that framing, held the
//!   other way round: a source a build compiles -- a crate's build script,
//!   or its `src/` outside the tests -- that computes a SHA-256 itself,
//!   naming `digest::sha256`, `digest::Sha256`, OpenSSL's `sha::` or the
//!   `sha2` crate's `Sha256` (the CI's tooling's content names,
//!   CONTRIBUTING §4), is a row of `ci/digests.tsv`, which says why: the
//!   digest of one value's own bytes (`content`), bytes in an order a
//!   standard fixes (`standard`, naming it), or a name a program outside
//!   the workspace computes by the same rule (`shared`, naming it). A
//!   source not there is a finding, whatever shape its framing has; so is
//!   a row whose source computes none, so that the list is what the code
//!   does, a row of another kind, a source on two rows, and a list the
//!   tree does not hold.
//!
//! A Rust file is read by the compiler's lexer, as the rules of the
//! helpers read theirs ([`crate::helpers`]). What the rule cannot see,
//! said: a digest named through a path of another shape -- an alias of the
//! function, a re-export under another name -- which review holds.

use std::collections::BTreeSet;

use crate::helpers::{Kind, Lexeme, every_lexeme, production_lexemes};
use crate::listed::Listed;
use crate::syntax::is_rust;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DIGEST-1";

/// The list of the sources that compute a SHA-256 themselves.
const LIST: &str = "ci/digests.tsv";

/// The one framing, which feeds lengths to a digest itself.
const FRAMING: &str = "crates/atomos-cryptography/src/digest.rs";

/// What a row of the list says its digest is of.
const KINDS: [&str; 3] = ["content", "standard", "shared"];

/// How a row of the list is written, as a finding of a row without a
/// column says.
const FORM: &str = "<path>, a tab, content, standard or shared, a tab, and why";

/// The places the rule reads: the crates, the fuzz targets and the list.
const PLACES: &[&str] = &["crates/", "fuzz/targets/", LIST];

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

/// The index of the first lexeme of `lexemes` that names a SHA-256 of its
/// own: `digest::sha256`, `digest::Sha256`, `sha::sha256`, `sha::Sha256`,
/// `sha2::Sha256`, or either name in the braces of an import from
/// `digest::`, `sha::` or `sha2::`.
fn computes(lexemes: &[Lexeme]) -> Option<usize> {
    let named = ["sha256", "Sha256"];
    (0..lexemes.len()).find(|index| {
        let module = is_name(lexemes, *index, &["digest", "sha", "sha2"])
            && is_punct(lexemes, index + 1, ':')
            && is_punct(lexemes, index + 2, ':');
        if !module {
            return false;
        }
        if is_name(lexemes, index + 3, &named) {
            return true;
        }
        // An import's braces, up to where a group of their own opens or
        // they close.
        is_edge(lexemes, index + 3)
            && lexemes
                .iter()
                .skip(index + 4)
                .take_while(|lexeme| lexeme.kind != Kind::Edge)
                .any(|lexeme| matches!(&lexeme.kind, Kind::Name(name) if named.contains(&name.as_str())))
    })
}

/// The code of the file at `path` a build compiles, of `every`, its every
/// lexeme, already read: a crate's build script whole, a crate's `src/`
/// outside its tests -- whole where its tests could not be set apart,
/// which the same tokens read whole never are: held whole, never less --
/// nothing else.
fn built(path: &str, bytes: &[u8], every: Vec<Lexeme>) -> Option<Vec<Lexeme>> {
    let crate_path = path.strip_prefix("crates/")?;
    let (_, within) = crate_path.split_once('/')?;
    if within == "build.rs" {
        Some(every)
    } else if within.starts_with("src/") {
        Some(production_lexemes(path, bytes, ID).unwrap_or(every))
    } else {
        None
    }
}

/// A finding of the list's `line`, saying `message`.
fn on_the_list(line: usize, message: String) -> Finding {
    Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// §13: every length fed to a digest by hand, every source a build
/// compiles that computes a SHA-256 itself and is on no row of the list,
/// and every row of the list that is not one such source's, of its kinds.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    if tree.file(LIST).is_none() {
        findings.push(on_the_list(
            0,
            "is no file of the tree, and every source that computes a SHA-256 itself is held to \
             it: restore the list"
                .to_owned(),
        ));
    }
    let (listed, unread) = Listed::read(tree, LIST, 2, ID, FORM);
    findings.extend(unread);
    let mut computing = BTreeSet::new();
    for (path, bytes) in tree
        .under(&PLACES[..2])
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
        // A file whose every lexeme computes no SHA-256 computes none
        // outside its tests either: read once.
        if computes(&every).is_none() {
            continue;
        }
        let Some(lexemes) = built(path, bytes, every) else {
            continue;
        };
        let Some(index) = computes(&lexemes) else {
            continue;
        };
        computing.insert(path.to_owned());
        let rows: Vec<Vec<String>> = listed.keys_of(path).collect();
        if rows.is_empty() {
            let lexeme = &lexemes[index];
            findings.push(Finding {
                path: path.to_owned(),
                line: lexeme.line,
                column: lexeme.column,
                rule: ID,
                message: format!(
                    "computes a SHA-256 itself, and {LIST} does not say why: name a thing by its \
                     parts with atomos_cryptography::digest::Framed; a digest of one value's own \
                     bytes, of bytes a standard lays out, or of a name another program computes \
                     alike is a row there -- content, standard or shared, and why"
                ),
            });
        }
    }
    findings.extend(rows_of_the_list(tree, &listed, &computing));
    findings
}

/// The findings of the list's rows, `computing` the sources that compute a
/// SHA-256 of their own: each row of a kind the list names, one row a
/// source, and each a source's that computes one.
fn rows_of_the_list(tree: &Tree, listed: &Listed, computing: &BTreeSet<String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut excepted = Vec::new();
    let mut seen = BTreeSet::new();
    for (key, line) in listed.rows() {
        // Every row the list's reader keeps names its source; one without
        // its kind's column is said by the reader, and still excepts it.
        let path = key[0].as_str();
        if let Some(kind) = key.get(1).map(String::as_str)
            && !KINDS.contains(&kind)
        {
            findings.push(on_the_list(
                line,
                format!("lists {path} as {kind}: a row's digest is of content, standard or shared"),
            ));
        }
        if !seen.insert(path.to_owned()) {
            findings.push(on_the_list(
                line,
                format!("lists {path} again: one row a source"),
            ));
        }
        if computing.contains(path) {
            excepted.push(key.to_vec());
        }
    }
    findings.extend(listed.unused(tree, &excepted, ID, |key| {
        format!(
            "{} computes no SHA-256 of its own outside its tests",
            key[0]
        )
    }));
    findings
}

/// §13's framed digest.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a thing named by its parts is named by atomos-cryptography's one framing, and \
                every other SHA-256 a build computes is a row of ci/digests.tsv that says why",
    verifies: &["REQ-CI-55"],
    // A construction (decision 0279): the framing is the one place a name
    // is made, and this holds every other source to it.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[LIST],
    },
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a length fed to a digest by hand, in a fuzz target",
            files: &[
                (LIST, "# none\n"),
                (
                    "fuzz/targets/a.rs",
                    "fn f(h: &mut H, x: &[u8]) { h.update(&(x.len() as u64).to_le_bytes()); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/a.rs",
                line: 1,
                says: "feeds a length to a digest by hand",
            }]),
        },
        Breaker {
            name: "a length fed big-endian, its value a call's",
            files: &[
                (LIST, "# none\n"),
                (
                    "crates/atomos-alpha/tests/a.rs",
                    "fn f(h: &mut H) { h.update(&(name().len() as u64).to_be_bytes()); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/a.rs",
                line: 1,
                says: "feeds a length to a digest by hand",
            }]),
        },
        Breaker {
            name: "a SHA-256 a crate's code computes, on no row",
            files: &[
                (LIST, "# none\n"),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "fn f(x: &[u8]) -> [u8; 32] { atomos_cryptography::digest::sha256(x) }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "computes a SHA-256 itself, and ci/digests.tsv does not say why",
            }]),
        },
        Breaker {
            name: "OpenSSL's SHA-256 imported in braces by a build script, on no row",
            files: &[
                (LIST, "# none\n"),
                (
                    "crates/atomos-alpha/build.rs",
                    "use openssl::sha::{Sha1, Sha256};\nfn main() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/build.rs",
                line: 1,
                says: "computes a SHA-256 itself, and ci/digests.tsv does not say why",
            }]),
        },
        Breaker {
            name: "the sha2 crate's SHA-256 imported in braces by a crate's code, on no row",
            files: &[
                (LIST, "# none\n"),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "use sha2::{Digest as _, Sha256};\nfn main() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "computes a SHA-256 itself, and ci/digests.tsv does not say why",
            }]),
        },
        Breaker {
            name: "a row whose source computes none, a row of no kind, and a source twice",
            files: &[
                (
                    LIST,
                    "crates/atomos-alpha/src/lib.rs\tcontent\ta file's bytes\n\
                     crates/atomos-beta/src/lib.rs\tframed\twhy\n\
                     crates/atomos-beta/src/lib.rs\tcontent\twhy\n",
                ),
                ("crates/atomos-alpha/src/lib.rs", "fn f() {}\n"),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "use atomos_cryptography::digest::Sha256;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 2,
                    says: "a row's digest is of content, standard or shared",
                },
                Expected {
                    path: LIST,
                    line: 3,
                    says: "again: one row a source",
                },
                Expected {
                    path: LIST,
                    line: 1,
                    says: "computes no SHA-256 of its own outside its tests",
                },
            ]),
        },
        Breaker {
            name: "a row of its source alone",
            files: &[
                (LIST, "crates/atomos-alpha/src/lib.rs\n"),
                (
                    "crates/atomos-alpha/src/lib.rs",
                    "use atomos_cryptography::digest::sha256;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 1,
                says: "without all of its columns",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "is no file of the tree, and every source that computes a SHA-256",
            }]),
        },
        Breaker {
            name: "a source the lexer refuses",
            files: &[
                (LIST, "# none\n"),
                ("crates/atomos-alpha/src/lib.rs", "fn f() { \"open }"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the framing's own lengths, a listed digest with a debt's columns, a test's digest \
               and a length that feeds no digest",
        files: &[
            (
                LIST,
                "# kind: data\n# columns:\tpath\tof\twhy\n\
                 crates/atomos-alpha/src/lib.rs\tcontent\tuntil: 2027-02-28\trow: M0.1\ta file's \
                 bytes\n",
            ),
            (
                FRAMING,
                "fn frame(h: &mut H, x: &[u8]) { h.update(&(x.len() as u64).to_le_bytes()); }\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "use atomos_cryptography::digest::{self, sha256};\n\
                 fn f(out: &mut Vec<u8>, x: &[u8]) { out.extend((x.len() as u64).to_le_bytes()); }\n",
            ),
            (
                "crates/atomos-beta/src/lib.rs",
                "fn f() {}\n#[cfg(test)]\nmod tests {\n    fn g(x: &[u8]) { let _ = \
                 atomos_cryptography::digest::sha256(x); }\n}\n",
            ),
            (
                "crates/atomos-beta/tests/a.rs",
                "fn g(x: &[u8]) { let _ = openssl::sha::sha256(x); }\n",
            ),
            (
                "fuzz/targets/a.rs",
                "fn g(x: &[u8]) { let _ = digest::Sha256::new(); }\n",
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
    /// by hand; a SHA-256 named by path, by an import's braces, in a build
    /// script, by the sha2 crate; the list's own rows, one without its
    /// kind). Oracle: specification -- each finding at its file and line,
    /// saying what the shell's check said.
    #[test]
    fn each_digest_written_outside_the_framing_is_found_at_its_line() {
        assert_eq!(
            found("a length fed to a digest by hand, in a fuzz target"),
            [(
                "fuzz/targets/a.rs".to_owned(),
                1,
                "feeds a length to a digest by hand".to_owned()
            )]
        );
        assert_eq!(
            found("OpenSSL's SHA-256 imported in braces by a build script, on no row"),
            [(
                "crates/atomos-alpha/build.rs".to_owned(),
                1,
                "computes a SHA-256 itself, and ci/digests.tsv does not say why".to_owned()
            )]
        );
        assert_eq!(
            found("the sha2 crate's SHA-256 imported in braces by a crate's code, on no row"),
            [(
                "crates/atomos-alpha/src/lib.rs".to_owned(),
                1,
                "computes a SHA-256 itself, and ci/digests.tsv does not say why".to_owned()
            )]
        );
        assert_eq!(
            found("a row whose source computes none, a row of no kind, and a source twice"),
            [
                (
                    "ci/digests.tsv".to_owned(),
                    2,
                    "lists crates/atomos-beta/src/lib.rs as framed".to_owned()
                ),
                (
                    "ci/digests.tsv".to_owned(),
                    3,
                    "lists crates/atomos-beta/src/lib.rs again".to_owned()
                ),
                (
                    "ci/digests.tsv".to_owned(),
                    1,
                    "crates/atomos-alpha/src/lib.rs computes no SHA-256 of its own outside its \
                     tests"
                        .to_owned()
                ),
            ]
        );
        // Said once, by the list's reader, and no index past the row.
        assert_eq!(
            found("a row of its source alone"),
            [(
                "ci/digests.tsv".to_owned(),
                1,
                "lists crates/atomos-alpha/src/lib.rs without all of its columns".to_owned()
            )]
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! §6 boundary: the command line's error with its context,
//! `atomos_error::Error` and `atomos_error::Context`, is the command
//! line's alone (decision 0455). A library returns an error type of its
//! own, declared in `atomos_error::error!`, so that its callers can tell
//! one failure from another; only the command line, which says an error
//! and ends, takes an error of any type.
//!
//! The rule reads every Rust file of the workspace's crates and of the
//! fuzz project -- its targets, its library and its build script -- but
//! atomos-cli's and atomos-error's own, tests included, as the compiler
//! lexes it: a path `atomos_error::Error` or `atomos_error::Context`, a
//! group of a `use` that names either among its paths, and
//! `atomos_error::*`, which brings both, are each a finding. A word in a
//! comment or in a literal -- a documentation's among them -- is none, and
//! neither is any other item of atomos-error: its macro, `said`, `Side`.
//!
//! The crate is named by its own name alone, since the rule reads that
//! name: `atomos_error as …` and `self as …` in a group after
//! `atomos_error::` are each a finding, and so is a manifest's dependency
//! -- the root's, a crate's or the fuzz project's -- whose `package` is
//! atomos-error under another key.
//!
//! It holds what cargo-deny held while the command line's error was
//! `anyhow`, which deny.toml allowed in atomos-cli alone (decision 0259
//! §14): the fence moved with the type into the crate every member links.

use crate::flat::{Delimiter, Spacing, Token};
use crate::manifests::{
    DEPENDENCY_TABLES, entries, finding, renamed, toml_of, workspace_dependencies,
};
use crate::syntax::{is_rust, lexed};
use crate::unsafety::links;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ERROR-10";

/// Where the repository's Rust and its manifests are.
const PLACES: &[&str] = &["Cargo.toml", "crates/", "fuzz/"];

/// The crates that name the command line's error: the command line, and
/// the crate that declares it.
const OWNERS: [&str; 2] = ["crates/atomos-cli/", "crates/atomos-error/"];

/// The crate's name as a path starts with it.
const CRATE: &str = "atomos_error";

/// The crate's name as a manifest's `package` gives it.
const PACKAGE: &str = "atomos-error";

/// What a file is refused for, word for word, beyond a name.
const RENAMED: &str = "calls atomos_error by another name, under which the command line's error \
                       would pass unread: a library names the crate as atomos_error";

/// The command line's error and its context, by their names in the crate.
const NAMES: [&str; 2] = ["Error", "Context"];

/// The rule.
pub(crate) const BOUNDARY: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}6 boundary",
    holds: "outside atomos-cli and atomos-error, no Rust file names atomos_error::Error or \
            atomos_error::Context, the command line's error, nor takes the crate whole or calls \
            it by another name",
    // Positive (decision 0279): every path into atomos-error of the
    // repository's Rust names an item a library may take, the form §6
    // writes; no list of exceptions.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs", "toml"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: &[
        Case {
            name: "a library returning the command line's error",
            files: &[(
                "crates/atomos-oci/src/lib.rs",
                "pub fn f() -> Result<(), atomos_error::Error> {\n    Ok(())\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "its context among the names of a use, in a test",
            files: &[(
                "crates/atomos-oci/tests/read.rs",
                "use atomos_error::{said, Context as _};\n",
            )],
            links: &[],
        },
        Case {
            name: "the crate taken whole, by a fuzz target",
            files: &[("fuzz/targets/read_plan.rs", "use ::atomos_error::*;\n")],
            links: &[],
        },
        Case {
            name: "a helper of the fuzz project's library returning it",
            files: &[(
                "fuzz/src/peer.rs",
                "pub fn f() -> Result<(), atomos_error::Error> {\n    Ok(())\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "the fuzz project's build script taking its context",
            files: &[("fuzz/build.rs", "use atomos_error::Context as _;\n")],
            links: &[],
        },
        Case {
            name: "the crate called by another name",
            files: &[(
                "crates/atomos-oci/src/lib.rs",
                "use atomos_error as errors;\npub fn f() -> Result<(), errors::Error> {\n    Ok(())\n}\n",
            )],
            links: &[],
        },
        Case {
            name: "the crate called by another name within a group",
            files: &[(
                "crates/atomos-oci/src/lib.rs",
                "use atomos_error::{said, self as e};\n",
            )],
            links: &[],
        },
        Case {
            name: "the crate taken under another key by a crate's manifest",
            files: &[(
                "crates/atomos-oci/Cargo.toml",
                "[package]\nname = \"atomos-oci\"\n\n[dev-dependencies]\nerrors = { package = \"atomos-error\", path = \"../atomos-error\" }\n",
            )],
            links: &[],
        },
        Case {
            name: "the crate taken under another key by a table of its own",
            files: &[(
                "crates/atomos-oci/Cargo.toml",
                "[package]\nname = \"atomos-oci\"\n\n[target.'cfg(unix)'.dependencies.errors]\n\
                 package = \"atomos-error\"\npath = \"../atomos-error\"\n",
            )],
            links: &[],
        },
        Case {
            name: "the crate taken under another key by the workspace",
            files: &[(
                "Cargo.toml",
                "[workspace.dependencies]\nerrors = { package = \"atomos-error\", path = \"crates/atomos-error\" }\n",
            )],
            links: &[],
        },
        Case {
            name: "a manifest that is no TOML",
            files: &[("fuzz/Cargo.toml", "[dependencies\n")],
            links: &[],
        },
        Case {
            name: "a file that does not lex",
            files: &[("crates/atomos-oci/src/lib.rs", "fn f() { \"open }\n")],
            links: &[],
        },
        Case {
            name: "a symbolic link to a Rust file",
            files: &[],
            links: &["crates/atomos-oci/src/lib.rs"],
        },
    ],
    passers: &[
        Case {
            name: "the command line and atomos-error themselves",
            files: &[
                (
                    "crates/atomos-cli/src/main.rs",
                    "use atomos_error::{Context as _, Error};\n",
                ),
                (
                    "crates/atomos-error/src/lib.rs",
                    "pub use context::{Context, Error};\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the crate taken under its Rust name as the key",
            files: &[(
                "crates/atomos-oci/Cargo.toml",
                "[package]\nname = \"atomos-oci\"\n\n[dependencies]\n\
                 atomos_error = { package = \"atomos-error\", path = \"../atomos-error\" }\n\
                 [dev-dependencies.atomos_error]\npackage = \"atomos-error\"\n\
                 path = \"../atomos-error\"\n",
            )],
            links: &[],
        },
        Case {
            name: "the crate's other items, its name alone or before nothing, and the names in \
                   comments and literals",
            files: &[(
                "crates/atomos-oci/src/lib.rs",
                "use atomos_error::{said, Side, Sided as _};\n\
                 /// Not `atomos_error::Error`: the command line's.\n\
                 // atomos_error::Context\n\
                 const S: &str = \"atomos_error::Error\";\n\
                 atomos_error::error! { #[error(\"x\")] #[derive(Debug)] pub struct Error; }\n\
                 fn g(error: &Error) -> String { atomos_error::said(error) }\n\
                 extern crate atomos_error;\n\
                 m!(atomos_error::);\n",
            )],
            links: &[],
        },
        Case {
            name: "the crate by its own name in the manifests, its group's self unrenamed, and \
                   another crate renamed",
            files: &[
                (
                    "Cargo.toml",
                    "[workspace.dependencies]\natomos-error = { path = \"crates/atomos-error\" }\n\
                     adw = { package = \"libadwaita\", version = \"0.9.2\" }\n",
                ),
                (
                    "crates/atomos-oci/Cargo.toml",
                    "[package]\nname = \"atomos-oci\"\n\n[dependencies]\n\
                     atomos-error = { workspace = true }\n\
                     [target.'cfg(unix)'.dependencies]\n\
                     atomos-error = { package = \"atomos-error\", path = \"../atomos-error\" }\n",
                ),
                ("crates/atomos-oci/data/example.toml", "[[\n"),
                (
                    "fuzz/src/lib.rs",
                    "use atomos_error::{self, said};\nuse other as atomos;\n",
                ),
            ],
            links: &[],
        },
    ],
};

/// The rule's findings in `tree`.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = links(tree, PLACES, ID);
    for (path, bytes) in tree.under(PLACES) {
        if OWNERS.iter().any(|owner| path.starts_with(owner)) {
            continue;
        }
        if path == "Cargo.toml" || path.ends_with("/Cargo.toml") {
            findings.extend(renamed_in(tree, path));
            continue;
        }
        if !is_rust(path) {
            continue;
        }
        match lexed(path, bytes, ID) {
            Err(finding) => findings.push(finding),
            Ok((_, tokens)) => {
                let mut open: Vec<Vec<Token<'_>>> = vec![tokens.stream().into_iter().collect()];
                while let Some(stream) = open.pop() {
                    for (line, column, refused) in named(&stream, &mut open) {
                        findings.push(Finding {
                            path: path.to_owned(),
                            line,
                            column,
                            rule: ID,
                            message: refused.said(),
                        });
                    }
                }
            }
        }
    }
    findings
}

/// The findings of the manifest at `path`: each dependency, of every table
/// of it and of `[workspace.dependencies]`, whose `package` is atomos-error
/// under another key; or the manifest unread.
fn renamed_in(tree: &Tree, path: &str) -> Vec<Finding> {
    let manifest = match toml_of(tree, path, ID) {
        Ok(manifest) => manifest,
        Err(unread) => return vec![unread],
    };
    let text = String::from_utf8_lossy(tree.file(path).unwrap_or_default());
    let mut declared = entries(&manifest, &DEPENDENCY_TABLES);
    declared.extend(
        workspace_dependencies(&manifest)
            .into_iter()
            .flat_map(toml::Table::iter)
            .map(|(key, value)| (key.as_str(), value)),
    );
    declared
        .into_iter()
        .filter(|(key, value)| key.replace('-', "_") != CRATE && renamed(value) == Some(PACKAGE))
        .map(|(key, _)| {
            finding(
                path,
                line_of(&text, key),
                ID,
                format!("takes atomos-error as {key}: it {RENAMED}"),
            )
        })
        .collect()
}

/// The line of `text`, counted from 1, where the entry `key` of a table of
/// dependencies is written: the key, bare or quoted, then `=` or `.`, on a
/// line of a table whose header ends in `dependencies`; or a table of its
/// own, `[<table>.<key>]`, a target's or the workspace's among them. A
/// comment after a header is no part of it. 0 where no line writes it so.
fn line_of(text: &str, key: &str) -> usize {
    let is_key = |written: &str| {
        let written = written.trim();
        written == key
            || written
                .strip_prefix('"')
                .and_then(|quoted| quoted.strip_suffix('"'))
                == Some(key)
    };
    let mut of_dependencies = false;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('[') {
            let header = header_of(line);
            if header
                .and_then(|header| header.rsplit_once('.'))
                .is_some_and(|(table, last)| {
                    table.trim_end().ends_with("dependencies") && is_key(last)
                })
            {
                return index + 1;
            }
            of_dependencies = header.is_some_and(|header| header.trim().ends_with("dependencies"));
            continue;
        }
        let rest = line.strip_prefix(key).or_else(|| {
            line.strip_prefix('"')
                .and_then(|quoted| quoted.strip_prefix(key))
                .and_then(|quoted| quoted.strip_prefix('"'))
        });
        if of_dependencies && rest.is_some_and(|rest| rest.trim_start().starts_with(['=', '.'])) {
            return index + 1;
        }
    }
    0
}

/// The header of the table `line` opens, `[<header>]`, a comment after it
/// left out; None for an array of tables, `[[...]]`, or a line of another
/// shape.
fn header_of(line: &str) -> Option<&str> {
    let inner = line
        .strip_prefix('[')
        .filter(|inner| !inner.starts_with('['))?;
    inner
        .match_indices(']')
        .map(|(at, _)| at)
        .find(|at| {
            let after = inner[at + 1..].trim_start();
            after.is_empty() || after.starts_with('#')
        })
        .map(|at| &inner[..at])
}

/// What a path into atomos-error is refused for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refused {
    /// It names one of [`NAMES`], or the glob.
    Names(String),
    /// It calls the crate by another name.
    Renames,
}

impl Refused {
    /// The finding's words.
    fn said(&self) -> String {
        match self {
            Self::Names(name) => format!(
                "names atomos_error::{name}, the command line's error: a library returns an \
                 error type of its own, declared in atomos_error::error!, and only atomos-cli \
                 takes an error of any type"
            ),
            Self::Renames => RENAMED.to_owned(),
        }
    }
}

/// The places in `stream` where a path into atomos-error names the
/// command line's error, its context or the crate whole, or where the
/// crate is called by another name, each with what it does; each group
/// within `stream` put on `open` to be read in turn.
fn named<'a>(stream: &[Token<'a>], open: &mut Vec<Vec<Token<'a>>>) -> Vec<(usize, usize, Refused)> {
    let mut found = Vec::new();
    for (at, token) in stream.iter().enumerate() {
        if let Token::Group(group) = token {
            open.push(group.stream().into_iter().collect());
        }
        let Token::Ident(word) = token else {
            continue;
        };
        if word.as_str() != CRATE {
            continue;
        }
        if is_as(stream.get(at + 1)) {
            found.push(placed(token, Refused::Renames));
            continue;
        }
        if !is_path_step(stream, at + 1) {
            continue;
        }
        match stream.get(at + 3) {
            Some(Token::Group(group)) if group.delimiter() == Delimiter::Brace => {
                let inner: Vec<Token<'a>> = group.stream().into_iter().collect();
                found.extend(heads(&inner));
            }
            Some(next) => found.extend(head(next)),
            None => {}
        }
    }
    found
}

/// Whether `stream` holds a path's `::` at `at`.
fn is_path_step(stream: &[Token<'_>], at: usize) -> bool {
    matches!(
        (stream.get(at), stream.get(at + 1)),
        (Some(Token::Punct(first)), Some(Token::Punct(second)))
            if first.as_char() == ':' && first.spacing() == Spacing::Joint && second.as_char() == ':'
    )
}

/// Whether `token` is the word `as`.
fn is_as(token: Option<&Token<'_>>) -> bool {
    matches!(token, Some(Token::Ident(word)) if word.as_str() == "as")
}

/// What the paths of a `use` group name of [`NAMES`] and the glob, and a
/// `self` it renames: the first token of each, after the group's start or
/// a comma.
fn heads(group: &[Token<'_>]) -> Vec<(usize, usize, Refused)> {
    group
        .iter()
        .enumerate()
        .filter(|(at, _)| {
            *at == 0 || matches!(&group[at - 1], Token::Punct(comma) if comma.as_char() == ',')
        })
        .filter_map(|(at, token)| match token {
            Token::Ident(word) if word.as_str() == "self" && is_as(group.get(at + 1)) => {
                Some(placed(token, Refused::Renames))
            }
            _ => head(token),
        })
        .collect()
}

/// `token`, the step after `atomos_error::`, where it is one of
/// [`NAMES`] or the glob, with its place.
fn head(token: &Token<'_>) -> Option<(usize, usize, Refused)> {
    let name = match token {
        Token::Ident(word) if NAMES.contains(&word.as_str()) => word.as_str().to_owned(),
        Token::Punct(glob) if glob.as_char() == '*' => "*".to_owned(),
        _ => return None,
    };
    Some(placed(token, Refused::Names(name)))
}

/// `refused` at the place where `token` starts.
fn placed(token: &Token<'_>, refused: Refused) -> (usize, usize, Refused) {
    let start = token.span().start();
    (start.line, start.column + 1, refused)
}

#[cfg(test)]
mod tests {
    use super::{BOUNDARY, line_of};

    /// What the rule finds in its breaker `name`: each finding's path, line
    /// and column, and its message to the first comma.
    fn found(name: &str) -> Vec<String> {
        let case = BOUNDARY
            .breakers
            .iter()
            .find(|case| case.name == name)
            .expect("a breaker of that name");
        (BOUNDARY.check)(&case.tree())
            .iter()
            .map(|finding| {
                let said = finding.message.split(", ").next().unwrap_or_default();
                format!(
                    "{}:{}:{}: {said}",
                    finding.path, finding.line, finding.column
                )
            })
            .collect()
    }

    /// Verifies: REQ-CI-42. Technique: partition (the fuzz project's
    /// library and build script; the crate called by another name in a
    /// `use`, in a group's `self`, under a crate's key and under the
    /// workspace's; a manifest unread). Oracle: specification -- §6's
    /// boundary: one finding at the name, the rename or the manifest's
    /// line, and none at a path under the other name.
    #[test]
    fn the_fuzz_project_whole_and_the_crate_under_another_name_are_each_found() {
        assert_eq!(
            found("a helper of the fuzz project's library returning it"),
            ["fuzz/src/peer.rs:1:40: names atomos_error::Error"]
        );
        assert_eq!(
            found("the fuzz project's build script taking its context"),
            ["fuzz/build.rs:1:19: names atomos_error::Context"]
        );
        assert_eq!(
            found("the crate called by another name"),
            ["crates/atomos-oci/src/lib.rs:1:5: calls atomos_error by another name"]
        );
        assert_eq!(
            found("the crate called by another name within a group"),
            ["crates/atomos-oci/src/lib.rs:1:26: calls atomos_error by another name"]
        );
        assert_eq!(
            found("the crate taken under another key by a crate's manifest"),
            [
                "crates/atomos-oci/Cargo.toml:5:0: takes atomos-error as errors: it calls \
                 atomos_error by another name"
            ]
        );
        assert_eq!(
            found("the crate taken under another key by a table of its own"),
            [
                "crates/atomos-oci/Cargo.toml:4:0: takes atomos-error as errors: it calls \
                 atomos_error by another name"
            ]
        );
        assert_eq!(
            found("the crate taken under another key by the workspace"),
            ["Cargo.toml:2:0: takes atomos-error as errors: it calls atomos_error by another name"]
        );
        let unread = found("a manifest that is no TOML");
        assert_eq!(unread.len(), 1);
        assert!(unread[0].starts_with("fuzz/Cargo.toml:1:0: fuzz/Cargo.toml is no TOML"));
    }

    /// Verifies: REQ-CI-42. Technique: partition (a bare key, a quoted
    /// key, a dotted key, a longer key it begins; a table of its own, a
    /// target's, a quoted key's, the workspace's; a header of no table of
    /// dependencies; the key in another table first; a header with a
    /// comment; an array of tables; no such key). Oracle: specification
    /// -- the line a manifest writes the entry on, 0 where none writes it.
    #[test]
    fn a_renamed_entry_is_said_at_the_line_that_writes_its_key() {
        let manifest = "[dependencies]\n\
                        errorsx = { path = \"x\" }\n\
                        \"errors\" = { package = \"atomos-error\" }\n\
                        [dev-dependencies]\n\
                        e.package = \"atomos-error\"\n  \
                        bare = 1\n";
        assert_eq!(line_of(manifest, "errors"), 3);
        assert_eq!(line_of(manifest, "e"), 5);
        assert_eq!(line_of(manifest, "bare"), 6);
        assert_eq!(line_of(manifest, "error"), 0);
        let tables = "[package.metadata.errs]\n\
                      [[bin]]\n\
                      [dependencies.errs]\n\
                      package = \"atomos-error\"\n  \
                      [ target.'cfg(unix)'.build-dependencies.\"quoted\" ]\n\
                      [workspace.dependencies.shared]\n";
        assert_eq!(line_of(tables, "errs"), 3);
        assert_eq!(line_of(tables, "quoted"), 5);
        assert_eq!(line_of(tables, "shared"), 6);
        assert_eq!(line_of(tables, "bin"), 0);
        // An entry of another table first, of a table of dependencies after
        // it: the latter's line.
        let feature_first = "[features]\n\
                             errors = [\"dep:errors\"]\n\
                             \n\
                             [dependencies]\n\
                             errors = { package = \"atomos-error\", optional = true }\n";
        assert_eq!(line_of(feature_first, "errors"), 5);
        // A header with a comment after it, a table of its own and one of
        // dependencies; an array of tables ends a table of dependencies.
        let commented = "[dependencies.errors] # our errors\n\
                         package = \"atomos-error\"\n\
                         [dev-dependencies] # the tests'\n\
                         more = { package = \"atomos-error\" }\n\
                         [[bin]]\n\
                         after = 1\n";
        assert_eq!(line_of(commented, "errors"), 1);
        assert_eq!(line_of(commented, "more"), 4);
        assert_eq!(line_of(commented, "after"), 0);
    }
}

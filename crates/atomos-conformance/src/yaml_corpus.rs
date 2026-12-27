// SPDX-License-Identifier: Apache-2.0

//! §5d.32: every YAML file outside the fuzzing corpora lies beneath a place
//! of the YAML differential.
//!
//! atomos-yaml's differential (decision 0126) compares atomos-yaml's reading
//! of the repository's YAML with the former parser's, frozen beside its test
//! by `make-fixtures.sh`. The test reads each frozen file through one of the
//! places it names -- `PLACES` in `crates/atomos-yaml/tests/corpus.rs`, the
//! one list of them, each a string literal `"../../<path>"` from the crate's
//! directory -- a climb for each part of it, `crates/atomos-yaml` now and
//! `crates/foundation/atomos-yaml` after the repository's move (M3.82) -- so
//! that a change beneath one runs the test (M0.27). The script
//! freezes every YAML file of the tree outside `fuzz/`; this rule holds each
//! such file beneath a place -- the place's own path, or a directory above
//! it -- so that a refreeze gives files the test reads alone, with no edit
//! by hand (M0.183).
//!
//! It fails closed: where the tree holds such a file, a list it cannot find
//! or read, and a place named otherwise than by exactly the climbs to the
//! root and a path of named parts after them, are findings of their
//! own, and the files no well-named place holds are each a finding beside
//! them. A tree without such a file holds the rule whatever its list says.

use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-YAML-1";

/// The directory of atomos-yaml, whose test holds the list: a place's
/// literal climbs from it to the root, once for each of its parts.
const DIRECTORY: &str = "crates/atomos-yaml";

/// The test whose constant is the list.
const LIST: &str = "crates/atomos-yaml/tests/corpus.rs";

/// The constant's name.
const CONSTANT: &str = "PLACES";

/// One climb of those from atomos-yaml's directory to the repository's
/// root that every place's literal begins with: written once, since a
/// literal of both names the root, which ci/affected.py refuses (M0.27).
const CLIMB: &str = "../";

/// The fuzzing corpora: inputs made to be refused, no YAML of the project.
const FUZZING: &str = "fuzz/";

/// Every file of the tree: the YAML may lie anywhere.
const PLACES: &[&str] = &[""];

/// Whether `path` is a YAML file the differential freezes: one whose name
/// ends in `.yaml` or `.yml`, outside the fuzzing corpora, as the script's
/// patterns `*.yaml` and `*.yml` list it -- `.yaml` alone too.
fn is_frozen(path: &str) -> bool {
    !path.starts_with(FUZZING)
        && [".yaml", ".yml"]
            .iter()
            .any(|ending| path.ends_with(ending))
}

/// How many climbs lead from atomos-yaml's directory to the root: one for
/// each part of [`DIRECTORY`].
fn climbs() -> usize {
    DIRECTORY.split('/').count()
}

/// The place a literal of the list names, from the repository's root: the
/// path after exactly the [`climbs`] to the root, each of its parts named
/// -- none empty, none `.` and none `..`; none where the literal names it
/// otherwise.
fn from_root(literal: &str) -> Option<&str> {
    let mut path = literal;
    for _ in 0..climbs() {
        path = path.strip_prefix(CLIMB)?;
    }
    path.split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
        .then_some(path)
}

/// Whether `path` is `place` or lies beneath it.
fn beneath(path: &str, place: &str) -> bool {
    path.strip_prefix(place)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// A finding at `line` and `column` of the list.
fn in_list(line: usize, column: usize, message: String) -> Finding {
    Finding {
        path: LIST.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// The places the list in `tree` names, each from the root, and the
/// findings that it is not there, is no Rust the rule reads, holds no
/// array named [`CONSTANT`], or names a place otherwise.
fn places(tree: &Tree) -> (Vec<String>, Vec<Finding>) {
    let Some((_, bytes)) = tree.under(&[LIST]).find(|(path, _)| *path == LIST) else {
        return (
            Vec::new(),
            vec![in_list(
                0,
                0,
                format!("is not in the tree, and with it the YAML differential's {CONSTANT}"),
            )],
        );
    };
    let file = match syntax::read(LIST, bytes, ID) {
        Ok(file) => file,
        Err(finding) => return (Vec::new(), vec![finding]),
    };
    let array = file.items.iter().find_map(|item| match item {
        syn::Item::Const(constant) if constant.ident == CONSTANT => Some(&*constant.expr),
        _ => None,
    });
    let Some(syn::Expr::Array(array)) = array else {
        return (
            Vec::new(),
            vec![in_list(
                0,
                0,
                format!(
                    "holds no `const {CONSTANT}` that is an array of places: the YAML \
                     differential's one list of them"
                ),
            )],
        );
    };
    let mut named = Vec::new();
    let mut findings = Vec::new();
    for element in &array.elems {
        // A literal is found where it is; anything else at the list's
        // bracket, since syn says where an expression is only by printing it.
        let (place, span) = match element {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(literal),
                ..
            }) => (
                from_root(&literal.value()).map(str::to_owned),
                literal.span(),
            ),
            _ => (None, array.bracket_token.span.open()),
        };
        if let Some(place) = place {
            named.push(place);
        } else {
            let (line, column) = syntax::place(span);
            findings.push(in_list(
                line,
                column,
                format!(
                    "a place of {CONSTANT} is a string literal \"{}<path>\": the {} \
                     climbs from atomos-yaml to the root, then a path of named parts",
                    CLIMB.repeat(climbs()),
                    climbs()
                ),
            ));
        }
    }
    (named, findings)
}

/// The findings of the list, and every YAML file outside the fuzzing
/// corpora that no place holds.
fn check(tree: &Tree) -> Vec<Finding> {
    // A link too: the script lists it, and reads the file it points at.
    let mut frozen: Vec<&str> = tree
        .under(PLACES)
        .map(|(path, _)| path)
        .chain(tree.links_under(PLACES))
        .filter(|path| is_frozen(path))
        .collect();
    frozen.sort_unstable();
    if frozen.is_empty() {
        return Vec::new();
    }
    let (places, mut findings) = places(tree);
    findings.extend(
        frozen
            .into_iter()
            .filter(|path| !places.iter().any(|place| beneath(path, place)))
            .map(|path| Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "is YAML outside {FUZZING} beneath no place of the YAML differential: name \
                     the narrowest directory or file that holds it in {CONSTANT} of {LIST}, then \
                     freeze the readings anew with make-fixtures.sh beside them"
                ),
            }),
    );
    findings
}

/// The list the cases share: a directory and a single file.
// Each case's text on a line of its own: ci/affected.py reads a literal
// by its line, and a place a line began with would be one it read.
const LIST_OF_TWO: &str =
    "const PLACES: [&str; 2] = [\n    \"../../docs/schema\",\n    \"../../site/site.yaml\",\n];\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every YAML file outside fuzz/ lies beneath a place of the YAML differential",
    verifies: &["REQ-CI-31"],
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a YAML file beneath no place",
            files: &[(LIST, LIST_OF_TWO), ("site/other.yaml", "a: 1\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "site/other.yaml",
                line: 0,
                says: "beneath no place of the YAML differential",
            }]),
        },
        Breaker {
            name: "a YAML file beside a place, whose name only begins with it",
            files: &[(LIST, LIST_OF_TWO), ("docs/schemata/a.yml", "a: 1\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/schemata/a.yml",
                line: 0,
                says: "beneath no place of the YAML differential",
            }]),
        },
        Breaker {
            name: "a place with one climb",
            files: &[
                (LIST, "const PLACES: [&str; 1] = [\"../docs/schema\"];\n"),
                ("docs/schema/a.yaml", "a: 1\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 1,
                    says: "a place of PLACES is a string literal",
                },
                Expected {
                    path: "docs/schema/a.yaml",
                    line: 0,
                    says: "beneath no place of the YAML differential",
                },
            ]),
        },
        Breaker {
            name: "a place that names the root",
            files: &[
                (LIST, "const PLACES: [&str; 1] = [\"../../\"];\n"),
                ("docs/schema/a.yaml", "a: 1\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 1,
                    says: "a place of PLACES is a string literal",
                },
                Expected {
                    path: "docs/schema/a.yaml",
                    line: 0,
                    says: "beneath no place of the YAML differential",
                },
            ]),
        },
        Breaker {
            name: "a place that is no string literal",
            files: &[
                (LIST, "const PLACES: [&str; 1] = [SCHEMA];\n"),
                ("docs/schema/a.yaml", "a: 1\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 1,
                    says: "a place of PLACES is a string literal",
                },
                Expected {
                    path: "docs/schema/a.yaml",
                    line: 0,
                    says: "beneath no place of the YAML differential",
                },
            ]),
        },
        Breaker {
            name: "a list that is no array",
            files: &[
                (LIST, "const PLACES: &[&str] = &[\"../../docs/schema\"];\n"),
                ("docs/schema/a.yaml", "a: 1\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 0,
                    says: "holds no `const PLACES` that is an array of places",
                },
                Expected {
                    path: "docs/schema/a.yaml",
                    line: 0,
                    says: "beneath no place of the YAML differential",
                },
            ]),
        },
        Breaker {
            name: "an empty list",
            files: &[
                (LIST, "const PLACES: [&str; 0] = [];\n"),
                ("docs/a.yaml", "a: 1\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/a.yaml",
                line: 0,
                says: "beneath no place of the YAML differential",
            }]),
        },
        Breaker {
            name: "a link named as YAML beneath no place",
            files: &[(LIST, LIST_OF_TWO)],
            links: &["site/linked.yml"],
            expects: Cases::of(&[Expected {
                path: "site/linked.yml",
                line: 0,
                says: "beneath no place of the YAML differential",
            }]),
        },
        Breaker {
            name: "a test without the list",
            files: &[
                (LIST, "const PLACE: &str = \"../../docs\";\n"),
                ("docs/a.yaml", "a: 1\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 0,
                    says: "holds no `const PLACES` that is an array of places",
                },
                Expected {
                    path: "docs/a.yaml",
                    line: 0,
                    says: "beneath no place of the YAML differential",
                },
            ]),
        },
        Breaker {
            name: "a test the compiler refuses",
            files: &[
                (LIST, "const PLACES: [&str; 1] = [\n"),
                ("docs/a.yaml", "a: 1\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 0,
                    says: "is no Rust the rule can read",
                },
                Expected {
                    path: "docs/a.yaml",
                    line: 0,
                    says: "beneath no place of the YAML differential",
                },
            ]),
        },
        Breaker {
            name: "no test at all",
            files: &[("docs/a.yaml", "a: 1\n")],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 0,
                    says: "is not in the tree",
                },
                Expected {
                    path: "docs/a.yaml",
                    line: 0,
                    says: "beneath no place of the YAML differential",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "YAML beneath a directory and as a single file, the list on one line, a \
                   fuzzing corpus and other files beside them",
            files: &[
                (
                    LIST,
                    "// The places.\nconst PLACES: [&str; 2] = [\"../../docs/schema\", \"../../site/site.yaml\"];\n",
                ),
                ("docs/schema/reference/a.yaml", "a: 1\n"),
                ("docs/schema/b.yml", "b: 1\n"),
                ("site/site.yaml", "c: 1\n"),
                ("fuzz/corpus/read_yaml/seed.yaml", "{\n"),
                ("docs/a.md", "a\n"),
                ("site/yaml", "not YAML by its name\n"),
            ],
            links: &[
                "docs/schema/linked.yaml",
                "fuzz/corpus/read_yaml/linked.yaml",
            ],
        },
        Case {
            name: "a tree without YAML, and so without a list",
            files: &[("docs/a.md", "a\n")],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{CLIMB, DIRECTORY, LIST, RULE, beneath, climbs, from_root, is_frozen};
    use crate::Tree;

    /// What the rule finds in the breaker named `name`: each finding's
    /// path, line and column.
    fn found(name: &str) -> Vec<(String, usize, usize)> {
        let case = RULE
            .breakers
            .all()
            .iter()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("no breaker '{name}'"));
        (RULE.check)(&case.tree())
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.column))
            .collect()
    }

    /// Verifies: REQ-CI-31. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_place_is_the_climbs_to_the_root_and_a_path_of_named_parts() {
        // A climb for each part of atomos-yaml's directory, which the list
        // lies in.
        assert_eq!(climbs(), DIRECTORY.split('/').count());
        assert!(LIST.starts_with(&format!("{DIRECTORY}/")));
        // Each literal from the climb, written once: the climbs in a
        // literal would name the root to ci/affected.py.
        let to_root = CLIMB.repeat(climbs());
        let from = |path: &str| from_root(&format!("{to_root}{path}")).map(str::to_owned);
        assert_eq!(from("docs").as_deref(), Some("docs"));
        assert_eq!(from("site/site.yaml").as_deref(), Some("site/site.yaml"));
        assert_eq!(from(CLIMB), None);
        assert_eq!(from(""), None);
        assert_eq!(from("docs/"), None);
        assert_eq!(from("docs//schema"), None);
        assert_eq!(from("./docs"), None);
        assert_eq!(from_root(&format!("{CLIMB}docs")), None);
        assert_eq!(from_root("docs"), None);
    }

    /// Verifies: REQ-CI-31. Technique: partition. Oracle: specification.
    #[test]
    fn a_place_holds_itself_and_what_lies_beneath_it_alone() {
        assert!(beneath("site/site.yaml", "site/site.yaml"));
        assert!(beneath("docs/schema/a.yaml", "docs/schema"));
        assert!(!beneath("docs/schemata/a.yaml", "docs/schema"));
        assert!(!beneath("docs/a.yaml", "docs/schema"));
    }

    /// Verifies: REQ-CI-31. Technique: partition. Oracle: specification.
    #[test]
    fn yaml_is_frozen_by_the_end_of_its_name_outside_the_fuzzing_corpora() {
        assert!(is_frozen("site/site.yaml"));
        assert!(is_frozen("manual/styles/Google/Acronyms.yml"));
        assert!(!is_frozen("fuzz/corpus/read_yaml/seed.yaml"));
        assert!(is_frozen("docs/.yaml"));
        assert!(!is_frozen("site/yaml"));
        assert!(!is_frozen("docs/a.md"));
    }

    /// Verifies: REQ-CI-31. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_refusal_is_found_where_it_is() {
        assert_eq!(
            found("a YAML file beneath no place"),
            [("site/other.yaml".to_owned(), 0, 0)]
        );
        assert_eq!(
            found("a YAML file beside a place, whose name only begins with it"),
            [("docs/schemata/a.yml".to_owned(), 0, 0)]
        );
        // The place at its literal, and the file it fails to hold.
        for name in ["a place with one climb", "a place that names the root"] {
            assert_eq!(
                found(name),
                [
                    (LIST.to_owned(), 1, 28),
                    ("docs/schema/a.yaml".to_owned(), 0, 0)
                ],
                "{name}"
            );
        }
        // Anything but a literal at the list's bracket.
        assert_eq!(
            found("a place that is no string literal"),
            [
                (LIST.to_owned(), 1, 27),
                ("docs/schema/a.yaml".to_owned(), 0, 0)
            ]
        );
        assert_eq!(
            found("a list that is no array"),
            [
                (LIST.to_owned(), 0, 0),
                ("docs/schema/a.yaml".to_owned(), 0, 0)
            ]
        );
        assert_eq!(
            found("a link named as YAML beneath no place"),
            [("site/linked.yml".to_owned(), 0, 0)]
        );
        // An empty list holds no file: each is a finding of its own.
        assert_eq!(found("an empty list"), [("docs/a.yaml".to_owned(), 0, 0)]);
        for name in [
            "a test without the list",
            "a test the compiler refuses",
            "no test at all",
        ] {
            assert_eq!(
                found(name),
                [(LIST.to_owned(), 0, 0), ("docs/a.yaml".to_owned(), 0, 0)],
                "{name}"
            );
        }
    }

    /// Verifies: REQ-CI-31. Technique: partition. Oracle: specification.
    #[test]
    fn each_finding_says_what_to_do() {
        let case = &RULE.breakers.all()[0];
        let said: Vec<String> = (RULE.check)(&case.tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [format!(
                "site/other.yaml:0:0: is YAML outside fuzz/ beneath no place of the YAML \
                 differential: name the narrowest directory or file that holds it in PLACES of \
                 {LIST}, then freeze the readings anew with make-fixtures.sh beside them (C-YAML-1)"
            )]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-31. Technique: property. Oracle: invariant.
        #[test]
        fn any_list_beside_a_yaml_file_is_read_without_a_panic(
            text in ".{0,400}",
            bytes in proptest::collection::vec(any::<u8>(), 0..200),
        ) {
            for list in [text.into_bytes(), bytes] {
                let mut tree = Tree::new();
                tree.insert(LIST, list);
                tree.insert("docs/a.yaml", "a: 1\n");
                for finding in (RULE.check)(&tree) {
                    prop_assert!(finding.path == LIST || finding.path == "docs/a.yaml");
                }
            }
        }
    }
}

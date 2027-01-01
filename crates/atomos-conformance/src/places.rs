// SPDX-License-Identifier: Apache-2.0

//! §6, a refusal names its place: the reader of a text format refuses at
//! the line and the column, computed once by that format's one reader.
//!
//! `ci/text-readers.tsv` lists the readers of text formats: each row a
//! Rust file, the refusal type defined in it, its state and why. A reader
//! `located` refuses with a struct that carries the one place type,
//! `Location` (atomos-text-location's, which every reader names there): the rule reads
//! the file as the compiler does and holds that the type is a struct with
//! a field of a type named `Location`, so that a refusal without its place
//! cannot be written. A reader still naming a byte is a `debt`, which says
//! its last day and the roadmap row whose work ends it (`until:` and
//! `row:`, the lists' rule of `ci/` holding their values, C-LISTS-1): the
//! rule holds only that its file defines the type it names, so that the
//! list says what the tree holds and no row outlives its reader. A binary
//! format's reader names its byte, and is no row.

use std::collections::BTreeSet;

use atomos_tsv::list;

use crate::syntax::{is_rust, is_test, place, read};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id, written beside its paragraph, CONTRIBUTING.md's §6.
const ID: &str = "C-REFUSALS-1";

/// The list of the readers, from the repository's root.
const LIST: &str = "ci/text-readers.tsv";

/// What the rule reads: the list, and the crates whose files it names.
const PLACES: &[&str] = &["crates/", LIST];

/// The name of the one place type a located refusal carries.
const LOCATION: &str = "Location";

/// A list of one located reader and one debt, for the cases.
const LISTED: (&str, &str) = (
    LIST,
    "# The cases' list.\n# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
     crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n\
     crates/atomos-b/src/lib.rs\tError\tdebt\tuntil: 2027-01-31\trow: M0.1\tnames a byte\n",
);

/// A located reader's refusal, carrying its place.
const PLACED: (&str, &str) = (
    "crates/atomos-a/src/lib.rs",
    "use atomos_text_location::Location;\n\n/// Why.\npub struct Refused {\n    pub at: Location,\n    pub why: Invalid,\n}\n",
);

/// A debt's refusal, naming a byte.
const OWED: (&str, &str) = (
    "crates/atomos-b/src/lib.rs",
    "/// Why.\npub enum Error {\n    Byte { at: usize },\n}\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "each reader of a text format ci/text-readers.tsv calls located refuses with a struct \
            that carries the one Location; each row names a type its file defines",
    verifies: &["REQ-CI-21"],
    // It states what each listed refusal type is, against the list.
    class: Class::Positive,
    set: Set::Lint,
    // The tree's: a row of the list is judged by the file it names.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a located refusal that carries no place",
            files: &[
                LISTED,
                (
                    "crates/atomos-a/src/lib.rs",
                    "/// Why.\npub struct Refused {\n    pub offset: u64,\n}\n",
                ),
                OWED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "carries no field of the one place type",
            }]),
        },
        Breaker {
            name: "a located refusal that is an enumeration",
            files: &[
                LISTED,
                (
                    "crates/atomos-a/src/lib.rs",
                    "/// Why.\npub enum Refused {\n    At { at: Location },\n}\n",
                ),
                OWED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "is listed as located, and is an enumeration",
            }]),
        },
        Breaker {
            name: "a row whose type is gone",
            files: &[
                LISTED,
                PLACED,
                (
                    "crates/atomos-b/src/lib.rs",
                    "/// Why.\npub enum Other {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 5,
                says: "names Error, which crates/atomos-b/src/lib.rs does not define outside its tests",
            }]),
        },
        Breaker {
            name: "a row whose file is gone",
            files: &[LISTED, PLACED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 5,
                says: "names crates/atomos-b/src/lib.rs, which is no file of the tree: take the row out with its reader",
            }]),
        },
        Breaker {
            name: "a row of no state",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
                     crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n\
                     crates/atomos-b/src/lib.rs\tError\towed\tnames a byte\n",
                ),
                PLACED,
                OWED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 4,
                says: "is no row of a Rust file, its refusal type, and `located` or `debt` with its last day and its row, and why, each after a tab",
            }]),
        },
        Breaker {
            name: "a debt that says not when and by what it ends",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
                     crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n\
                     crates/atomos-b/src/lib.rs\tError\tdebt\tnames a byte\n",
                ),
                PLACED,
                OWED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 4,
                says: "is a debt that does not say when and by what it ends: `until: <YYYY-MM-DD>`, `row: M<milestone>.<item>` and why, each after a tab",
            }]),
        },
        Breaker {
            name: "a located reader that says not why",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
                     crates/atomos-a/src/lib.rs\tRefused\tlocated\n",
                ),
                PLACED,
                OWED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 3,
                says: "is no row of a Rust file, its refusal type, and `located` or `debt` with its last day and its row, and why, each after a tab",
            }]),
        },
        Breaker {
            name: "a reader listed twice",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
                     crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n\
                     crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n",
                ),
                PLACED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 4,
                says: "lists Refused of crates/atomos-a/src/lib.rs a second time",
            }]),
        },
        Breaker {
            name: "a row that names no Rust file",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
                     crates/atomos-a/notes.md\tRefused\tlocated\tthe a format\n",
                ),
                ("crates/atomos-a/notes.md", "# Notes\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 3,
                says: "names crates/atomos-a/notes.md, which is no Rust file",
            }]),
        },
        Breaker {
            name: "the refusal type only a test defines",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
                     crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "#[cfg(test)]\nmod tests {\n    pub struct Refused {\n        pub at: Location,\n    }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 3,
                says: "names Refused, which crates/atomos-a/src/lib.rs does not define outside its tests",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[PLACED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 0,
                says: "is no file of the tree, and every reader of a text format is held to it",
            }]),
        },
        Breaker {
            name: "a list whose header declares other columns",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\twhy\n\
                     crates/atomos-a/src/lib.rs\tRefused\tthe a format\n",
                ),
                PLACED,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/text-readers.tsv",
                line: 0,
                says: "declares the columns `path type why`, where its reader reads `path type state why`",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a located reader and a debt",
            files: &[LISTED, PLACED, OWED],
            links: &[],
        },
        Case {
            name: "the place by its full path, in a module of the file",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
                     crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n",
                ),
                (
                    "crates/atomos-a/src/lib.rs",
                    "mod refusal {\n    /// Why.\n    pub struct Refused {\n        location: atomos_text_location::Location,\n    }\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a list of no reader yet",
            files: &[(
                LIST,
                "# No reader yet.\n# kind: data\n# columns:\tpath\ttype\tstate\twhy\n",
            )],
            links: &[],
        },
    ]),
};

/// A row of the list: where it is, and what it says.
struct Row {
    /// Its line in the list, from one.
    line: usize,
    /// The Rust file the refusal type is defined in.
    path: String,
    /// The refusal type's name.
    name: String,
    /// Whether the reader is located; a debt otherwise.
    located: bool,
}

/// The list's columns, as its header declares them: read by the lists'
/// reader, for a `debt` row carries a debt's columns before its why
/// (C-LISTS-1).
const COLUMNS: [&str; 4] = ["path", "type", "state", "why"];

/// What a line of the list that is no row is told.
const NO_ROW: &str = "is no row of a Rust file, its refusal type, and `located` or `debt` with \
                      its last day and its row, and why, each after a tab";

/// A finding at `line` of the list.
fn in_list(line: usize, message: String) -> Finding {
    Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The rows of the list, and a finding for each row that is none; or the
/// finding that there is no list.
fn listed(tree: &Tree) -> Result<(Vec<Row>, Vec<Finding>), Finding> {
    let bytes = tree.file(LIST).ok_or_else(|| {
        in_list(
            0,
            "is no file of the tree, and every reader of a text format is held to it: restore \
             the list"
                .to_owned(),
        )
    })?;
    let text = std::str::from_utf8(bytes)
        .map_err(|why| in_list(0, format!("is no text the rule can read ({why})")))?;
    let declaration = list::declaration(text, &COLUMNS)
        .map_err(|undeclared| in_list(0, atomos_error::said(&undeclared)))?;
    let (written, misread) = list::rows(text, &declaration);
    let mut findings: Vec<Finding> = misread
        .into_iter()
        .map(|(line, _)| in_list(line, NO_ROW.to_owned()))
        .collect();
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for row in &written {
        let line = row.line;
        let mut named = row.named();
        let (path, name, state) = (
            named.next().unwrap_or_default(),
            named.next().unwrap_or_default(),
            named.next().unwrap_or_default(),
        );
        let located = match state {
            "located" if !row.is_debt() => true,
            "debt" if row.until.is_some() && row.ended_by.is_some() => false,
            "debt" => {
                findings.push(in_list(
                    line,
                    "is a debt that does not say when and by what it ends: `until: \
                     <YYYY-MM-DD>`, `row: M<milestone>.<item>` and why, each after a tab"
                        .to_owned(),
                ));
                continue;
            }
            _ => {
                findings.push(in_list(line, NO_ROW.to_owned()));
                continue;
            }
        };
        if !seen.insert((path, name)) {
            findings.push(in_list(
                line,
                format!("lists {name} of {path} a second time"),
            ));
            continue;
        }
        if !is_rust(path) {
            findings.push(in_list(
                line,
                format!("names {path}, which is no Rust file"),
            ));
            continue;
        }
        rows.push(Row {
            line,
            path: path.to_owned(),
            name: name.to_owned(),
            located,
        });
    }
    Ok((rows, findings))
}

/// The item named `name` in `items` or a module of them, outside the
/// tests: a struct or an enumeration.
fn defined<'a>(items: &'a [syn::Item], name: &str) -> Option<Defined<'a>> {
    items.iter().find_map(|item| match item {
        syn::Item::Struct(found) if found.ident == name && !is_test(&found.attrs) => {
            Some(Defined::Struct(found))
        }
        syn::Item::Enum(found) if found.ident == name && !is_test(&found.attrs) => {
            Some(Defined::Enum(found))
        }
        syn::Item::Mod(module) if !is_test(&module.attrs) => module
            .content
            .as_ref()
            .and_then(|(_, inner)| defined(inner, name)),
        _ => None,
    })
}

/// Whether `field` is of the one place type: a path whose last segment is
/// `Location`.
fn is_place(field: &syn::Field) -> bool {
    matches!(&field.ty, syn::Type::Path(typed)
        if typed.path.segments.last().is_some_and(|last| last.ident == LOCATION))
}

/// A type a row names, as its file defines it: a refusal is one or the
/// other.
#[derive(Clone, Copy)]
enum Defined<'a> {
    /// A struct.
    Struct(&'a syn::ItemStruct),
    /// An enumeration.
    Enum(&'a syn::ItemEnum),
}

/// The finding of a located row whose type carries no place, at the type's
/// name; none where it carries one.
fn unplaced(row: &Row, item: Defined<'_>) -> Option<Finding> {
    let (ident, message) = match item {
        Defined::Struct(found) if found.fields.iter().any(is_place) => return None,
        Defined::Struct(found) => (
            &found.ident,
            format!(
                "{} is listed as located, and carries no field of the one place type, \
                 `{LOCATION}`: give it the line and the column its reader computes",
                row.name
            ),
        ),
        Defined::Enum(found) => (
            &found.ident,
            format!(
                "{} is listed as located, and is an enumeration: a located refusal is a \
                 struct of its place, `{LOCATION}`, and of why",
                row.name
            ),
        ),
    };
    let (line, column) = place(ident.span());
    Some(Finding {
        path: row.path.clone(),
        line,
        column,
        rule: ID,
        message,
    })
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (rows, mut findings) = match listed(tree) {
        Ok(listed) => listed,
        Err(absent) => return vec![absent],
    };
    for row in &rows {
        let Some(bytes) = tree.file(&row.path) else {
            findings.push(in_list(
                row.line,
                format!(
                    "names {}, which is no file of the tree: take the row out with its reader",
                    row.path
                ),
            ));
            continue;
        };
        let file = match read(&row.path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        match defined(&file.items, &row.name) {
            None => findings.push(in_list(
                row.line,
                format!(
                    "names {}, which {} does not define outside its tests",
                    row.name, row.path
                ),
            )),
            Some(item) if row.located => findings.extend(unplaced(row, item)),
            Some(_) => {}
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{ID, LIST, RULE, check};
    use crate::{Finding, Tree};

    /// Verifies: REQ-CI-21. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §6, a refusal names its place). A located refusal
    /// without its place is found at its type's name, line and column.
    #[test]
    fn a_located_refusal_without_its_place_is_found_at_its_name() {
        let found = check(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found,
            [Finding {
                path: "crates/atomos-a/src/lib.rs".to_owned(),
                line: 2,
                column: 12,
                rule: ID,
                message: "Refused is listed as located, and carries no field of the one place \
                          type, `Location`: give it the line and the column its reader computes"
                    .to_owned(),
            }]
        );
    }

    /// Verifies: REQ-CI-21. Technique: partition. Oracle: specification.
    /// A row is found at its line of the list: the second row's type gone.
    #[test]
    fn a_row_is_found_at_its_line_of_the_list() {
        let found = check(&RULE.breakers.all()[2].tree());
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].path.as_str(), found[0].line), (LIST, 5));
    }

    /// Verifies: REQ-CI-21. Technique: partition. Oracle: specification.
    /// A listed file that is no Rust the compiler reads is a finding in
    /// that file, not a pass.
    #[test]
    fn a_listed_file_that_is_no_rust_is_a_finding_in_it() {
        let mut tree = Tree::new();
        tree.insert(
            LIST,
            "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n\
             crates/atomos-a/src/lib.rs\tRefused\tlocated\tthe a format\n",
        );
        tree.insert("crates/atomos-a/src/lib.rs", "pub struct Refused {");
        let found = check(&tree);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, "crates/atomos-a/src/lib.rs");
    }

    /// Verifies: REQ-CI-21. Technique: partition. Oracle: specification.
    /// A list that is no UTF-8 is a finding in the list, not a pass.
    #[test]
    fn a_list_that_is_no_text_is_a_finding_in_it() {
        let mut tree = Tree::new();
        tree.insert(
            LIST,
            b"crates/atomos-a/src/lib.rs\tRefused\tlocated\xff\n".to_vec(),
        );
        let found = check(&tree);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].path.as_str(), found[0].line), (LIST, 0));
        assert!(
            found[0].message.contains("is no text the rule can read"),
            "{}",
            found[0].message
        );
    }
}

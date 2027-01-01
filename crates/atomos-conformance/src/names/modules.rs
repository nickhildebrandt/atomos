// SPDX-License-Identifier: Apache-2.0

//! §5d rule 19: a module that holds one configuration block's logic is
//! named for the block's key, and no two sibling modules differ only by
//! inflection.
//!
//! A block is a module of `atomos-config`'s `schema/`: a file `<key>.rs`
//! or a directory `<key>/mod.rs`. Every module of `coherence/` and
//! `expectations/` -- the same two forms -- is named for one, or holds no
//! one block's logic (what every image carries, the project's derivation)
//! and is on `ci/cross-block-modules.tsv`, by its path, with what it holds.
//! A row whose module is gone, or is named for a block after all, excepts
//! nothing, and is a finding, so that the list only shrinks.
//!
//! In every directory of a crate's `src/`, the modules -- its `.rs` files
//! but `mod.rs`, `lib.rs` and `main.rs`, and its directories -- are read
//! for two that differ only by inflection: one is the other with `s`,
//! `es`, `d`, `ed` or `ing` after it, or the other's `y` as `ies` --
//! `credential` and `credentials`, `policy` and `policies`. A pair is said
//! at the inflected module's file, a file a person can open, the other's
//! named beside it.
//!
//! It ports the shell's `check_module_names`, which read the working
//! directory; this reads the paths the index holds, and so finds a
//! directory a module only where the index holds a file under it. It
//! differs where the script was silent: the list absent, which the script
//! read as no exception at all, and no module of `coherence/` or
//! `expectations/` to read, which it passed, are findings (D8); a pair of
//! siblings, which the script said once for a module's file and once more
//! for its directory of the same name, is said once; and a row that names
//! nothing before its tab is a finding, where the script passed over it.

use std::collections::{BTreeMap, BTreeSet};

use super::{Exceptions, Row};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-NAMES-4";

/// The modules beside the blocks, each with what it holds.
const LIST: Exceptions = Exceptions {
    path: "ci/cross-block-modules.tsv",
    reason: "what the module holds that is no one block's",
    unused: "is no module beside the blocks'",
};

/// The configuration's sources, whose three directories hold the blocks.
const CONFIGURATION: &str = "crates/atomos-config/src/";

/// The directory whose modules are the blocks.
const BLOCKS: &str = "schema";

/// The directories whose modules are each named for a block, or listed.
const NAMED: [&str; 2] = ["coherence", "expectations"];

/// What one module's name may have after the other's, inflected.
const ENDINGS: [&str; 5] = ["s", "es", "d", "ed", "ing"];

/// The names of a crate's sources that are no module of their own.
const ROOTS: [&str; 3] = ["mod", "lib", "main"];

/// What the rule reads: the crates' paths and the list; and the
/// configuration's sources by name, where nothing of coherence/ or
/// expectations/ to read is said ([`crate::placed`]).
const PLACES: &[&str] = &["crates/", CONFIGURATION, LIST.path];

/// The list of the breakers and passers: one module beside the blocks.
const LISTED: (&str, &str) = (
    LIST.path,
    "# The cases' list.\ncrates/atomos-config/src/expectations/base.rs\twhat every image carries\n",
);

/// A block of the breakers and passers.
const BLOCK: (&str, &str) = ("crates/atomos-config/src/schema/networks.rs", "");

/// The module beside the blocks the list names.
const BASE: (&str, &str) = ("crates/atomos-config/src/expectations/base.rs", "");

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a module of one configuration block is named for the block's key, one of no block \
            is on ci/cross-block-modules.tsv, and no two sibling modules differ only by \
            inflection",
    verifies: &["REQ-CI-40"],
    // Mixed in measurement 0182: the naming is positive -- every module of
    // coherence/ and expectations/ matched to schema/'s blocks or to the
    // list -- and the refused sibling forms a rule, whose construction is
    // one `Read` trait whose every implementer has a fuzz target (0182's
    // row for module_names and parser_names), not built here.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a module of coherence named for no block",
            files: &[
                LISTED,
                BLOCK,
                BASE,
                ("crates/atomos-config/src/coherence/network.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/coherence/network.rs",
                line: 0,
                says: "is named for no module of schema/",
            }]),
        },
        Breaker {
            name: "a directory module of expectations named for no block",
            files: &[
                LISTED,
                BLOCK,
                BASE,
                ("crates/atomos-config/src/expectations/state/mod.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/expectations/state/mod.rs",
                line: 0,
                says: "is named for no module of schema/",
            }]),
        },
        Breaker {
            name: "a listed module named for a block after all",
            files: &[
                (
                    LIST.path,
                    "crates/atomos-config/src/expectations/networks.rs\tevery network\n",
                ),
                BLOCK,
                ("crates/atomos-config/src/expectations/networks.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/cross-block-modules.tsv",
                line: 1,
                says: "lists crates/atomos-config/src/expectations/networks.rs, which is no module beside the blocks': take the row out, the list only shrinks",
            }]),
        },
        Breaker {
            name: "a listed module that is gone",
            files: &[
                LISTED,
                BLOCK,
                ("crates/atomos-config/src/coherence/networks.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/cross-block-modules.tsv",
                line: 2,
                says: "lists crates/atomos-config/src/expectations/base.rs, which is no module beside the blocks': take the row out, the list only shrinks",
            }]),
        },
        Breaker {
            name: "a row without what the module holds",
            files: &[
                (LIST.path, "crates/atomos-config/src/expectations/base.rs\n"),
                BLOCK,
                BASE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/cross-block-modules.tsv",
                line: 1,
                says: "lists crates/atomos-config/src/expectations/base.rs without all of its columns: write what it excepts, a tab, then what the module holds that is no one block's",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[
                BLOCK,
                ("crates/atomos-config/src/coherence/networks.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/cross-block-modules.tsv",
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there: restore the list -- its header alone, where nothing is excepted",
            }]),
        },
        Breaker {
            name: "no module of coherence or expectations to read",
            files: &[(LIST.path, "# None.\n"), BLOCK],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/",
                line: 0,
                says: "holds no module of coherence/ or expectations/ to read",
            }]),
        },
        Breaker {
            name: "two sibling files apart by a plural",
            files: &[
                LISTED,
                BLOCK,
                BASE,
                ("crates/atomos-keyring/src/credential.rs", ""),
                ("crates/atomos-keyring/src/credentials.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-keyring/src/credentials.rs",
                line: 0,
                says: "is the module credentials, beside the module credential (crates/atomos-keyring/src/credential.rs), which it differs from only by inflection: name each for what",
            }]),
        },
        Breaker {
            name: "a directory and a file apart by a y and ies, deep in the sources",
            files: &[
                LISTED,
                BLOCK,
                BASE,
                ("crates/atomos-a/src/rules/policy/mod.rs", ""),
                ("crates/atomos-a/src/rules/policies.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/rules/policies.rs",
                line: 0,
                says: "is the module policies, beside the module policy (crates/atomos-a/src/rules/policy/mod.rs), which it differs from only by inflection: name each for what it",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "modules named for the blocks or listed, and siblings that differ otherwise",
        files: &[
            (
                LIST.path,
                "# The cases' list.\n\ncrates/atomos-config/src/expectations/base.rs\twhat \
                     every image carries\ncrates/atomos-config/src/expectations/updates/mod.rs\t\
                     the slot\n",
            ),
            ("crates/atomos-config/src/schema/mod.rs", ""),
            BLOCK,
            ("crates/atomos-config/src/schema/users/mod.rs", ""),
            ("crates/atomos-config/src/coherence/mod.rs", ""),
            ("crates/atomos-config/src/coherence/networks.rs", ""),
            ("crates/atomos-config/src/coherence/networks/routes.rs", ""),
            ("crates/atomos-config/src/expectations/users/mod.rs", ""),
            BASE,
            ("crates/atomos-config/src/expectations/updates/mod.rs", ""),
            ("crates/atomos-config/src/expectations/notes.txt", ""),
            ("crates/atomos-a/src/main.rs", ""),
            ("crates/atomos-a/src/mains.rs", ""),
            ("crates/atomos-a/src/read.rs", ""),
            ("crates/atomos-a/src/reader.rs", ""),
            ("crates/atomos-a/src/data/notes.txt", ""),
            ("crates/atomos-a/src/network.rs", ""),
            ("crates/atomos-a/src/routes/networks.rs", ""),
            ("crates/atomos-a/tests/credential.rs", ""),
            ("crates/atomos-a/tests/credentials.rs", ""),
        ],
        links: &[],
    }]),
};

/// The module the file at `within`, a path under one of the
/// configuration's directories, is: its name, where it is a file `<name>.rs`
/// or a directory's `<name>/mod.rs` there.
fn module(within: &str) -> Option<&str> {
    match within.split_once('/') {
        None => within.strip_suffix(".rs"),
        Some((name, "mod.rs")) => Some(name),
        Some(_) => None,
    }
}

/// The modules of `directory` of the configuration's sources in `tree`,
/// each with the path of its file.
fn modules<'a>(tree: &'a Tree, directory: &str) -> Vec<(&'a str, &'a str)> {
    let prefix = format!("{CONFIGURATION}{directory}/");
    tree.under(&[CONFIGURATION])
        .filter_map(|(path, _)| {
            let name = module(path.strip_prefix(prefix.as_str())?)?;
            Some((name, path))
        })
        .collect()
}

/// Every module of coherence/ and expectations/ named for no block and
/// not on the list, and every row of the list that excepts nothing.
fn unnamed(tree: &Tree, rows: &[Row]) -> Vec<Finding> {
    let blocks: BTreeSet<&str> = modules(tree, BLOCKS)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let mut excepted = BTreeSet::new();
    let mut findings = Vec::new();
    let mut read = 0;
    for directory in NAMED {
        for (name, path) in modules(tree, directory) {
            if name == "mod" {
                continue;
            }
            read += 1;
            if blocks.contains(name) {
                continue;
            }
            if rows.iter().any(|row| row.entry == path) {
                excepted.insert(path);
                continue;
            }
            findings.push(Finding {
                path: path.to_owned(),
                line: 0,
                column: 0,
                rule: ID,
                message: "is named for no module of schema/: name it for the block's key, as \
                          schema/ does; a module of no one block goes on \
                          ci/cross-block-modules.tsv with what it holds"
                    .to_owned(),
            });
        }
    }
    if read == 0 {
        findings.push(Finding {
            path: CONFIGURATION.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "holds no module of coherence/ or expectations/ to read: nothing to read is \
                      no pass"
                .to_owned(),
        });
    }
    findings.extend(
        rows.iter()
            .filter(|row| !excepted.contains(row.entry.as_str()))
            .map(|row| LIST.unused(row, ID)),
    );
    findings
}

/// The modules of every directory of a crate's `src/` in `tree`, by the
/// directory's path: its `.rs` files' names but [`ROOTS`], and its
/// directories', each with the first file of the tree that holds it -- the
/// module's own file, or the first beneath its directory.
fn siblings(tree: &Tree) -> BTreeMap<String, BTreeMap<&str, &str>> {
    let mut directories: BTreeMap<String, BTreeMap<&str, &str>> = BTreeMap::new();
    for (path, _) in tree.under(&["crates/"]) {
        let Some((krate, within)) = crate::domains::in_crate(path).and_then(|krate| {
            krate
                .within
                .strip_prefix("src/")
                .map(|within| (krate, within))
        }) else {
            continue;
        };
        let mut directory = format!("{}/src", krate.directory);
        let mut parts = within.split('/').peekable();
        while let Some(part) = parts.next() {
            let name = if parts.peek().is_some() {
                Some(part)
            } else {
                part.strip_suffix(".rs")
                    .filter(|name| !ROOTS.contains(name))
            };
            if let Some(name) = name {
                directories
                    .entry(directory.clone())
                    .or_default()
                    .entry(name)
                    .or_insert(path);
            }
            directory = format!("{directory}/{part}");
        }
    }
    directories
}

/// Whether `name` is `other` inflected: `other` with one of [`ENDINGS`]
/// after it, or its `y` as `ies`.
fn is_inflected(name: &str, other: &str) -> bool {
    ENDINGS
        .iter()
        .any(|ending| name.strip_suffix(ending) == Some(other))
        || other
            .strip_suffix('y')
            .is_some_and(|stem| name.strip_suffix("ies") == Some(stem))
}

/// Every pair of sibling modules in `tree` apart only by inflection.
fn inflected(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    // Said at the inflected module's file, a file a person can open, the
    // other's named in the text.
    for names in siblings(tree).values() {
        for (name, file) in names {
            for (other, beside) in names.iter().filter(|(other, _)| is_inflected(name, other)) {
                findings.push(Finding {
                    path: (*file).to_owned(),
                    line: 0,
                    column: 0,
                    rule: ID,
                    message: format!(
                        "is the module {name}, beside the module {other} ({beside}), which it \
                         differs from only by inflection: name each for what it holds, so that \
                         the two read as two things"
                    ),
                });
            }
        }
    }
    findings
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let (rows, mut findings) = match LIST.rows(tree, ID) {
        Ok(listed) => listed,
        Err(absent) => return vec![absent],
    };
    findings.extend(unnamed(tree, &rows));
    findings.extend(inflected(tree));
    findings
}

#[cfg(test)]
mod tests {
    use super::{RULE, is_inflected, module};
    use crate::Tree;

    /// The findings of `files`: each path and message, in order.
    fn found(files: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        let mut found: Vec<(String, String)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.message))
            .collect();
        found.sort();
        found
    }

    /// Verifies: REQ-CI-40. Technique: partition. Oracle: specification.
    /// A module of the configuration is a file `<name>.rs` or a directory's
    /// `mod.rs` directly in its directory; anything deeper is none.
    #[test]
    fn a_module_of_the_configuration_is_a_file_or_a_directory_s_mod() {
        assert_eq!(module("networks.rs"), Some("networks"));
        assert_eq!(module("users/mod.rs"), Some("users"));
        assert_eq!(module("mod.rs"), Some("mod"));
        assert_eq!(module("users/routes.rs"), None);
        assert_eq!(module("notes.txt"), None);
        assert_eq!(module("users/deep/mod.rs"), None);
    }

    /// Verifies: REQ-CI-40. Technique: exhaustive. Oracle: specification.
    /// Rule 19's inflections, each ending one way round, and the near
    /// misses that are two words.
    #[test]
    fn a_name_is_inflected_by_each_ending_and_y_as_ies_and_by_nothing_else() {
        for (name, other) in [
            ("credentials", "credential"),
            ("matches", "match"),
            ("closed", "close"),
            ("opened", "open"),
            ("routing", "rout"),
            ("policies", "policy"),
        ] {
            assert!(is_inflected(name, other), "{name} of {other}");
            assert!(!is_inflected(other, name), "{other} of {name}");
        }
        for (name, other) in [
            ("reader", "read"),
            ("network", "network"),
            ("policys", "policies"),
            ("keys", "kies"),
            ("plays", "pla"),
        ] {
            assert!(!is_inflected(name, other), "{name} of {other}");
        }
    }

    /// Verifies: REQ-CI-40. Technique: partition. Oracle: specification.
    /// Each kind of finding at its place, said as the script said it.
    #[test]
    fn each_finding_is_at_its_place_and_says_what_to_do() {
        let found = found(&[
            (
                "ci/cross-block-modules.tsv",
                "crates/atomos-config/src/expectations/gone.rs\tgone\n",
            ),
            ("crates/atomos-config/src/schema/networks.rs", ""),
            ("crates/atomos-config/src/coherence/network.rs", ""),
            ("crates/atomos-a/src/credential.rs", ""),
            ("crates/atomos-a/src/credentials/mod.rs", ""),
            ("crates/atomos-a/src/credentials.rs", ""),
        ]);
        assert_eq!(
            found,
            [
                (
                    "ci/cross-block-modules.tsv".to_owned(),
                    "lists crates/atomos-config/src/expectations/gone.rs, which is no module \
                     beside the blocks': take the row out, the list only shrinks"
                        .to_owned()
                ),
                (
                    "crates/atomos-a/src/credentials.rs".to_owned(),
                    "is the module credentials, beside the module credential \
                     (crates/atomos-a/src/credential.rs), which it differs from only by \
                     inflection: name each for what it holds, so that the two read as two \
                     things"
                        .to_owned()
                ),
                (
                    "crates/atomos-config/src/coherence/network.rs".to_owned(),
                    "is named for no module of schema/: name it for the block's key, as \
                     schema/ does; a module of no one block goes on \
                     ci/cross-block-modules.tsv with what it holds"
                        .to_owned()
                ),
            ]
        );
        let absent = found_alone(&[("crates/atomos-config/src/coherence/network.rs", "")]);
        assert_eq!(absent, ["ci/cross-block-modules.tsv"]);
        let nothing = found_alone(&[("ci/cross-block-modules.tsv", "")]);
        assert_eq!(nothing, ["crates/atomos-config/src/"]);
    }

    /// The paths of the findings of `files`.
    fn found_alone(files: &[(&str, &str)]) -> Vec<String> {
        found(files).into_iter().map(|(path, _)| path).collect()
    }
}

// SPDX-License-Identifier: Apache-2.0

//! C-ORACLES-1: every package `ci/oracles/packages` names is pinned in
//! `ci/oracles/packages.lock`, so that the list and the lock list it is
//! pinned into cannot part (decision 0077).
//!
//! Class P, positive: the list held to the lock, a name to a package line.
//! `cargo xtask oracle update` resolves the list into the lock, and the
//! mechanism stage lays out what the lock pins. A list that names a
//! package the lock does not pin -- a rebase that kept one side's lock and
//! the other's list (foldtrain4, 2026-12-26: zsh and fish named, neither
//! pinned) -- is otherwise found by the first test that asks the program,
//! forty minutes into a tier, and only on a machine without it. Each such
//! name is a finding at its line, saying the command that writes the lock.
//!
//! The list is read as the pin reads it (`names` in atomos-manual-build's
//! `oracles`, a second reader of one form, since this crate links leaf
//! crates alone; a change of the form is made in both, and roadmap M0.444
//! holds the one reader both are to use): a name a line, without the white space around it, an empty
//! line and one that starts with `#` none; a line that is no Debian
//! package's name (Debian Policy §5.6.1) is a finding, which the pin would
//! refuse. The lock is read for its package lines alone, `package <name>
//! ...`, each name as its second field; a package line without one is a
//! finding. The engine's reader of lock lists holds the rest of the lock
//! where it lays the environment out.
//!
//! The rule holds one way, by the coordinator's ruling of 2026-12-26: it
//! cannot see whether the lock pins a package the list no longer names.
//! The lock is the resolver's whole answer -- Debian's essential and
//! required packages, the named ones and all they need -- written in the
//! lock-list format of every project, which records no package as asked
//! for; which of its packages the list asked for only the packages'
//! dependencies say, and those are not in the tree. A package taken off
//! the list stays pinned and laid out until the pin runs again: work spent,
//! never a program missing. `cargo xtask build oracles`, which holds the
//! packages, is to check it from their control data (roadmap M0.462).

use std::collections::BTreeSet;

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-ORACLES-1";

/// The packages the oracles ask.
const PACKAGES: &str = "ci/oracles/packages";

/// The lock list they are pinned in.
const LOCK: &str = "ci/oracles/packages.lock";

/// What writes the lock from the list.
const PIN: &str = "run `cargo xtask oracle update`, which writes the lock list from the list, and \
                   commit the two together";

/// The places the rule reads.
const PLACES: &[&str] = &[PACKAGES, LOCK];

/// A lock list's lines as `cargo xtask oracle update` writes them, shortened:
/// its header, the archive's state, and a package line each for unbound
/// and its libraries.
const LOCKED: &str = "# atomos.project.lock: every package the images of this project install.\n\
                      archive 4853d49b\n\
                      release debian/dists/trixie/InRelease 1795252544\n\
                      index main/binary-amd64/Packages 2efd6103 56634892\n\
                      package libunbound8 1.22.0-2 amd64 ab12 512 debian/pool/l.deb oracles\n\
                      package unbound 1.22.0-2 amd64 cd34 1024 debian/pool/u.deb oracles\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every package the oracles' list names is pinned in its lock list",
    verifies: &[],
    // Positive (decision 0279): the list held to the lock, name by name.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "foldtrain4's rebase, 2026-12-26: the list names zsh and fish, and the lock \
                   it kept pins neither",
            files: &[
                (
                    PACKAGES,
                    "# The resolver.\nunbound\n# zsh and fish as Debian packages them, for \
                     atomos-arguments' completion scripts.\nzsh\nfish\n",
                ),
                (LOCK, LOCKED),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/oracles/packages",
                    line: 4,
                    says: "names zsh, which ci/oracles/packages.lock does not pin",
                },
                Expected {
                    path: "ci/oracles/packages",
                    line: 5,
                    says: "names fish, which ci/oracles/packages.lock does not pin",
                },
            ]),
        },
        Breaker {
            name: "a line that is no package's name, and a package line without its package",
            files: &[
                (PACKAGES, "unbound\nUnbound Resolver\n"),
                (LOCK, "package unbound 1 amd64 a 1 u oracles\npackage\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/oracles/packages.lock",
                    line: 2,
                    says: "is a package line that names no package",
                },
                Expected {
                    path: "ci/oracles/packages",
                    line: 2,
                    says: "names \"Unbound Resolver\", which is no Debian package's name (Debian Policy \u{a7}5.6.1)",
                },
            ]),
        },
        Breaker {
            name: "no list and no lock",
            files: &[],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/oracles/packages",
                    line: 0,
                    says: "is no file of the tree",
                },
                Expected {
                    path: "ci/oracles/packages.lock",
                    line: 0,
                    says: "is no file of the tree",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every name pinned, white space round a name, comments and an empty line, and \
               the lock's libraries the list need not name",
        files: &[
            (PACKAGES, "# The resolver.\n\n  unbound \n"),
            (LOCK, LOCKED),
        ],
        links: &[],
    }]),
};

/// A finding of the rule at `line` of the file at `path`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The text of the file at `path` of `tree`, or the finding that says why
/// there is none: no such file, saying `absent`, or no UTF-8 text, saying
/// `mend`.
fn text<'t>(tree: &'t Tree, path: &str, absent: &str, mend: &str) -> Result<&'t str, Finding> {
    let bytes = tree
        .file(path)
        .ok_or_else(|| finding(path, 0, format!("is no file of the tree: {absent}")))?;
    std::str::from_utf8(bytes)
        .map_err(|why| finding(path, 0, format!("is no UTF-8 text ({why}): {mend}")))
}

/// Whether `name` is a Debian package's, as Debian Policy §5.6.1 writes
/// one: lower-case letters, digits, `+`, `-` and `.`, two at least,
/// starting with a letter or a digit.
fn is_package_name(name: &str) -> bool {
    name.len() >= 2
        && name.starts_with(|first: char| first.is_ascii_lowercase() || first.is_ascii_digit())
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+-.".contains(&byte)
        })
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let list = text(
        tree,
        PACKAGES,
        "the oracles' lock list is pinned from it; restore the packages the oracle tests ask",
        "write the list as text, a package's name a line",
    )
    .map_err(|absent| found.push(absent))
    .ok();
    let lock = text(tree, LOCK, PIN, PIN)
        .map_err(|absent| found.push(absent))
        .ok();
    let mut pinned = BTreeSet::new();
    for (index, line) in lock.unwrap_or_default().lines().enumerate() {
        let mut fields = line.split(' ');
        if fields.next() != Some("package") {
            continue;
        }
        match fields.next().filter(|name| !name.is_empty()) {
            Some(name) => {
                pinned.insert(name);
            }
            None => found.push(finding(
                LOCK,
                index + 1,
                format!("is a package line that names no package: {PIN}, never by hand"),
            )),
        }
    }
    let Some(list) = list else {
        return found;
    };
    for (index, line) in list.lines().enumerate() {
        let name = line.trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        if !is_package_name(name) {
            found.push(finding(
                PACKAGES,
                index + 1,
                format!(
                    "names {name:?}, which is no Debian package's name (Debian Policy \
                     \u{a7}5.6.1): a line is one package's name, or a comment after `#`"
                ),
            ));
        } else if lock.is_some() && !pinned.contains(name) {
            found.push(finding(
                PACKAGES,
                index + 1,
                format!("names {name}, which {LOCK} does not pin: {PIN}"),
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ID, PIN, RULE, check, is_package_name};
    use crate::Tree;

    /// Each finding of `tree`, as it is said.
    fn found(tree: &Tree) -> Vec<String> {
        check(tree).iter().map(ToString::to_string).collect()
    }

    /// A finding at `at`, saying `said`, as the rule says it.
    fn said(at: &str, said: &str) -> String {
        format!("{at}: {said} ({ID})")
    }

    /// Verifies: REQ-CI-6084. Technique: partition (each breaker: names
    /// unpinned, a line no name, a package line without its name, both
    /// files absent). Oracle: specification -- the rule's
    /// documentation, each finding at its line with the command that
    /// writes the lock.
    #[test]
    fn each_breaker_is_found_where_it_breaks() {
        let expected: [Vec<String>; 3] = [
            vec![
                said(
                    "ci/oracles/packages:4:0",
                    &format!("names zsh, which ci/oracles/packages.lock does not pin: {PIN}"),
                ),
                said(
                    "ci/oracles/packages:5:0",
                    &format!("names fish, which ci/oracles/packages.lock does not pin: {PIN}"),
                ),
            ],
            vec![
                said(
                    "ci/oracles/packages.lock:2:0",
                    &format!("is a package line that names no package: {PIN}, never by hand"),
                ),
                said(
                    "ci/oracles/packages:2:0",
                    "names \"Unbound Resolver\", which is no Debian package's name (Debian \
                     Policy \u{a7}5.6.1): a line is one package's name, or a comment after `#`",
                ),
            ],
            vec![
                said(
                    "ci/oracles/packages:0:0",
                    "is no file of the tree: the oracles' lock list is pinned from it; restore \
                     the packages the oracle tests ask",
                ),
                said(
                    "ci/oracles/packages.lock:0:0",
                    &format!("is no file of the tree: {PIN}"),
                ),
            ],
        ];
        for (case, expected) in RULE.breakers.all().iter().zip(expected) {
            assert_eq!(found(&case.tree()), expected, "{}", case.name);
        }
    }

    /// Verifies: REQ-CI-6084. Technique: partition (the lock absent while
    /// the list names a package: the lock's absence alone is said, no name
    /// twice). Oracle: specification -- one finding a cause.
    #[test]
    fn a_lock_that_is_absent_is_said_once_and_no_name_beside_it() {
        let mut tree = Tree::new();
        tree.insert("ci/oracles/packages", "unbound\nzsh\n");
        assert_eq!(
            found(&tree),
            vec![said(
                "ci/oracles/packages.lock:0:0",
                &format!("is no file of the tree: {PIN}"),
            )]
        );
    }

    /// Verifies: REQ-CI-6084. Technique: error guessing (a list and a lock
    /// whose bytes are no UTF-8). Oracle: specification -- a file the rule
    /// cannot read is a finding, never a pass.
    #[test]
    fn a_list_and_a_lock_that_are_no_text_are_found() {
        let mut tree = Tree::new();
        tree.insert("ci/oracles/packages", b"unbound\n\xff".as_slice());
        tree.insert("ci/oracles/packages.lock", b"\xfe".as_slice());
        assert_eq!(
            found(&tree),
            vec![
                said(
                    "ci/oracles/packages:0:0",
                    "is no UTF-8 text (invalid utf-8 sequence of 1 bytes from index 8): write the \
                     list as text, a package's name a line",
                ),
                said(
                    "ci/oracles/packages.lock:0:0",
                    &format!(
                        "is no UTF-8 text (invalid utf-8 sequence of 1 bytes from index 0): {PIN}"
                    ),
                ),
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6084. Technique: property (metamorphic: any list
        /// of package names, and a lock that pins a subset of them, finds
        /// exactly the names left out, each at its line). Oracle: the
        /// metamorphic relation -- pinning a name takes its finding away
        /// and nothing else.
        #[test]
        fn exactly_the_names_the_lock_leaves_out_are_found(
            names in proptest::collection::btree_set("[a-z0-9][a-z0-9+.-]{1,12}", 1..12),
            kept in proptest::collection::vec(any::<bool>(), 12),
        ) {
            let names: Vec<String> = names.into_iter().collect();
            let list: String = names.iter().map(|name| [name.as_str(), "\n"].concat()).collect();
            let lock: String = names
                .iter()
                .zip(&kept)
                .filter(|(_, kept)| **kept)
                .map(|(name, _)| ["package ", name.as_str(), " 1 amd64 a 1 u oracles\n"].concat())
                .collect();
            let mut tree = Tree::new();
            tree.insert("ci/oracles/packages", list);
            tree.insert("ci/oracles/packages.lock", lock);
            let expected: Vec<String> = names
                .iter()
                .zip(&kept)
                .enumerate()
                .filter(|(_, (_, kept))| !**kept)
                .map(|(at, (name, _))| {
                    said(
                        &format!("ci/oracles/packages:{}:0", at + 1),
                        &format!("names {name}, which ci/oracles/packages.lock does not pin: {PIN}"),
                    )
                })
                .collect();
            prop_assert_eq!(found(&tree), expected);
        }
    }

    /// Verifies: REQ-CI-6084. Technique: boundary (one character, two; a
    /// capital, a first `+`, `-` or `.`, a space, an underscore). Oracle:
    /// specification -- Debian Policy §5.6.1, as `names` of
    /// atomos-manual-build's `oracles` reads it.
    #[test]
    fn a_package_name_is_what_debian_policy_allows() {
        for (name, allowed) in [
            ("zsh", true),
            ("7zip", true),
            ("libc++1", true),
            ("g++-14", true),
            ("python3.13", true),
            ("x", false),
            ("Zsh", false),
            ("+x", false),
            ("-x", false),
            (".x", false),
            ("a b", false),
            ("a_b", false),
        ] {
            assert_eq!(is_package_name(name), allowed, "{name}");
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Whether a commit may be signed yet: the publication's precondition (the
//! coordinator, 2026-12-22 14:50).
//!
//! The programs of a release are built in one cargo invocation, whose
//! feature set none of the roots of the epoch generator's file records
//! (decision 0159's gap, archreview-r9 R9-3): a feature a release program
//! turns on beneath an epoch could change the shipped command line with no
//! row of the file changing. So no release is signed until the release set
//! is a root of that file. The precondition is read positively, from the
//! commit to be signed: its `resolved-features.tsv` holds a row of the root
//! [`ROOT`]. Where the commit holds no such file, one its reader refuses,
//! or no such row, the signature is held, and the refusal says why -- an
//! unread file with the reader's refusal as its cause, never as a missing
//! root.
//!
//! And no release of atomos's is signed while it ships a message
//! untranslated (the owner, 2026-12-18: the atomos Desktop is always fully
//! translated; the desktop's rulebook, R9.5): an app's `po/untranslated.tsv`
//! may hold a message new in the port between the commit that adds it and
//! the next release, and no longer. A list that holds a row for an app whose
//! `po/LINGUAS` names a language holds the signature, and the refusal names
//! each list, its messages and the languages that would ship them
//! untranslated.
//!
//! And no release is signed over a known red it must not ship (decision
//! 0438; the owner, 2026-12-29 02:15): from 1.0 none while the commit's
//! `ci/quarantine.tsv` holds a row of either kind -- the release of 1.0
//! and every one after it ships with every red mended -- and before 1.0
//! none while it holds a landed red of security -- traced to a requirement
//! of security whatever its sorting, else sorted `class: security`, or not
//! sorted at all: a security red develop has stops no other change, but no
//! machine gets an image until it is mended. Where the
//! list, the manifest or a landed test's sources cannot be read, the
//! signature is held and the refusal says why ([`reds`]).

use std::collections::BTreeSet;
use std::path::Path;

use atomos_conformance::{Tree, quarantine};

use crate::repository;

/// The epoch generator's file, as the commit holds it.
pub const FEATURES: &str = "crates/atomos-epoch/data/resolved-features.tsv";

/// The root the release set is recorded under.
pub const ROOT: &str = "release";

/// Why a commit is not signed yet.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Held {
    /// The commit holds no file of the generator's.
    #[error(
        "{commit} holds no {FEATURES}: the release set is no root of the epoch generator yet, and no release is signed until it is (decision 0159's gap; the coordinator, 2026-12-22)"
    )]
    NoFile {
        /// The commit.
        commit: String,
    },
    /// The file names no release root.
    #[error(
        "{FEATURES} at {commit} records no root `{ROOT}`: the release set is no root of the epoch generator yet, and no release is signed until it is (decision 0159's gap; the coordinator, 2026-12-22)"
    )]
    NoRoot {
        /// The commit.
        commit: String,
    },
    /// The file is out of its form: whether it records the root is not
    /// known, and nothing is signed until it is read.
    #[error(
        "{FEATURES} at {commit} cannot be read, so whether it records the root `{ROOT}` is not known, and no release is signed until it is"
    )]
    Unread {
        /// The commit.
        commit: String,
        /// The file's reader's refusal.
        #[source]
        source: atomos_cargo::Error,
    },
    /// The commit's apps' lists of untranslated messages could not be read.
    #[error(
        "{commit}'s lists of untranslated messages (crates/<app>/po/untranslated.tsv) could not be read ({why}), and no release is signed that cannot show it ships every message translated (the owner, 2026-12-18; R9.5)"
    )]
    Unlisted {
        /// The commit.
        commit: String,
        /// Why.
        why: String,
    },
    /// The commit is of 1.0 or later, and its list of known reds holds a
    /// row.
    #[error(
        "{commit} is of 1.0 or later and its {list} holds {rows}, and no release of 1.0 or later is signed while a known red stands (decision 0438): mend each, and take its row out with its mend",
        list = quarantine::LIST
    )]
    Reds {
        /// The commit.
        commit: String,
        /// Each row: its line, its test and its cause.
        rows: String,
    },
    /// The commit's list of known reds holds a landed red of security
    /// ([`quarantine::of_security`]).
    #[error(
        "{commit}'s {list} holds landed reds of security -- {tests} -- and no machine gets an image until each is mended (decision 0438; the owner, 2026-12-29 02:15)",
        list = quarantine::LIST
    )]
    Insecure {
        /// The commit.
        commit: String,
        /// Each test, and why it is or may be of security.
        tests: String,
    },
    /// What the commit's known reds are could not be read.
    #[error(
        "whether {commit}'s known reds let it be signed is not known -- {why} -- and nothing is signed until it is (decision 0438)"
    )]
    Unknown {
        /// The commit.
        commit: String,
        /// Why.
        why: String,
    },
    /// The commit ships messages untranslated in a language that ships.
    #[error(
        "{commit} ships messages its catalogues do not translate -- {lists} -- and no release is signed while an app's po/untranslated.tsv holds a row for a language its po/LINGUAS names (the owner, 2026-12-18: always fully translated; R9.5): translate them in every language of the desktop's"
    )]
    Untranslated {
        /// The commit.
        commit: String,
        /// Each list, its messages and the languages that ship them.
        lists: String,
    },
}

/// The name of an app's list of messages not translated yet, in its `po/`.
pub const PENDING: &str = "untranslated.tsv";

/// The name of an app's list of the languages it ships, in its `po/`.
pub const SHIPPED: &str = "LINGUAS";

/// A list of messages not translated yet whose app ships a language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Untranslated {
    /// The list's path.
    pub list: String,
    /// Its rows, each as the list writes it, quoted: a line that is no
    /// comment. Their form -- context, identifier, why -- is the app's
    /// translations test's to hold (the test kit's one reader of the rows,
    /// `atomos_gettext::pending`); a row is a row here whatever its form.
    pub messages: Vec<String>,
    /// The languages the app's `LINGUAS` names, which ship them untranslated.
    pub languages: Vec<String>,
}

/// Whether `path` is an app's list -- [`PENDING`] or [`SHIPPED`] in the
/// `po/` of a crate's directory, flat or in its place
/// ([`atomos_conformance::domains::in_crate`]).
#[must_use]
pub fn app_list(path: &str) -> bool {
    atomos_conformance::domains::in_crate(path)
        .and_then(|app| app.within.strip_prefix("po/"))
        .is_some_and(|name| name == PENDING || name == SHIPPED)
}

/// Every list of `tree` -- an app's [`PENDING`] -- that holds a row while
/// the app's [`SHIPPED`] names a language, in the order of their paths.
#[must_use]
pub fn untranslated(tree: &Tree) -> Vec<Untranslated> {
    let mut found = Vec::new();
    for (path, bytes) in tree.under(&["crates/"]) {
        if !app_list(path) {
            continue;
        }
        let Some(directory) = path.strip_suffix(PENDING) else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
        let rows: Vec<String> = text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(|line| format!("{line:?}"))
            .collect();
        let languages: Vec<String> = tree
            .file(&format!("{directory}{SHIPPED}"))
            .map(String::from_utf8_lossy)
            .map_or_else(Vec::new, |text| {
                atomos_gettext::languages::listed(&text)
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            });
        if rows.is_empty() || languages.is_empty() {
            continue;
        }
        found.push(Untranslated {
            list: path.to_owned(),
            messages: rows,
            languages,
        });
    }
    found
}

/// Whether the generator's file `text` records the release set as a root:
/// a root's row whose root is [`ROOT`], as the file's one reader reads it
/// ([`atomos_cargo::resolved::read`]).
///
/// # Errors
///
/// The reader's refusal of a file out of its form, which says nothing of
/// its roots.
pub fn rooted(text: &str) -> Result<bool, atomos_cargo::Error> {
    atomos_cargo::resolved::read(text)
        .map(|resolved| resolved.roots.iter().any(|(root, _)| root == ROOT))
}

/// The lists of the commit at `root` that hold the release
/// ([`untranslated`]). Git's `ls-tree` reads no glob: the lists are found
/// by name in the commit's listing, and read by their paths.
///
/// # Errors
///
/// Git could not list the commit or read its lists.
fn lists(root: &Path, commit: &str) -> Result<Vec<Untranslated>, repository::Error> {
    let listed = repository::files(root, Some(commit))?;
    let places: Vec<&str> = listed
        .iter()
        .map(|(_, path)| path.as_str())
        .filter(|path| app_list(path))
        .collect();
    if places.is_empty() {
        return Ok(Vec::new());
    }
    Ok(untranslated(&repository::committed(root, commit, &places)?))
}

/// Why `commit` is held when Git could not read its lists: `error`.
fn unlisted(commit: &str, error: &repository::Error) -> Held {
    Held::Unlisted {
        commit: commit.to_owned(),
        why: atomos_error::said(error),
    }
}

/// Whether `commit`, of the repository at `root`, may be signed.
///
/// # Errors
///
/// Why it is held.
pub fn signable(root: &Path, commit: &str) -> Result<(), Held> {
    let Ok(text) = repository::asked(root, &["show", &format!("{commit}:{FEATURES}")], None) else {
        return Err(Held::NoFile {
            commit: commit.to_owned(),
        });
    };
    let rooted = rooted(&String::from_utf8_lossy(&text)).map_err(|source| Held::Unread {
        commit: commit.to_owned(),
        source,
    })?;
    if !rooted {
        return Err(Held::NoRoot {
            commit: commit.to_owned(),
        });
    }
    let found = lists(root, commit).map_err(|error| unlisted(commit, &error))?;
    if found.is_empty() {
        let tree = known(root, commit).map_err(|error| Held::Unknown {
            commit: commit.to_owned(),
            why: atomos_error::said(&error),
        })?;
        return reds(commit, &tree);
    }
    Err(Held::Untranslated {
        commit: commit.to_owned(),
        lists: found
            .iter()
            .map(|list| {
                format!(
                    "{}: {} (in {})",
                    list.list,
                    list.messages.join(", "),
                    list.languages.join(" ")
                )
            })
            .collect::<Vec<_>>()
            .join("; "),
    })
}

/// What of `commit`, of the repository at `root`, says its known reds:
/// its list, its manifest, and where the list holds a landed row, the
/// specification and the crates of the tests landed rows name, each where
/// the commit lays it.
///
/// # Errors
///
/// Git could not list or read the commit.
fn known(root: &Path, commit: &str) -> Result<Tree, repository::Error> {
    let tree = repository::committed(root, commit, &[quarantine::LIST, quarantine::MANIFEST])?;
    let landed = tree
        .file(quarantine::LIST)
        .and_then(|bytes| quarantine::read(&String::from_utf8_lossy(bytes)).ok())
        .map_or_default(|listed| listed.landed);
    if landed.is_empty() {
        return Ok(tree);
    }
    let named: BTreeSet<&str> = landed
        .iter()
        .map(|row| row.test.crate_name.as_str())
        .collect();
    let crates = repository::crate_directories(root, commit, &named)?;
    let mut places = vec![
        quarantine::LIST,
        quarantine::MANIFEST,
        quarantine::SPECIFICATION,
    ];
    places.extend(crates.iter().map(String::as_str));
    repository::committed(root, commit, &places)
}

/// Whether the known reds of `tree`, `commit`'s, let it be signed
/// (decision 0438): no list, or one without a row, holds nothing; from 1.0
/// every row holds it; before, a landed row of security
/// ([`quarantine::of_security`]: a trace to a requirement of security or
/// one that cannot be read, a test of no trace by its kind whose row
/// names no requirement outside security, a sorting of security, or none),
/// its sources and the requirement its row names read in `tree`.
///
/// # Errors
///
/// [`Held::Reds`], [`Held::Insecure`], and [`Held::Unknown`] where the
/// list does not read or the manifest does not say the version.
pub fn reds(commit: &str, tree: &Tree) -> Result<(), Held> {
    let unknown = |why: String| Held::Unknown {
        commit: commit.to_owned(),
        why,
    };
    let Some(bytes) = tree.file(quarantine::LIST) else {
        return Ok(());
    };
    let listed = quarantine::read(&String::from_utf8_lossy(bytes)).map_err(|wrong| {
        unknown(format!(
            "{} does not read: {}",
            quarantine::LIST,
            wrong
                .iter()
                .map(|(line, why)| format!("line {line}, {why}"))
                .collect::<Vec<_>>()
                .join("; ")
        ))
    })?;
    let rows = listed.rows();
    if rows.is_empty() {
        return Ok(());
    }
    if quarantine::released(tree).map_err(|error| unknown(atomos_error::said(&error)))? {
        return Err(Held::Reds {
            commit: commit.to_owned(),
            rows: rows
                .iter()
                .map(|(line, test, signature, _)| format!("line {line}, {test} ({signature})"))
                .collect::<Vec<_>>()
                .join("; "),
        });
    }
    let insecure: Vec<String> = listed
        .landed
        .iter()
        .filter_map(|landed| quarantine::of_security(tree, tree, landed))
        .collect();
    if insecure.is_empty() {
        Ok(())
    } else {
        Err(Held::Insecure {
            commit: commit.to_owned(),
            tests: insecure.join("; "),
        })
    }
}

#[cfg(test)]
pub(in crate::release) mod tests {
    use std::path::Path;

    use atomos_conformance::Tree;

    use super::{FEATURES, Held, Untranslated, reds, rooted, signable, unlisted, untranslated};
    use crate::repository;
    /// The inputs line every file the generator writes begins its rows
    /// with.
    const INPUTS: &str = "inputs\t0123456789abcdef\n";

    #[test]
    fn this_tree_s_generator_file_records_the_release_set_as_a_root() {
        // Requirement: the publication's precondition holds on this tree
        // (the coordinator, 2026-12-22; archreview-r16 R16-4): the epoch
        // generator records the release set as its root `release`.
        // Technique: consistency check against the repository. Oracle: the
        // generator's own file, as `signable` reads it from a commit.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../atomos-epoch/data/resolved-features.tsv"
        );
        assert!(
            FEATURES
                .strip_prefix("crates")
                .is_some_and(|within| path.ends_with(within)),
            "{path} is {FEATURES}"
        );
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("{FEATURES}: {}", atomos_error::said(&error)));
        assert!(
            rooted(&text)
                .unwrap_or_else(|error| panic!("{FEATURES}: {}", atomos_error::said(&error))),
            "{FEATURES} records no root release"
        );
    }

    /// A tree of `files`, each a path and its text.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    const HEAD: &str =
        "# SPDX-License-Identifier: GPL-3.0-or-later\n# The messages new in the port.\n";

    /// Verifies: R9.5. Technique: equivalence partitioning -- empty lists, a
    /// row for an app that ships nothing. Oracle: R9.5, under which nothing holds the release.
    #[test]
    fn a_tree_whose_lists_hold_no_row_for_a_shipped_language_is_signable() {
        // Partition: no list, a list of comments alone, rows where LINGUAS
        // names no language, rows where there is no LINGUAS, a file of an
        // app that is no list.
        let found = untranslated(&tree(&[
            ("crates/atomos-alpha/po/LINGUAS", "de\n"),
            ("crates/atomos-alpha/po/untranslated.tsv", HEAD),
            ("crates/atomos-beta/po/LINGUAS", "# none ships\n"),
            ("crates/atomos-beta/po/untranslated.tsv", "\tSave\tby 1.0\n"),
            (
                "crates/atomos-gamma/po/untranslated.tsv",
                "\tSave\tby 1.0\n",
            ),
            ("crates/atomos-delta/po/LINGUAS", "fr\n"),
            ("crates/atomos-delta/src/lib.rs", "\tSave\tby 1.0\n"),
        ]));
        assert_eq!(found, Vec::new());
    }

    /// Verifies: R9.5. Technique: breaker -- one row added to a signable
    /// tree, the app's crate flat and in its place. Oracle: the list and
    /// message named in the refusal.
    #[test]
    fn a_row_for_an_app_that_ships_a_language_holds_the_release() {
        // The app's crate flat, and in its place as the move lays it: in
        // a domain, and in a component.
        for place in ["", "foundation/", "desktop/apps/clocks/"] {
            // The breaker: the fully translated tree above, and one row
            // added.
            let list = format!("crates/{place}atomos-alpha/po/untranslated.tsv");
            let linguas = format!("crates/{place}atomos-alpha/po/LINGUAS");
            let mut breaker = tree(&[
                (linguas.as_str(), "# languages\nde fr\nit\n"),
                (list.as_str(), HEAD),
            ]);
            assert_eq!(untranslated(&breaker), Vec::new());
            breaker.insert(
                list.as_str(),
                format!("{HEAD}menu\tSave\tnew in the port, by 1.0\n\tOpen\tby 1.0\n").into_bytes(),
            );
            assert_eq!(
                untranslated(&breaker),
                vec![Untranslated {
                    list: list.clone(),
                    messages: vec![
                        "\"menu\\tSave\\tnew in the port, by 1.0\"".to_owned(),
                        "\"\\tOpen\\tby 1.0\"".to_owned()
                    ],
                    languages: vec!["de".to_owned(), "fr".to_owned(), "it".to_owned()],
                }],
                "{place}"
            );
        }
    }

    /// Verifies: R9.5. Technique: error guessing -- a row out of its form
    /// and a blank line. Oracle: R9.5 -- any row holds the release, whatever
    /// its form, which the app's translations test holds; a blank line is
    /// no row.
    #[test]
    fn a_row_out_of_its_form_holds_the_release_and_a_blank_line_does_not() {
        let found = untranslated(&tree(&[
            ("crates/atomos-alpha/po/LINGUAS", "de\n"),
            ("crates/atomos-alpha/po/untranslated.tsv", "\n\tSave\n  \n"),
        ]));
        assert_eq!(
            found,
            vec![Untranslated {
                list: "crates/atomos-alpha/po/untranslated.tsv".to_owned(),
                messages: vec!["\"\\tSave\"".to_owned()],
                languages: vec!["de".to_owned()],
            }]
        );
    }

    /// Verifies: R9.5. Technique: error guessing -- Git refusing to read a
    /// commit's lists. Oracle: the commit and Git's words in the refusal.
    #[test]
    fn lists_git_cannot_read_hold_the_release_and_say_why() {
        let held = unlisted(
            "abc",
            &repository::Error::Refused {
                asked: "git ls-tree abc".to_owned(),
                said: "fatal: not a tree object".to_owned(),
            },
        );
        assert_eq!(
            held,
            Held::Unlisted {
                commit: "abc".to_owned(),
                why: "git ls-tree abc failed: fatal: not a tree object".to_owned(),
            }
        );
    }

    #[test]
    fn the_release_set_is_a_root_where_a_row_s_first_field_names_it() {
        // Partition: a row of the root, of another root, a comment.
        assert_eq!(
            rooted(&format!(
                "# release\tcomment\n{INPUTS}release\tserde 1.0.0\tstd\n"
            )),
            Ok(true)
        );
        assert_eq!(
            rooted(&format!("{INPUTS}workspace\tserde 1.0.0\tstd\n")),
            Ok(false)
        );
        assert_eq!(
            rooted(&format!("{INPUTS}# release\tserde 1.0.0\tstd\n")),
            Ok(false)
        );
        assert_eq!(
            rooted(&format!("{INPUTS}releases\tserde 1.0.0\tstd\n")),
            Ok(false)
        );
        assert_eq!(rooted(INPUTS), Ok(false));
    }

    /// Verifies: REQ-CI-6087. Technique: partition (an inputs line out of
    /// its form beside a row of the root, a file of no inputs line).
    /// Oracle: specification (a file its one reader refuses says nothing
    /// of its roots: the refusal, never a missing root).
    #[test]
    fn a_file_its_reader_refuses_is_said_apart_from_a_missing_root() {
        let refused = rooted("inputs\tabc\nrelease\tserde 1.0.0\tstd\n").expect_err("refused");
        assert_eq!(refused.line, 1);
        assert!(rooted("").is_err());
    }

    /// `arguments` asked of Git in `root`, which must answer: the release's
    /// tests' one way to make a commit of their own.
    pub(in crate::release) fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@example.invalid")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@example.invalid")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(said.status.success(), "{arguments:?}: {said:?}");
    }

    /// Verifies: REQ-CI-6087. Technique: partition over the commit's file
    /// (none, out of its form, without the root, with it). Oracle:
    /// specification (each held for its own reason, the reader's refusal
    /// said as the cause of an unread file).
    #[test]
    fn a_commit_is_held_for_no_file_an_unread_file_or_no_root() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        let committed = |text: Option<&str>| {
            let path = root.join(FEATURES);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(root.join("a"), format!("{text:?}")).expect("written");
            if let Some(text) = text {
                std::fs::write(&path, text).expect("written");
            }
            git(root, &["add", "-A"]);
            git(root, &["commit", "-q", "-m", "a"]);
            "HEAD"
        };
        assert!(matches!(
            signable(root, committed(None)),
            Err(Held::NoFile { .. })
        ));
        let unread = signable(root, committed(Some("inputs\tabc\n"))).expect_err("unread");
        assert!(matches!(unread, Held::Unread { .. }), "{unread:?}");
        let said = atomos_error::said(&unread);
        assert!(
            said.contains("cannot be read") && said.contains("line 1, \"inputs\\tabc\""),
            "{said}"
        );
        assert!(matches!(
            signable(root, committed(Some(INPUTS))),
            Err(Held::NoRoot { .. })
        ));
        assert_eq!(
            signable(
                root,
                committed(Some(&format!("{INPUTS}release\tserde 1.0.0\tstd\n")))
            ),
            Ok(())
        );
    }

    /// The list of known reds' header.
    const LIST_HEADER: &str = "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n";

    /// A row of the list of the kind `kind`, its proof `proof`, for the
    /// test `test`.
    fn red(test: &str, kind: &str, proof: &str) -> String {
        format!(
            "{test}\tsrc/a.rs:1: a\tkind: {kind}\t{proof}captured: 0123456789abcdef0123456789abcdef01234567 {}\towner: 00-a\tentered: 2026-12-29\tuntil: 2027-01-05\trow: M0.1\twhy\n",
            if kind == "flaky" {
                "a.log b.log"
            } else {
                "a.log"
            }
        )
    }

    /// A flaky row of the list.
    fn flaky() -> String {
        red(
            "atomos-files/test/window/a_window_opens",
            "flaky",
            "failed: 1\truns: 3\tcondition: c\t",
        )
    }

    /// A landed row of the list, of the test `test`, sorted outside
    /// security.
    fn landed(test: &str) -> String {
        sorted(test, Some("other, it waits on a clock"))
    }

    /// A landed row of the list, of the test `test`, sorted `class:
    /// <class>` where `class` says one.
    fn sorted(test: &str, class: Option<&str>) -> String {
        red(
            test,
            "landed",
            &class.map_or_else(String::new, |class| format!("class: {class}\t")),
        )
    }

    /// The workspace's manifest of the version `version`.
    fn manifest(version: &str) -> String {
        format!("[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"{version}\"\n")
    }

    /// The specification of the cases: a requirement outside security,
    /// and one of it.
    const SPECIFICATION: (&str, &str) = (
        "docs/specification/network.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-PORT-1 | A port opens. | Case | in force | reliability.faultlessness | major | test |\n\
         | REQ-PORT-2 | A port shuts. | Case | in force | security | critical | test |\n\
         | REQ-PORT-4 | A block reads. | Case | in force | integrity | critical | test |\n\
         | REQ-BOOT-1 | A slot boots. | Case | in force | reliability.recoverability | critical | test |\n",
    );

    /// The test program `window` of atomos-files, its test traced as
    /// `trace` says.
    fn window(trace: &str) -> String {
        format!("{trace}#[test]\nfn a_window_opens() {{}}\n")
    }

    /// Verifies: REQ-CI-6153. Technique: decision table over the version
    /// -- before 1.0, 1.0 itself, later -- and the list -- none, no row, a
    /// flaky row, a landed row, both. Oracle: decision 0438: the release of
    /// 1.0 and every one after it is refused while one row stands, each
    /// named; before 1.0 a row not of security holds nothing.
    #[test]
    fn a_release_of_1_0_is_refused_while_one_row_stands() {
        let landed = landed("atomos-files/test/window/a_window_opens");
        let traced = window("/// Verifies: REQ-PORT-1\n");
        for version in ["1.0.0", "1.0.0-nightly.20270101", "1.2.0"] {
            for (rows, said) in [
                (
                    flaky(),
                    "line 3, atomos-files/test/window/a_window_opens (src/a.rs:1: a)",
                ),
                (
                    landed.clone(),
                    "line 3, atomos-files/test/window/a_window_opens (src/a.rs:1: a)",
                ),
                (
                    format!("{}{landed}", flaky()),
                    "line 3, atomos-files/test/window/a_window_opens (src/a.rs:1: a); line 4, \
                     atomos-files/test/window/a_window_opens (src/a.rs:1: a)",
                ),
            ] {
                let held = reds(
                    "abc",
                    &tree(&[
                        ("ci/quarantine.tsv", &format!("{LIST_HEADER}{rows}")),
                        ("Cargo.toml", &manifest(version)),
                        SPECIFICATION,
                        ("crates/atomos-files/tests/window.rs", &traced),
                    ]),
                )
                .expect_err("held");
                assert_eq!(
                    held,
                    Held::Reds {
                        commit: "abc".to_owned(),
                        rows: said.to_owned(),
                    },
                    "{version}"
                );
                assert!(
                    atomos_error::said(&held).starts_with(&format!(
                        "abc is of 1.0 or later and its ci/quarantine.tsv holds {said}, and no \
                         release of 1.0 or later is signed while a known red stands (decision \
                         0438)"
                    )),
                    "{held:?}"
                );
            }
            assert_eq!(
                reds(
                    "abc",
                    &tree(&[
                        ("ci/quarantine.tsv", LIST_HEADER),
                        ("Cargo.toml", &manifest(version)),
                    ])
                ),
                Ok(())
            );
            assert_eq!(
                reds("abc", &tree(&[("Cargo.toml", &manifest(version))])),
                Ok(())
            );
        }
        // The breaker's twin before 1.0: the same rows hold nothing.
        assert_eq!(
            reds(
                "abc",
                &tree(&[
                    (
                        "ci/quarantine.tsv",
                        &format!("{LIST_HEADER}{}{landed}", flaky())
                    ),
                    ("Cargo.toml", &manifest("0.1.0")),
                    SPECIFICATION,
                    ("crates/atomos-files/tests/window.rs", &traced),
                ])
            ),
            Ok(())
        );
    }

    /// Verifies: REQ-CI-6153, REQ-CI-6277. Technique: decision table over
    /// a landed red's test before 1.0 -- traced outside security, traced to
    /// it by its characteristic or by its area (boot), of no trace by its
    /// kind with a requirement named outside security, one of the owner's
    /// key `integrity`, one the specification lacks, or none, its program
    /// not in the commit -- and its sorting -- other, security, none --
    /// beside a flaky row, which holds nothing.
    /// Oracle: decision 0438 (the owner, 2026-12-29 02:15: a security red
    /// develop has stops no other change, but no machine gets an image until
    /// it is mended), as the coordinator ruled it on 2026-12-29 10:30: a
    /// trace to a security requirement always counts, else the class says
    /// it, a row without a class counts as security, and only security
    /// holds images -- and on 2026-12-30: a trace that cannot be read
    /// counts as security whatever the class.
    #[test]
    fn a_landed_red_of_security_holds_every_release() {
        let test = "atomos-files/test/window/a_window_opens";
        let held = |program: Option<&str>, class: Option<&str>| {
            let list = format!("{LIST_HEADER}{}{}", flaky(), sorted(test, class));
            let manifest = manifest("0.1.0");
            let mut files = vec![
                ("ci/quarantine.tsv", list.as_str()),
                ("Cargo.toml", manifest.as_str()),
                SPECIFICATION,
            ];
            if let Some(program) = program {
                files.push(("crates/atomos-files/tests/window.rs", program));
            }
            reds("abc", &tree(&files))
        };
        let other = Some("other, it waits on a clock");
        let outside = window("/// Verifies: REQ-PORT-1\n");
        assert_eq!(held(Some(&outside), other), Ok(()));
        // A test of no trace by its kind, classed by a requirement outside
        // security its row names: its class holds.
        assert_eq!(
            held(
                Some(&window("")),
                Some("other, it waits on a clock\tverifies: REQ-PORT-1")
            ),
            Ok(())
        );
        let unread = format!(
            "{test} counts as a test of security whatever its class says, since its trace cannot \
             be read, as a flaky test's counts: "
        );
        for (program, class, why) in [
            (
                Some(window("")),
                other,
                format!(
                    "{test} has no trace by its kind (its documentation says no `Verifies:` \
                     trace) and its row names no requirement it verifies"
                ),
            ),
            (
                Some(window("")),
                Some("other, it waits on a clock\tverifies: REQ-PORT-9"),
                format!(
                    "{test} is classed by `verifies: REQ-PORT-9`, which the base's specification \
                     does not hold"
                ),
            ),
            (None, other, unread),
            (
                Some(window("/// Verifies: REQ-PORT-2\n")),
                other,
                format!(
                    "{test} is a test of security: it verifies REQ-PORT-2, whose quality \
                     characteristic is security"
                ),
            ),
            (
                Some(window("/// Verifies: REQ-BOOT-1\n")),
                other,
                format!(
                    "{test} is a test of security: it verifies REQ-BOOT-1, a requirement of boot, \
                     whose tests are never left out (decision 0259 §9)"
                ),
            ),
            (
                Some(window("")),
                Some("other, it waits on a clock\tverifies: REQ-PORT-4"),
                format!(
                    "{test} is classed by `verifies: REQ-PORT-4`, whose quality key is \
                     `integrity`, security's integrity (ISO/IEC 25010:2023 §3.6.2)"
                ),
            ),
            (
                Some(outside.clone()),
                None,
                format!(
                    "{test} is sorted by no `class:`, and a landed red not sorted counts as one of \
                     security"
                ),
            ),
            (
                Some(outside.clone()),
                Some("security, it opens a window to another account"),
                format!("{test} is sorted `class: security`: it opens a window to another account"),
            ),
        ] {
            let refused = held(program.as_deref(), class).expect_err("held");
            assert!(
                matches!(&refused, Held::Insecure { commit, tests }
                    if commit == "abc" && tests.starts_with(&why)),
                "{refused:?}"
            );
            assert!(
                atomos_error::said(&refused).contains(
                    "and no machine gets an image until each is mended (decision 0438; the \
                     owner, 2026-12-29 02:15)"
                ),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6153. Technique: error guessing -- a list that
    /// does not read, and rows whose workspace says no version. Oracle:
    /// decision 0438: whether a commit's known reds let it be signed is
    /// read, never assumed.
    #[test]
    fn known_reds_that_cannot_be_read_hold_the_release() {
        let unread =
            reds("abc", &tree(&[("ci/quarantine.tsv", "# kind: data\n")])).expect_err("held");
        assert!(
            matches!(&unread, Held::Unknown { commit, why } if commit == "abc"
                && why.starts_with("ci/quarantine.tsv does not read: line ")),
            "{unread:?}"
        );
        let list = format!("{LIST_HEADER}{}", flaky());
        for (manifest, why) in [
            (
                None,
                "Cargo.toml is not there to say the workspace's version",
            ),
            (
                Some("[workspace]\nmembers = []\n".to_owned()),
                "Cargo.toml names no version of [workspace.package]",
            ),
        ] {
            let mut files = vec![("ci/quarantine.tsv", list.as_str())];
            if let Some(manifest) = &manifest {
                files.push(("Cargo.toml", manifest));
            }
            assert_eq!(
                reds("abc", &tree(&files)),
                Err(Held::Unknown {
                    commit: "abc".to_owned(),
                    why: why.to_owned(),
                })
            );
        }
        let said = atomos_error::said(&Held::Unknown {
            commit: "abc".to_owned(),
            why: "w".to_owned(),
        });
        assert_eq!(
            said,
            "whether abc's known reds let it be signed is not known -- w -- and nothing is signed \
             until it is (decision 0438)"
        );
    }

    /// Verifies: REQ-CI-6153. Technique: scenario over commits of a
    /// repository -- a landed red at 1.0, then before 1.0 untraced and not
    /// sorted, then traced outside security and sorted so -- read from each
    /// commit, never the working tree. Oracle: decision 0438, as `release request` asks it.
    #[test]
    fn a_commit_s_known_reds_are_read_from_the_commit() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        write(FEATURES, &format!("{INPUTS}release\tserde 1.0.0\tstd\n"));
        write(SPECIFICATION.0, SPECIFICATION.1);
        let commit = |version: &str, program: &str, class: Option<&str>| {
            write(
                "ci/quarantine.tsv",
                &format!(
                    "{LIST_HEADER}{}",
                    sorted("atomos-files/test/window/a_window_opens", class)
                ),
            );
            write("Cargo.toml", &manifest(version));
            write("crates/atomos-files/tests/window.rs", program);
            write("crates/atomos-other/tests/window.rs", "not read\n");
            git(root, &["add", "-A"]);
            git(root, &["commit", "-q", "-m", version]);
            "HEAD"
        };
        assert!(matches!(
            signable(
                root,
                commit(
                    "1.0.0",
                    &window("/// Verifies: REQ-PORT-1\n"),
                    Some("other, a")
                )
            ),
            Err(Held::Reds { .. })
        ));
        assert!(matches!(
            signable(root, commit("0.1.0", &window(""), None)),
            Err(Held::Insecure { .. })
        ));
        assert_eq!(
            signable(
                root,
                commit(
                    "0.1.0",
                    &window("/// Verifies: REQ-PORT-1\n"),
                    Some("other, a")
                )
            ),
            Ok(())
        );
        // Of the crates, only those a landed row names are read.
        let known = super::known(root, "HEAD").expect("read");
        assert!(known.file("crates/atomos-files/tests/window.rs").is_some());
        assert!(known.file("crates/atomos-other/tests/window.rs").is_none());
        assert!(known.file(SPECIFICATION.0).is_some());
        // The working tree is not the commit.
        write("Cargo.toml", &manifest("1.0.0"));
        assert_eq!(signable(root, "HEAD"), Ok(()));
        // A list Git does not read as a file of the commit -- its folder a
        // link -- holds the release, and says why.
        git(root, &["mv", "ci", "elsewhere"]);
        std::os::unix::fs::symlink("elsewhere", root.join("ci")).expect("linked");
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", "linked"]);
        let linked = signable(root, "HEAD").expect_err("held");
        assert!(matches!(&linked, Held::Unknown { .. }), "{linked:?}");
        assert!(super::known(root, "0000000000000000000000000000000000000000").is_err());
    }

    /// The form engineepoch's generator writes (its
    /// `crates/atomos-epoch/data/resolved-features.tsv`): a commented head,
    /// the inputs line, then `<root>\t<crate> <version>\t<features>` rows
    /// under the roots it records today.
    const GENERATED: &str = "\
# What cargo resolves: the features each build root turns on in each crate
# it builds, which cargo unifies across the root (decision 0159,
# CONTRIBUTING.md section 13). The roots: the workspace, the
# workspace with its tests' dependencies, and each program whose build
# works out a cache epoch.
inputs\ta184abdabdb5d054
workspace\tadler2 2.0.1\t-
workspace\taho-corasick 1.1.5\tperf-literal,std
workspace-tests\tanyhow 1.0.104\tdefault,std
atomos-cli\tatomos-release 0.1.0\t-
atomos-manual-build\tserde 1.0.228\tderive,std
";

    #[test]
    fn the_generator_s_own_form_holds_the_release_set_only_once_a_row_names_the_root() {
        // Oracle: the generator's form; the release root is what 05-releaseroot
        // adds. A crate named like the root, the roots of today and the
        // comments mentioning releases are no release row.
        assert_eq!(rooted(GENERATED), Ok(false));
        assert_eq!(
            rooted(&format!(
                "{GENERATED}atomos-manual-build\trelease 1.0.0\t-\n"
            )),
            Ok(false)
        );
        assert_eq!(
            rooted(&format!("{GENERATED}release\tatomos-cli 0.1.0\t-\n")),
            Ok(true)
        );
    }
}

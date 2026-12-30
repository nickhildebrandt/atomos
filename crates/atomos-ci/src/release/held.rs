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

use std::path::Path;

use atomos_conformance::Tree;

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
    /// The commit ships messages untranslated in a language that ships.
    #[error(
        "{commit} ships messages its catalogues do not translate -- {lists} -- and no release is signed while an app's po/untranslated.tsv holds a row for a language its po/LINGUAS names (the owner, 2026-12-18: always fully translated; R9.5): translate them, or take the language out of LINGUAS"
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
    /// translations test's to hold (the test kit's one reader, through
    /// atomos-gettext, a crate of the desktop's family the driver does not
    /// link, decision 0103); a row is a row here whatever its form.
    pub messages: Vec<String>,
    /// The languages the app's `LINGUAS` names, which ship them untranslated.
    pub languages: Vec<String>,
}

/// Whether `path` is an app's list -- [`PENDING`] or [`SHIPPED`] in the
/// `po/` of one directory under `crates/`.
#[must_use]
pub fn app_list(path: &str) -> bool {
    let mut parts = path.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("crates"), Some(app), Some("po"), Some(name), None)
            if !app.is_empty() && (name == PENDING || name == SHIPPED)
    )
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
                text.lines()
                    .filter(|line| !line.starts_with('#'))
                    .flat_map(str::split_whitespace)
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
        return Ok(());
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

#[cfg(test)]
pub(in crate::release) mod tests {
    use std::path::Path;

    use atomos_conformance::Tree;

    use super::{FEATURES, Held, Untranslated, rooted, signable, unlisted, untranslated};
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

    /// Verifies: R9.5. Technique: breaker -- one row added to a signable tree.
    /// Oracle: the list and message named in the refusal.
    #[test]
    fn a_row_for_an_app_that_ships_a_language_holds_the_release() {
        // The breaker: the fully translated tree above, and one row added.
        let mut breaker = tree(&[
            ("crates/atomos-alpha/po/LINGUAS", "# languages\nde fr\nit\n"),
            ("crates/atomos-alpha/po/untranslated.tsv", HEAD),
        ]);
        assert_eq!(untranslated(&breaker), Vec::new());
        breaker.insert(
            "crates/atomos-alpha/po/untranslated.tsv",
            format!("{HEAD}menu\tSave\tnew in the port, by 1.0\n\tOpen\tby 1.0\n").into_bytes(),
        );
        assert_eq!(
            untranslated(&breaker),
            vec![Untranslated {
                list: "crates/atomos-alpha/po/untranslated.tsv".to_owned(),
                messages: vec![
                    "\"menu\\tSave\\tnew in the port, by 1.0\"".to_owned(),
                    "\"\\tOpen\\tby 1.0\"".to_owned()
                ],
                languages: vec!["de".to_owned(), "fr".to_owned(), "it".to_owned()],
            }]
        );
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

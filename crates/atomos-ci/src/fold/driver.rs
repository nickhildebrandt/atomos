// SPDX-License-Identifier: Apache-2.0

//! The fold's merges as Git's own merge drivers (gitattributes(5),
//! "Defining a custom merge driver"; decision 0252, amended 2026-12-28):
//! run by Git itself at every merge, cherry-pick and rebase of a file
//! `.gitattributes` names, in every clone set up for them -- one step,
//! never a person's second one.
//!
//! - **The table.** `.gitattributes` says how each shared file is merged,
//!   `merge=atomos-rows`, `merge=atomos-locks`, `merge=atomos-numbers` or
//!   `merge=atomos-derived`, and it is the one table: Git reads it to choose
//!   the driver, and `cargo xtask fold merge` reads it, by `git check-attr`,
//!   to refuse merging a path as another kind than the table says.
//! - **The configuration.** A driver is a command Git's configuration
//!   defines (`merge.<name>.driver`), which no clone carries over: `cargo
//!   xtask setup` writes the four into the repository's own configuration,
//!   shared by all its worktrees -- `fold merge --kind <KIND>` for the
//!   three merges and `build derived` for a derived file, each with Git's
//!   versions as `--ancestor`, `--ours` and `--theirs` and the path named.
//!   Git falls back to its text merge without a word where a named driver
//!   is undefined: `fold merge` says so in one line
//!   where the configuration lacks one or holds another command
//!   ([`unconfigured`]). A clone is set up only where Cargo builds -- a
//!   build machine's checkout, a fold on one, which vm-gate and the folds
//!   set up themselves; the workstation's clones stay on Git's text merge
//!   and the index form (the coordinator's ruling of 2026-12-28).
//! - **The deadline.** Git waits on a driver without one, so the command
//!   is run under `timeout` ([`DEADLINE`]): a first build of the task, or
//!   a wait on Cargo's lock of the build directory, ends there.
//! - **A driver's run.** Git hands it the base, ours and theirs as files of
//!   its own and the path they are of (`%O %A %B %P`), and takes the result
//!   from ours's file and the verdict from the exit: 0 merged, 1 left in
//!   conflict ([`drive`]). Rows and numbers are written with Git's markers
//!   at each place still in conflict, the rest merged. A lock whose packages
//!   do not merge, and a version the fold cannot read -- no text, no lock --
//!   are left as Git's own text merge leaves them, by `git merge-file`: a
//!   driver that cannot merge never leaves less than Git would. Whether
//!   Cargo takes a merged lock is judged once the whole merge is done, by the
//!   tree's commit tier, never inside a driver, which sees one file.
//! - **A driver that never ran** -- no Cargo, a task that does not build,
//!   its deadline passed -- leaves the path in conflict with its stages,
//!   as Git leaves any failed driver's, but its work-tree file is ours's
//!   text without markers. The index form (`cargo xtask fold merge --kind
//!   <KIND> <FILE>`) merges it from the stages; a `git add` of ours's text
//!   instead loses theirs's rows, which `validate fold` finds after the pick
//!   ([`super::check::lost`]): never silently.
//! - **A derived file** -- one `ci/generated.tsv` marks `derived:` -- is
//!   kept as ours had it, so it never stops a pick: a fold runs `cargo
//!   xtask build derived` as its last step, and the landing will on each
//!   candidate (01-landqueue, roadmap M0.538). Its driver is the same
//!   command, `build derived`, in the driver's form: one command writes a
//!   derived file, whether a person asks it once the tree is whole or Git
//!   meets it in a merge, where it keeps ours's version.

use std::path::Path;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_task_grammar::fold::{ANCESTOR, OURS, THEIRS};

use super::{Error, Merge, Merged, merged};
use crate::repository;
use crate::task::{Misread, optional, required};

/// A driver's form the tree cannot refuse: what its versions and its path
/// say of each other. A usage error, said before anything is done.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// Git's versions beside other than one path.
    #[error(
        "--ancestor, --ours and --theirs are Git's versions of one path: name that path alone, \
         not {0}"
    )]
    Paths(usize),
    /// A path without Git's versions, where a command takes it only with
    /// them.
    #[error(
        "{0}: a path is named only as Git's merge driver names it, with --ancestor, --ours and \
         --theirs"
    )]
    Unversioned(String),
}

/// The attribute `.gitattributes` names a driver with.
pub const ATTRIBUTE: &str = "merge";

/// How long Git's run of a driver may take, in seconds, Cargo's build of
/// the task among it: a cold build of the task in the tooling profile took
/// 52 s on a build machine under load (2026-12-28), a warm start under one.
pub const DEADLINE: u32 = 600;

impl Merge {
    /// Every merge, each a driver of its own.
    pub const ALL: [Self; 4] = [Self::Rows, Self::Locks, Self::Numbers, Self::Derived];

    /// The driver's name, as `.gitattributes` says it (`merge=<name>`) and
    /// Git's configuration defines it (`merge.<name>.driver`).
    #[must_use]
    pub fn driver(self) -> &'static str {
        match self {
            Self::Rows => "atomos-rows",
            Self::Locks => "atomos-locks",
            Self::Numbers => "atomos-numbers",
            Self::Derived => "atomos-derived",
        }
    }

    /// The command Git runs for it, `%O %A %B %P` the base's file, ours's,
    /// theirs' and the path: the repository's own task, run by Cargo with
    /// its lock held, as every check of the repository runs it, within
    /// [`DEADLINE`] -- `fold merge` of its kind, or `build derived` for a
    /// derived file.
    #[must_use]
    pub fn command(self) -> String {
        let task = match self {
            Self::Derived => "build derived".to_owned(),
            Self::Rows | Self::Locks | Self::Numbers => {
                format!("fold merge --kind {}", self.word())
            }
        };
        format!(
            "timeout --kill-after=30 {DEADLINE} cargo --locked xtask {task} --ancestor %O --ours \
             %A --theirs %B %P"
        )
    }

    /// What Git says the driver is (`merge.<name>.name`).
    #[must_use]
    pub fn description(self) -> &'static str {
        match self {
            Self::Rows => {
                "atomos's merge of an index, row by row (cargo xtask fold merge --kind rows)"
            }
            Self::Locks => {
                "atomos's merge of a Cargo lock, package by package (cargo xtask fold merge --kind \
                 locks)"
            }
            Self::Numbers => {
                "atomos's merge of a file of counts, number by number (cargo xtask fold merge \
                 --kind numbers)"
            }
            Self::Derived => {
                "atomos's derived file, kept as ours and derived after the merge (cargo xtask \
                 build derived)"
            }
        }
    }

    /// The merge whose driver `.gitattributes` names `name`.
    #[must_use]
    pub fn of_driver(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|merge| merge.driver() == name)
    }
}

/// The key of Git's configuration that defines `merge`'s `field`.
fn key(merge: Merge, field: &str) -> String {
    format!("merge.{}.{field}", merge.driver())
}

/// What the configuration of the repository at `root` lacks of the four
/// drivers, each said: one undefined, or defined as another command than
/// the fold's. Empty where every one is the fold's.
///
/// # Errors
///
/// Git could not be asked.
pub fn unconfigured(root: &Path) -> Result<Vec<String>, Error> {
    let mut lacking = Vec::new();
    for merge in Merge::ALL {
        let key = key(merge, "driver");
        let (said, asked) =
            repository::said(root, &["config", "--get", &key], repository::Git::Inherited)?;
        let defined = String::from_utf8_lossy(&said.output)
            .trim_end_matches('\n')
            .to_owned();
        match said.exit.status() {
            0 if defined == merge.command() => {}
            0 => lacking.push(format!(
                "{key} is `{defined}`, not the fold's `{}`",
                merge.command()
            )),
            // Git's status where the key is not there.
            1 => lacking.push(format!("{key} is not defined")),
            // Any other: a configuration Git cannot read.
            _ => {
                return Err(Error::Repository(repository::Error::Refused {
                    asked,
                    said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
                }));
            }
        }
    }
    Ok(lacking)
}

/// The four drivers written into the configuration of the repository at
/// `root` -- its own, which every worktree of it reads -- each its command
/// and its name.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub fn configure(root: &Path) -> Result<(), Error> {
    for merge in Merge::ALL {
        for (field, value) in [
            ("driver", merge.command()),
            ("name", merge.description().to_owned()),
        ] {
            repository::asked(
                root,
                &["config", "--local", &key(merge, field), &value],
                None,
            )?;
        }
    }
    Ok(())
}

/// The driver `.gitattributes` of the repository at `root` names for
/// each of `paths`, as Git reads it, in the order of its answer: the value
/// of `merge`, or none where it is unset or unspecified. A path Git gave
/// no answer for has no entry, which a caller reads as no driver named.
/// The table is the work tree's and the index's, or that of the commit
/// `source` where one is named.
///
/// # Errors
///
/// Git could not be asked.
pub fn attributed(
    root: &Path,
    source: Option<&str>,
    paths: &[String],
) -> Result<Vec<Option<String>>, Error> {
    // Git asked for no path refuses the question.
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut asked = vec!["check-attr", "-z"];
    if let Some(source) = source {
        asked.extend(["--source", source]);
    }
    asked.extend([ATTRIBUTE, "--"]);
    asked.extend(paths.iter().map(String::as_str));
    let answer = repository::asked(root, &asked, None)?;
    let fields: Vec<&[u8]> = answer.split(|byte| *byte == 0).collect();
    // Three fields a path, `<path> NUL merge NUL <value> NUL`, in the
    // order asked.
    Ok(fields
        .as_chunks::<3>()
        .0
        .iter()
        .map(|[_, _, value]| {
            let value = String::from_utf8_lossy(value).into_owned();
            (value != "unspecified" && value != "unset").then_some(value)
        })
        .collect())
}

/// Git's four arguments to a driver: the base's file, ours's, theirs' and
/// the path they are versions of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arguments {
    /// The base's version (`%O`).
    pub base: String,
    /// Ours's version, where the result is written (`%A`).
    pub ours: String,
    /// Theirs' version (`%B`).
    pub theirs: String,
    /// The path, from the work tree's root (`%P`).
    pub path: String,
}

/// What a driver's run came to: its status for Git, and what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Driven {
    /// Whether the file is merged: Git's exit 0, or 1 for a conflict.
    pub merged: bool,
    /// Each line it says, in order.
    pub said: Vec<String>,
}

/// The labels of the sides, as the fold's own markers name them.
const LABELS: [&str; 3] = ["ours", "base", "theirs"];

/// `merge` run as Git's driver over `arguments`: the result written into
/// ours's file, as Git takes it.
///
/// # Errors
///
/// A version could not be read, or the result not written; Git's text
/// merge could not be run where the fold's own cannot merge.
pub fn drive(merge: Merge, arguments: &Arguments) -> Result<Driven, Error> {
    let read = |file: &str| {
        std::fs::read(file).map_err(|source| Error::Unread {
            path: file.into(),
            source,
        })
    };
    let versions = [
        read(&arguments.base)?,
        read(&arguments.ours)?,
        read(&arguments.theirs)?,
    ];
    let path = arguments.path.as_str();
    if merge == Merge::Derived {
        return Ok(Driven {
            merged: true,
            said: vec![format!(
                "{path}: kept as ours, a derived file: `cargo xtask build derived` derives it \
                 once the tree is put together"
            )],
        });
    }
    match merged(merge, path, &versions) {
        Ok((text, Merged { conflicts, notes })) => {
            let mut said: Vec<String> = notes
                .into_iter()
                .map(|note| format!("{path}: {note}"))
                .collect();
            if merge == Merge::Locks && !conflicts.is_empty() {
                said.extend(
                    conflicts
                        .iter()
                        .map(|conflict| format!("{path}: {conflict}")),
                );
                said.push(format!(
                    "{path}: its packages do not merge; left as Git's text merge leaves it, to \
                     be made again by Cargo once the manifests are settled"
                ));
                text_merge(arguments)?;
                return Ok(Driven {
                    merged: false,
                    said,
                });
            }
            std::fs::write(&arguments.ours, text).map_err(|source| Error::Unwritten {
                path: arguments.ours.clone().into(),
                source,
            })?;
            said.extend(
                conflicts
                    .iter()
                    .map(|conflict| format!("{path}: {conflict}")),
            );
            Ok(Driven {
                merged: conflicts.is_empty(),
                said,
            })
        }
        // A version the fold cannot read: Git's own merge, and its verdict.
        Err(unread) => {
            let clean = text_merge(arguments)?;
            Ok(Driven {
                merged: clean,
                said: vec![format!(
                    "{}; merged as Git merges text{}",
                    atomos_error::said(&unread),
                    if clean { "" } else { ", with its markers" }
                )],
            })
        }
    }
}

/// Git's own text merge of `arguments` into ours's file, as Git makes it
/// where no driver is named (`git merge-file`): whether it merged clean.
///
/// # Errors
///
/// Git could not be run, or failed for another reason than a conflict.
fn text_merge(arguments: &Arguments) -> Result<bool, Error> {
    // Asked beside ours's file, where Git wrote it: in the work tree, whose
    // configuration's conflict style Git's own merge would follow too.
    let beside = Path::new(&arguments.ours)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (said, asked) = repository::said(
        beside,
        &[
            "merge-file",
            "-L",
            LABELS[0],
            "-L",
            LABELS[1],
            "-L",
            LABELS[2],
            &arguments.ours,
            &arguments.base,
            &arguments.theirs,
        ],
        repository::Git::Inherited,
    )?;
    // Its status is the count of conflicts, at most 127; an error is
    // negative, and exits above it.
    match said.exit.status() {
        0 => Ok(true),
        1..=127 => Ok(false),
        _ => Err(Error::Repository(repository::Error::Refused {
            asked,
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })),
    }
}

/// Git's four arguments where the command `invocation` names gives them:
/// its versions, `--ancestor`, `--ours` and `--theirs`, which the tree
/// gives together or not at all, and the one path of `paths`; none where
/// it gives no version.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading of it disagree. Inside,
/// [`Misused::Paths`] for versions beside other than one path.
pub fn driven(
    invocation: &Invocation,
    paths: &[String],
) -> Result<Result<Option<Arguments>, Misused>, Misread> {
    let Some(base) = optional::<String>(invocation, &ANCESTOR)? else {
        return Ok(Ok(None));
    };
    let ours: String = required(invocation, &OURS)?;
    let theirs: String = required(invocation, &THEIRS)?;
    Ok(match paths {
        [path] => Ok(Some(Arguments {
            base,
            ours,
            theirs,
            path: path.clone(),
        })),
        _ => Err(Misused::Paths(paths.len())),
    })
}

/// `fold merge --kind <KIND>` or `build derived`, with `--ancestor <FILE>
/// --ours <FILE> --theirs <FILE> <FILE>`, as Git runs it: its exit, 0
/// merged, 1 in conflict -- and, where the run failed, 1 with
/// ours's file as it was, which Git leaves in conflict with its stages.
#[must_use]
pub fn run(merge: Merge, arguments: &Arguments, output: &Output) -> bool {
    match drive(merge, arguments) {
        Ok(driven) => {
            for line in &driven.said {
                output.note(line);
            }
            driven.merged
        }
        Err(error) => {
            output.error(&format!(
                "{}: {}; left in conflict as ours had it",
                arguments.path,
                atomos_error::said(&error)
            ));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_output::Output;

    use super::{Arguments, Merge, attributed, configure, drive, run, text_merge, unconfigured};
    use crate::repository;

    /// A repository of the test's own, empty.
    fn repository() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(directory.path(), &[]);
        directory
    }

    /// Verifies: the configuration is said lacking a driver undefined or
    /// defined as another command, written whole by `configure`, and a
    /// configuration Git cannot read is an error, never a pass.
    /// Technique: partition over the configuration's states. Oracle:
    /// git-config(1): `--get` exits 1 where the key is not there.
    #[test]
    fn the_configuration_is_held_to_the_four_drivers() {
        let directory = repository();
        let root = directory.path();
        let lacking = unconfigured(root).expect("asked");
        assert_eq!(lacking.len(), 4, "{lacking:?}");
        assert_eq!(lacking[0], "merge.atomos-rows.driver is not defined");
        configure(root).expect("written");
        assert_eq!(unconfigured(root).expect("asked"), Vec::<String>::new());
        let name = repository::asked(root, &["config", "--get", "merge.atomos-locks.name"], None)
            .expect("named");
        assert_eq!(
            String::from_utf8_lossy(&name).trim_end(),
            Merge::Locks.description()
        );
        repository::asked(
            root,
            &["config", "merge.atomos-derived.driver", "true"],
            None,
        )
        .expect("written");
        assert_eq!(
            unconfigured(root).expect("asked"),
            [
                "merge.atomos-derived.driver is `true`, not the fold's `timeout --kill-after=30 \
              600 cargo --locked xtask build derived --ancestor %O --ours %A --theirs %B %P`"
            ]
        );
        std::fs::write(root.join(".git/config"), "[core\n").expect("written");
        let refused = unconfigured(root).expect_err("unreadable");
        assert!(
            atomos_error::said(&refused)
                .contains("git config --get merge.atomos-rows.driver failed"),
            "{refused:?}"
        );
    }

    /// Verifies: the table is read as Git reads it, a value for each path
    /// in order, none where unset or unspecified; a commit's table where
    /// one is named, whatever the work tree holds; no path asked, no
    /// answer. Technique: partition -- set, unset, unspecified; the work
    /// tree's table against a commit's; no path. Oracle: gitattributes(5),
    /// git-check-attr(1) `--source`.
    #[test]
    fn the_table_names_a_driver_for_a_path_or_none() {
        let directory = repository();
        let root = directory.path();
        std::fs::write(
            root.join(".gitattributes"),
            "a merge=atomos-rows\nb -merge\n",
        )
        .expect("written");
        let paths = ["a", "b", "c"].map(str::to_owned);
        assert_eq!(
            attributed(root, None, &paths).expect("read"),
            [Some("atomos-rows".to_owned()), None, None]
        );
        repository::asked(root, &["add", ".gitattributes"], None).expect("staged");
        repository::asked(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "-m",
                "table",
            ],
            None,
        )
        .expect("committed");
        std::fs::write(root.join(".gitattributes"), "c merge=atomos-rows\n").expect("written");
        assert_eq!(
            attributed(root, Some("HEAD"), &paths).expect("read"),
            [Some("atomos-rows".to_owned()), None, None]
        );
        assert_eq!(
            attributed(root, None, &paths).expect("read"),
            [None, None, Some("atomos-rows".to_owned())]
        );
        assert_eq!(
            attributed(root, None, &[]).expect("read"),
            Vec::<Option<String>>::new()
        );
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        assert!(attributed(&elsewhere.path().join("gone"), None, &paths).is_err());
    }

    /// Verifies: Git's text merge that cannot run is an error, and a
    /// result that cannot be written is one too, ours's file left as it
    /// was. Technique: error guessing. Oracle: git-merge-file(1), a
    /// negative status for an error.
    #[test]
    fn a_merge_that_cannot_be_made_or_written_is_an_error() {
        let (_kept, mut arguments) = handed(["a\n", "b\n", "c\n"], "x.md");
        arguments.base = "/nonexistent/base".to_owned();
        assert!(text_merge(&arguments).is_err());
        let (_kept, arguments) = handed(
            [
                "| 1 | a |\n",
                "| 1 | a |\n| 2 | b |\n",
                "| 1 | a |\n| 3 | c |\n",
            ],
            "x.md",
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the file it just wrote to provoke a refusal"
        )]
        std::fs::set_permissions(&arguments.ours, std::fs::Permissions::from_mode(0o444))
            .expect("read-only");
        let refused = drive(Merge::Rows, &arguments).expect_err("not written");
        assert!(
            atomos_error::said(&refused).contains("ours could not be written: "),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&arguments.ours).expect("read"),
            "| 1 | a |\n| 2 | b |\n"
        );
    }

    /// Verifies: a driver's run says Git's verdict, and an error is a
    /// conflict with ours's file as it was. Technique: partition -- merged,
    /// in conflict, failed. Oracle: gitattributes(5): exit 0 merged,
    /// non-zero in conflict.
    #[test]
    fn a_run_is_merged_in_conflict_or_failed_as_git_reads_its_exit() {
        let output = Output::kept(false).0;
        let (_kept, merged) = handed(["a\n", "a\n", "a\n"], "x.md");
        assert!(run(Merge::Rows, &merged, &output));
        let (_kept, apart) = handed(["| 1 | a |\n", "| 1 | b |\n", "| 1 | c |\n"], "x.md");
        assert!(!run(Merge::Rows, &apart, &output));
        let (_kept, mut failed) = handed(["a\n", "b\n", "c\n"], "x.md");
        failed.base = "/nonexistent/base".to_owned();
        assert!(!run(Merge::Rows, &failed, &output));
        assert_eq!(std::fs::read_to_string(&failed.ours).expect("read"), "b\n");
    }

    /// Three versions written to files of a directory of the test's own,
    /// as Git hands them to a driver.
    fn handed(versions: [&str; 3], path: &str) -> (tempfile::TempDir, Arguments) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = |name: &str, text: &str| {
            let at = directory.path().join(name);
            std::fs::write(&at, text).expect("written");
            at.display().to_string()
        };
        let arguments = Arguments {
            base: file("base", versions[0]),
            ours: file("ours", versions[1]),
            theirs: file("theirs", versions[2]),
            path: path.to_owned(),
        };
        (directory, arguments)
    }

    /// Verifies: the drivers' names and commands are one per merge, and
    /// each command runs the fold's own merge of that kind, a derived
    /// file's `build derived`. Technique: exhaustive over the four merges.
    /// Oracle: gitattributes(5): a driver's command takes `%O %A %B %P`.
    #[test]
    fn each_merge_is_a_driver_of_its_own_name_and_command() {
        for merge in Merge::ALL {
            assert_eq!(Merge::of_driver(merge.driver()), Some(merge));
            let task = if merge == Merge::Derived {
                "build derived".to_owned()
            } else {
                format!("fold merge --kind {}", merge.word())
            };
            assert_eq!(
                merge.command(),
                format!(
                    "timeout --kill-after=30 600 cargo --locked xtask {task} --ancestor %O --ours \
                     %A --theirs %B %P"
                )
            );
            assert!(merge.description().starts_with("atomos's "));
        }
        assert_eq!(
            Merge::Rows.command(),
            "timeout --kill-after=30 600 cargo --locked xtask fold merge --kind rows --ancestor %O \
             --ours %A --theirs %B %P"
        );
        assert_eq!(Merge::of_driver("text"), None);
    }

    /// Verifies: a driver writes the fold's merge into ours's file and
    /// says it merged; a row both changed apart is written with the
    /// markers and said in conflict. Technique: partition -- merged,
    /// conflicted, derived. Oracle: the fold's merge of the same versions.
    #[test]
    fn a_driver_writes_the_merge_into_ours_and_says_whether_it_merged() {
        let (_kept, merged) = handed(
            [
                "| 1 | a |\n",
                "| 1 | a |\n| 2 | b |\n",
                "| 1 | a |\n| 3 | c |\n",
            ],
            "README.md",
        );
        let driven = drive(Merge::Rows, &merged).expect("driven");
        assert!(driven.merged, "{driven:?}");
        assert_eq!(
            std::fs::read_to_string(&merged.ours).expect("read"),
            "| 1 | a |\n| 2 | b |\n| 3 | c |\n"
        );
        let (_kept, apart) = handed(["| 1 | a |\n", "| 1 | b |\n", "| 1 | c |\n"], "README.md");
        let driven = drive(Merge::Rows, &apart).expect("driven");
        assert!(!driven.merged, "{driven:?}");
        assert_eq!(driven.said.len(), 1, "{driven:?}");
        assert!(
            std::fs::read_to_string(&apart.ours)
                .expect("read")
                .contains("<<<<<<< ours\n| 1 | b |\n=======\n| 1 | c |\n>>>>>>> theirs\n")
        );
        let (_kept, derived) = handed(["a\n", "b\n", "c\n"], "data/derived.tsv");
        let driven = drive(Merge::Derived, &derived).expect("driven");
        assert!(driven.merged, "{driven:?}");
        assert_eq!(std::fs::read_to_string(&derived.ours).expect("read"), "b\n");
    }

    /// Verifies: counts merged by arithmetic are said, as the fold says
    /// them, and a count line both sides changed apart in its words is left
    /// in conflict. Technique: example. Oracle: `ours + (theirs - base)`;
    /// gitattributes(5), a conflict's exit and markers.
    #[test]
    fn a_count_merged_by_arithmetic_is_said() {
        let (_kept, counts) = handed(
            [
                "Expectations 10\n",
                "Expectations 12\n",
                "Expectations 11\n",
            ],
            "docs/cli.md",
        );
        let driven = drive(Merge::Numbers, &counts).expect("driven");
        assert!(driven.merged, "{driven:?}");
        assert_eq!(
            std::fs::read_to_string(&counts.ours).expect("read"),
            "Expectations 13\n"
        );
        assert_eq!(
            driven.said,
            ["docs/cli.md: counted: Expectations 13".to_owned()]
        );
        // A count line both sides changed apart in its words: left with
        // Git's markers, in conflict.
        let (_kept, apart) = handed(
            [
                "The 120 crates.\n",
                "The 121 crates, all built.\n",
                "The 122 members.\n",
            ],
            "docs/cli.md",
        );
        let driven = drive(Merge::Numbers, &apart).expect("driven");
        assert!(!driven.merged, "{driven:?}");
        assert_eq!(
            std::fs::read_to_string(&apart.ours).expect("read"),
            "<<<<<<< ours\nThe 121 crates, all built.\n=======\nThe 122 members.\n>>>>>>> \
             theirs\n"
        );
    }

    /// Verifies: what the fold cannot read -- a version that is no lock,
    /// no text -- and a lock whose packages do not merge are left as Git's
    /// own text merge leaves them. Technique: error guessing, one cause a
    /// case. Oracle: `git merge-file` of the same versions.
    #[test]
    fn what_the_fold_cannot_merge_is_left_as_git_merges_text() {
        let (_kept, unlocked) = handed(
            ["name = \"a\"\n", "name = \"b\"\n", "name = \"c\"\n"],
            "Cargo.lock",
        );
        let driven = drive(Merge::Locks, &unlocked).expect("driven");
        assert!(!driven.merged, "{driven:?}");
        assert!(
            driven.said[0].contains("Cargo.lock: the base's version is no lock")
                && driven.said[0].ends_with("; merged as Git merges text, with its markers"),
            "{driven:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&unlocked.ours).expect("read"),
            "<<<<<<< ours\nname = \"b\"\n=======\nname = \"c\"\n>>>>>>> theirs\n"
        );
        let (_kept, apart_clean) = handed(["a\nb\nc\n", "A\nb\nc\n", "a\nb\nC\n"], "x.md");
        std::fs::write(&apart_clean.theirs, b"a\nb\nC\xff\n").expect("written");
        let driven = drive(Merge::Rows, &apart_clean).expect("driven");
        assert!(driven.merged, "{driven:?}");
        assert_eq!(
            driven.said,
            ["x.md: theirs's version is not UTF-8; merged as Git merges text".to_owned()]
        );
        assert_eq!(
            std::fs::read(&apart_clean.ours).expect("read"),
            b"A\nb\nC\xff\n"
        );
        let package = |version: &str| {
            format!(
                "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"{version}\"\n\n\
                 [[package]]\nname = \"b\"\nversion = \"1.0.0\"\ndependencies = [\n \"a\",\n]\n"
            )
        };
        let (_kept, moved) = handed(
            [&package("1.0.0"), &package("1.1.0"), &package("1.2.0")],
            "Cargo.lock",
        );
        let driven = drive(Merge::Locks, &moved).expect("driven");
        assert!(!driven.merged, "{driven:?}");
        assert!(
            driven
                .said
                .last()
                .is_some_and(|line| line.ends_with("once the manifests are settled")),
            "{driven:?}"
        );
        assert!(
            std::fs::read_to_string(&moved.ours)
                .expect("read")
                .contains("<<<<<<< ours\nversion = \"1.1.0\"\n=======\nversion = \"1.2.0\"\n>>>>>>> theirs\n")
        );
    }

    /// Verifies: a version that cannot be read is an error, which leaves
    /// ours's file as it was. Technique: error guessing. Oracle: the
    /// file untouched.
    #[test]
    fn a_version_that_is_not_there_is_an_error_and_ours_stays() {
        let (_kept, mut arguments) = handed(["a\n", "b\n", "c\n"], "x.md");
        arguments.theirs = "/nonexistent/theirs".to_owned();
        assert!(drive(Merge::Rows, &arguments).is_err());
        assert_eq!(
            std::fs::read_to_string(&arguments.ours).expect("read"),
            "b\n"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A control group a test makes: beneath the test's own group, marked
//! delegated as the service manager marks a group it delegates, the test's
//! process moved into it -- and, as it is dropped, the process moved back,
//! the group and every group made beneath it removed, and its release
//! asserted by the group it names (CONTRIBUTING §5d rule 50, decision
//! 0279's class C).
//!
//! **Why.** A test of what a program does in a group delegated to it --
//! `atomos build`'s sandbox, which makes each run a group of its own and
//! reads the kernel's account of it (atomos-engine's `accounting`) -- needs
//! such a group, and a group outlives the process that made it: a group a
//! test left behind stays in its user's tree until the user's service
//! manager ends. The handle is the one way a test makes one, so that a
//! group is never left by a failed assertion, and a release that fails is
//! the test's failure, naming the group.
//!
//! **Where it holds.** The test's own group is to be one its user may write
//! in: a unit of the user's service manager (`systemd-run --user`, a build
//! machine's runs), a test of a run of acceptance tests (atomos-ci's
//! `control_groups`), or a desktop's terminal, which is such a unit. A
//! login's own session over SSH is root's, and [`Delegated::laid`] says so.
//!
//! The whole process is moved, every thread of it: a test that lays one
//! runs alone in its process -- the sandbox's tests, one after another in a
//! harness of their own, or a test run as its own child.

use std::path::{Path, PathBuf};

use atomos_event_loop::{EventLoop, GroupWatch};
use atomos_syscall_process::control_group::group_events::GroupEvents;
use atomos_syscall_process::control_group::{Group, Hierarchy};

/// The mark the service manager gives a group it delegated
/// (`user.delegate`, systemd's `Delegate=`), which a group a test lays is
/// given as well: a program in it may make groups beneath it.
pub const DELEGATED: &str = "user.delegate";

/// The names of the programs' own groups beneath a test's builds' group,
/// unique in this process: a count.
static PROGRAMS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The group of a program's own a test runs beneath `builds`, the group of
/// its test's builds in a run of acceptance tests (`atomos_testkit::run`):
/// `program-`, this process's ID and a count.
pub(crate) fn of_a_program(builds: &Path) -> PathBuf {
    // Ordering: Relaxed -- a counter that only makes each name its own,
    // publishing no data.
    let count = PROGRAMS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    builds.join(format!("program-{}-{count}", std::process::id()))
}

/// A program's own group at `group`, made and marked delegated to it
/// ([`DELEGATED`]) before it starts: the program may make groups beneath
/// it -- `atomos build` its steps' and its runs', measuring what its
/// sandbox's programs held and waited for the machine (atomos-engine's
/// `accounting`) -- and the test's builds' group is still free to take the
/// test's next program. Once the program ended, the group is released
/// ([`released`]).
///
/// # Errors
///
/// [`Unmade`] as the error's cause, of the kind the kernel answered: the
/// group above is gone or cannot take a group, or its file system keeps no
/// such mark.
pub(crate) fn made_for_a_program(group: &Path) -> Result<(), std::io::Error> {
    let made = std::fs::create_dir(group);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the kit marks the group it made for a program as systemd marks a delegated one"
    )]
    let marked = made
        .and_then(|()| atomos_syscall::fs::setxattr(group, DELEGATED, b"1").map_err(Into::into));
    marked.map_err(|source| {
        let kind = source.kind();
        let group = group.to_path_buf();
        std::io::Error::new(kind, Unmade { group, source })
    })
}

/// A program's own group released once the program ended: whatever is
/// left in it or beneath it -- a process the program started that outlived
/// it -- killed (`cgroup.kill`), waited for until the group holds none,
/// within [`crate::timeout::Timeout::Answer`], and the group and every
/// group beneath it -- what `atomos build` laid there -- removed, the
/// deepest first (CONTRIBUTING §5d rule 50: a group a test's program was
/// given is released by the test, never left to its run).
///
/// # Errors
///
/// [`Unreleased`], naming the group, with what the kernel answered: a
/// group that still held a process, or one that could not be removed.
pub(crate) fn released(group: &Path) -> Result<(), Unreleased> {
    let unreleased = |source| Unreleased {
        group: group.to_path_buf(),
        source,
    };
    std::fs::write(group.join("cgroup.kill"), "1").map_err(unreleased)?;
    emptied(group, crate::timeout::Timeout::Answer.duration()).map_err(unreleased)?;
    let mut groups = Vec::new();
    below(group, &mut groups);
    groups.reverse();
    groups.push(group.to_path_buf());
    for group in groups {
        std::fs::remove_dir(&group).map_err(unreleased)?;
    }
    Ok(())
}

/// `group` once it holds no process, as its `cgroup.events` says: waited
/// for on that file by atomos-event-loop's group watch, which the kernel
/// wakes as the group empties, within `patience` (decision 0279 §2: no
/// poll of the kit's own).
///
/// # Errors
///
/// What watching or reading met; [`std::io::ErrorKind::TimedOut`] where it
/// still held a process after `patience`.
fn emptied(group: &Path, patience: std::time::Duration) -> Result<(), std::io::Error> {
    let watch = GroupWatch::new(&Group::at(group)).map_err(std::io::Error::other)?;
    let until = std::time::Instant::now() + patience;
    let mut populated = watch.now().map_err(std::io::Error::other)?.populated;
    let mut waiting: EventLoop<Option<Said>> = EventLoop::new().map_err(std::io::Error::other)?;
    waiting
        .handle()
        .insert_source(watch, |now, told: &mut Option<Said>| *told = Some(now))
        .map_err(std::io::Error::other)?;
    while populated {
        let rest = until.checked_duration_since(std::time::Instant::now());
        let rest = rest.ok_or(std::io::ErrorKind::TimedOut)?;
        let mut told = None;
        waiting
            .dispatch(Some(rest), &mut told)
            .map_err(std::io::Error::other)?;
        if let Some(said) = told {
            populated = said.map_err(std::io::Error::other)?.populated;
        }
    }
    Ok(())
}

/// What a group's `cgroup.events` said, as its watch tells it.
type Said = Result<GroupEvents, atomos_syscall_process::control_group::Error>;

/// A program's own group that could not be released.
#[derive(Debug, thiserror::Error)]
#[error("the program's own group {} was not released", group.display())]
pub struct Unreleased {
    /// The group.
    group: PathBuf,
    /// What the kernel answered.
    #[source]
    source: std::io::Error,
}

/// A program's own group that could not be made.
#[derive(Debug, thiserror::Error)]
#[error("the program's own group {} could not be made", group.display())]
pub struct Unmade {
    /// The group.
    group: PathBuf,
    /// What the kernel answered.
    #[source]
    source: std::io::Error,
}

/// Why a group could not be laid.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// The test's own group could not be found, a group made beneath it, or
    /// the test moved into it.
    #[error(
        "a control group beneath the test's own could not be laid, which a test may where it runs \
         in a unit of its user's service manager"
    )]
    Group(#[from] atomos_syscall_process::control_group::Error),
    /// The group, named, could not be marked delegated: what the kernel
    /// said.
    #[error("the control group {} could not be marked delegated", .0.display())]
    Unmarked(PathBuf, #[source] std::io::Error),
}

/// A group beneath the test's own, the test's process in it, released as
/// it is dropped ([`Delegated::laid`]).
#[derive(Debug)]
pub struct Delegated {
    /// The group.
    group: Group,
    /// The group the test's process was in, and is moved back to.
    before: Group,
}

impl Delegated {
    /// A group named `name` and this process's ID, made beneath this
    /// process's own group and marked delegated ([`DELEGATED`]), and this
    /// process moved into it.
    ///
    /// # Errors
    ///
    /// [`Unlaid::Group`] where the process's own group cannot be read or
    /// written -- a login's session -- or the process cannot be moved;
    /// [`Unlaid::Unmarked`] where the group takes no mark. A group made
    /// and not entered is removed before the error is handed back.
    pub fn laid(name: &str) -> Result<Self, Unlaid> {
        let before = Hierarchy::system().own_group()?;
        let group = before.made(&format!("{name}-{}", std::process::id()))?;
        // Held from here on: whatever fails next, the drop removes it.
        let laid = Self { group, before };
        let path = laid.group.path();
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the kit marks the group it made for its test as systemd marks a delegated one"
        )]
        let marked = atomos_syscall::fs::setxattr(path, DELEGATED, b"1");
        marked.map_err(|errno| Unlaid::Unmarked(path.into(), errno.into()))?;
        laid.group.admit(std::process::id())?;
        Ok(laid)
    }

    /// Where the group is.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.group.path()
    }

    /// The groups beneath it, each below the one above it: what a program
    /// in it made and has not removed.
    #[must_use]
    pub fn beneath(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        below(self.group.path(), &mut found);
        found
    }
}

impl Drop for Delegated {
    fn drop(&mut self) {
        let back = self.before.admit(std::process::id()).err();
        let mut left: Vec<String> = back.iter().map(|error| atomos_error::said(error)).collect();
        let mut groups = self.beneath();
        groups.reverse();
        groups.push(self.group.path().to_path_buf());
        for group in groups {
            if let Err(error) = Group::at(group).removed() {
                left.push(atomos_error::said(&error));
            }
        }
        // A test failing already fails as it failed: this would end the
        // process instead.
        if !std::thread::panicking() {
            assert!(
                left.is_empty() && !self.group.path().exists(),
                "the test's control group {} was not released: {}",
                self.group.path().display(),
                left.join("; ")
            );
        }
    }
}

/// Each group beneath `group`, appended to `found` above those beneath it.
/// A group whose list cannot be read has none to give.
fn below(group: &Path, found: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(group).into_iter().flatten();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            found.push(path.clone());
            below(&path, found);
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::control_group::Hierarchy;

    use super::{DELEGATED, Delegated};
    use crate::run::test_output;
    use crate::timeout::Timeout;

    /// A program's own group is named for this process and a count, made
    /// and marked delegated to it; where it cannot be made, the error says
    /// which and keeps the kernel's kind and words (technique: scenario on
    /// a stand-in of the test's builds' group; oracle: the group and its
    /// mark as the file system keeps them).
    #[test]
    fn a_program_s_own_group_is_made_beneath_its_test_s_builds_and_marked_delegated() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let builds = directory.path();
        let (one, two) = (super::of_a_program(builds), super::of_a_program(builds));
        assert_ne!(one, two, "each its own");
        let prefix = format!("program-{}-", std::process::id());
        for group in [&one, &two] {
            let name = group
                .strip_prefix(builds)
                .expect("beneath the builds' group");
            assert!(name.to_string_lossy().starts_with(&prefix), "{name:?}");
        }
        super::made_for_a_program(&one).expect("made");
        assert_eq!(
            atomos_syscall::fs::getxattr(&one, DELEGATED).as_deref(),
            Ok(&b"1"[..]),
            "marked delegated to it"
        );
        let gone = builds.join("gone").join("program");
        let refused = super::made_for_a_program(&gone).expect_err("not made");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the program's own group {} could not be made: No such file or directory (os \
                 error 2)",
                gone.display()
            )
        );
    }

    /// What the test's child is to do.
    const CHILD: &str = "ATOMOS_TESTKIT_CONTROL_GROUP_CHILD";

    /// The test run as its own child, which lays a group, so that the
    /// process moved is the child alone; what it said and how it ended.
    fn as_child(test: &str, part: &str) -> std::process::Output {
        let output = test_output(test, CHILD, part, Timeout::Answer).expect("the test's child");
        // Its panic is on its standard output, where libtest prints a
        // failure; what it wrote past the capture on its error.
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// The test's own group, as the kernel names it.
    fn own() -> std::path::PathBuf {
        Hierarchy::system()
            .own_group()
            .expect("the test's own group")
            .path()
            .to_path_buf()
    }

    /// In a run's control groups a program is started in a group of its
    /// own beneath its test's builds' group, which it is in before it runs,
    /// so that whatever it starts is born there; once it ended, what it
    /// left there is killed and the group released, and a group that
    /// cannot be released fails the run, naming it (CONTRIBUTING §5d rule
    /// 50; technique: scenario on the kernel's own groups, a breaker
    /// beside; oracle: the kernel's account of the group and its
    /// processes).
    #[test]
    fn in_a_run_s_control_groups_a_program_runs_in_its_own_group_released_as_it_ends() {
        const NAME: &str = "control_group::tests::\
                            in_a_run_s_control_groups_a_program_runs_in_its_own_group_released_as_it_ends";
        if std::env::var_os(CHILD).is_none() {
            as_child(NAME, "placed");
            return;
        }
        let laid = Delegated::laid("atomos-testkit-builds").expect("laid");
        let builds = laid.path().to_path_buf();
        let placed = |script: &str| {
            crate::run::Run::placed("/bin/sh", Some(builds.clone()))
                .args(["-c", script])
                .args([&builds])
        };
        // It reads its own group's processes as its first deed and finds
        // itself there; its program's words are what a run names.
        let script = "cat \"$0\"/program-*/cgroup.procs; echo $$";
        let run = placed(script);
        assert_eq!(
            run.ran(),
            format!("/bin/sh -c {script} {}", builds.display())
        );
        let said = run.output().expect("ran");
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        let lines: Vec<&str> = said.lines().collect();
        let (own, group) = lines.split_last().expect("its ID");
        assert!(group.contains(own), "{said}");
        assert_eq!(laid.beneath(), Vec::<std::path::PathBuf>::new(), "released");
        // What it left running is ended with its group.
        let said = placed("sleep 600 </dev/null >/dev/null 2>&1 & echo $!")
            .output()
            .expect("ran");
        let left = String::from_utf8_lossy(&said.stdout).trim().to_owned();
        let state = std::fs::read_to_string(format!("/proc/{left}/stat")).unwrap_or_default();
        assert!(
            state.is_empty() || state.contains(") Z "),
            "{left} ended: {state}"
        );
        assert_eq!(laid.beneath(), Vec::<std::path::PathBuf>::new(), "released");
        // The breaker: a group that cannot be released -- it took away its
        // own right to remove what lies beneath it -- fails the run.
        let script = "g=$(echo \"$0\"/program-*); mkdir \"$g/kept\" && chmod 0555 \"$g\"";
        let refused = placed(script).output().expect_err("not released");
        let refused = atomos_error::said(&refused);
        let left = laid.beneath();
        let group = left.first().expect("its group, left").clone();
        assert_eq!(left, [group.clone(), group.join("kept")]);
        assert!(
            refused.starts_with(&format!(
                "`/bin/sh -c {script} {}` left its own group behind: the program's own group {} \
                 was not released: ",
                builds.display(),
                group.display()
            )),
            "{refused}"
        );
        let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives the group it made back the right its breaker took, to remove it"
        )]
        std::fs::set_permissions(&group, permissions).expect("its right given back");
        std::fs::remove_dir(group.join("kept")).expect("removed");
        std::fs::remove_dir(&group).expect("removed");
        // A group that cannot hold one of its own: the program is never
        // started, and the error says which.
        let gone = builds.join("gone");
        let run = crate::run::Run::placed("/bin/sh", Some(gone.clone())).args(["-c", "echo ran"]);
        let refused = atomos_error::said(&run.output().expect_err("never started"));
        assert!(refused.contains(&gone.display().to_string()), "{refused}");
        // Outside a run, as every unit test is, a program is placed nowhere.
        assert_eq!(crate::run::Run::new("/bin/true").ran(), "/bin/true");
    }

    /// A group laid holds the test, is marked delegated, and is released
    /// as it is dropped with the groups a program made beneath it, the test
    /// moved back (CONTRIBUTING §5d rule 50; technique: scenario on the
    /// kernel's own groups; oracle: the kernel's account of where the
    /// process is, and the group gone).
    #[test]
    fn a_laid_group_holds_the_test_and_is_released_whole() {
        const NAME: &str =
            "control_group::tests::a_laid_group_holds_the_test_and_is_released_whole";
        if std::env::var_os(CHILD).is_none() {
            as_child(NAME, "laid");
            return;
        }
        let before = own();
        // Laid by a test that fails: released all the same, the failure
        // its own.
        let failed = std::panic::catch_unwind(|| {
            let laid = Delegated::laid("atomos-testkit-failed").expect("laid");
            std::panic::panic_any(laid.path().to_path_buf())
        });
        let failed = failed
            .expect_err("the test failed")
            .downcast::<std::path::PathBuf>()
            .expect("with its group");
        assert!(!failed.exists(), "released though its test failed");
        assert_eq!(own(), before, "moved back though its test failed");
        let laid = Delegated::laid("atomos-testkit-laid").expect("laid");
        let path = laid.path().to_path_buf();
        assert_eq!(own(), path, "the test moved into it");
        assert_eq!(
            atomos_syscall::fs::getxattr(&path, DELEGATED).as_deref(),
            Ok(&b"1"[..]),
            "marked delegated"
        );
        let step = path.join("step");
        std::fs::create_dir(&step).expect("a group beneath it");
        std::fs::create_dir(step.join("run")).expect("a group beneath that");
        assert_eq!(laid.beneath(), [step.clone(), step.join("run")]);
        drop(laid);
        assert!(!path.exists(), "released");
        assert_eq!(own(), before, "moved back");
    }

    /// The breaker: a group that cannot be removed, a process still in a
    /// group beneath it, fails the test that laid it, naming the group
    /// (class C, its release asserted).
    #[test]
    fn a_group_that_cannot_be_released_fails_its_test_naming_it() {
        const NAME: &str =
            "control_group::tests::a_group_that_cannot_be_released_fails_its_test_naming_it";
        if std::env::var_os(CHILD).is_none() {
            as_child(NAME, "held");
            return;
        }
        let laid = Delegated::laid("atomos-testkit-held").expect("laid");
        let path = laid.path().to_path_buf();
        let held = atomos_syscall_process::control_group::Group::at(&path)
            .made("held")
            .expect("a group beneath it");
        let mut sleeper = crate::run::command("sleep")
            .arg("600")
            .spawn()
            .expect("a process to hold it");
        held.admit(sleeper.id()).expect("moved into it");
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(laid)));
        let said = dropped
            .expect_err("the release fails")
            .downcast::<String>()
            .expect("said");
        assert!(
            said.starts_with(&format!(
                "the test's control group {} was not released: ",
                path.display()
            )),
            "{said}"
        );
        sleeper.kill().expect("its holder ended");
        sleeper.wait().expect("and reaped");
        held.removed().expect("its group removed");
        atomos_syscall_process::control_group::Group::at(&path)
            .removed()
            .expect("and the group");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The control groups the starved row runs its programs in: a group a
//! running program, its `cpu.max` the quota of a window or none, in the
//! scope the driver starts the stage's job in (`systemd-run --user --scope
//! --slice-inherit -p Delegate=yes`, decision 0200's run of a job): the
//! user's service manager hands the scope's processor controller to the
//! job, as it hands the acceptance tests' scope theirs
//! ([`crate::control_groups`]). The job runs apart from a person's apps
//! ([`apart`]).
//!
//! The job moves itself into a leaf, [`RUNNER`] -- a group whose
//! controllers are handed down holds no process (cgroup v2's rule) -- and
//! hands `cpu` down; each program is started in a group of a slot
//! ([`Starving::slot`]), one a program running at once, which the program's
//! starting process moves itself into before it becomes the program
//! ([`super::enter`]), so that all it starts is born there and a quota
//! holds all of it. When the program has ended, what it left in its group
//! is killed (`cgroup.kill`): nothing of one program is starved with the
//! next.

use std::path::{Path, PathBuf};

use crate::control_groups::Hierarchy;

/// The leaf the job moves itself into.
pub const RUNNER: &str = "runner";

/// The groups of the slots, `slot-<n>`.
const SLOT: &str = "slot-";

/// The slice a person's apps run in, directly in the person's service
/// manager (systemd.special(7)): where the manager lays a scope it is not
/// told a slice of.
const APPS: &str = "app.slice";

/// What went wrong with the starved row's groups.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The job's own group could not be found.
    #[error("the job's own control group could not be found")]
    Own(#[source] crate::control_groups::Error),
    /// The job runs outside a scope its processor's controller was handed
    /// to.
    #[error(
        "the job runs in {}, no scope its processor's controller was handed to; the driver \
         starts it in one (systemd-run --user --scope --slice-inherit -p Delegate=yes): run \
         it through cargo xtask ci flakes",
        group.display()
    )]
    Undelegated {
        /// The group it runs in.
        group: PathBuf,
    },
    /// The job runs where a person's apps run.
    #[error(
        "the job runs in {}, where a person's apps run ({APPS}): a program under test that \
         tells an app by its unit refuses a process there that runs as no app; the driver \
         starts the job in the slice it runs in itself (systemd-run --slice-inherit): run \
         cargo xtask ci flakes outside {APPS}",
        group.display()
    )]
    AmongApps {
        /// The group it runs in.
        group: PathBuf,
    },
    /// A file of a group could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A file of a group could not be written.
    #[error("{} could not be written", path.display())]
    Write {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A group could not be made.
    #[error("the group {} could not be made", path.display())]
    Made {
        /// The group.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The group process `own`, the job, runs in, apart from a person's apps:
/// the test programs it starts run there, and a program that tells an app
/// by its unit (`atomos_peer::unit`, decision 0227) refuses a sender in
/// the apps' slice that runs as no app's -- a refusal of the place, not of
/// the program under test.
///
/// # Errors
///
/// [`Error::AmongApps`] where the group lies in the apps' slice of a
/// person's service manager, and [`Error::Own`] where it could not be
/// found.
pub fn apart(hierarchy: &Hierarchy, own: u32) -> Result<PathBuf, Error> {
    let group = hierarchy.group_of(own).map_err(Error::Own)?;
    if among_apps(&group) {
        return Err(Error::AmongApps { group });
    }
    Ok(group)
}

/// Whether `group` lies in [`APPS`] of a person's service manager: the
/// group below a `user@<uid>.service` is that slice.
fn among_apps(group: &Path) -> bool {
    group
        .components()
        .map(|component| component.as_os_str().to_str().unwrap_or_default())
        .skip_while(|name| !(name.starts_with("user@") && name.ends_with(".service")))
        .nth(1)
        .is_some_and(|slice| slice == APPS)
}

/// The groups of a starved run, laid in the job's scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Starving {
    scope: PathBuf,
}

impl Starving {
    /// The groups laid in the scope process `own`, the job, runs in:
    /// itself moved into [`RUNNER`], and the processor's controller handed
    /// down.
    ///
    /// # Errors
    ///
    /// [`Error::Undelegated`] where its group is no scope or the scope was
    /// handed no processor controller -- the job was started outside a
    /// delegated scope -- and what a file of the scope met.
    pub fn laid(hierarchy: &Hierarchy, own: u32) -> Result<Self, Error> {
        let scope = hierarchy.group_of(own).map_err(Error::Own)?;
        let scoped = scope
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                Path::new(name)
                    .extension()
                    .is_some_and(|ending| ending == "scope")
            });
        let controllers = read(&scope.join("cgroup.controllers"))?;
        if !scoped || !controllers.split_whitespace().any(|name| name == "cpu") {
            return Err(Error::Undelegated { group: scope });
        }
        let runner = scope.join(RUNNER);
        if !runner.is_dir() {
            made(&runner)?;
        }
        written(&runner.join("cgroup.procs"), &own.to_string())?;
        written(&scope.join("cgroup.subtree_control"), "+cpu")?;
        Ok(Self { scope })
    }

    /// The group of slot `slot`, made where it is not, its quota none.
    ///
    /// # Errors
    ///
    /// What making it or writing its quota met.
    pub fn slot(&self, slot: usize) -> Result<PathBuf, Error> {
        let group = self.scope.join(format!("{SLOT}{slot}"));
        if !group.is_dir() {
            made(&group)?;
        }
        quota(&group, super::conditions::UNSTARVED)?;
        Ok(group)
    }

    /// What the program of `group` left there killed, once it ended, and
    /// its quota taken off.
    ///
    /// # Errors
    ///
    /// What writing its files met.
    pub fn emptied(&self, group: &Path) -> Result<(), Error> {
        written(&group.join("cgroup.kill"), "1")?;
        quota(group, super::conditions::UNSTARVED)
    }
}

/// `group`'s quota of the processor written, as `cpu.max` takes it.
///
/// # Errors
///
/// What writing it met.
pub fn quota(group: &Path, value: &str) -> Result<(), Error> {
    written(&group.join("cpu.max"), value)
}

/// `path` read.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })
}

/// `value` written to `path`.
fn written(path: &Path, value: &str) -> Result<(), Error> {
    std::fs::write(path, value).map_err(|source| Error::Write {
        path: path.to_path_buf(),
        source,
    })
}

/// The group `path` made.
fn made(path: &Path) -> Result<(), Error> {
    std::fs::create_dir(path).map_err(|source| Error::Made {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Error, RUNNER, Starving, apart, quota};
    use crate::control_groups::Hierarchy;

    /// The scope, under the stand-in mount.
    const SCOPE: &str = "user.slice/user-1000.slice/user@1000.service/app.slice/run-p41-i42.scope";

    /// A stand-in of the hierarchy in `root`: process 41 in `group`, whose
    /// controllers are `controllers`.
    fn stand_in(root: &Path, group: &str, controllers: &str) -> Hierarchy {
        let hierarchy = Hierarchy {
            mount: root.join("cgroup"),
            processes: root.join("proc"),
        };
        std::fs::create_dir_all(hierarchy.mount.join(group)).expect("made");
        std::fs::write(
            hierarchy.mount.join(group).join("cgroup.controllers"),
            controllers,
        )
        .expect("written");
        std::fs::create_dir_all(hierarchy.processes.join("41")).expect("made");
        std::fs::write(
            hierarchy.processes.join("41/cgroup"),
            format!("0::/{group}\n"),
        )
        .expect("written");
        hierarchy
    }

    /// Verifies: REQ-CI-657. Technique: state
    /// transition over a stand-in of the hierarchy. Oracle: specification
    /// -- the job moved into its leaf, `cpu` handed down, a slot's group
    /// made with no quota, a window's quota written and taken off, and
    /// what a program left killed.
    #[test]
    fn the_job_s_scope_is_laid_and_a_slot_starved_and_emptied() {
        let root = tempfile::tempdir().expect("a directory");
        let hierarchy = stand_in(root.path(), SCOPE, "cpu memory pids\n");
        let starving = Starving::laid(&hierarchy, 41).expect("laid");
        let scope = hierarchy.mount.join(SCOPE);
        let read = |path: &Path| std::fs::read_to_string(path).expect("read");
        assert_eq!(read(&scope.join(RUNNER).join("cgroup.procs")), "41");
        assert_eq!(read(&scope.join("cgroup.subtree_control")), "+cpu");
        let slot = starving.slot(3).expect("made");
        assert_eq!(slot, scope.join("slot-3"));
        assert_eq!(read(&slot.join("cpu.max")), "max 100000");
        quota(&slot, "1000 100000").expect("written");
        assert_eq!(read(&slot.join("cpu.max")), "1000 100000");
        assert_eq!(starving.slot(3).expect("made again"), slot);
        assert_eq!(read(&slot.join("cpu.max")), "max 100000");
        quota(&slot, "1000 100000").expect("written");
        starving.emptied(&slot).expect("emptied");
        assert_eq!(read(&slot.join("cgroup.kill")), "1");
        assert_eq!(read(&slot.join("cpu.max")), "max 100000");
        // Laid again by the same job: its leaf is there.
        assert!(Starving::laid(&hierarchy, 41).is_ok());
    }

    /// Verifies: REQ-CI-657. Technique: partition over
    /// where the job runs. Oracle: specification -- a group that is no
    /// scope, or a scope without the processor's controller, refused,
    /// saying how the job is to be run.
    #[test]
    fn a_job_outside_a_delegated_scope_is_refused_saying_how_to_run_it() {
        let root = tempfile::tempdir().expect("a directory");
        let service = "user.slice/user-1000.slice/user@1000.service/app.slice/gate.service";
        let hierarchy = stand_in(root.path(), service, "cpu memory pids\n");
        let refused = Starving::laid(&hierarchy, 41).expect_err("no scope");
        let said = atomos_error::said(&refused);
        assert!(said.contains("gate.service, no scope"), "{said}");
        assert!(said.contains("cargo xtask ci flakes"), "{said}");
        let other = tempfile::tempdir().expect("a directory");
        let hierarchy = stand_in(other.path(), SCOPE, "memory pids\n");
        assert!(matches!(
            Starving::laid(&hierarchy, 41),
            Err(Error::Undelegated { .. })
        ));
        let unread = Hierarchy {
            mount: other.path().join("none"),
            processes: other.path().join("none"),
        };
        assert!(matches!(Starving::laid(&unread, 41), Err(Error::Own(_))));
    }

    /// Verifies: REQ-CI-657. Technique: fault injection, a scope whose
    /// files refuse. Oracle: specification -- each refusal names the file
    /// or group it met.
    #[test]
    fn a_scope_whose_files_refuse_is_refused_naming_them() {
        let root = tempfile::tempdir().expect("a directory");
        let hierarchy = stand_in(root.path(), SCOPE, "cpu\n");
        let scope = hierarchy.mount.join(SCOPE);
        // The leaf's place taken by a file: it cannot be made.
        std::fs::write(scope.join(RUNNER), "").expect("written");
        assert!(matches!(
            Starving::laid(&hierarchy, 41),
            Err(Error::Made { path, .. }) if path == scope.join(RUNNER)
        ));
        std::fs::remove_file(scope.join(RUNNER)).expect("removed");
        // The controllers handed down cannot be written.
        std::fs::create_dir(scope.join("cgroup.subtree_control")).expect("made");
        assert!(matches!(
            Starving::laid(&hierarchy, 41),
            Err(Error::Write { path, .. }) if path == scope.join("cgroup.subtree_control")
        ));
        // The controllers cannot be read.
        std::fs::remove_file(scope.join("cgroup.controllers")).expect("removed");
        assert!(matches!(
            Starving::laid(&hierarchy, 41),
            Err(Error::Read { path, .. }) if path == scope.join("cgroup.controllers")
        ));
    }

    /// Verifies: REQ-CI-657. Technique: partition over where the job's
    /// scope lies. Oracle: specification -- a scope laid in the slice the
    /// driver runs in (`--slice-inherit`), a run's own below
    /// `atomos.slice`, is apart from the apps and keeps the run's slices
    /// above it, whose bounds hold it; a scope in the person's apps'
    /// slice, where the manager lays one it is told no slice of, at any
    /// depth, is refused, saying where it runs and how to run it.
    #[test]
    fn the_job_runs_apart_from_the_apps_within_the_run_s_slices() {
        let run = "atomos.slice/atomos-l.slice/atomos-l-gate-1.slice";
        let inherited =
            format!("user.slice/user-1000.slice/user@1000.service/{run}/run-p41-i42.scope");
        let root = tempfile::tempdir().expect("a directory");
        let hierarchy = stand_in(root.path(), &inherited, "cpu memory pids\n");
        let group = apart(&hierarchy, 41).expect("apart");
        assert_eq!(group, hierarchy.mount.join(&inherited));
        assert!(group.starts_with(hierarchy.mount.join(format!(
            "user.slice/user-1000.slice/user@1000.service/{run}"
        ))));
        // The scope's name, and a slice named like the apps' deeper down,
        // do not make it an app's.
        for elsewhere in [
            "user.slice/user-1000.slice/user@1000.service/atomos.slice/app.slice/run-u7.scope",
            "user.slice/user-1000.slice/session-3.scope",
            "system.slice/app.slice/run-u7.scope",
        ] {
            let root = tempfile::tempdir().expect("a directory");
            let hierarchy = stand_in(root.path(), elsewhere, "cpu\n");
            assert!(apart(&hierarchy, 41).is_ok(), "{elsewhere}");
        }
        for among in [
            SCOPE,
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-org.x.slice/run-u7.scope",
        ] {
            let root = tempfile::tempdir().expect("a directory");
            let hierarchy = stand_in(root.path(), among, "cpu\n");
            let refused = apart(&hierarchy, 41).expect_err("among the apps");
            assert!(matches!(&refused, Error::AmongApps { group } if group.ends_with(among)));
            let said = atomos_error::said(&refused);
            assert!(
                said.contains("where a person's apps run (app.slice)"),
                "{said}"
            );
            assert!(said.contains("--slice-inherit"), "{said}");
        }
        let unread = Hierarchy {
            mount: root.path().join("none"),
            processes: root.path().join("none"),
        };
        assert!(matches!(apart(&unread, 41), Err(Error::Own(_))));
    }

    /// Verifies: REQ-CI-657. Technique: example over the driver's words.
    /// Oracle: systemd-run(1) -- `--slice-inherit` lays the scope in the
    /// slice of the unit that starts it, and a `--slice=` would take it out
    /// of the run's slices and their bounds; with neither, the manager lays
    /// it in the apps' slice.
    #[test]
    fn the_driver_lays_the_job_s_scope_in_its_own_slice() {
        let words = crate::plan::FLAKES_SCOPE;
        assert!(words.contains(&"--slice-inherit"), "{words:?}");
        assert!(
            !words.iter().any(|word| word.starts_with("--slice=")),
            "{words:?}"
        );
    }
}

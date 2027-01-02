// SPDX-License-Identifier: Apache-2.0

//! What an app's unit holds, read by the unit the compositor's observation
//! names its window's client by: its control group found by the unit's
//! name in the unified hierarchy ([`group_of`]) -- wherever the manager
//! that runs it placed it, a person's or the system's -- and the
//! proportional set size of every process of the group and of the groups
//! under it added ([`held_by`]): each process's `smaps_rollup`'s `Pss`
//! line, which shares each page among the processes that map it, so that
//! what an app holds alone is what it would free (measurement 0396).

use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;

/// Where the unified hierarchy of control groups is mounted.
pub const CGROUP: &str = "/sys/fs/cgroup";

/// Where the kernel shows its processes.
pub const PROC: &str = "/proc";

atomos_error::error! {
    /// Why a unit's memory was not read.
    #[derive(Debug)]
    pub enum Error {
        /// No group of the hierarchy is the unit's.
        #[error("no control group beneath {} is {unit}'s", hierarchy.display())]
        Unfound {
            /// The unit.
            unit: String,
            /// The hierarchy searched.
            hierarchy: PathBuf,
        },
        /// Two groups bear the unit's name: which is the app's is not known.
        #[error("{unit} names two control groups, {} and {}", first.display(), second.display())]
        Twice {
            /// The unit.
            unit: String,
            /// The one found first.
            first: PathBuf,
            /// The other.
            second: PathBuf,
        },
        /// A file or a directory of the kernel's was not read.
        #[error("{} was not read", path.display())]
        Unread {
            /// What.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A file of the kernel's does not say what it is read for.
        #[error("{} does not read: {what}", path.display())]
        Malformed {
            /// The file.
            path: PathBuf,
            /// What it lacks.
            what: &'static str,
        },
    }
}

/// What a group's processes hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Their proportional set size, added, in KiB.
    pub pss_kib: u64,
    /// How many processes it was read of.
    pub processes: u32,
}

/// The proportional set size a process's `smaps_rollup` says, in KiB: its
/// `Pss:` line's number.
#[must_use]
pub fn pss(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix("Pss:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The control group of `unit` beneath `hierarchy` ([`CGROUP`]): the one
/// directory of the unit's name, however deep.
///
/// # Errors
///
/// [`Error::Unfound`], [`Error::Twice`], and [`Error::Unread`] where a
/// directory of the hierarchy does not list.
pub fn group_of(hierarchy: &Path, unit: &str) -> Result<PathBuf, Error> {
    let mut found: Option<PathBuf> = None;
    let mut left = vec![hierarchy.to_owned()];
    while let Some(directory) = left.pop() {
        let unread = |source| Error::Unread {
            path: directory.clone(),
            source,
        };
        for entry in std::fs::read_dir(&directory).map_err(unread)? {
            let entry = entry.map_err(unread)?;
            if !entry.file_type().map_err(unread)?.is_dir() {
                continue;
            }
            let path = entry.path();
            if entry.file_name() == unit {
                if let Some(first) = found {
                    return Err(Error::Twice {
                        unit: unit.to_owned(),
                        first,
                        second: path,
                    });
                }
                found = Some(path.clone());
            }
            left.push(path);
        }
    }
    found.ok_or_else(|| Error::Unfound {
        unit: unit.to_owned(),
        hierarchy: hierarchy.to_owned(),
    })
}

/// What every process of `group` and of the groups under it holds, each
/// read from its `smaps_rollup` beneath `proc` ([`PROC`]). A process that
/// ended between the group's listing and its own reading holds nothing.
///
/// # Errors
///
/// [`Error::Unread`] where a group does not list, or a process's file
/// does not read but for its end, and [`Error::Malformed`] where a file
/// does not say what it is read for.
pub fn held_by(group: &Path, proc: &Path) -> Result<Held, Error> {
    let mut held = Held {
        pss_kib: 0,
        processes: 0,
    };
    let mut left = vec![group.to_owned()];
    while let Some(directory) = left.pop() {
        let unread = |source| Error::Unread {
            path: directory.clone(),
            source,
        };
        for entry in std::fs::read_dir(&directory).map_err(unread)? {
            let entry = entry.map_err(unread)?;
            if entry.file_type().map_err(unread)?.is_dir() {
                left.push(entry.path());
            }
        }
        let listing = directory.join("cgroup.procs");
        let text = std::fs::read_to_string(&listing).map_err(|source| Error::Unread {
            path: listing.clone(),
            source,
        })?;
        for line in text.lines() {
            let pid: u32 = line.parse().map_err(|_| Error::Malformed {
                path: listing.clone(),
                what: "a process's number on each line",
            })?;
            let rollup = proc.join(pid.to_string()).join("smaps_rollup");
            // A process that ended between the listing and its reading:
            // gone, or not yet reaped -- its rollup empty, or its mappings
            // no longer there to be read.
            let text = match std::fs::read_to_string(&rollup) {
                Ok(text) if text.is_empty() => continue,
                Ok(text) => text,
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        || Errno::from_io_error(&error) == Some(Errno::SRCH) =>
                {
                    continue;
                }
                Err(source) => {
                    return Err(Error::Unread {
                        path: rollup,
                        source,
                    });
                }
            };
            held.pss_kib += pss(&text).ok_or(Error::Malformed {
                path: rollup,
                what: "a Pss line with its number",
            })?;
            held.processes += 1;
        }
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Error, Held, group_of, held_by, pss};

    /// `text` written at `path` beneath `root`, its directories made.
    fn lay(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// A process's `smaps_rollup` holding `kib` KiB of its own.
    fn rollup(kib: u64) -> String {
        format!(
            "55d0c0de0000-7ffd00000000 ---p 00000000 00:00 0                          [rollup]\n\
             Rss:              {}\nPss:              {kib} kB\nPss_Anon:          12 kB\n",
            kib * 2
        )
    }

    #[test]
    fn a_rollup_s_pss_line_is_read_and_nothing_else() {
        assert_eq!(pss(&rollup(4_096)), Some(4_096));
        assert_eq!(pss("Rss: 12 kB\n"), None);
        assert_eq!(pss("Pss: many kB\n"), None);
        assert_eq!(pss("Pss:\n"), None);
    }

    #[test]
    fn a_unit_s_group_is_found_by_its_name_wherever_its_manager_put_it() {
        let root = tempfile::tempdir().expect("a directory");
        let hierarchy = root.path().join("cgroup");
        let unit = "app-de.ts13.atomos.Calculator.service";
        let deep = format!("cgroup/user.slice/user-1000.slice/user-1000-session.slice/{unit}");
        lay(root.path(), &format!("{deep}/cgroup.procs"), "77\n");
        lay(root.path(), "cgroup/system.slice/cgroup.procs", "1\n");
        assert_eq!(
            group_of(&hierarchy, unit).expect("found"),
            root.path().join(&deep)
        );
        let unfound = group_of(&hierarchy, "app-other.service").expect_err("unfound");
        assert_eq!(
            unfound.to_string(),
            format!(
                "no control group beneath {} is app-other.service's",
                hierarchy.display()
            )
        );
        // A second group of the name: which is the app's is not guessed.
        lay(
            root.path(),
            &format!("cgroup/system.slice/{unit}/cgroup.procs"),
            "",
        );
        let twice = group_of(&hierarchy, unit).expect_err("twice");
        assert!(matches!(twice, Error::Twice { .. }));
        assert!(
            twice
                .to_string()
                .starts_with(&format!("{unit} names two control groups, "))
        );
        let unread = group_of(&root.path().join("none"), unit).expect_err("unread");
        assert!(matches!(unread, Error::Unread { .. }));
        assert_eq!(
            unread.to_string(),
            format!("{} was not read", root.path().join("none").display())
        );
    }

    #[test]
    fn a_group_holds_what_each_of_its_processes_and_its_groups_processes_hold() {
        let root = tempfile::tempdir().expect("a directory");
        let group = root.path().join("cgroup/app.service");
        let proc = root.path().join("proc");
        lay(
            root.path(),
            "cgroup/app.service/cgroup.procs",
            "10\n11\n12\n13\n",
        );
        lay(root.path(), "proc/13/smaps_rollup", "");
        lay(
            root.path(),
            "cgroup/app.service/helper/cgroup.procs",
            "20\n",
        );
        lay(root.path(), "cgroup/app.service/memory.peak", "0\n");
        lay(root.path(), "proc/10/smaps_rollup", &rollup(1_000));
        lay(root.path(), "proc/11/smaps_rollup", &rollup(200));
        lay(root.path(), "proc/20/smaps_rollup", &rollup(30));
        // Process 12 ended before it was read, and 13 ended unreaped, its
        // rollup empty: they hold nothing.
        assert_eq!(
            held_by(&group, &proc).expect("read"),
            Held {
                pss_kib: 1_230,
                processes: 3
            }
        );
        // A rollup without its line, a listing that is no list, a listing
        // missing.
        lay(root.path(), "proc/12/smaps_rollup", "Rss: 1 kB\n");
        let malformed = held_by(&group, &proc).expect_err("malformed");
        assert_eq!(
            malformed.to_string(),
            format!(
                "{} does not read: a Pss line with its number",
                proc.join("12/smaps_rollup").display()
            )
        );
        lay(root.path(), "cgroup/app.service/cgroup.procs", "ten\n");
        let malformed = held_by(&group, &proc).expect_err("malformed");
        assert!(matches!(
            malformed,
            Error::Malformed {
                what: "a process's number on each line",
                ..
            }
        ));
        let unread = held_by(&root.path().join("none"), &proc).expect_err("unread");
        assert!(matches!(unread, Error::Unread { .. }));
        // A rollup that is no file is unread, not an end.
        lay(root.path(), "cgroup/app.service/cgroup.procs", "14\n");
        std::fs::create_dir_all(proc.join("14/smaps_rollup")).expect("made");
        assert!(matches!(
            held_by(&group, &proc).expect_err("unread"),
            Error::Unread { .. }
        ));
        // A group that lists nothing is unread.
        let bare = group.join("bare");
        std::fs::create_dir_all(&bare).expect("made");
        let unlisted = held_by(&bare, &proc).expect_err("unlisted");
        assert_eq!(
            unlisted.to_string(),
            format!("{} was not read", bare.join("cgroup.procs").display())
        );
    }
}

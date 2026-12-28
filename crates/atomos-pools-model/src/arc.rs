// SPDX-License-Identifier: Apache-2.0

//! The most ZFS's cache, the ARC, holds on this machine (decision 0054):
//! `atomos-pools arc`, which the unit `atomos-zfs-arc` runs at every start,
//! once the module is loaded and before any pool is created or imported.
//!
//! The build derives the ARC's share of the memory from what else the
//! machine runs and writes it to [`SHARE`]; how much memory that is, only
//! the machine knows. So the program works it out of the memory the kernel
//! counts (`atomos_hardware::memory`) and writes OpenZFS's `zfs_arc_max`
//! into the module's parameter, [`PARAMETER`], at run time: OpenZFS takes a
//! new most there as it takes one at the module's load, and the ARC's
//! target, `c_max` of its statistics, shows it -- the share of the memory
//! in bytes, `memory * share / 100`, in whole numbers, as the claim
//! `storage:arc` works it out on the machine. A number, written to the
//! kernel: nothing a shell or kmod reads in between.

use std::path::{Path, PathBuf};

use atomos_hardware::memory::{Share, Unshared};
use atomos_quantity_notation::{Memory, Notation};

/// Where the image carries the ARC's share: a line of comment or a number
/// from 1 to 100, the one number the file holds.
pub const SHARE: &str = "/etc/atomos/zfs-arc-share";

/// OpenZFS's parameter of the ARC's most, in bytes, which it takes at run
/// time: a file of root's, which asks the writer no capability.
pub const PARAMETER: &str = "/sys/module/zfs/parameters/zfs_arc_max";

/// The ARC's most on one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arc {
    /// The share of the memory, in per cent.
    pub share: u8,
    /// The memory the machine has, in bytes.
    pub memory: u64,
    /// The most the ARC holds, in bytes.
    pub most: u64,
}

impl Arc {
    /// The ARC's most of the `share` the image carries and the `memory`
    /// the machine has, in bytes.
    #[must_use]
    pub fn of(share: Share, memory: u64) -> Self {
        Self {
            share: share.percent(),
            memory,
            most: share.of(memory),
        }
    }
}

impl std::fmt::Display for Arc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let english = Notation::ENGLISH;
        write!(
            formatter,
            "the ARC holds {} at most, {} of the {} of memory",
            Memory(self.most).written(&english),
            atomos_quantity_notation::Share::whole(f64::from(self.share)).written(&english),
            Memory(self.memory).written(&english)
        )
    }
}

/// Why the ARC's most was not written: OpenZFS keeps its own, which the
/// claim `storage:arc` finds.
#[derive(Debug, thiserror::Error)]
pub enum Unlimited {
    /// The share could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The share file holds no share.
    #[error("{} holds no share", path.display())]
    Unshared {
        /// The file.
        path: PathBuf,
        /// What it holds instead.
        #[source]
        source: Unshared,
    },
    /// The parameter could not be written: the module not loaded, or a
    /// most OpenZFS refuses.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// The parameter.
        path: PathBuf,
        /// What the kernel said.
        #[source]
        source: std::io::Error,
    },
    /// The kernel did not say how much memory the machine has.
    #[error("the memory the machine has is not known")]
    Memory(#[source] atomos_syscall_process::Errno),
}

/// [`limited`] for the memory the machine has, as the kernel counts it:
/// what `sysinfo(2)` says -- `MemTotal` of `/proc/meminfo`, which the
/// unit's `ProcSubset=pid` does not show it.
///
/// # Errors
///
/// [`Unlimited`]: the memory not known, or as [`limited`].
pub fn here(share: &Path, parameter: &Path) -> Result<Arc, Unlimited> {
    let memory = atomos_syscall::system::total_memory().map_err(Unlimited::Memory)?;
    limited(share, parameter, memory)
}

/// The ARC's most worked out of the share at `share` and the machine's
/// `memory`, in bytes, and written to the parameter at `parameter`.
///
/// # Errors
///
/// [`Unlimited`]: the share unread or no share, or the parameter unwritten.
pub fn limited(share: &Path, parameter: &Path, memory: u64) -> Result<Arc, Unlimited> {
    let written = std::fs::read_to_string(share).map_err(|source| Unlimited::Unread {
        path: share.to_owned(),
        source,
    })?;
    let share = Share::read(&written).map_err(|source| Unlimited::Unshared {
        path: share.to_owned(),
        source,
    })?;
    let arc = Arc::of(share, memory);
    std::fs::write(parameter, arc.most.to_string()).map_err(|source| Unlimited::Unwritten {
        path: parameter.to_owned(),
        source,
    })?;
    Ok(arc)
}

#[cfg(test)]
mod tests {
    use atomos_hardware::memory::Share;

    use super::{Arc, Unlimited, here, limited};

    #[test]
    fn here_the_most_is_the_share_of_the_memory_the_kernel_says() {
        // Requirement: decision 0054 -- the ARC's most is the share of what
        // the machine has. Technique: an oracle. Oracle: the kernel's
        // `MemTotal` in `/proc/meminfo`, read apart from `sysinfo(2)`.
        let at = tempfile::tempdir().expect("a directory");
        let share = at.path().join("zfs-arc-share");
        let parameter = at.path().join("zfs_arc_max");
        std::fs::write(&share, "44\n").expect("written");
        let memory = std::fs::read_to_string("/proc/meminfo")
            .expect("/proc/meminfo")
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))
            .and_then(|rest| rest.trim().strip_suffix(" kB"))
            .and_then(|number| number.trim().parse::<u64>().ok())
            .expect("MemTotal in kB")
            * 1024;
        let most = memory / 100 * 44 + memory % 100 * 44 / 100;
        let arc = here(&share, &parameter).expect("written");
        assert_eq!((arc.memory, arc.most), (memory, most));
        assert_eq!(
            std::fs::read_to_string(&parameter).expect("read"),
            most.to_string()
        );
        assert_eq!(
            Unlimited::Memory(atomos_syscall_process::Errno::RANGE).to_string(),
            "the memory the machine has is not known"
        );
    }

    #[test]
    fn the_most_is_the_share_of_the_memory_in_whole_bytes_as_the_claim_works_it_out() {
        // $(( 2014412 * 1024 * 44 / 100 )), as sh works it out.
        let arc = Arc::of(Share::read("44\n").expect("a share"), 2_014_412 * 1024);
        assert_eq!(
            arc,
            Arc {
                share: 44,
                memory: 2_062_757_888,
                most: 907_613_470,
            }
        );
        assert_eq!(
            arc.to_string(),
            "the ARC holds 866\u{a0}MiB at most, 44% of the 1.9\u{a0}GiB of memory"
        );
    }

    #[test]
    fn the_most_is_written_to_the_parameter_as_a_number_alone() {
        let at = tempfile::tempdir().expect("a directory");
        let share = at.path().join("zfs-arc-share");
        let parameter = at.path().join("zfs_arc_max");
        std::fs::write(&share, "# the ARC\n44\n").expect("written");
        std::fs::write(&parameter, "0\n").expect("written");
        let arc = limited(&share, &parameter, 2_014_412 * 1024).expect("written");
        assert_eq!(arc.most, 907_613_470);
        assert_eq!(
            std::fs::read_to_string(&parameter).expect("read"),
            "907613470"
        );
    }

    #[test]
    fn the_arc_s_unit_writes_its_most_or_says_why_not() {
        let at = tempfile::tempdir().expect("a directory");
        let on = |name: &str| at.path().join(name);
        let machine = crate::Machine {
            places: crate::Places {
                block: on("sys"),
                dev: on("dev"),
                members: on("members.id"),
                laid: on("laid.id"),
                started_from: on("started-from"),
            },
            hostid: on("hostid"),
            machine_id: on("machine-id"),
            record: on("pools.id"),
            arc_share: on("etc/atomos/zfs-arc-share"),
            arc_parameter: on("zfs_arc_max"),
        };
        let asked = ["arc".to_owned()];
        let answered = || crate::answered(&asked, &machine);
        // No share: OpenZFS's own most, said.
        let unread = atomos_error::said(&answered().expect_err("none"));
        let read = format!("{} could not be read", machine.arc_share.display());
        assert!(unread.starts_with(&format!("the ARC's most is OpenZFS's own: {read}")));
        std::fs::create_dir_all(machine.arc_share.parent().expect("a directory")).expect("made");
        std::fs::write(&machine.arc_share, "44\n").expect("written");
        let said = answered().expect("written");
        assert!(said.starts_with("the ARC holds "), "{said}");
        assert!(machine.arc_parameter.exists());
    }

    #[test]
    fn a_most_that_is_not_written_says_which_file_and_why() {
        let at = tempfile::tempdir().expect("a directory");
        let share = at.path().join("zfs-arc-share");
        let parameter = at.path().join("parameters/zfs_arc_max");
        let said =
            |memory| atomos_error::said(&limited(&share, &parameter, memory).expect_err("none"));
        // No share.
        assert!(
            said(1).starts_with(&format!("{} could not be read: ", share.display())),
            "{}",
            said(1)
        );
        // A share that is none.
        std::fs::write(&share, "half\n").expect("written");
        assert!(matches!(
            limited(&share, &parameter, 1),
            Err(Unlimited::Unshared { .. })
        ));
        assert_eq!(
            said(1),
            format!(
                "{} holds no share: a share is a whole number from 1 to 100 alone, not \"half\"",
                share.display()
            )
        );
        // No module, so no parameter to write.
        std::fs::write(&share, "44\n").expect("written");
        assert!(
            said(1).starts_with(&format!("{} could not be written: ", parameter.display())),
            "{}",
            said(1)
        );
    }
}

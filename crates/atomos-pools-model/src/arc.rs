// SPDX-License-Identifier: Apache-2.0

//! The most ZFS's cache, the ARC, holds on this machine (decision 0054):
//! `atomos-pools arc`, which the unit `atomos-zfs-arc` runs at every start,
//! once the module is loaded and before any pool is created or imported.
//!
//! The image carries the share of the memory `file_cache` gives the cache
//! ([`SHARE`]), what the machine holds of its own while it runs and what its
//! other slices keep (`atomos_init_interface::layers::own` and `kept`, the
//! texts `atomos-init` lays the layers by); how much memory there is, only
//! the machine knows. So the program works the most out of the memory the
//! kernel counts (`atomos_hardware::memory`) by decision 0152's one rule --
//! the share of the memory left once what the machine runs has its share
//! (`file_cache`, Q-518; [`atomos_layer_memory::cache_most`]) -- and writes
//! OpenZFS's `zfs_arc_max` into the module's parameter, [`PARAMETER`]:
//! OpenZFS takes a new most there as it takes one at the module's load, and
//! the ARC's target, `c_max` of its statistics, shows it, as the claim
//! `storage:arc` reads it back. A number, written to the kernel: nothing a
//! shell or kmod reads in between.
//!
//! Of all the memory, the share let the ARC grow beside the machine's own
//! into the free memory its allocations are made from: on the office's
//! gateway of 1.25 GiB half the memory, 589 MiB, beside 679 MB of its own,
//! filled the memory whenever the pool was written, and the base's services
//! reclaimed for themselves (measurement 0609).

use std::path::{Path, PathBuf};

use atomos_hardware::memory::{Share, Unshared};
use atomos_init_interface::layers::{Disowned, Unkept};
use atomos_layer_memory::Own;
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
    /// The share of the memory left, in per cent.
    pub share: u8,
    /// The memory the machine has, in bytes.
    pub memory: u64,
    /// The memory left once what the machine runs has its share, in bytes
    /// ([`atomos_layer_memory::left`]).
    pub left: u64,
    /// The most the ARC holds, in bytes.
    pub most: u64,
}

impl Arc {
    /// The ARC's most of the `share` the image carries on a machine of
    /// `memory` bytes whose other slices keep `kept` percent of it and whose
    /// own hold `own` ([`Own`]).
    #[must_use]
    pub fn of(share: Share, memory: u64, kept: u8, own: &Own) -> Self {
        let own = own.within(memory);
        Self {
            share: share.percent(),
            memory,
            left: atomos_layer_memory::left(memory, kept, own),
            most: atomos_layer_memory::cache_most(memory, kept, own, share.percent()),
        }
    }
}

impl std::fmt::Display for Arc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let english = Notation::ENGLISH;
        // The share's part, where the most is not OpenZFS's least above it.
        let part = u128::from(self.left) * u128::from(self.share.min(100)) / 100;
        let least = if u128::from(self.most) > part {
            "the least OpenZFS takes, more than "
        } else {
            ""
        };
        write!(
            formatter,
            "the ARC holds {} at most, {least}{} of the {} left of the {} of memory once what \
             the machine runs has its share",
            Memory(self.most).written(&english),
            atomos_quantity_notation::Share::whole(f64::from(self.share)).written(&english),
            Memory(self.left).written(&english),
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
    /// What the machine holds of its own could not be read from the image.
    #[error("what the machine holds of its own could not be read")]
    Own(#[source] Disowned),
    /// What the image's other slices keep could not be read.
    #[error("what the slices beside the base and the workload keep could not be read")]
    Kept(#[source] Unkept),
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

/// [`limited`] for the memory the machine has, as the kernel counts it --
/// what `sysinfo(2)` says, `MemTotal` of `/proc/meminfo`, which the unit's
/// `ProcSubset=pid` does not show it -- and what the image under `root`
/// carries of what the machine holds of its own and what its other slices
/// keep: the share read first, as a machine without one has nothing to
/// hold the ARC to.
///
/// # Errors
///
/// [`Unlimited`]: as [`limited`], or the memory not known, or what the
/// image carries unread.
pub fn here(share: &Path, parameter: &Path, root: &Path) -> Result<Arc, Unlimited> {
    let share = shared(share)?;
    let memory = atomos_syscall::system::total_memory().map_err(Unlimited::Memory)?;
    let own = atomos_init_interface::layers::own(root).map_err(Unlimited::Own)?;
    let kept = atomos_init_interface::layers::kept(root).map_err(Unlimited::Kept)?;
    written(share, parameter, (memory, kept, &own))
}

/// The ARC's most worked out of the share at `share` on a machine of
/// `memory` bytes whose other slices keep `kept` percent of it and whose own
/// hold `own` ([`Arc::of`]), and written to the parameter at `parameter`.
///
/// # Errors
///
/// [`Unlimited`]: the share unread or no share, or the parameter unwritten.
pub fn limited(
    share: &Path,
    parameter: &Path,
    (memory, kept, own): (u64, u8, &Own),
) -> Result<Arc, Unlimited> {
    written(shared(share)?, parameter, (memory, kept, own))
}

/// The share the file at `path` holds.
fn shared(path: &Path) -> Result<Share, Unlimited> {
    let written = std::fs::read_to_string(path).map_err(|source| Unlimited::Unread {
        path: path.to_owned(),
        source,
    })?;
    Share::read(&written).map_err(|source| Unlimited::Unshared {
        path: path.to_owned(),
        source,
    })
}

/// The ARC's most of `share` ([`Arc::of`]) written to the parameter at
/// `parameter`.
fn written(
    share: Share,
    parameter: &Path,
    (memory, kept, own): (u64, u8, &Own),
) -> Result<Arc, Unlimited> {
    let arc = Arc::of(share, memory, kept, own);
    std::fs::write(parameter, arc.most.to_string()).map_err(|source| Unlimited::Unwritten {
        path: parameter.to_owned(),
        source,
    })?;
    Ok(arc)
}

#[cfg(test)]
mod tests {
    use atomos_hardware::memory::Share;
    use atomos_layer_memory::Own;

    use super::{Arc, Unlimited, here, limited};

    /// What a machine holds of its own: `held` bytes whatever its memory,
    /// nothing kept of it and nothing before `MemTotal`, so that it holds
    /// `held` within any.
    fn holding(held: u64) -> Own {
        Own {
            held,
            kept: Vec::new(),
            above: (u64::MAX, 0),
            before: (0, 0, 0),
        }
    }

    /// An image's root under `at` carrying what its machine holds of its own
    /// as `held`, and no slice beside the base and the workload.
    fn image_holding(at: &std::path::Path, held: u64) {
        let own = at.join(atomos_init_interface::layers::OWN_MEMORY_TEXT);
        std::fs::create_dir_all(own.parent().expect("a directory")).expect("made");
        std::fs::write(&own, holding(held).text()).expect("written");
    }

    /// Verifies: REQ-CLUSTER-315. Technique: scenario -- the machine's
    /// memory, its own and its slices read where the image carries them.
    /// Oracle: the kernel's `MemTotal` in `/proc/meminfo`, read apart from
    /// `sysinfo(2)`; the rule of the most beside it is held to numbers worked
    /// out by hand in `atomos-layer-memory`'s tests and the next test's.
    #[test]
    fn here_the_most_is_the_share_of_the_memory_the_kernel_says_left_by_the_machine_s_own() {
        let at = tempfile::tempdir().expect("a directory");
        let share = at.path().join("zfs-arc-share");
        let parameter = at.path().join("zfs_arc_max");
        std::fs::write(&share, "44\n").expect("written");
        image_holding(at.path(), 100 << 20);
        let memory = atomos_syscall_process::meminfo::read(
            &std::fs::read("/proc/meminfo").expect("/proc/meminfo"),
        )
        .expect("the kernel's own lines")
        .total()
        .expect("MemTotal in kB");
        let most = atomos_layer_memory::cache_most(memory, 0, 100 << 20, 44);
        let arc = here(&share, &parameter, at.path()).expect("written");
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

    /// Verifies: REQ-STORAGE-156. Technique: partition -- a machine's own
    /// below and above what the floor and the room keep, a seat's slices,
    /// and a share whose part is below OpenZFS's least. Oracle: the rule
    /// worked out apart, by hand in Python, on 2,014,412 kB: the floor and
    /// the room keep 773,534,208 bytes and leave 1,289,223,680, 44 % of them
    /// 567,258,419; 900 MB of its own leave 1,162,757,888, 44 % 511,613,470;
    /// a seat's 38 % kept leaves 505,375,683, 44 % 222,365,300; 3 % of
    /// 1,289,223,680 is 38,676,710, below OpenZFS's least, 64 MiB.
    #[test]
    fn the_most_is_the_share_of_the_memory_left_once_what_the_machine_runs_has_its_share() {
        let share = Share::read("44\n").expect("a share");
        let memory = 2_014_412 * 1024;
        let arc = Arc::of(share, memory, 0, &holding(0));
        assert_eq!(
            arc,
            Arc {
                share: 44,
                memory: 2_062_757_888,
                left: 1_289_223_680,
                most: 567_258_419,
            }
        );
        assert_eq!(
            arc.to_string(),
            "the ARC holds 541\u{a0}MiB at most, 44% of the 1.2\u{a0}GiB left of the \
             1.9\u{a0}GiB of memory once what the machine runs has its share"
        );
        let owning = Arc::of(share, memory, 0, &holding(900_000_000));
        assert_eq!((owning.left, owning.most), (1_162_757_888, 511_613_470));
        let seated = Arc::of(share, memory, 38, &holding(0));
        assert_eq!((seated.left, seated.most), (505_375_683, 222_365_300));
        let least = Arc::of(Share::read("3\n").expect("a share"), memory, 0, &holding(0));
        assert_eq!((least.left, least.most), (1_289_223_680, 64 << 20));
        assert_eq!(
            least.to_string(),
            "the ARC holds 64\u{a0}MiB at most, the least OpenZFS takes, more than 3% of the \
             1.2\u{a0}GiB left of the 1.9\u{a0}GiB of memory once what the machine runs has its \
             share"
        );
    }

    #[test]
    fn the_most_is_written_to_the_parameter_as_a_number_alone() {
        let at = tempfile::tempdir().expect("a directory");
        let share = at.path().join("zfs-arc-share");
        let parameter = at.path().join("zfs_arc_max");
        std::fs::write(&share, "# the ARC\n44\n").expect("written");
        std::fs::write(&parameter, "0\n").expect("written");
        let arc = limited(&share, &parameter, (2_014_412 * 1024, 0, &holding(0))).expect("written");
        assert_eq!(arc.most, 567_258_419);
        assert_eq!(
            std::fs::read_to_string(&parameter).expect("read"),
            "567258419"
        );
    }

    #[test]
    fn a_most_that_is_not_written_says_which_file_and_why() {
        let at = tempfile::tempdir().expect("a directory");
        let share = at.path().join("zfs-arc-share");
        let parameter = at.path().join("parameters/zfs_arc_max");
        let own = holding(0);
        let said = |memory| {
            atomos_error::said(&limited(&share, &parameter, (memory, 0, &own)).expect_err("none"))
        };
        // No share.
        assert!(
            said(1).starts_with(&format!("{} could not be read: ", share.display())),
            "{}",
            said(1)
        );
        // A share that is none.
        std::fs::write(&share, "half\n").expect("written");
        assert!(matches!(
            limited(&share, &parameter, (1, 0, &own)),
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
        // An image that carries nothing of the machine's own, and one whose
        // slices keep what is no share: nothing is written.
        let root = at.path().join("root");
        let kept = root
            .join(atomos_init_interface::layers::UNITS)
            .join("user.slice.d");
        std::fs::create_dir_all(&kept).expect("made");
        let unowned = atomos_error::said(&here(&share, &parameter, &root).expect_err("none"));
        assert!(
            unowned.starts_with("what the machine holds of its own could not be read: "),
            "{unowned}"
        );
        image_holding(&root, 0);
        std::fs::write(kept.join("50-memory.conf"), "[Slice]\nMemoryLow=half\n").expect("written");
        let unkept = atomos_error::said(&here(&share, &parameter, &root).expect_err("none"));
        assert!(
            unkept.starts_with(
                "what the slices beside the base and the workload keep could not be read: "
            ),
            "{unkept}"
        );
        assert!(!parameter.exists());
    }
}

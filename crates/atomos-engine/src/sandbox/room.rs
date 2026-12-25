// SPDX-License-Identifier: Apache-2.0

//! Where a run's programs write: the upper layer of their overlay, on a
//! tmpfs of the run's own that the kernel holds to the room their step
//! declares (Q-308, [`atomos_modulekit::room`]).
//!
//! A file system of its own, so that a run that writes more than its room
//! is refused by the kernel -- `ENOSPC`, which the program that wrote says
//! -- and nothing the programs write reaches the build machine's disk, or
//! takes from another build's. Its bytes are memory, and swap where the
//! kernel moves them there: what a build machine needs is the largest room
//! of a run, in memory and swap together ([`Machine::holds`]), and each run
//! that much free as it starts, under its control group's limit
//! ([`Free::holds`]), and a kernel
//! whose tmpfs keeps extended attributes in the `user.` namespace, which
//! overlayfs marks an upper layer with in a user namespace (`userxattr`):
//! Linux 6.6 or newer ([`LINUX`]).

use std::ffi::CString;
use std::fmt;
use std::num::NonZeroU64;
use std::path::Path;

use atomos_config::schema::units::Size;
use atomos_modulekit::room::Room;

/// The oldest Linux whose tmpfs keeps `user.` extended attributes: 6.6
/// (commit "shmem: add support for user extended attributes"). Before it,
/// overlayfs cannot mark an upper layer on a tmpfs in a user namespace, and
/// the sandbox cannot be laid.
pub const LINUX: (u32, u32) = (6, 6);

/// What the tmpfs holds at most besides the programs' files: its own root,
/// the upper layer, overlayfs's work directory and what overlayfs makes
/// there, the places the sandbox mounts on, and the attributes overlayfs
/// marks them with, which a tmpfs counts against its files and, from Linux
/// 6.6 on, against its size. The tmpfs is mounted once with the step's room
/// and this besides ([`bounded`]) and never again with another size: a
/// remount is no mount the sandbox's `AppArmor` profile allows
/// (`packaging/apparmor/atomos`), so the sandbox's own places are given
/// before it lays them, and what it leaves of them the programs may write
/// too. A mebibyte, the unit a room is counted in: what the bound guards is
/// the machine's memory, which a mebibyte more does not change. And 32
/// files, twice the 15 the sandbox's places were measured to take of a
/// run's tmpfs, in under 16 KiB (2026-12-27, Linux 6.12, the sandbox's own
/// tests): room for the places a build's run has besides, its package
/// cache's, with the bound still near the room, so that a step whose
/// programs fill their room fills it.
const LAYING: Room = Room::mebibytes(1, 32);

/// The bound a run's tmpfs is mounted with (Q-308): the step's room and
/// what the sandbox lays besides ([`LAYING`]).
fn bounded(room: Room) -> Room {
    room.and((LAYING.bytes(), LAYING.files()))
}

/// What a step that installs packages may write besides its own room, for
/// what they weigh (Q-308): each kibibyte unpacked at most one page of
/// `page` bytes, and one file.
///
/// Debian's `Installed-Size` sums each file and link rounded up to a
/// kibibyte, and counts every other kind of file a kibibyte
/// (`dpkg-gencontrol(1)`): so a package has at most as many files as it
/// has kibibytes, and a file of `n` kibibytes takes at most `n` pages of a
/// tmpfs, which counts a file's bytes by the page. A bound that holds for
/// any package whose size its own tools wrote, with nothing measured in it.
#[must_use]
pub fn allowance(weight: crate::index::Weight, page: u64) -> (u64, u64) {
    (weight.installed.saturating_mul(page), weight.installed)
}

/// A step's room grown by what it installs (Q-308): [`allowance`] in this
/// machine's pages, as a build gives it to the step.
#[must_use]
pub fn grown(room: Room, weight: crate::index::Weight) -> Room {
    room.and(allowance(weight, page()))
}

/// This machine's page, which a tmpfs counts its bytes in: as the kernel
/// says it, or x86-64's where it does not say.
fn page() -> u64 {
    atomos_syscall::system::page_size()
        .ok()
        .and_then(|page| u64::try_from(page).ok())
        .unwrap_or(PAGE)
}

/// A page, where the kernel does not say how large its pages are: the size
/// of x86-64's, the architecture every image is.
const PAGE: u64 = 4096;

/// The room as the build hands it to the inside, which mounts the run's
/// tmpfs with it: the bytes and files of its bound ([`bounded`]).
pub(super) fn written(room: Room) -> String {
    let bound = bounded(room);
    format!("{} {}", bound.bytes(), bound.files())
}

/// A run's bound as the inside reads it ([`written`]): bytes and files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Given {
    bytes: u64,
    files: u64,
}

impl Given {
    /// From what the build wrote; [`Unhanded`] for text that is not a
    /// room, for which no tmpfs is mounted -- one without its bound is half
    /// the machine's memory.
    pub(super) fn read(written: &str) -> Result<Self, Unhanded> {
        Self::parsed(written).ok_or_else(|| Unhanded {
            written: written.to_owned(),
        })
    }

    /// [`Given::read`]'s room, where the text is one.
    fn parsed(written: &str) -> Option<Self> {
        let mut fields = written.split_ascii_whitespace();
        let bytes: u64 = fields.next()?.parse().ok()?;
        let files: u64 = fields.next()?.parse().ok()?;
        (fields.next().is_none() && bytes > 0 && files > 0).then_some(Self { bytes, files })
    }

    /// The options the tmpfs is mounted with, once: its bound in bytes and
    /// in files.
    pub(super) fn mounting(self) -> CString {
        mounted(self.bytes, self.files)
    }
}

/// Text handed over for a run's room that is no room.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the room the programs may write was handed over as {written:?}, which is none")]
pub(super) struct Unhanded {
    /// The text.
    written: String,
}

/// A tmpfs's options for so many bytes and files, its root the sandbox's
/// alone.
fn mounted(bytes: u64, files: u64) -> CString {
    // Digits, letters and punctuation: never a NUL.
    CString::new(format!("mode=0700,size={bytes},nr_inodes={files}")).unwrap_or_default()
}

/// What the sandbox itself takes of a run's tmpfs, as statvfs(3) counts it
/// once the sandbox is laid: bytes and files, which the programs' room is
/// given besides and what they held is counted without.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Own {
    bytes: u64,
    files: u64,
}

impl Own {
    /// What a tmpfs whose room is `counted` holds.
    pub(super) fn of(counted: &atomos_syscall::fs::StatVfs) -> Self {
        Self {
            bytes: counted
                .f_blocks
                .saturating_sub(counted.f_bfree)
                .saturating_mul(counted.f_frsize),
            files: counted.f_files.saturating_sub(counted.f_ffree),
        }
    }
}

/// Whether a kernel of `release` -- `6.12.41+deb13-amd64`, as `uname -r`
/// says it -- keeps `user.` extended attributes on a tmpfs: [`LINUX`] or
/// newer. A release that does not start with a version is not one.
///
/// # Errors
///
/// [`OldLinux`]: a build machine of that release lays no sandbox.
pub fn linux(release: &str) -> Result<(), OldLinux> {
    let mut numbers = release
        .split(|character: char| !character.is_ascii_digit())
        .map(str::parse::<u32>);
    let new_enough = match (numbers.next(), numbers.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= LINUX,
        _ => false,
    };
    new_enough.then_some(()).ok_or_else(|| OldLinux {
        release: release.to_owned(),
    })
}

/// A kernel older than [`LINUX`], whose tmpfs keeps no `user.` extended
/// attributes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "this machine runs Linux {release:?}, whose tmpfs keeps no extended attributes in the \
     `user.` namespace, which the programs' upper layer is marked with: a build machine needs \
     Linux {}.{} or newer (Q-308)",
    LINUX.0,
    LINUX.1
)]
pub struct OldLinux {
    /// The release, as the kernel says it.
    pub release: String,
}

/// What the build machine has for the rooms of its runs: its memory and
/// its swap, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Machine {
    /// Memory, `MemTotal`.
    pub memory: u64,
    /// Swap, `SwapTotal`.
    pub swap: u64,
}

impl Machine {
    /// This machine, as its kernel counts it: `sysinfo(2)`, which for a
    /// buffer of its own answers always. A count it did not give would be
    /// none, and hold no room.
    #[must_use]
    pub fn this() -> Self {
        Self {
            memory: atomos_syscall::system::total_memory().unwrap_or(0),
            swap: atomos_syscall::system::total_swap().unwrap_or(0),
        }
    }

    /// Whether a run held to `room` fits: the room no more than memory and
    /// swap together. A tmpfs larger than that is no bound -- the kernel
    /// would run out of memory before the programs ran out of room, and end
    /// whatever its choice fell on.
    ///
    /// # Errors
    ///
    /// [`Short`], naming the room and what the machine has.
    pub fn holds(self, room: Room) -> Result<(), Short> {
        if room.bytes() <= self.memory.saturating_add(self.swap) {
            Ok(())
        } else {
            Err(Short {
                room,
                machine: self,
            })
        }
    }
}

/// A room larger than the build machine's memory and swap together.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a step's programs may write {room}{}, which this machine cannot hold: it has {} of memory \
     and {} of swap, and what they write is held in those (Q-308). A build machine needs \
     memory and swap together of at least the largest room a step of its build may write",
    because(.room.why()),
    sized(.machine.memory),
    sized(.machine.swap)
)]
pub struct Short {
    /// The room.
    pub room: Room,
    /// What the machine has.
    pub machine: Machine,
}

/// Where the kernel's control groups are, its version 2 hierarchy.
const GROUPS: &str = "/sys/fs/cgroup";

/// What the build machine has free for a run's room as the run starts
/// (Q-308): the memory its kernel could give programs without swapping
/// and the swap unused, which is what the run's tmpfs is held in -- less
/// than the machine has where atomos, another build or anything else
/// holds some -- under what the control groups this process runs in let
/// it take more. A run whose room is more than that is no bound: the
/// kernel would run out of memory, or end what its control group's limit
/// falls on, before the programs ran out of room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Free {
    /// Memory, `MemAvailable` of `/proc/meminfo`: the kernel's own estimate
    /// of what programs could be given without swapping.
    pub memory: u64,
    /// Swap, `SwapFree`.
    pub swap: u64,
    /// The control group, of this process's and those it is in, that lets
    /// it take the least more, where one sets `memory.max`.
    pub group: Option<Group>,
}

/// A control group whose `memory.max` binds this process (`cgroups(7)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Its path, as `/proc/self/cgroup` names a group: from the
    /// hierarchy's root.
    pub path: String,
    /// What its processes may hold, `memory.max`.
    pub limit: u64,
    /// What they may take more: `memory.max` less what `memory.current`
    /// holds besides what the kernel takes back for them, as
    /// `MemAvailable` counts it for the machine: the files' pages and the
    /// reclaimable slab (`memory.stat`'s `active_file`, `inactive_file`
    /// and `slab_reclaimable`).
    pub left: u64,
}

impl Free {
    /// What this machine has free now, as its kernel says it: what
    /// `/proc/meminfo` says, and the control groups `/proc/self/cgroup`
    /// names. A count the kernel did not give is none, and holds no room.
    #[must_use]
    pub fn now() -> Self {
        let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
        Self::of(
            &read("/proc/meminfo"),
            Path::new(GROUPS),
            &read("/proc/self/cgroup"),
        )
    }

    /// What `meminfo`, the text of `/proc/meminfo`, says is free, under the
    /// control groups below `groups` that `cgroup`, the text of
    /// `/proc/self/cgroup`, names: this process's group, and each it is in.
    #[must_use]
    pub fn of(meminfo: &str, groups: &Path, cgroup: &str) -> Self {
        let field = |name: &str| {
            meminfo
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                .and_then(|value| value.trim().strip_suffix(" kB"))
                .and_then(|kibibytes| kibibytes.trim().parse::<u64>().ok())
                .map_or(0, |kibibytes| kibibytes.saturating_mul(1024))
        };
        Self {
            memory: field("MemAvailable"),
            swap: field("SwapFree"),
            group: tightest(groups, cgroup),
        }
    }

    /// What a run may write at most: memory and swap free together, no
    /// more than its control group lets it take.
    #[must_use]
    pub fn left(&self) -> u64 {
        let free = self.memory.saturating_add(self.swap);
        self.group
            .as_ref()
            .map_or(free, |group| free.min(group.left))
    }

    /// Whether a run held to `room` fits what is free now.
    ///
    /// # Errors
    ///
    /// [`Crowded`], naming the room and what there is.
    pub fn holds(self, room: Room) -> Result<(), Crowded> {
        if room.bytes() <= self.left() {
            Ok(())
        } else {
            Err(Crowded { room, free: self })
        }
    }
}

/// The control group named in `cgroup`, the text of `/proc/self/cgroup`,
/// below `groups` -- this process's, and each it is in -- that lets it
/// take the least more: none where none sets `memory.max`, or where the
/// name leaves the hierarchy.
fn tightest(groups: &Path, cgroup: &str) -> Option<Group> {
    let own = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim_start_matches('/');
    if own.split('/').any(|part| part == ".." || part == ".") {
        return None;
    }
    let read = |path: &Path, file: &str| -> Option<u64> {
        std::fs::read_to_string(path.join(file))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    let mut tightest: Option<Group> = None;
    let mut named = own;
    loop {
        let path = groups.join(named);
        if let Some(limit) = read(&path, "memory.max") {
            // The files' pages and the reclaimable slab (dentries, inodes)
            // the group holds the kernel takes back as its processes ask
            // for more (cgroups(7)), as `MemAvailable` counts them for the
            // machine: a group full of a page cache still lets a run take
            // what that cache holds. A tmpfs's pages, the run's own, are
            // no file's here: swap-backed, the kernel keeps them on its
            // anonymous lists.
            let cached = std::fs::read_to_string(path.join("memory.stat"))
                .unwrap_or_default()
                .lines()
                .filter_map(|line| line.split_once(' '))
                .filter(|(name, _)| {
                    matches!(*name, "active_file" | "inactive_file" | "slab_reclaimable")
                })
                .filter_map(|(_, value)| value.trim().parse::<u64>().ok())
                .fold(0_u64, u64::saturating_add);
            let held = read(&path, "memory.current")
                .unwrap_or(0)
                .saturating_sub(cached);
            let group = Group {
                path: format!("/{named}"),
                limit,
                left: limit.saturating_sub(held),
            };
            if tightest
                .as_ref()
                .is_none_or(|other| group.left < other.left)
            {
                tightest = Some(group);
            }
        }
        match named.rsplit_once('/') {
            Some((parent, _)) => named = parent,
            None if named.is_empty() => return tightest,
            None => named = "",
        }
    }
}

/// A room larger than what the build machine has free as its run starts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a step's programs may write {room}{}, more than this machine has free for them now: {} of \
     memory available and {} of swap free{}, and what they write is held in those (Q-308). \
     End what else holds the machine's memory, or build where more of it is free",
    because(.room.why()),
    sized(.free.memory),
    sized(.free.swap),
    bound(.free.group.as_ref())
)]
pub struct Crowded {
    /// The room.
    pub room: Room,
    /// What there was.
    pub free: Free,
}

/// A control group's limit, as a message says it after what is free.
fn bound(group: Option<&Group>) -> String {
    group.map_or_else(String::new, |group| {
        format!(
            ", under its control group {}, whose memory.max of {} lets it take {} more",
            group.path,
            sized(group.limit),
            sized(group.left)
        )
    })
}

/// Why a large room is that large, as a message says it after the room.
fn because(why: Option<&str>) -> String {
    why.map_or_else(String::new, |why| format!(" ({why})"))
}

/// A count of bytes in the spelling a size is written in, nothing as such.
fn sized(bytes: u64) -> String {
    NonZeroU64::new(bytes).map_or_else(
        || "nothing".to_owned(),
        |bytes| Size::of_bytes(bytes).to_string(),
    )
}

/// What a run's upper layer held once its programs had ended, as its tmpfs
/// counts it: what the programs wrote, and whether that filled the room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Bytes, a whole number of pages.
    pub bytes: u64,
    /// Files, directories and links.
    pub files: u64,
    /// Whether not a page more was free.
    pub no_bytes_left: bool,
    /// Whether not a file more was free.
    pub no_files_left: bool,
}

impl Held {
    /// What the tmpfs whose room `statvfs(3)` says held, less what the
    /// sandbox itself took of it, `own`.
    #[must_use]
    pub(super) fn of(counted: &atomos_syscall::fs::StatVfs, own: Own) -> Self {
        let all = Own::of(counted);
        Self {
            bytes: all.bytes.saturating_sub(own.bytes),
            files: all.files.saturating_sub(own.files),
            no_bytes_left: counted.f_bfree == 0,
            no_files_left: counted.f_ffree == 0,
        }
    }

    /// Whether the programs filled their room, of bytes or of files.
    #[must_use]
    pub const fn filled(self) -> bool {
        self.no_bytes_left || self.no_files_left
    }

    /// As text, for the file the two halves of the sandbox share.
    #[must_use]
    pub fn encode(self) -> String {
        format!(
            "{} {} {} {}",
            self.bytes,
            self.files,
            u8::from(self.no_bytes_left),
            u8::from(self.no_files_left)
        )
    }

    /// Back from that text; nothing for text that is not it.
    #[must_use]
    pub fn decode(text: &str) -> Option<Self> {
        let mut fields = text.split_ascii_whitespace();
        let mut next = || fields.next()?.parse::<u64>().ok();
        let flag = |number: u64| match number {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        let held = Self {
            bytes: next()?,
            files: next()?,
            no_bytes_left: flag(next()?)?,
            no_files_left: flag(next()?)?,
        };
        fields.next().is_none().then_some(held)
    }
}

impl fmt::Display for Held {
    /// `24MiB in 1234 files`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} in {} files", sized(self.bytes), self.files)
    }
}

/// What a run that failed held of the bound that held it -- the step's
/// room and the sandbox's own places together -- as its error says it:
/// and, where it filled the bound, that it did -- the likeliest reason a
/// program failed, and the one the program's own last words name least
/// clearly -- and what to do about it.
#[must_use]
pub fn said(held: Held, room: Room) -> String {
    let filled = match (held.no_bytes_left, held.no_files_left) {
        (true, true) => ": every byte and every file of it",
        (true, false) => ": every byte of it",
        (false, true) => ": every file of it",
        (false, false) => "",
    };
    let more = if held.filled() {
        ". A step that needs more declares a larger room"
    } else {
        ""
    };
    format!(
        "What the programs wrote held {held} of the {} their run may hold{filled}{more} (Q-308)",
        bounded(room)
    )
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::room::Room;
    use atomos_syscall::fs::StatVfs;
    use proptest::prelude::*;

    use super::{
        Crowded, Free, Given, Group, Held, LAYING, Machine, Own, Short, allowance, bounded, linux,
        said, written,
    };

    /// Verifies: Q-308. Technique: boundary (5.19, 6.5, 6.6, 7.0), partition (no version). Oracle: specification.
    /// Linux 6.6 for a build machine: each side of the boundary, and releases
    /// that are no version.
    #[test]
    fn a_kernel_keeps_user_attributes_on_a_tmpfs_from_6_6_on() {
        for (release, kept) in [
            ("6.6.0", true),
            ("6.6", true),
            ("6.12.41+deb13-amd64", true),
            ("7.0.0-rc1", true),
            ("6.5.13", false),
            ("6.1.0-28-amd64", false),
            ("5.19.0", false),
            ("6", false),
            ("", false),
            ("linux", false),
            ("6.x", false),
        ] {
            assert_eq!(linux(release).is_ok(), kept, "{release:?}");
        }
        let old = linux("6.1.0-28-amd64").expect_err("older than 6.6");
        assert_eq!(
            atomos_error::said(&old),
            "this machine runs Linux \"6.1.0-28-amd64\", whose tmpfs keeps no extended \
             attributes in the `user.` namespace, which the programs' upper layer is marked \
             with: a build machine needs Linux 6.6 or newer (Q-308)"
        );
    }

    /// Verifies: Q-308. Technique: boundary (a byte each side). Oracle: specification.
    /// The RAM and swap the bounds need, checked: a room is held by memory and
    /// swap together, up to the byte.
    #[test]
    fn a_room_fits_a_machine_whose_memory_and_swap_hold_it() {
        let room = Room::large(2048, 1, "a test's");
        let fits = Machine {
            memory: 1 << 30,
            swap: 1 << 30,
        };
        assert_eq!(fits.holds(room), Ok(()));
        let short = Machine {
            memory: 1 << 30,
            swap: (1 << 30) - 1,
        };
        let Err(error) = short.holds(room) else {
            panic!("a byte short holds it");
        };
        assert_eq!(
            error,
            Short {
                room,
                machine: short
            }
        );
        assert_eq!(
            error.to_string(),
            "a step's programs may write 2GiB in 1 files (a test's), which this machine cannot \
             hold: it has 1GiB of memory and 1073741823B of swap, and what they write is held in \
             those (Q-308). A build machine needs memory and swap together of at least the \
             largest room a step of its build may write"
        );
        let without = Machine {
            memory: 1 << 20,
            swap: 0,
        };
        let message = without
            .holds(Room::mebibytes(2, 1))
            .expect_err("short")
            .to_string();
        assert!(message.contains("2MiB in 1 files, which"), "{message}");
        assert!(
            message.contains("1MiB of memory and nothing of swap"),
            "{message}"
        );
    }

    /// A hierarchy of control groups below a directory of the test's: each
    /// group named with what its `memory.max` and `memory.current` say, a
    /// file of either left out where it is `None`.
    fn hierarchy(groups: &[(&str, Option<&str>, Option<&str>)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        for (group, max, current) in groups {
            let path = root.path().join(group);
            std::fs::create_dir_all(&path).expect("a group");
            for (file, text) in [("memory.max", max), ("memory.current", current)] {
                if let Some(text) = text {
                    std::fs::write(path.join(file), format!("{text}\n")).expect("written");
                }
            }
        }
        root
    }

    /// Verifies: Q-308. Technique: partition (no group, a group without a limit, the own group, an ancestor, a group full of page cache and slab, one held by its programs' own memory, a name leaving the hierarchy). Oracle: specification (`proc_meminfo(5)`, cgroups(7)'s `memory.max`, `memory.current` and `memory.stat`).
    /// What a run has free: memory available and swap free, as
    /// `/proc/meminfo` says them in kibibytes, under the control group --
    /// this process's or one it is in -- that lets it take the least more;
    /// a count not said is none.
    #[test]
    fn what_is_free_is_memory_available_and_swap_free_under_the_tightest_group() {
        let meminfo = "MemTotal:       8000000 kB\nMemFree:  100 kB\nMemAvailable:    4000000 kB\n\
                       SwapTotal:  2000000 kB\nSwapFree:        1000000 kB\n";
        let tree = hierarchy(&[
            ("", None, Some("999999999")),
            ("user.slice", Some("max"), Some("1000")),
            ("user.slice/build.scope", Some("4096000"), Some("96000")),
            ("user.slice/build.scope/run", Some("8192000"), Some("100")),
        ]);
        let named = "0::/user.slice/build.scope/run\n";
        let free = Free::of(meminfo, tree.path(), named);
        assert_eq!((free.memory, free.swap), (4_096_000_000, 1_024_000_000));
        assert_eq!(
            free.group,
            Some(Group {
                path: "/user.slice/build.scope".to_owned(),
                limit: 4_096_000,
                left: 4_000_000,
            }),
            "the ancestor's limit binds tighter than the group's own"
        );
        assert_eq!(free.left(), 4_000_000);

        // The group's own limit, tighter than the one it is in.
        let own = hierarchy(&[
            ("outer", Some("1000000"), Some("0")),
            ("outer/run", Some("1000"), Some("400")),
        ]);
        let alone = Free::of(meminfo, own.path(), "0::/outer/run\n");
        assert_eq!(
            alone.group,
            Some(Group {
                path: "/outer/run".to_owned(),
                limit: 1000,
                left: 600,
            })
        );
        let unheld = Free::of(meminfo, own.path(), "0::/outer/run\n");
        assert_eq!(
            Free {
                group: Some(Group {
                    path: "/run".to_owned(),
                    limit: 1000,
                    left: 0
                }),
                ..unheld
            }
            .left(),
            0,
            "a group at its limit lets nothing more be taken"
        );
        // A group at its limit by the files' pages it holds lets a run take
        // them: the kernel takes them back first.
        let cached = hierarchy(&[("cache", Some("1000"), Some("1000"))]);
        std::fs::write(
            cached.path().join("cache/memory.stat"),
            "anon 150\nfile 800\nactive_file 300\ninactive_file 500\nshmem 0\n\
             slab_reclaimable 50\n",
        )
        .expect("written");
        assert_eq!(
            Free::of(meminfo, cached.path(), "0::/cache\n").group,
            Some(Group {
                path: "/cache".to_owned(),
                limit: 1000,
                left: 850,
            }),
            "the page cache and slab the group holds are taken back for the run"
        );
        // A group held by its programs' own memory lets a run take only
        // what is left: build17's gate run at 03:24:02 UTC 2026-12-27,
        // guests and builds holding 225 GiB anonymous, under its user
        // slice's memory.max, while the machine had 21 GiB available.
        let held = hierarchy(&[("user.slice", Some("243223302144"), Some("242598453248"))]);
        std::fs::write(
            held.path().join("user.slice/memory.stat"),
            "anon 241747058688\nfile 38965248\nkernel 810414080\nshmem 0\n\
             inactive_anon 113116106752\nactive_anon 128630951936\ninactive_file 16338944\n\
             active_file 18542592\nunevictable 0\nslab_reclaimable 194557800\n",
        )
        .expect("written");
        let guests = Free::of(
            "MemAvailable: 22305984 kB\nSwapFree: 0 kB\n",
            held.path(),
            "0::/user.slice\n",
        );
        assert_eq!(guests.left(), 243_223_302_144 - 242_369_013_912);
        assert_eq!(guests.clone().holds(Room::mebibytes(814, 204_708)), Ok(()));
        assert!(
            guests.holds(Room::mebibytes(815, 204_708)).is_err(),
            "a step past what the group has left is refused, the machine's memory notwithstanding"
        );
        let unlimited = Free::of(meminfo, tree.path(), "0::/user.slice\n");
        assert_eq!(unlimited.group, None, "`max` is no limit");
        assert_eq!(unlimited.left(), 5_120_000_000);
        for leaving in ["0::/../etc\n", "0::/user.slice/./run\n", "", "1:cpu:/x\n"] {
            assert_eq!(
                Free::of(meminfo, tree.path(), leaving).group,
                None,
                "{leaving:?}"
            );
        }
        let unsaid = Free::of("MemAvailable: many kB\nSwapFree: 12\n", tree.path(), "");
        assert_eq!((unsaid.memory, unsaid.swap, unsaid.left()), (0, 0, 0));
    }

    /// Verifies: Q-308. Technique: boundary (a byte each side of what is free, under a group and without). Oracle: specification (the coordinator's ruling of 2026-12-25 on the review's finding 1).
    /// A run's room is held to what is free as it starts: up to the byte,
    /// and refused past it naming the room and what there is.
    #[test]
    fn a_room_past_what_is_free_is_refused_naming_what_there_is() {
        let room = Room::mebibytes(64, 4096);
        let free = |memory: u64, group: Option<u64>| Free {
            memory,
            swap: 0,
            group: group.map(|left| Group {
                path: "/user.slice/build.scope".to_owned(),
                limit: 48 << 20,
                left,
            }),
        };
        assert_eq!(free(64 << 20, None).holds(room), Ok(()));
        assert_eq!(free(1 << 30, Some(64 << 20)).holds(room), Ok(()));
        let short = free((64 << 20) - 1, None);
        assert_eq!(
            short.clone().holds(room),
            Err(Crowded {
                room,
                free: short.clone()
            })
        );
        assert_eq!(
            atomos_error::said(&short.holds(room).expect_err("a byte short")),
            "a step's programs may write 64MiB in 4096 files, more than this machine has free \
             for them now: 67108863B of memory available and nothing of swap free, and what \
             they write is held in those (Q-308). End what else holds the machine's memory, or \
             build where more of it is free"
        );
        let grouped = atomos_error::said(
            &free(1 << 30, Some(40 << 20))
                .holds(room)
                .expect_err("past the group"),
        );
        assert!(
            grouped.contains(
                "1GiB of memory available and nothing of swap free, under its control group \
                 /user.slice/build.scope, whose memory.max of 48MiB lets it take 40MiB more, and \
                 what"
            ),
            "{grouped}"
        );
    }

    /// Verifies: Q-308. Technique: partition (a room, text that is none). Oracle: specification (tmpfs(5)'s `size=` and `nr_inodes=`).
    /// The tmpfs is mounted once, with the step's room and the sandbox's
    /// own places besides; text that is no room mounts nothing.
    #[test]
    fn a_run_s_tmpfs_is_mounted_once_with_its_room_and_the_sandbox_s_own_places() {
        let given = Given::read(&written(Room::mebibytes(512, 65_536))).expect("a room");
        assert_eq!(
            given.mounting().as_bytes(),
            format!("mode=0700,size={},nr_inodes={}", 513 << 20, 65_536 + 32).as_bytes()
        );
        for text in ["", "1", "1 2 3", "0 2", "1 0", "a 2", "1 b"] {
            let refused = atomos_error::said(&Given::read(text).expect_err(text));
            assert!(refused.contains("which is none"), "{text:?}: {refused}");
        }
    }

    /// statvfs(3)'s counts of a tmpfs of pages of `size`: its blocks and
    /// those free, its files and those free.
    fn counted(size: u64, (blocks, free): (u64, u64), (files, unused): (u64, u64)) -> StatVfs {
        StatVfs {
            f_frsize: size,
            f_blocks: blocks,
            f_bfree: free,
            f_bavail: free,
            f_files: files,
            f_ffree: unused,
            f_flag: atomos_syscall::mount::MountFlags::empty(),
        }
    }

    /// Verifies: Q-308. Technique: partition (room left, bytes gone, files gone, both). Oracle: specification (statvfs(3)'s counts).
    /// What a run held, from what its tmpfs says: the sandbox's own left out,
    /// the bound that held it said, and a bound filled of bytes or of files
    /// said as such, with what a step does that needs more.
    #[test]
    fn what_a_run_held_is_its_tmpfs_s_count_less_the_sandbox_s_own() {
        let own = Own::of(&counted(4096, (100, 100), (50, 46)));
        let room = Room::mebibytes(1, 46);
        let left = Held::of(&counted(4096, (100, 90), (50, 40)), own);
        assert_eq!((left.bytes, left.files, left.filled()), (40_960, 6, false));
        assert_eq!(
            said(left, room),
            "What the programs wrote held 40KiB in 6 files of the 2MiB in 78 files their run \
             may hold (Q-308)"
        );
        let no_bytes = Held::of(&counted(4096, (100, 0), (50, 40)), own);
        assert!(no_bytes.filled());
        assert_eq!(
            said(no_bytes, room),
            "What the programs wrote held 400KiB in 6 files of the 2MiB in 78 files their run \
             may hold: every byte of it. A step that needs more declares a larger room (Q-308)"
        );
        let no_files = Held::of(&counted(4096, (100, 90), (50, 0)), own);
        assert!(no_files.filled());
        assert!(
            said(no_files, room).contains("may hold: every file of it. A step that needs more")
        );
        let neither = Held::of(&counted(4096, (100, 0), (50, 0)), own);
        assert!(said(neither, room).contains("may hold: every byte and every file of it. A step"));
        let empty = Held::of(&counted(4096, (100, 100), (50, 46)), own);
        assert_eq!(empty.to_string(), "nothing in 0 files");
    }

    /// Verifies: Q-308. Technique: partition (none, some). Oracle: specification (dpkg-gencontrol(1)'s Installed-Size).
    /// A step that installs is allowed for what it installs: a kibibyte
    /// unpacked is a page and a file.
    #[test]
    fn what_a_step_installs_is_allowed_a_page_and_a_file_a_kibibyte() {
        let weight = crate::index::Weight {
            packages: 3,
            fetched: 1 << 30,
            installed: 1_000,
        };
        assert_eq!(allowance(weight, 4096), (4_096_000, 1_000));
        assert_eq!(allowance(crate::index::Weight::default(), 4096), (0, 0));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: Q-308. Technique: property (any room, small or large). Oracle: specification (the bound is the room and the sandbox's own places).
        /// Whatever a step's room, its run's tmpfs is mounted with that room
        /// and the sandbox's own places, and never more.
        #[test]
        fn a_run_s_tmpfs_never_holds_more_than_its_room_and_the_sandbox_s_own_places(
            mebibytes in 1_u64..=1 << 20,
            files in 1_u64..=1 << 24,
        ) {
            let room = if mebibytes < 1024 {
                Room::mebibytes(mebibytes, files)
            } else {
                Room::large(mebibytes, files, "a test's")
            };
            let given = Given::read(&written(room)).expect("a room");
            let bound = (room.bytes() + LAYING.bytes(), room.files() + LAYING.files());
            let mounting = given.mounting();
            let expected = format!("mode=0700,size={},nr_inodes={}", bound.0, bound.1);
            prop_assert_eq!(mounting.as_bytes(), expected.as_bytes());
            prop_assert_eq!((bounded(room).bytes(), bounded(room).files()), bound);
        }

        /// Verifies: Q-308. Technique: property (round trip). Oracle: invariant (the value itself).
        /// What the halves share reads back as what was written.
        #[test]
        fn what_a_run_held_is_written_down_and_read_again(
            bytes in any::<u64>(),
            files in any::<u64>(),
            no_bytes_left in any::<bool>(),
            no_files_left in any::<bool>(),
        ) {
            let held = Held { bytes, files, no_bytes_left, no_files_left };
            prop_assert_eq!(Held::decode(&held.encode()), Some(held));
        }

        /// Verifies: Q-308. Technique: property (arbitrary text). Oracle: invariant (the format of four numbers).
        /// Whatever text one half finds, what it reads as held is what writing it
        /// down again gives.
        #[test]
        fn what_any_text_reads_as_reads_back_the_same(text in ".{0,40}") {
            let decoded = Held::decode(&text);
            if let Some(held) = decoded {
                prop_assert_eq!(Held::decode(&held.encode()), Some(held));
            }
        }
    }

    /// Verifies: Q-308. Technique: partition (a field fewer, a field more, no number, no flag, four numbers). Oracle: specification (the format of four numbers).
    /// Text the inside did not write as four numbers, the last two flags, is
    /// no count of what a run held.
    #[test]
    fn text_with_a_field_more_or_less_is_refused() {
        assert_eq!(Held::decode("1 2 0"), None);
        assert_eq!(Held::decode("1 2 0 1 5"), None);
        assert_eq!(Held::decode("1 two 0 1"), None);
        assert_eq!(Held::decode("1 2 7 9"), None, "a flag is 0 or 1");
        assert_eq!(Held::decode("1 2 0 2"), None, "a flag is 0 or 1");
        assert_eq!(
            Held::decode("4096 3 1 0"),
            Some(Held {
                bytes: 4096,
                files: 3,
                no_bytes_left: true,
                no_files_left: false
            })
        );
    }
}

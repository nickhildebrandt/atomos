// SPDX-License-Identifier: Apache-2.0

//! The base's floor of memory and the workload's bounds on this machine
//! (decision 0152): the one arithmetic of them, and what the generator
//! `atomos-layers-generator` lays over the two slices at every start.
//!
//! The image carries the two slices -- `base.slice` ([`BASE`]), which the
//! kernel never reclaims below its floor, and `workload.slice`
//! ([`WORKLOAD`]), everything above the base, throttled and then stopped
//! below what the machine has -- and how much memory that is, only the
//! machine knows. So the generator works it out of the memory the kernel
//! counts, `MemTotal` as `sysinfo(2)` says it (`atomos_syscall::system::total_memory`,
//! the one reader the ARC's most and the connection table are sized by
//! too), and lays it over the two slices in the text of two drop-ins the
//! unit module wrote, whose numbers alone it fills in ([`Memory::filled`]):
//!
//! - **the floor**, `MemoryMin=` of the base: an eighth of the memory, never
//!   less than [`FLOOR_LEAST`] nor more than [`FLOOR_MOST`], and never more
//!   than a quarter of a small machine's memory;
//! - **the workload's swap**, `MemorySwapMax=`: an eighth of the memory, a
//!   quarter of the compressed swap an image keeps in half of it -- the rest
//!   is the base's, and what the workload swaps there is memory no slice is
//!   charged for;
//! - **the room kept** for the kernel and whatever is in neither slice: a
//!   twentieth of the memory, or [`HEADROOM_LEAST`] or a quarter of it,
//!   whichever of those is less, if that is more -- and the workload's swap
//!   whole: what the compressed swap holds of it takes as much of the memory
//!   as it held, where the workload chose what does not compress;
//! - **what the image's other slices keep** ([`kept`]): every floor
//!   (`MemoryMin=`) and protection (`MemoryLow=`) the image declares for a
//!   top-level slice beside the base and the workload, as its own drop-ins
//!   say them -- on a machine with a seat session, the services' guarantee
//!   in `system.slice` and the logins' protection in `user.slice`. A
//!   protection the workload's bound does not leave room for is none: a
//!   kiosk of 1.25 GiB whose workload filled its bound lost its browser to
//!   the kernel's killer in 18 boots of 24, and its base stalled for memory
//!   (measurement 0412);
//! - **the workload's bound**, `MemoryMax=`: the memory less the floor, the
//!   room and what the other slices keep, where the kernel kills inside the
//!   workload and nowhere else -- one rule, which on a machine whose slices
//!   keep nothing beside the base gives what it gave before;
//! - **and its throttle**, `MemoryHigh=`: a twentieth of the memory below its
//!   bound, so that a workload filling the memory is reclaimed and slowed
//!   before anything is killed;
//! - **the workload's tasks**, `TasksMax=`: as many processes as half of
//!   its throttle holds, at what one process of a fork bomb was measured to
//!   cost ([`PROCESS_COST`]), so that a bomb that fills it stays below the
//!   throttle and its processes die when they are ended.
//!
//! Measurement 0140 placed them so: with the bound half the room above
//! where the throttle is now, a workload holding the kernel's memory in
//! sockets ran the whole machine out of it in two runs of three, and the
//! base lost answers; placed so, in none.
//!
//! **One arithmetic, wherever it is asked.** The generator lays it ([`lay`]);
//! the build reckons a workload's need and its declared tasks by it before
//! any machine is known (`atomos_config::requirements`); the kubelet of a
//! member of a site's cluster reserves what it does not give the workload
//! (`atomos_node::kubelet`); and the claims `layers:floor` and
//! `layers:workload_bounded` take these constants and work the same numbers
//! out on the machine apart, as their oracle, with the shell's arithmetic.
//!
//! **A generator, not PID 1** (docs/boot/atomos-init.md, "What PID 1 does"):
//! nothing of this has to come before the real init. systemd runs a
//! generator (`systemd.generator(7)`) before it loads a unit, at every start
//! and every reload, and reads the drop-ins it writes into its first
//! directory, `/run/systemd/generator`, with every unit's own -- for this
//! boot alone, as the memory is. **Bounds that cannot be laid are said**
//! at the kernel's error level, which the console shows at its default
//! level and the journal keeps, and the generator exits 1, which systemd
//! says too: the slices start without them, and the claims find it. A
//! machine never runs without its shares unsaid.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use atomos_journal::Priority;

/// The slice the base runs in, and protects: its floor of memory is laid
/// over it, and every base layer's slice is a child of it.
pub const BASE: &str = "base.slice";

/// The slice everything above the base runs in, and is bounded in.
pub const WORKLOAD: &str = "workload.slice";

/// Where the image carries the text of the drop-in over [`BASE`], as the
/// unit module writes it: its floor left for the generator to fill in.
pub const BASE_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/base-memory.conf";

/// Where the image carries the text of the drop-in over [`WORKLOAD`]: its
/// bounds left for the generator to fill in.
pub const WORKLOAD_MEMORY_TEXT: &str = "/usr/lib/atomos/layers/workload-memory.conf";

/// The name of the drop-in the generator lays over each slice, in the
/// slice's directory of drop-ins under the generator's first directory.
pub const DROP_IN: &str = "50-atomos-memory.conf";

/// The least the floor is, in bytes: what the measured base of a machine of
/// one service needs, with room (measurement 0140).
pub const FLOOR_LEAST: u64 = 128 << 20;

/// The most the floor is, in bytes.
pub const FLOOR_MOST: u64 = 1 << 30;

/// The floor is one part of the memory in this many, between
/// [`FLOOR_LEAST`] and [`FLOOR_MOST`].
pub const FLOOR_PARTS: u64 = 8;

/// The room kept beside the base and the workload for the kernel and
/// everything else is at least one part of the memory in this many.
pub const HEADROOM_PARTS: u64 = 20;

/// The room kept is at least this, or a quarter of the memory, whichever
/// is less.
pub const HEADROOM_LEAST: u64 = 1 << 30;

/// The workload's swap is one part of the memory in this many: a quarter of
/// the compressed swap, half of the memory, that the image keeps.
pub const SWAP_PARTS: u64 = 8;

/// The workload is throttled one part of the memory in this many below its
/// bound.
pub const THROTTLE_PARTS: u64 = 20;

/// What one process of a fork bomb holds of the workload's memory, in
/// bytes: its kernel stack, page tables and private pages, and its part of
/// the shared files' structures -- measured as the workload's
/// `memory.current` over its tasks at a storm's height: 259 KiB on the base
/// of 2026-12-26 (6.96 GB over 26,213 tasks) and 273 KiB on memorystall's
/// (5.93 GB over 21,182), at 16 GiB and one processor (measurement 0432),
/// held here at 280 KiB. A thread costs less, 41 kB
/// (`exhaustion:thread_bomb`): processes are the bound's case. The machine
/// test that fills the workload with a fork bomb measures it again and
/// fails above it.
pub const PROCESS_COST: u64 = 280 << 10;

/// The workload's bound of tasks holds as many processes as one part in
/// this many of its throttle does, each at [`PROCESS_COST`]: a fork bomb
/// that fills the bound stays below `memory.high`, with the other half
/// for what runs beside it, so that its processes die at once when they
/// are ended. Above the throttle, 21,000 of them stayed for minutes after
/// `cgroup.kill`, PID 1 ended them one at a time, a line on the console
/// each, and the machine's watchdog ran out (16 GiB, the breakwaits
/// review). No floor: the bound is the memory's.
pub const TASKS_OF_THE_THROTTLE: u64 = 2;

/// Where the image declares its units and the drop-ins over them: the
/// slices' floors and protections [`kept`] reads among them.
pub const UNITS: &str = "/etc/systemd/system";

/// `path`, absolute or not, under `root`.
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// What the image under `root` keeps of the memory in its top-level slices
/// beside the base and the workload, a whole percentage of it: for each
/// such slice the greater of its floor (`MemoryMin=`) and its protection
/// (`MemoryLow=`) -- the last of its drop-ins under [`UNITS`] in the order
/// systemd reads them saying each ([`declared`]) -- and all of them added.
/// A slice of one word is top-level: systemd reads a dash in a slice's name
/// as a step down its tree.
///
/// # Errors
///
/// [`Unkept`]: a drop-in that cannot be read, a floor or a protection that
/// is no share of the memory, or shares that keep more than all of it.
pub fn kept(root: &Path) -> Result<u8, Unkept> {
    let units = under(root, UNITS);
    let unread = |path: &Path| {
        let path = path.display().to_string();
        move |source| Unkept::Unread { path, source }
    };
    let entries = match std::fs::read_dir(&units) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(unread(&units)(error)),
    };
    let mut slices = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unread(&units))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(slice) = name.strip_suffix(".slice.d")
            && beside(&format!("{slice}.slice"))
        {
            slices.push(entry.path());
        }
    }
    let mut sum: u64 = 0;
    for slice in slices {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&slice).map_err(unread(&slice))? {
            let path = entry.map_err(unread(&slice))?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "conf")
            {
                files.push(path);
            }
        }
        files.sort();
        let mut slice_declares = Declared::default();
        for file in files {
            let text = std::fs::read_to_string(&file).map_err(unread(&file))?;
            let declares = declared(&text).map_err(|NoShare(line)| Unkept::NoShare {
                path: file.display().to_string(),
                line,
            })?;
            slice_declares = slice_declares.then(declares);
        }
        sum += u64::from(slice_declares.kept());
    }
    u8::try_from(sum)
        .ok()
        .filter(|sum| *sum <= 100)
        .ok_or(Unkept::Above(sum))
}

/// Whether what `unit` keeps of the memory is one of what the workload's
/// bound leaves room for ([`kept`]): a top-level slice beside the base and
/// the workload -- a slice whose name holds no dash, which would put it a
/// step down the tree (systemd.slice(5)), nor names [`BASE`] or
/// [`WORKLOAD`]. What such a slice keeps is a share of the memory, which
/// grows with the machine as the bound does; a size there the generator
/// refuses at every start, so a build refuses to write one.
#[must_use]
pub fn beside(unit: &str) -> bool {
    unit.strip_suffix(".slice")
        .is_some_and(|name| !name.contains('-') && unit != BASE && unit != WORKLOAD)
}

/// What one drop-in declares of the memory a slice keeps: the last floor
/// (`MemoryMin=`) and the last protection (`MemoryLow=`) it says, each a
/// whole percentage of the memory, where it says one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Declared {
    /// The floor, `MemoryMin=`.
    pub least: Option<u8>,
    /// The protection, `MemoryLow=`.
    pub protected: Option<u8>,
}

impl Declared {
    /// What a slice declares with `later` read after this, as systemd reads
    /// drop-ins: each assignment `later` says wins.
    #[must_use]
    pub fn then(self, later: Self) -> Self {
        Self {
            least: later.least.or(self.least),
            protected: later.protected.or(self.protected),
        }
    }

    /// What it keeps of the memory: the greater of the floor and the
    /// protection, none said none.
    #[must_use]
    pub fn kept(self) -> u8 {
        self.least.unwrap_or(0).max(self.protected.unwrap_or(0))
    }
}

/// What the drop-in `text` declares of the memory its slice keeps, read as
/// the claim `layers:workload_bounded` reads it: each line with its
/// whitespace left out, a `MemoryMin=` or a `MemoryLow=` a share
/// ([`share`]), the last of each the one that holds; every other line is
/// none of them.
///
/// # Errors
///
/// [`NoShare`], naming the line, its whitespace left out, that says a floor
/// or a protection as no share of the memory.
pub fn declared(text: &str) -> Result<Declared, NoShare> {
    let mut declares = Declared::default();
    for line in text.lines() {
        let line: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        let (held, value) = if let Some(value) = line.strip_prefix("MemoryMin=") {
            (&mut declares.least, value)
        } else if let Some(value) = line.strip_prefix("MemoryLow=") {
            (&mut declares.protected, value)
        } else {
            continue;
        };
        *held = Some(share(value).ok_or_else(|| NoShare(line.clone()))?);
    }
    Ok(declares)
}

/// A line of a drop-in that says a floor or a protection as no share of the
/// memory: the line, its whitespace left out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}, which is no share of the memory (`<n>%`)")]
pub struct NoShare(pub String);

/// A floor's or a protection's value as a whole percentage of the memory:
/// `<n>%` in decimal digits, no zero leading another, at most 100, or `0`,
/// which keeps nothing.
#[must_use]
pub fn share(value: &str) -> Option<u8> {
    if value == "0" {
        return Some(0);
    }
    value
        .strip_suffix('%')
        .filter(|percent| {
            percent.bytes().all(|byte| byte.is_ascii_digit())
                && (*percent == "0" || !percent.starts_with('0'))
        })
        .and_then(|percent| percent.parse::<u8>().ok())
        .filter(|percent| *percent <= 100)
}

/// Why what the image's other slices keep could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unkept {
    /// A directory or a drop-in could not be read.
    #[error("{path}")]
    Unread {
        /// Where.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A floor or a protection is said as no share of the memory.
    #[error("{path} says {line}, which is no share of the memory (`<n>%`)")]
    NoShare {
        /// Where.
        path: String,
        /// The line.
        line: String,
    },
    /// The slices keep more than all of the memory together.
    #[error("the slices beside the base and the workload keep {0}% of the memory")]
    Above(u64),
}

/// The memory of the layers on one machine, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    /// What the machine has.
    pub total: u64,
    /// The base's floor.
    pub floor: u64,
    /// What the image's other slices keep ([`kept`]).
    pub kept: u64,
    /// Where the workload is throttled.
    pub high: u64,
    /// Where the workload is stopped.
    pub most: u64,
    /// What the workload may swap.
    pub swap: u64,
    /// The most tasks the workload may hold: as many processes as half of
    /// its throttle holds, each at [`PROCESS_COST`], and one where that is
    /// none, as systemd ignores a `TasksMax=` of 0 and bounds nothing.
    pub tasks: u64,
}

/// The memory of the layers on a machine of `total` bytes, whose image's
/// other slices keep `kept` percent of it ([`kept`]).
#[must_use]
pub fn of(total: u64, kept: u8) -> Memory {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let room = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter)) + swap;
    // A hundredth of the memory at a time, so that no product overflows.
    let kept = total / 100 * u64::from(kept) + total % 100 * u64::from(kept) / 100;
    let most = total
        .saturating_sub(floor)
        .saturating_sub(room)
        .saturating_sub(kept);
    let high = most.saturating_sub(total / THROTTLE_PARTS);
    Memory {
        total,
        floor,
        kept,
        high,
        most,
        swap,
        // One at the least: systemd reads `TasksMax=0` as no bound at all.
        tasks: (high / TASKS_OF_THE_THROTTLE / PROCESS_COST).max(1),
    }
}

impl Memory {
    /// `text`, a drop-in the image carries ([`BASE_MEMORY_TEXT`],
    /// [`WORKLOAD_MEMORY_TEXT`]), with this machine's number given to each
    /// of its directives of memory that says none: `MemoryMin=` the floor,
    /// `MemoryHigh=` the throttle, `MemoryMax=` the bound, `MemorySwapMax=`
    /// the swap, and `TasksMax=` the workload's tasks. Every other line is
    /// as the image wrote it: the text is the unit module's, and the numbers
    /// alone are this machine's.
    ///
    /// # Errors
    ///
    /// [`Unfilled`], naming a directive that says no value and is none of
    /// those, which no number here is for.
    pub fn filled(&self, text: &str) -> Result<String, Unfilled> {
        let mut out = String::with_capacity(text.len() + 64);
        for line in text.lines() {
            out.push_str(line);
            if let Some(directive) = line.strip_suffix('=')
                && !directive.starts_with('#')
            {
                let value = match directive {
                    "MemoryMin" => self.floor,
                    "MemoryHigh" => self.high,
                    "MemoryMax" => self.most,
                    "MemorySwapMax" => self.swap,
                    "TasksMax" => self.tasks,
                    _ => return Err(Unfilled(directive.to_owned())),
                };
                out.push_str(&value.to_string());
            }
            out.push('\n');
        }
        Ok(out)
    }
}

/// A directive of a drop-in the image carries that says no value, and is
/// none [`Memory::filled`] gives one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}= says no value, and no number of the memory's is for it")]
pub struct Unfilled(pub String);

/// Why the layers' memory could not be laid over the slices, each naming
/// what it is about.
#[derive(Debug, thiserror::Error)]
pub enum Unlaid {
    /// The kernel did not say how much memory the machine has.
    #[error("the memory the machine has is not known")]
    Memory(#[source] atomos_syscall_process::Errno),
    /// What the image's other slices keep could not be read.
    #[error("what the slices beside the base and the workload keep")]
    Kept(#[source] Unkept),
    /// A drop-in's text the image carries could not be read.
    #[error("{path}")]
    Unread {
        /// Where.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// A drop-in's text says a directive no number is for.
    #[error("{path}")]
    Unfilled {
        /// Where.
        path: String,
        /// Which.
        #[source]
        source: Unfilled,
    },
    /// A drop-in could not be written where systemd reads it.
    #[error("{path}")]
    Unwritten {
        /// Where.
        path: String,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
}

/// Lay the `memory` the machine has -- in bytes, or why the kernel did not
/// say it -- over the two slices of the image under `root` (`/` on a
/// machine): each drop-in's text the image carries filled in
/// ([`Memory::filled`]) and written as [`DROP_IN`] in its slice's
/// directory of drop-ins under `output`, the generator's first directory,
/// where systemd reads it with the units for this boot alone.
///
/// The memory laid, or [`Unlaid`], why not: nothing laid where the memory,
/// what the other slices keep or a text could not be read or filled, the
/// base's alone where the workload's could not be written.
///
/// # Errors
///
/// [`Unlaid`], as above.
pub fn lay(
    root: &Path,
    output: &Path,
    memory: Result<u64, atomos_syscall_process::Errno>,
) -> Result<Memory, Unlaid> {
    // The image's texts first: where it carries none, that is what is said.
    let mut texts = Vec::with_capacity(2);
    for (slice, text) in [(BASE, BASE_MEMORY_TEXT), (WORKLOAD, WORKLOAD_MEMORY_TEXT)] {
        let path = under(root, text);
        let written = std::fs::read_to_string(&path).map_err(|source| Unlaid::Unread {
            path: path.display().to_string(),
            source,
        })?;
        texts.push((slice, path, written));
    }
    let total = memory.map_err(Unlaid::Memory)?;
    let memory = of(total, kept(root).map_err(Unlaid::Kept)?);
    // Both filled before either is laid, so that a text that cannot be
    // filled lays neither half of the rule; a write that fails after the
    // first is said, as every failure here is.
    let mut filled = Vec::with_capacity(2);
    for (slice, path, written) in texts {
        let text = memory.filled(&written).map_err(|source| Unlaid::Unfilled {
            path: path.display().to_string(),
            source,
        })?;
        filled.push((slice, text));
    }
    for (slice, text) in filled {
        let directory = output.join(format!("{slice}.d"));
        let path = directory.join(DROP_IN);
        std::fs::create_dir_all(&directory)
            .and_then(|()| std::fs::write(&path, text))
            .map_err(|source| Unlaid::Unwritten {
                path: path.display().to_string(),
                source,
            })?;
    }
    Ok(memory)
}

/// What the generator says of what [`lay`] did, at which priority, and how
/// it exits: the bounds laid, said once, or why not, at the error level
/// the console shows, and 1 -- the slices start without them, which the
/// claims `layers:floor` and `layers:workload_bounded` find.
#[must_use]
pub fn told(laid: &Result<Memory, Unlaid>) -> (Priority, String, i32) {
    match laid {
        Ok(memory) => (
            Priority::Info,
            format!(
                "the base keeps {} bytes of memory, the slices beside it {}, and the workload \
                 is throttled at {} and stopped at {} of {}, and holds at most {} tasks",
                memory.floor, memory.kept, memory.high, memory.most, memory.total, memory.tasks
            ),
            0,
        ),
        Err(why) => (
            Priority::Error,
            format!(
                "the layers' memory is unbounded, as {}",
                atomos_error::said(why)
            ),
            1,
        ),
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_syscall_process::Errno;

    use super::{
        BASE, BASE_MEMORY_TEXT, DROP_IN, Declared, FLOOR_LEAST, FLOOR_MOST, HEADROOM_LEAST, Memory,
        NoShare, UNITS, Unfilled, Unkept, Unlaid, WORKLOAD, WORKLOAD_MEMORY_TEXT, beside, declared,
        kept, lay, of, share, told,
    };

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// the breakwaits review's figures.
    ///
    /// Moves the machine from 1.25 to 64 GiB, with and without a seat's
    /// share, and to none: a 1.25 GiB seat machine holds 163 tasks, a
    /// 16 GiB one 9,586, and one whose throttle is nothing one.
    #[test]
    fn the_workload_holds_the_processes_half_of_its_throttle_holds() {
        for gibibytes in [5_u64, 8, 12, 16, 24, 32, 64, 256] {
            let total = gibibytes * GIB / 4;
            for kept in [0, 38] {
                let laid = of(total, kept);
                assert_eq!(
                    laid.tasks,
                    laid.high / super::TASKS_OF_THE_THROTTLE / super::PROCESS_COST,
                    "{total}, {kept}%"
                );
                assert!(laid.tasks > 0, "{total}, {kept}%");
                // A bomb that fills it stays below the throttle, with half
                // of it left beside.
                assert!(
                    laid.tasks * super::PROCESS_COST <= laid.high / 2,
                    "{total}, {kept}%"
                );
            }
        }
        assert_eq!(of(5 * GIB / 4, 38).tasks, 163);
        assert_eq!(of(16 * GIB, 38).tasks, 9_586);
        assert_eq!(of(16 * GIB, 0).tasks, 20_971);
        // No floor but the one systemd needs to read a bound at all: a
        // machine whose throttle is nothing holds one task there.
        assert_eq!(of(0, 0).tasks, 1);
        assert_eq!(of(16 * GIB, 100).tasks, 1);
        let filled = of(16 * GIB, 0)
            .filled("[Slice]\nTasksMax=\n")
            .expect("filled");
        assert_eq!(filled, "[Slice]\nTasksMax=20971\n");
    }

    #[test]
    fn a_machine_of_one_gibibyte_keeps_its_least_floor_and_a_quarter_as_room() {
        let one = of(GIB, 0);
        assert_eq!(one.floor, FLOOR_LEAST);
        assert_eq!(one.swap, GIB / 8);
        assert_eq!(one.most, GIB - FLOOR_LEAST - GIB / 4 - GIB / 8);
        assert_eq!(one.high, one.most - GIB / 20);
    }

    #[test]
    fn the_floor_is_an_eighth_between_its_least_and_its_most() {
        assert_eq!(of(4 * GIB, 0).floor, 512 * MIB);
        assert_eq!(of(4 * GIB, 0).most, 4 * GIB - 512 * MIB - GIB - 512 * MIB);
        assert_eq!(of(16 * GIB, 0).floor, FLOOR_MOST);
        assert_eq!(of(256 * GIB, 0).floor, FLOOR_MOST);
        // The room is a twentieth where that is more than a gibibyte.
        assert_eq!(
            of(256 * GIB, 0).most,
            256 * GIB - GIB - 256 * GIB / 20 - 32 * GIB
        );
    }

    #[test]
    fn a_machine_too_small_for_the_least_floor_gives_the_base_a_quarter() {
        let small = of(256 * MIB, 0);
        assert_eq!(small.floor, 64 * MIB);
        assert_eq!(small.most, 256 * MIB - 64 * MIB - 64 * MIB - 32 * MIB);
        assert_eq!(
            of(0, 0),
            Memory {
                total: 0,
                floor: 0,
                kept: 0,
                high: 0,
                most: 0,
                swap: 0,
                tasks: 1
            }
        );
    }

    /// Requirement: decision 0152 §4 -- the floor an eighth of the memory
    /// between its least and its most and never above a quarter, the room a
    /// twentieth or the least room, which is never above a quarter either.
    /// Technique: boundary values -- each clamp at the memory where it
    /// turns, a byte below and a byte above. Oracle: the decision's rule,
    /// worked out by hand at each boundary.
    #[test]
    fn each_clamp_turns_at_the_memory_its_rule_names() {
        // The floor's least is a quarter of the memory below 512 MiB, its
        // least from there to 1 GiB, an eighth from 1 GiB to 8 GiB, and its
        // most above.
        assert_eq!(of(512 * MIB - 4, 0).floor, (512 * MIB - 4) / 4);
        assert_eq!(of(512 * MIB, 0).floor, FLOOR_LEAST);
        assert_eq!(of(GIB - 8, 0).floor, FLOOR_LEAST);
        assert_eq!(of(GIB + 8, 0).floor, (GIB + 8) / 8);
        assert_eq!(of(8 * GIB - 8, 0).floor, (8 * GIB - 8) / 8);
        assert_eq!(of(8 * GIB, 0).floor, FLOOR_MOST);
        assert_eq!(of(8 * GIB + 8, 0).floor, FLOOR_MOST);
        // The room's least is a quarter of the memory below 4 GiB, 1 GiB
        // from there to 20 GiB, and a twentieth above; the workload's swap
        // an eighth beside it, whatever the memory.
        let room = |total: u64| {
            let memory = of(total, 0);
            total - memory.floor - memory.most - memory.swap
        };
        assert_eq!(room(4 * GIB - 4), (4 * GIB - 4) / 4);
        assert_eq!(room(4 * GIB), HEADROOM_LEAST);
        assert_eq!(room(20 * GIB - 20), HEADROOM_LEAST);
        assert_eq!(room(20 * GIB + 20), (20 * GIB + 20) / 20);
        for total in [4 * GIB - 4, 20 * GIB + 20] {
            assert_eq!(of(total, 0).swap, total / 8, "{total}");
        }
    }

    #[test]
    fn whatever_the_memory_the_floor_and_the_workload_s_bound_fit_in_it() {
        for total in [
            0,
            1,
            MIB,
            300 * MIB,
            GIB,
            3 * GIB,
            64 * GIB,
            u64::MAX / 2,
            u64::MAX,
        ] {
            for kept in [0, 38, 100] {
                fits(&of(total, kept));
            }
        }
    }

    /// The floor and the bounds of `memory` held within what the machine
    /// has, beside what the other slices keep and the least room.
    fn fits(memory: &Memory) {
        let total = memory.total;
        assert!(memory.floor <= total / 4, "{memory:?}");
        assert!(memory.high <= memory.most, "{memory:?}");
        assert!(memory.kept <= total, "{memory:?}");
        assert!(
            memory.floor + memory.most + memory.swap <= total,
            "the base's floor and the workload's most exceed {total}: {memory:?}"
        );
        assert!(
            memory.most
                <= total
                    .saturating_sub(memory.floor)
                    .saturating_sub(memory.swap)
                    .saturating_sub(memory.kept),
            "the workload's most leaves no room for what the other slices keep: {memory:?}"
        );
        assert!(
            HEADROOM_LEAST.min(total / 4) <= total - memory.floor - memory.most,
            "{memory:?}"
        );
        assert!(memory.tasks >= 1, "{memory:?}");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: decision 0152 §4 and §5 -- for any memory and any
        /// share the other slices keep, the floor, the bound, the swap and
        /// what is kept fit in the memory with the least room beside them,
        /// and the workload holds a task at the least. Technique: property.
        /// Oracle: the decision's invariants.
        #[test]
        fn for_any_memory_and_share_the_layers_fit_in_the_memory(
            total: u64,
            kept in 0_u8..=100,
        ) {
            fits(&of(total, kept));
        }
    }

    #[test]
    fn the_drop_ins_are_given_their_numbers_and_nothing_else() {
        let memory = of(4 * GIB, 0);
        assert_eq!(
            memory.filled("# The floor.\nMemoryMin=\n"),
            Ok(format!("# The floor.\nMemoryMin={}\n", 512 * MIB))
        );
        assert_eq!(
            memory.filled("MemoryHigh=\nMemoryMax=\nMemorySwapMax=\nCPUWeight=100\n"),
            Ok(format!(
                "MemoryHigh={}\nMemoryMax={}\nMemorySwapMax={}\nCPUWeight=100\n",
                memory.high,
                memory.most,
                512 * MIB
            ))
        );
        // A comment that ends in `=` is a comment.
        assert_eq!(memory.filled("# a=\n"), Ok("# a=\n".to_owned()));
        assert_eq!(
            memory.filled("TasksMax=\n"),
            Ok(format!("TasksMax={}\n", memory.tasks))
        );
        assert_eq!(
            memory.filled("CPUQuota=\n"),
            Err(Unfilled("CPUQuota".to_owned()))
        );
        assert_eq!(
            Unfilled("CPUQuota".to_owned()).to_string(),
            "CPUQuota= says no value, and no number of the memory's is for it"
        );
    }

    /// A root of the test's own, holding the two texts an image carries
    /// where `texts` says so, and the generator's first directory beside
    /// it.
    fn root(texts: Option<(&str, &str)>) -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("atomos-layers-generator-")
            .tempdir()
            .expect("a directory of the test's own");
        if let Some((base, workload)) = texts {
            for (path, text) in [(BASE_MEMORY_TEXT, base), (WORKLOAD_MEMORY_TEXT, workload)] {
                let path = super::under(root.path(), path);
                std::fs::create_dir_all(path.parent().expect("a directory"))
                    .and_then(|()| std::fs::write(&path, text))
                    .expect("written");
            }
        }
        std::fs::create_dir(root.path().join("generated")).expect("the first directory");
        root
    }

    /// The generator's first directory under a [`root`].
    fn output(root: &tempfile::TempDir) -> std::path::PathBuf {
        root.path().join("generated")
    }

    /// The drop-in laid over `slice` under `root`'s first directory.
    fn laid_over(root: &tempfile::TempDir, slice: &str) -> std::path::PathBuf {
        output(root).join(format!("{slice}.d")).join(DROP_IN)
    }

    /// The memory of the tests' machine, 4 GiB.
    const FOUR: u64 = 4 << 30;

    /// Requirement: decision 0152 §5 -- the machine's numbers laid over the
    /// two slices for this boot, in the generator's first directory, in the
    /// text the image carries, and said. Technique: one image of both
    /// texts, each file read back whole. Oracle: [`of`], worked out apart.
    #[test]
    fn the_layers_memory_is_laid_over_both_slices_in_the_generator_s_directory() {
        let root = root(Some((
            "# Floor.\nMemoryMin=\n",
            "MemoryMax=\nMemorySwapMax=\n",
        )));
        let laid = lay(root.path(), &output(&root), Ok(FOUR));
        let memory = of(FOUR, 0);
        assert_eq!(laid.as_ref().ok(), Some(&memory));
        let read = |slice| std::fs::read_to_string(laid_over(&root, slice)).expect("laid");
        assert_eq!(
            read(BASE),
            format!("# Floor.\nMemoryMin={}\n", memory.floor)
        );
        assert_eq!(
            read(WORKLOAD),
            format!("MemoryMax={}\nMemorySwapMax={}\n", memory.most, memory.swap)
        );
        assert_eq!(
            told(&laid),
            (
                Priority::Info,
                format!(
                    "the base keeps {} bytes of memory, the slices beside it {}, and the \
                     workload is throttled at {} and stopped at {} of {}, and holds at most {} \
                     tasks",
                    memory.floor, memory.kept, memory.high, memory.most, memory.total, memory.tasks
                ),
                0
            )
        );
        // Laid again, as at a reload, it lays the same.
        let again = lay(root.path(), &output(&root), Ok(FOUR));
        assert_eq!(again.as_ref().ok(), Some(&memory));
        assert_eq!(
            read(BASE),
            format!("# Floor.\nMemoryMin={}\n", memory.floor)
        );
    }

    /// Verifies: REQ-BOOT-219. Requirement: decision 0152 §5 -- bounds that
    /// cannot be laid are said at the error level, naming why, the
    /// generator exits 1, and nothing is laid but where the base's was
    /// written before the workload's failed. Technique: equivalence
    /// partitioning -- the memory not said, a text missing, a text
    /// unfilled, a drop-in that cannot be written.
    /// Oracle: the decision's "said, and the slices start without them".
    #[test]
    fn bounds_that_cannot_be_laid_are_said_as_errors_and_nothing_is_laid() {
        let texts = Some(("MemoryMin=\n", "MemoryMax=\n"));
        let unread = root(texts);
        let unfilled = root(Some(("MemoryMin=\n", "CPUQuota=\n")));
        let missing = root(texts);
        std::fs::remove_file(super::under(missing.path(), WORKLOAD_MEMORY_TEXT)).expect("removed");
        let nothing = root(None);
        // The base's directory of drop-ins a file: no drop-in goes in it.
        let unwritable = root(texts);
        std::fs::write(output(&unwritable).join(format!("{BASE}.d")), "").expect("blocked");
        for (laid, named) in [
            (
                lay(unread.path(), &output(&unread), Err(Errno::RANGE)),
                "the memory the machine has is not known: ",
            ),
            (
                lay(unfilled.path(), &output(&unfilled), Ok(FOUR)),
                "workload-memory.conf: CPUQuota= says no value",
            ),
            (
                lay(missing.path(), &output(&missing), Ok(FOUR)),
                "workload-memory.conf: ",
            ),
            (
                lay(nothing.path(), &output(&nothing), Ok(FOUR)),
                "base-memory.conf: ",
            ),
            (
                lay(unwritable.path(), &output(&unwritable), Ok(FOUR)),
                "base.slice.d/50-atomos-memory.conf: ",
            ),
        ] {
            let (priority, said, code) = told(&laid);
            assert_eq!((priority, code), (Priority::Error, 1), "{said}");
            assert!(
                said.starts_with("the layers' memory is unbounded, as "),
                "{said}"
            );
            assert!(said.contains(named), "{named}: {said}");
        }
        // Neither half laid where the other could not be.
        for machine in [&unread, &unfilled, &missing, &nothing] {
            for slice in [BASE, WORKLOAD] {
                assert!(!laid_over(machine, slice).exists(), "{slice}");
            }
        }
    }

    /// Requirement: decision 0152 §5 -- a drop-in that cannot be written
    /// after the base's was is said, and the base's floor stays laid.
    /// Technique: the workload's directory of drop-ins a file. Oracle: the
    /// rule's "the base's alone where the workload's could not be written".
    #[test]
    fn a_workload_s_drop_in_that_cannot_be_written_leaves_the_base_s_floor() {
        let machine = root(Some(("MemoryMin=\n", "MemoryMax=\n")));
        std::fs::write(output(&machine).join(format!("{WORKLOAD}.d")), "").expect("blocked");
        let laid = lay(machine.path(), &output(&machine), Ok(FOUR));
        assert!(
            matches!(&laid, Err(Unlaid::Unwritten { path, .. }) if path.ends_with("workload.slice.d/50-atomos-memory.conf")),
            "{laid:?}"
        );
        assert_eq!(
            std::fs::read_to_string(laid_over(&machine, BASE)).expect("the base's laid"),
            format!("MemoryMin={}\n", of(FOUR, 0).floor)
        );
    }

    /// Writes each of `drop_ins`, a path under the image's units and its
    /// text, under `root`.
    fn declare(root: &std::path::Path, drop_ins: &[(&str, &str)]) {
        for (path, text) in drop_ins {
            let path = super::under(root, UNITS).join(path);
            std::fs::create_dir_all(path.parent().expect("a directory"))
                .and_then(|()| std::fs::write(&path, text))
                .expect("written");
        }
    }

    /// Requirement: decision 0152 §5 as amended 2026-12-26 (memorystall,
    /// measurement 0412) -- the workload's bound leaves room for every floor
    /// and protection the image declares for a top-level slice beside the
    /// base and the workload, read from its own drop-ins as systemd reads
    /// them. Technique: equivalence partitioning of the slices -- top-level
    /// ones counted, the base, the workload and a slice below a dash not --
    /// a slice's floor and protection taking the greater, a later drop-in
    /// overriding an earlier one, and each refusal. Oracle: systemd.unit(5)
    /// (drop-ins read in the order of their names, a later one's assignment
    /// winning; a dash in a slice's name a step down its tree) and
    /// systemd.resource-control(5) (`MemoryMin=`, `MemoryLow=`, a percentage
    /// of the memory).
    #[test]
    fn what_the_other_slices_keep_is_read_from_the_image_s_own_drop_ins() {
        let image = root(None);
        assert_eq!(kept(image.path()).ok(), Some(0), "no units, nothing kept");
        declare(
            image.path(),
            &[
                (
                    "user.slice.d/20-atomos-logins.conf",
                    "# Every login.\n[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n",
                ),
                (
                    "system.slice.d/20-atomos-services.conf",
                    "[Slice]\nMemoryMin=8%\n",
                ),
                ("system.slice.d/30-more.conf", "[Slice]\nMemoryLow=5%\n"),
                (
                    "user-.slice.d/20-atomos-account.conf",
                    "[Slice]\nMemoryLow=25%\n",
                ),
                (
                    "base.slice.d/50-atomos-memory.conf",
                    "[Slice]\nMemoryMin=12%\n",
                ),
                (
                    "workload.slice.d/50-atomos-memory.conf",
                    "[Slice]\nMemoryLow=9%\n",
                ),
                ("user.slice.d/README", "MemoryLow=99%\n"),
            ],
        );
        assert_eq!(kept(image.path()).ok(), Some(38));
        // A later drop-in's word wins, as systemd reads it.
        declare(
            image.path(),
            &[("user.slice.d/90-later.conf", "[Slice]\nMemoryLow=0\n")],
        );
        assert_eq!(kept(image.path()).ok(), Some(8));
        for (drop_in, said) in [
            (
                ("machine.slice.d/1.conf", "MemoryMin=1G\n"),
                "machine.slice.d/1.conf says MemoryMin=1G, which is no share of the memory",
            ),
            (
                ("machine.slice.d/1.conf", "MemoryMin=95%\n"),
                "the slices beside the base and the workload keep 103% of the memory",
            ),
        ] {
            declare(image.path(), &[drop_in]);
            let refused = kept(image.path()).expect_err("refused");
            let whole = atomos_error::said(&refused);
            assert!(whole.contains(said), "{whole}");
            assert!(
                matches!(refused, Unkept::NoShare { .. } | Unkept::Above(_)),
                "{refused:?}"
            );
        }
        // Units that cannot be read are no units kept: refused, said by
        // their path, where only their absence is nothing kept.
        let unreadable = root(None);
        let units = super::under(unreadable.path(), UNITS);
        std::fs::create_dir_all(units.parent().expect("a directory"))
            .and_then(|()| std::fs::write(&units, "no directory"))
            .expect("written");
        let refused = kept(unreadable.path()).expect_err("refused");
        assert!(
            matches!(&refused, Unkept::Unread { path, .. } if *path == units.display().to_string()),
            "{refused:?}"
        );
    }

    /// Requirement: decision 0152 as amended 2026-12-26 -- a share is read
    /// one way, as the claim reads it: its whitespace left out, `<n>%` in
    /// decimal digits with no zero leading another, or `0`; a line that is
    /// no assignment of either is none. Technique: boundary values and the
    /// spellings around them. Oracle: systemd.resource-control(5)'s
    /// percentage, and the claim's own pattern.
    #[test]
    fn a_share_is_read_one_way_and_anything_else_is_refused() {
        for (value, read) in [
            ("0", Some(0)),
            ("0%", Some(0)),
            ("8%", Some(8)),
            ("30%", Some(30)),
            ("100%", Some(100)),
            ("101%", None),
            ("08%", None),
            ("+5%", None),
            ("5", None),
            ("", None),
            ("1G", None),
        ] {
            assert_eq!(share(value), read, "{value:?}");
        }
        assert_eq!(
            declared("  MemoryLow = 3 0 %  \nMemoryLow\n#MemoryMin=50%\nMemoryMinimum=9%\n"),
            Ok(Declared {
                least: None,
                protected: Some(30)
            })
        );
        assert_eq!(
            declared("MemoryMin=4%\nMemoryLow=half\n"),
            Err(NoShare("MemoryLow=half".to_owned()))
        );
        assert_eq!(
            NoShare("MemoryLow=half".to_owned()).to_string(),
            "MemoryLow=half, which is no share of the memory (`<n>%`)"
        );
    }

    /// Requirement: systemd.unit(5) -- a later drop-in's assignment wins,
    /// one it does not make stays the earlier's; a slice keeps the greater
    /// of its floor and its protection. Technique: decision table over
    /// each said or not. Oracle: systemd.unit(5), decision 0152 §5.
    #[test]
    fn a_later_drop_in_s_word_wins_and_a_slice_keeps_the_greater() {
        let says = |least, protected| Declared { least, protected };
        assert_eq!(says(None, None).kept(), 0);
        assert_eq!(says(Some(8), None).kept(), 8);
        assert_eq!(says(Some(8), Some(30)).kept(), 30);
        assert_eq!(says(Some(40), Some(30)).kept(), 40);
        assert_eq!(
            says(Some(8), Some(30)).then(says(None, Some(0))),
            says(Some(8), Some(0))
        );
        assert_eq!(
            says(None, Some(5)).then(says(Some(9), None)),
            says(Some(9), Some(5))
        );
        assert_eq!(
            says(Some(1), Some(2)).then(Declared::default()),
            says(Some(1), Some(2))
        );
    }

    /// Requirement: decision 0152 as amended 2026-12-26 -- what the
    /// workload's bound leaves room for is what the top-level slices beside
    /// the base and the workload keep. Technique: equivalence partitioning
    /// of unit names -- top-level slices, the base's and the workload's,
    /// slices a step down, the root slice, other kinds of unit. Oracle:
    /// systemd.slice(5), a dash a step down the tree.
    #[test]
    fn what_is_kept_beside_is_a_top_level_slice_other_than_the_base_and_the_workload() {
        for unit in ["user.slice", "system.slice", "machine.slice", "kiosk.slice"] {
            assert!(beside(unit), "{unit}");
        }
        for unit in [
            BASE,
            WORKLOAD,
            "base-agent.slice",
            "user-.slice",
            "user-1000.slice",
            "-.slice",
            "ssh.service",
            "session-.scope",
            "user.slice.d",
        ] {
            assert!(!beside(unit), "{unit}");
        }
    }

    /// Requirement: measurement 0412 -- the lobby's kiosk at its least
    /// memory leaves its workload what its services' guarantee and its
    /// logins' protection leave, 148 MB of 1.25 GiB, where it held 617 MB
    /// and the kernel killed its browser; a machine whose slices keep nothing
    /// is bounded as before. Oracle: the measurement's figures, worked out
    /// apart.
    #[test]
    fn a_kiosk_s_workload_is_bounded_below_what_its_session_and_services_keep() {
        let kiosk = of(1_235_152_896, 38);
        assert_eq!(kiosk.kept, 469_358_100);
        assert_eq!(kiosk.most, 617_576_448 - 469_358_100);
        assert_eq!(kiosk.high, kiosk.most - 1_235_152_896 / 20);
        assert_eq!(of(1_235_152_896, 0).most, 617_576_448);
        let image = root(Some(("MemoryMin=\n", "MemoryMax=\nMemoryHigh=\n")));
        declare(
            image.path(),
            &[
                ("user.slice.d/20-atomos-logins.conf", "MemoryLow=30%\n"),
                ("system.slice.d/20-atomos-services.conf", "MemoryMin=8%\n"),
            ],
        );
        let laid = lay(image.path(), &output(&image), Ok(FOUR));
        assert_eq!(laid.as_ref().ok(), Some(&of(FOUR, 38)));
        declare(
            image.path(),
            &[("machine.slice.d/1.conf", "MemoryMin=half\n")],
        );
        std::fs::remove_dir_all(output(&image)).expect("the first laid removed");
        let refused = lay(image.path(), &output(&image), Ok(FOUR));
        let (priority, said, code) = told(&refused);
        assert_eq!((priority, code), (Priority::Error, 1), "{said}");
        assert!(
            said.contains("what the slices beside the base and the workload keep"),
            "{said}"
        );
        assert!(!laid_over(&image, WORKLOAD).exists());
    }
}

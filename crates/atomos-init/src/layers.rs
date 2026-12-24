// SPDX-License-Identifier: Apache-2.0

//! The base's floor of memory and the workload's bounds on this machine,
//! before systemd starts (decision 0152).
//!
//! The image carries the two slices -- `base.slice`, which the kernel never
//! reclaims below its floor, and `workload.slice`, everything above the
//! base, throttled and then stopped below what the machine has -- and how
//! much memory that is, only the machine knows. So atomos-init works it out
//! of `/proc/meminfo`'s `MemTotal` and lays it over the two slices for this
//! boot alone, under `/run`, where the image carries them -- in the text of
//! two drop-ins the unit module wrote, whose numbers alone this fills in
//! ([`Memory::filled`]):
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
//! - **the workload's bound**, `MemoryMax=`: the memory less the floor and
//!   the room, where the kernel kills inside the workload and nowhere else;
//! - **and its throttle**, `MemoryHigh=`: a twentieth of the memory below its
//!   bound, so that a workload filling the memory is reclaimed and slowed
//!   before anything is killed.
//!
//! Measurement 0140 placed them so: with the bound half the room above
//! where the throttle is now, a workload holding the kernel's memory in
//! sockets ran the whole machine out of it in two runs of three, and the
//! base lost answers; placed so, in none.
//!
//! The claims `layers:floor` and `layers:workload_bounded` work the same
//! numbers out on the machine, and a test holds these constants to
//! `atomos_config::layers`'s.

/// The text of the drop-in over the base's slice, under the image's root,
/// as the unit module writes it: its floor left for this to fill in. An
/// image without it has no layers.
pub const BASE_MEMORY_TEXT: &str = "usr/lib/atomos/layers/base-memory.conf";

/// The text of the drop-in over the workload's slice, under the root: its
/// bounds left for this to fill in.
pub const WORKLOAD_MEMORY_TEXT: &str = "usr/lib/atomos/layers/workload-memory.conf";

/// Where the base's floor is laid, under the root: a drop-in of this boot
/// alone (`slot::RUNTIME_UNITS`).
pub const BASE_MEMORY: &str = "run/systemd/system/base.slice.d/50-atomos-memory.conf";

/// Where the workload's bounds are laid, under the root.
pub const WORKLOAD_MEMORY: &str = "run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// The least the floor is, in bytes.
pub const FLOOR_LEAST: u64 = 128 << 20;

/// The most the floor is, in bytes.
pub const FLOOR_MOST: u64 = 1 << 30;

/// The floor is one part of the memory in this many.
pub const FLOOR_PARTS: u64 = 8;

/// The room kept is at least one part of the memory in this many.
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

/// The memory of the layers on one machine, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    /// What the machine has.
    pub total: u64,
    /// The base's floor.
    pub floor: u64,
    /// Where the workload is throttled.
    pub high: u64,
    /// Where the workload is stopped.
    pub most: u64,
    /// What the workload may swap.
    pub swap: u64,
}

/// Why the memory of the layers could not be worked out.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unworked {
    /// `/proc/meminfo` says no `MemTotal` in kB.
    #[error("/proc/meminfo says no MemTotal in kB")]
    Memory,
    /// The memory is more than the arithmetic holds.
    #[error("{0} kB of memory is more than a byte count holds")]
    Overflow(u64),
}

/// The memory of the layers on a machine whose `/proc/meminfo` says
/// `meminfo`.
///
/// # Errors
///
/// [`Unworked`]: it says no memory, or more than a byte count holds.
pub fn memory(meminfo: &str) -> Result<Memory, Unworked> {
    let kilobytes = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.trim().strip_suffix(" kB"))
        .and_then(|kilobytes| kilobytes.trim().parse::<u64>().ok())
        .ok_or(Unworked::Memory)?;
    let total = kilobytes
        .checked_mul(1024)
        .ok_or(Unworked::Overflow(kilobytes))?;
    Ok(of(total))
}

/// The memory of the layers on a machine of `total` bytes.
#[must_use]
pub fn of(total: u64) -> Memory {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let room = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter)) + swap;
    let most = total.saturating_sub(floor).saturating_sub(room);
    Memory {
        total,
        floor,
        high: most.saturating_sub(total / THROTTLE_PARTS),
        most,
        swap,
    }
}

impl Memory {
    /// `text`, a drop-in the image carries ([`BASE_MEMORY_TEXT`],
    /// [`WORKLOAD_MEMORY_TEXT`]), with this machine's number given to each
    /// of its directives of memory that says none: `MemoryMin=` the floor,
    /// `MemoryHigh=` the throttle, `MemoryMax=` the bound, `MemorySwapMax=`
    /// the swap. Every other line is as the image wrote it: the text is the
    /// unit module's, and the numbers alone are this machine's.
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
    /// The kernel's account of the memory could not be read.
    #[error("/proc/meminfo")]
    Meminfo(#[source] std::io::Error),
    /// It said no memory this works out.
    #[error("the machine's memory")]
    Unworked(#[source] Unworked),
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

/// Lay this machine's memory over the two slices of the image under `root`,
/// whose `/proc/meminfo` read `meminfo`: each drop-in's text the image
/// carries filled in ([`Memory::filled`]) and written where systemd reads it
/// for this boot alone ([`BASE_MEMORY`], [`WORKLOAD_MEMORY`]).
///
/// `None` for an image that carries no layers; otherwise the memory laid,
/// or [`Unlaid`], why not: nothing laid where a text could not be read or
/// filled, the base's alone where the workload's could not be written.
#[must_use]
pub fn lay(
    root: &std::path::Path,
    meminfo: Result<String, std::io::Error>,
) -> Option<Result<Memory, Unlaid>> {
    if !root.join(BASE_MEMORY_TEXT).exists() {
        return None;
    }
    let worked = meminfo
        .map_err(Unlaid::Meminfo)
        .and_then(|meminfo| memory(&meminfo).map_err(Unlaid::Unworked));
    Some(worked.and_then(|memory| {
        // Both filled before either is laid, so that a text that cannot be
        // read or filled lays neither half of the rule; a write that fails
        // after the first is said, as every failure here is.
        let mut filled = Vec::with_capacity(2);
        for (path, text) in [
            (BASE_MEMORY, BASE_MEMORY_TEXT),
            (WORKLOAD_MEMORY, WORKLOAD_MEMORY_TEXT),
        ] {
            let text = root.join(text);
            let named = || text.display().to_string();
            let written = std::fs::read_to_string(&text).map_err(|source| Unlaid::Unread {
                path: named(),
                source,
            })?;
            let text = memory.filled(&written).map_err(|source| Unlaid::Unfilled {
                path: named(),
                source,
            })?;
            filled.push((path, text));
        }
        for (path, filled) in filled {
            let path = root.join(path);
            path.parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::write(&path, filled))
                .map_err(|source| Unlaid::Unwritten {
                    path: path.display().to_string(),
                    source,
                })?;
        }
        Ok(memory)
    }))
}

/// What atomos-init says of what [`lay`] did, a line, and whether it is a
/// warning: bounds that could not be laid leave the slices without them,
/// which the claims `layers:floor` and `layers:workload_bounded` find.
#[must_use]
pub fn told(laid: &Result<Memory, Unlaid>) -> (bool, String) {
    match laid {
        Ok(memory) => (
            false,
            format!(
                "atomos-init: the base keeps {} bytes of memory, and the workload is throttled \
                 at {} and stopped at {} of {}\n",
                memory.floor, memory.high, memory.most, memory.total
            ),
        ),
        Err(why) => (
            true,
            format!(
                "atomos-init: the layers' memory is unbounded, as {}\n",
                atomos_error::said(why)
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BASE_MEMORY, BASE_MEMORY_TEXT, FLOOR_LEAST, FLOOR_MOST, HEADROOM_LEAST, Memory, Unfilled,
        Unworked, WORKLOAD_MEMORY, WORKLOAD_MEMORY_TEXT, lay, memory, of, told,
    };

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    #[test]
    fn a_machine_of_one_gibibyte_keeps_its_least_floor_and_a_quarter_as_room() {
        let one = of(GIB);
        assert_eq!(one.floor, FLOOR_LEAST);
        assert_eq!(one.swap, GIB / 8);
        assert_eq!(one.most, GIB - FLOOR_LEAST - GIB / 4 - GIB / 8);
        assert_eq!(one.high, one.most - GIB / 20);
    }

    #[test]
    fn the_floor_is_an_eighth_between_its_least_and_its_most() {
        assert_eq!(of(4 * GIB).floor, 512 * MIB);
        assert_eq!(of(4 * GIB).most, 4 * GIB - 512 * MIB - GIB - 512 * MIB);
        assert_eq!(of(16 * GIB).floor, FLOOR_MOST);
        assert_eq!(of(256 * GIB).floor, FLOOR_MOST);
        // The room is a twentieth where that is more than a gibibyte.
        assert_eq!(
            of(256 * GIB).most,
            256 * GIB - GIB - 256 * GIB / 20 - 32 * GIB
        );
    }

    #[test]
    fn a_machine_too_small_for_the_least_floor_gives_the_base_a_quarter() {
        let small = of(256 * MIB);
        assert_eq!(small.floor, 64 * MIB);
        assert_eq!(small.most, 256 * MIB - 64 * MIB - 64 * MIB - 32 * MIB);
        assert_eq!(
            of(0),
            Memory {
                total: 0,
                floor: 0,
                high: 0,
                most: 0,
                swap: 0
            }
        );
    }

    #[test]
    fn whatever_the_memory_the_floor_and_the_workload_s_bound_fit_in_it() {
        for total in [0, 1, MIB, 300 * MIB, GIB, 3 * GIB, 64 * GIB, u64::MAX / 2] {
            let memory = of(total);
            assert!(memory.floor <= total / 4, "{memory:?}");
            assert!(memory.high <= memory.most, "{memory:?}");
            assert!(
                memory.floor + memory.most + memory.swap <= total,
                "the base's floor and the workload's most exceed {total}: {memory:?}"
            );
            assert!(HEADROOM_LEAST.min(total / 4) <= total - memory.floor - memory.most);
        }
    }

    #[test]
    fn the_drop_ins_are_given_their_numbers_and_nothing_else() {
        let memory = of(4 * GIB);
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
            Err(Unfilled("TasksMax".to_owned()))
        );
        assert_eq!(
            Unfilled("TasksMax".to_owned()).to_string(),
            "TasksMax= says no value, and no number of the memory's is for it"
        );
    }

    #[test]
    fn the_memory_is_read_from_the_kernel_s_account_or_refused() {
        assert_eq!(
            memory("MemTotal:        4194304 kB\nMemFree: 1 kB\n"),
            Ok(of(4 * GIB))
        );
        assert_eq!(memory("MemFree: 1 kB\n"), Err(Unworked::Memory));
        assert_eq!(
            memory(&format!("MemTotal: {} kB\n", u64::MAX)),
            Err(Unworked::Overflow(u64::MAX))
        );
    }

    /// A root of the test's own, holding the two texts an image carries
    /// where `texts` says so.
    fn root(texts: Option<(&str, &str)>) -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("atomos-init-layers-")
            .tempdir()
            .expect("a directory of the test's own");
        if let Some((base, workload)) = texts {
            for (path, text) in [(BASE_MEMORY_TEXT, base), (WORKLOAD_MEMORY_TEXT, workload)] {
                let path = root.path().join(path);
                std::fs::create_dir_all(path.parent().expect("a directory"))
                    .and_then(|()| std::fs::write(&path, text))
                    .expect("written");
            }
        }
        root
    }

    const MEMINFO: &str = "MemTotal:        4194304 kB\n";

    /// Requirement: decision 0152 §5 -- the machine's numbers laid over the
    /// two slices for this boot, under `/run`, in the text the image
    /// carries, and said. Technique: one image of both texts, each file read
    /// back whole. Oracle: [`of`], worked out apart.
    #[test]
    fn the_layers_memory_is_laid_over_both_slices_where_the_image_carries_them() {
        let root = root(Some((
            "# Floor.\nMemoryMin=\n",
            "MemoryMax=\nMemorySwapMax=\n",
        )));
        let laid = lay(root.path(), Ok(MEMINFO.to_owned())).expect("the image has layers");
        let memory = of(4 << 30);
        assert_eq!(laid.as_ref().ok(), Some(&memory));
        let read = |path| std::fs::read_to_string(root.path().join(path)).expect("laid");
        assert_eq!(
            read(BASE_MEMORY),
            format!("# Floor.\nMemoryMin={}\n", memory.floor)
        );
        assert_eq!(
            read(WORKLOAD_MEMORY),
            format!("MemoryMax={}\nMemorySwapMax={}\n", memory.most, memory.swap)
        );
        assert_eq!(
            told(&laid),
            (
                false,
                format!(
                    "atomos-init: the base keeps {} bytes of memory, and the workload is \
                     throttled at {} and stopped at {} of {}\n",
                    memory.floor, memory.high, memory.most, memory.total
                )
            )
        );
    }

    /// Requirement: decision 0152 §5 -- an image without layers is left as
    /// it is, and bounds that cannot be laid are said, naming why, with
    /// nothing laid. Technique: equivalence partitioning -- no layers, the
    /// memory unread, unworked, a text missing, a text unfilled, a drop-in
    /// that cannot be written. Oracle: the decision's "said, and the slices
    /// start without them".
    #[test]
    fn bounds_that_cannot_be_laid_are_said_and_nothing_is_laid() {
        let none = root(None);
        assert!(lay(none.path(), Ok(MEMINFO.to_owned())).is_none());
        assert!(!none.path().join("run").exists());

        let texts = Some(("MemoryMin=\n", "MemoryMax=\n"));
        let unread = lay(
            root(texts).path(),
            Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        );
        let unworked = lay(root(texts).path(), Ok("MemFree: 1 kB\n".to_owned()));
        let unfilled = root(Some(("MemoryMin=\n", "TasksMax=\n")));
        let missing = root(texts);
        std::fs::remove_file(missing.path().join(WORKLOAD_MEMORY_TEXT)).expect("removed");
        // `run/systemd/system/base.slice.d` a file: no drop-in goes in it.
        let unwritable = root(texts);
        let blocked = unwritable.path().join(BASE_MEMORY);
        std::fs::create_dir_all(
            blocked
                .parent()
                .and_then(std::path::Path::parent)
                .expect("up"),
        )
        .and_then(|()| std::fs::write(blocked.parent().expect("its directory"), ""))
        .expect("blocked");
        for (laid, named) in [
            (unread, "/proc/meminfo: "),
            (unworked, "/proc/meminfo says no MemTotal in kB"),
            (
                lay(unfilled.path(), Ok(MEMINFO.to_owned())),
                "workload-memory.conf: TasksMax= says no value",
            ),
            (
                lay(missing.path(), Ok(MEMINFO.to_owned())),
                "workload-memory.conf: ",
            ),
            (
                lay(unwritable.path(), Ok(MEMINFO.to_owned())),
                "base.slice.d/50-atomos-memory.conf: ",
            ),
        ] {
            let laid = laid.expect("the image has layers");
            let (warned, said) = told(&laid);
            assert!(warned, "{said}");
            assert!(
                said.starts_with("atomos-init: the layers' memory is unbounded, as "),
                "{said}"
            );
            assert!(said.contains(named), "{named}: {said}");
        }
        // Neither half laid where the other could not be.
        for machine in [&unfilled, &missing] {
            for path in [BASE_MEMORY, WORKLOAD_MEMORY] {
                assert!(!machine.path().join(path).exists(), "{path}");
            }
        }
    }
}

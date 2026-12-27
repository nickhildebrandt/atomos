// SPDX-License-Identifier: Apache-2.0

//! The memory of the layers on a machine of a given size (decision 0152):
//! the base's floor, the room kept beside it, and the workload's swap,
//! bound, throttle and tasks, worked out by one rule from what the machine
//! has and what the image's other slices keep of it.
//!
//! atomos-init lays these numbers over the two slices at every start, the
//! build reckons with them before any machine is known -- the least memory
//! whose workload holds what it declares, and its tasks -- the claims
//! `layers:floor` and `layers:workload_bounded` work them out again on the
//! machine from the same constants, and the kubelet of a cluster's member
//! reserves what the bound does not give its pods. Written in each, the
//! rule was two copies held equal by a test; here it is written once, a
//! leaf of this project's crates, so that PID 1 links it as the build does
//! (CONTRIBUTING §5d rule 28).
//!
//! What the rule is worked out from is here too: **what the image's other
//! slices keep** ([`kept`]) -- every floor (`MemoryMin=`) and protection
//! (`MemoryLow=`) of a top-level slice beside the base and the workload
//! ([`kept_beside`]), as its own drop-ins say them: on a machine with a
//! seat session, the services' guarantee in `system.slice` and the logins'
//! protection in `user.slice`. A protection the workload's bound does not
//! leave room for is none: a kiosk of 1.25 GiB whose workload filled its
//! bound lost its browser to the kernel's killer in 18 boots of 24, and its
//! base stalled for memory (measurement 0412). PID 1 reads it at every
//! start, before systemd starts, the node agent reserves the kubelet's
//! share by it, and the unit module writes what such a slice keeps as a
//! share of the memory alone. And **where the layers' memory is**: the
//! text of the two drop-ins the unit module writes into the image
//! ([`BASE_MEMORY_TEXT`], [`WORKLOAD_MEMORY_TEXT`]), whose numbers PID 1
//! alone fills in and lays for this boot under `/run` ([`BASE_MEMORY`],
//! [`WORKLOAD_MEMORY`]). How PID 1 reads the machine's memory and lays the
//! drop-ins is its own (`atomos_init::layers`).
//!
//! ```
//! use atomos_layer_memory::of;
//!
//! // A machine of 4 GiB whose other slices keep nothing: an eighth for the
//! // base, a gibibyte and the workload's swap kept as room, half of it the
//! // workload's, throttled a twentieth below.
//! let memory = of(4 << 30, 0);
//! assert_eq!(memory.floor, 512 << 20);
//! assert_eq!(memory.swap, 512 << 20);
//! assert_eq!(memory.most, 2 << 30);
//! assert_eq!(memory.high, (2 << 30) - (4 << 30) / 20);
//! assert_eq!(memory.tasks, 3_370);
//! ```

#![forbid(unsafe_code)]

/// The least the base's floor is, in bytes: what the measured base of a
/// machine of one service needs, with room (measurement 0140).
pub const FLOOR_LEAST: u64 = 128 << 20;

/// The most the base's floor is, in bytes.
pub const FLOOR_MOST: u64 = 1 << 30;

/// The base's floor is one part of the memory in this many, between
/// [`FLOOR_LEAST`] and [`FLOOR_MOST`], and never more than a quarter of it.
pub const FLOOR_PARTS: u64 = 8;

/// The room kept beside the base and the workload, for the kernel and
/// whatever is in neither slice, is at least one part of the memory in this
/// many.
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

/// The memory of the layers on one machine, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    /// What the machine has.
    pub total: u64,
    /// The base's floor (`MemoryMin=`).
    pub floor: u64,
    /// What the image's slices beside the base and the workload keep.
    pub kept: u64,
    /// Where the workload is throttled (`MemoryHigh=`).
    pub high: u64,
    /// Where the workload is stopped (`MemoryMax=`).
    pub most: u64,
    /// What the workload may swap (`MemorySwapMax=`).
    pub swap: u64,
    /// The most tasks the workload may hold (`TasksMax=`): as many
    /// processes as half of its throttle holds, each at [`PROCESS_COST`],
    /// and one where that is none, as systemd ignores a `TasksMax=` of 0
    /// and bounds nothing.
    pub tasks: u64,
}

/// The memory of the layers on a machine of `total` bytes, whose image's
/// slices beside the base and the workload keep `kept` percent of it:
///
/// - **the floor**: an eighth of the memory, never less than
///   [`FLOOR_LEAST`] nor more than [`FLOOR_MOST`], and never more than a
///   quarter of a small machine's memory;
/// - **the workload's swap**: an eighth of the memory -- the rest of the
///   compressed swap is the base's, and what the workload swaps there is
///   memory no slice is charged for;
/// - **the room kept** for the kernel and whatever is in neither slice: a
///   twentieth of the memory, or [`HEADROOM_LEAST`] or a quarter of it,
///   whichever of those is less, if that is more -- and the workload's swap
///   whole: what the compressed swap holds of it takes as much of the
///   memory as it held, where the workload chose what does not compress;
/// - **what the other slices keep**: `kept` hundredths of the memory, a
///   protection the workload's bound does not leave room for being none
///   (measurement 0412) -- a hundred at the most, the whole of it;
/// - **the workload's bound**: the memory less the floor, the room and what
///   the other slices keep, none where they leave nothing;
/// - **its throttle**: a twentieth of the memory below its bound, so that a
///   workload filling the memory is reclaimed and slowed before anything is
///   killed (measurement 0140);
/// - **its tasks**: as many processes as half of its throttle holds, and
///   one at the least.
#[must_use]
pub fn of(total: u64, kept: u8) -> Memory {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let room = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter)) + swap;
    // A hundredth of the memory at a time, and never more than a hundred of
    // them, so that no product overflows.
    let kept = u64::from(kept.min(100));
    let kept = total / 100 * kept + total % 100 * kept / 100;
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

/// The text of the drop-in over the base's slice, under the image's root,
/// as the unit module writes it: its floor left for PID 1 to fill in. An
/// image without it has no layers.
pub const BASE_MEMORY_TEXT: &str = "usr/lib/atomos/layers/base-memory.conf";

/// The text of the drop-in over the workload's slice, under the root: its
/// bounds left for PID 1 to fill in.
pub const WORKLOAD_MEMORY_TEXT: &str = "usr/lib/atomos/layers/workload-memory.conf";

/// Where the base's floor is laid, under the root: a drop-in of this boot
/// alone (`atomos_init::slot::RUNTIME_UNITS`).
pub const BASE_MEMORY: &str = "run/systemd/system/base.slice.d/50-atomos-memory.conf";

/// Where the workload's bounds are laid, under the root.
pub const WORKLOAD_MEMORY: &str = "run/systemd/system/workload.slice.d/50-atomos-memory.conf";

/// Where the image declares its units and the drop-ins over them, under its
/// root: the slices' floors and protections [`kept`] reads among them.
pub const UNITS: &str = "etc/systemd/system";

/// Whether what `unit` keeps of the memory is one of what the workload's
/// bound leaves room for ([`kept`]): a top-level slice beside the base and
/// the workload -- a slice whose name holds no dash, which would put it a
/// step down the tree (systemd.slice(5)), nor names the base's or the
/// workload's. What such a slice keeps is a share of the memory, which grows
/// with the machine as the bound does; a size there PID 1 refuses at every
/// start, so a build refuses to write one.
#[must_use]
pub fn kept_beside(unit: &str) -> bool {
    unit.strip_suffix(".slice")
        .is_some_and(|name| !name.contains('-') && name != "base" && name != "workload")
}

/// What the image's top-level slices beside the base and the workload keep
/// of the memory, a whole percentage of it: for each such slice the greater
/// of its floor (`MemoryMin=`) and its protection (`MemoryLow=`) -- the
/// last of its drop-ins in the order systemd reads them saying each -- and
/// all of them added. A slice of one word is top-level: systemd reads a
/// dash in a slice's name as a step down its tree.
///
/// # Errors
///
/// [`Unkept`]: a drop-in that cannot be read, a floor or a protection that
/// is no share of the memory, or shares that keep more than all of it.
pub fn kept(root: &std::path::Path) -> Result<u8, Unkept> {
    let units = root.join(UNITS);
    let unread = |path: &std::path::Path| {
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
        if name.strip_suffix(".d").is_some_and(kept_beside) {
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
        let (mut least, mut protected) = (0, 0);
        for file in files {
            let text = std::fs::read_to_string(&file).map_err(unread(&file))?;
            for line in text.lines() {
                // Read as the claim `layers:workload_bounded` reads it, its
                // whitespace left out.
                let line: String = line.chars().filter(|c| !c.is_whitespace()).collect();
                let (held, value) = if let Some(value) = line.strip_prefix("MemoryMin=") {
                    (&mut least, value)
                } else if let Some(value) = line.strip_prefix("MemoryLow=") {
                    (&mut protected, value)
                } else {
                    continue;
                };
                *held = share(value).ok_or_else(|| Unkept::NoShare {
                    path: file.display().to_string(),
                    line: line.clone(),
                })?;
            }
        }
        sum += u64::from(least.max(protected));
    }
    u8::try_from(sum)
        .ok()
        .filter(|sum| *sum <= 100)
        .ok_or(Unkept::Above(sum))
}

/// A floor's or a protection's value as a whole percentage of the memory:
/// `<n>%` in decimal digits, no zero leading another, or `0`, which keeps
/// nothing.
fn share(value: &str) -> Option<u8> {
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{FLOOR_LEAST, FLOOR_MOST, HEADROOM_LEAST, Memory, PROCESS_COST, of};

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    /// What an image with a seat session keeps beside the base and the
    /// workload: `system.slice`'s 8 % and the logins' 30 % (decision 0152,
    /// amended 2026-12-26).
    const SEAT: u8 = 38;

    /// `bytes` in decimal megabytes, rounded to the nearest.
    fn megabytes(bytes: u64) -> u64 {
        (bytes + 500_000) / 1_000_000
    }

    /// `bytes` in hundredths of a gibibyte, rounded to the nearest.
    fn hundredths_of_a_gibibyte(bytes: u64) -> u64 {
        (bytes * 100 + GIB / 2) / GIB
    }

    /// Verifies: REQ-BOOT-210. Technique: example. Oracle: specification,
    /// decision 0152's table of the workload's bound (§4, amended
    /// 2026-12-26) -- each machine's bound without the slices a seat
    /// session keeps and with them, as the decision rounds them, and the
    /// kiosk's throttle at its least memory.
    #[test]
    fn the_workload_s_bound_is_decision_0152_s_table() {
        // The kiosk's least, 1 GiB, which the kernel counts as 972 MB, and
        // 1.25 GiB as measured.
        for (total, before, now) in [(972_488_704, 474, 104), (1_235_152_896, 618, 148)] {
            assert_eq!(megabytes(of(total, 0).most), before, "{total}");
            assert_eq!(megabytes(of(total, SEAT).most), now, "{total}");
        }
        assert_eq!(megabytes(of(972_488_704, SEAT).high), 55);
        for (gibibytes, before, now) in [
            (4, 200, 48),
            (8, 500, 196),
            (16, 1200, 592),
            (32, 2540, 1324),
        ] {
            let total = gibibytes * GIB;
            assert_eq!(
                hundredths_of_a_gibibyte(of(total, 0).most),
                before,
                "{gibibytes}"
            );
            assert_eq!(
                hundredths_of_a_gibibyte(of(total, SEAT).most),
                now,
                "{gibibytes}"
            );
        }
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// the breakwaits review's figures as decision 0152 §4 states them.
    ///
    /// A 1.25 GiB seat machine holds 163 tasks, a 16 GiB one 20,971 and
    /// 9,586 with a seat, and one whose throttle is nothing one.
    #[test]
    fn the_workload_holds_the_processes_half_of_its_throttle_holds() {
        assert_eq!(of(5 * GIB / 4, SEAT).tasks, 163);
        assert_eq!(of(16 * GIB, SEAT).tasks, 9_586);
        assert_eq!(of(16 * GIB, 0).tasks, 20_971);
        // No floor but the one systemd needs to read a bound at all: a
        // machine whose throttle is nothing holds one task there.
        assert_eq!(of(0, 0).tasks, 1);
        assert_eq!(of(16 * GIB, 100).tasks, 1);
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3 and §4: the floor's least and a quarter as room.
    #[test]
    fn a_machine_of_one_gibibyte_keeps_its_least_floor_and_a_quarter_as_room() {
        let one = of(GIB, 0);
        assert_eq!(one.floor, 128 * MIB);
        assert_eq!(one.swap, GIB / 8);
        assert_eq!(one.most, GIB - 128 * MIB - GIB / 4 - GIB / 8);
        assert_eq!(one.high, one.most - GIB / 20);
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3: an eighth, between 128 MiB and 1 GiB.
    #[test]
    fn the_floor_is_an_eighth_between_its_least_and_its_most() {
        assert_eq!(of(4 * GIB, 0).floor, 512 * MIB);
        assert_eq!(of(4 * GIB, 0).most, 4 * GIB - 512 * MIB - GIB - 512 * MIB);
        assert_eq!(of(16 * GIB, 0).floor, GIB);
        assert_eq!(of(256 * GIB, 0).floor, GIB);
        // The room is a twentieth where that is more than a gibibyte.
        assert_eq!(
            of(256 * GIB, 0).most,
            256 * GIB - GIB - 256 * GIB / 20 - 32 * GIB
        );
    }

    /// Technique: boundary value analysis -- the most memory a machine
    /// can say with the most a byte can keep. Oracle: the rule, a share
    /// beyond the whole being the whole, every byte kept and no workload.
    #[test]
    fn more_than_a_hundred_hundredths_kept_is_the_whole_even_on_the_most_memory() {
        for total in [u64::MAX, 64 * GIB] {
            let all = of(total, 100);
            assert_eq!(of(total, 101), all);
            assert_eq!(of(total, u8::MAX), all);
            assert_eq!(all.kept, total);
            assert_eq!((all.most, all.high, all.tasks), (0, 0, 1));
        }
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3: never more than a quarter.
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

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-210. Technique: property. Oracle: invariant.
        /// On any machine, with any share kept beside: the floor within its
        /// bounds and a quarter, the throttle below the bound, the floor,
        /// the bound and the swap within the memory, the bound leaving room
        /// for what is kept and the least room kept, and a bomb that fills
        /// the tasks below half the throttle.
        #[test]
        fn whatever_the_memory_the_floor_and_the_workload_s_bound_fit_in_it(
            total in prop_oneof![0..=64 * GIB, any::<u64>()],
            kept in 0_u8..=100,
        ) {
            let memory = of(total, kept);
            prop_assert_eq!(memory.total, total);
            prop_assert!(memory.floor <= total / 4);
            prop_assert!(memory.floor <= FLOOR_MOST);
            prop_assert!(total / 4 < FLOOR_LEAST || memory.floor >= FLOOR_LEAST);
            prop_assert!(memory.high <= memory.most);
            prop_assert!(memory.kept <= total);
            prop_assert!(memory.floor + memory.most + memory.swap <= total);
            prop_assert!(
                memory.most
                    <= total
                        .saturating_sub(memory.floor)
                        .saturating_sub(memory.swap)
                        .saturating_sub(memory.kept)
            );
            prop_assert!(HEADROOM_LEAST.min(total / 4) <= total - memory.floor - memory.most);
            prop_assert!(memory.tasks >= 1);
            prop_assert!(memory.tasks == 1 || memory.tasks * PROCESS_COST <= memory.high / 2);
        }

        /// Verifies: REQ-BOOT-210. Technique: property. Oracle: invariant.
        /// What the other slices keep is taken from the workload alone: the
        /// more they keep, the less its bound, and the base's floor and the
        /// swap the same.
        #[test]
        fn what_is_kept_beside_comes_out_of_the_workload_alone(
            total in 0..=1024 * GIB,
            kept in 0_u8..100,
        ) {
            let less = of(total, kept);
            let more = of(total, kept + 1);
            prop_assert!(more.most <= less.most);
            prop_assert!(more.kept >= less.kept);
            prop_assert_eq!(more.floor, less.floor);
            prop_assert_eq!(more.swap, less.swap);
        }
    }

    /// What the image's other slices keep, read from its drop-ins.
    mod what_is_kept {
        use crate::{UNITS, Unkept, kept, kept_beside};

        /// An image's root of the test's own, holding nothing yet.
        fn root() -> tempfile::TempDir {
            tempfile::Builder::new()
                .prefix("atomos-layer-memory-kept-")
                .tempdir()
                .expect("a directory of the test's own")
        }

        /// Writes each of `drop_ins`, a path under the image's units and its
        /// text, under `root`.
        fn declared(root: &std::path::Path, drop_ins: &[(&str, &str)]) {
            for (path, text) in drop_ins {
                let path = root.join(UNITS).join(path);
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
            let image = root();
            assert_eq!(kept(image.path()).ok(), Some(0), "no units, nothing kept");
            declared(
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
            declared(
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
                declared(image.path(), &[drop_in]);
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
            let unreadable = root();
            let units = unreadable.path().join(UNITS);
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
            use crate::share;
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
            let image = root();
            declared(
                image.path(),
                &[(
                    "user.slice.d/1.conf",
                    "  MemoryLow = 3 0 %  \nMemoryLow\n#MemoryMin=50%\nMemoryMinimum=9%\n",
                )],
            );
            assert_eq!(kept(image.path()).ok(), Some(30));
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
                assert!(kept_beside(unit), "{unit}");
            }
            for unit in [
                "base.slice",
                "workload.slice",
                "base-agent.slice",
                "user-.slice",
                "user-1000.slice",
                "-.slice",
                "ssh.service",
                "session-.scope",
                "user.slice.d",
            ] {
                assert!(!kept_beside(unit), "{unit}");
            }
        }
    }
}

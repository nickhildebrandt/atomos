// SPDX-License-Identifier: Apache-2.0

//! The memory of the layers on a machine of a given size (decision 0152):
//! the base's floor, the room kept beside it, and the workload's swap,
//! bound, throttle and tasks, worked out by one rule from what the machine
//! has, what the image's other slices keep of it, and what the machine
//! holds of its own while it runs ([`Own`]) -- and by the same rule the most
//! of ZFS's file cache, its share of the memory left once what the machine
//! runs has its share ([`cache_most`]), which `atomos-pools arc` writes at
//! every start and the claim `storage:arc` reads back.
//!
//! atomos-init lays these numbers over the two slices at every start, the
//! build reckons with them before any machine is known -- the least memory
//! whose workload holds what it declares, and its tasks -- the claims
//! `layers:floor` and `layers:workload_bounded` work them out again on the
//! machine from the same constants, and the kubelet of a cluster's member
//! reserves what the bound does not give its pods. Written in each, the
//! rule was two copies held equal by a test; here it is written once, a
//! leaf on nothing, so that PID 1 links it as the build does (CONTRIBUTING
//! §5d rule 28).
//!
//! ```
//! use atomos_layer_memory::of;
//!
//! // A machine of 4 GiB whose other slices keep nothing: an eighth for the
//! // base, a gibibyte and the workload's swap kept as room, half of it the
//! // workload's, throttled a twentieth below.
//! let memory = of(4 << 30, 0, 0);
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

/// The least most of ZFS's file cache, the ARC, in bytes: OpenZFS takes a
/// most only at 64 MiB and above (`MIN_ARC_MAX`, OpenZFS 2.4.5
/// `include/sys/arc.h`) and keeps its own, a larger one, below it.
pub const CACHE_LEAST: u64 = 64 << 20;

/// The ARC's floor, which OpenZFS 2.4.5 keeps where nothing sets
/// `zfs_arc_min`, as atomos does not, is one part of the memory in this many
/// (`arc_c_min`, `module/zfs/arc.c`; measurement 0240), and never less than
/// [`CACHE_FLOOR_LEAST`].
pub const CACHE_FLOOR_PARTS: u64 = 32;

/// The least the ARC's floor is: twice its largest block, 32 MiB.
pub const CACHE_FLOOR_LEAST: u64 = 32 << 20;

/// What a machine's own services, its system and its kernel hold of its
/// memory while it runs, beside its workload (decision 0152 §5, amended
/// 2026-12-27): the requirements' measured model of it
/// (`atomos_config::requirements::own`), which the image carries
/// ([`Own::text`]) for `atomos-init` to reckon on the machine it starts on
/// ([`Own::within`]) -- the reserve the workload's bound leaves, where it is
/// more than the base's floor and the room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    /// What they hold whatever the memory, in bytes: the rest of the
    /// machine's and every part's that peaks while it runs.
    pub held: u64,
    /// The shares of the installed memory they keep besides, each a part
    /// of it in so many and at least so many bytes: the rest's growth with
    /// the memory, and the ARC's floor on a machine with a pool.
    pub kept: Vec<(u64, u64)>,
    /// What they hold besides where the installed memory is more than the
    /// first number, in bytes: the second.
    pub above: (u64, u64),
    /// What the kernel keeps of the installed memory before `MemTotal`:
    /// so many bytes, so many 2048ths of it, and so many bytes more above
    /// [`Own::above`]'s first number.
    pub before: (u64, u64, u64),
}

impl Own {
    /// The installed memory of a machine whose `MemTotal` is `total` bytes:
    /// what the kernel keeps before `MemTotal` added back -- of each whole
    /// 2048 bytes installed it keeps [`Own::before`]'s second number, so the
    /// `MemTotal` counts `2048 - parts` of them, and of the rest, which is
    /// less than 2048, all. Where several sizes give the `MemTotal`, the one
    /// whose own hold the most within it: above [`Own::above`]'s size
    /// rather than below it, as they hold more there than the kernel's
    /// bounce buffers take, and the least size otherwise, as of each byte
    /// more installed they hold a share alone, and all of it lies before
    /// `MemTotal`.
    #[must_use]
    pub fn installed(&self, total: u64) -> u64 {
        let (bytes, parts, bounced) = self.before;
        let parts = parts.min(2047);
        let counted = 2048 - parts;
        // Each size whose `MemTotal` it is, the least first: `blocks` whole
        // 2048 bytes and the rest, or, where the rest is less than what the
        // kernel keeps of a whole one, a whole one fewer and the rest more.
        let back = |plus: u64| {
            let whole = total.saturating_add(bytes).saturating_add(plus);
            let (blocks, rest) = (whole / counted, whole % counted);
            let installed = blocks.saturating_mul(2048).saturating_add(rest);
            let fewer = (rest < parts && blocks > 0).then(|| installed - parts);
            fewer.into_iter().chain([installed])
        };
        // Read as a machine above the size first: where a `MemTotal` could
        // be either's, its own hold more there than on the smaller one.
        back(bounced)
            .find(|installed| *installed > self.above.0)
            .or_else(|| back(0).next())
            .unwrap_or(total)
    }

    /// What they hold of a machine of `installed` bytes, as the
    /// requirements count it: what they hold whatever the memory, each
    /// share of it, and what they hold above [`Own::above`]'s size.
    #[must_use]
    pub fn of_installed(&self, installed: u64) -> u64 {
        let shares = self.kept.iter().fold(0_u64, |sum, &(parts, least)| {
            sum.saturating_add(least.max(installed.div_ceil(parts.max(1))))
        });
        let above = if installed > self.above.0 {
            self.above.1
        } else {
            0
        };
        self.held.saturating_add(shares).saturating_add(above)
    }

    /// What they hold within a `MemTotal` of `total` bytes: what they hold
    /// of the memory installed ([`Own::installed`], [`Own::of_installed`])
    /// less what the kernel keeps of it before `MemTotal`, which is never
    /// counted there.
    #[must_use]
    pub fn within(&self, total: u64) -> u64 {
        let installed = self.installed(total);
        self.of_installed(installed)
            .saturating_sub(installed.saturating_sub(total))
    }

    /// The text the image carries of it, below its header, which
    /// `atomos-init` reads back (`atomos_init_interface::layers::read_own`):
    /// a line for each number, its word first -- `held`, `kept` for each
    /// share, `above` and `before` -- in decimal.
    #[must_use]
    pub fn text(&self) -> String {
        use std::fmt::Write as _;
        let mut text = format!("held {}\n", self.held);
        for (parts, least) in &self.kept {
            let _ = writeln!(text, "kept {parts} {least}");
        }
        let _ = writeln!(text, "above {} {}", self.above.0, self.above.1);
        let _ = writeln!(
            text,
            "before {} {} {}",
            self.before.0, self.before.1, self.before.2
        );
        text
    }
}

/// The memory of the layers on one machine, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    /// What the machine has.
    pub total: u64,
    /// The base's floor (`MemoryMin=`).
    pub floor: u64,
    /// What the image's slices beside the base and the workload keep.
    pub kept: u64,
    /// What the machine holds of its own within its memory
    /// ([`Own::within`]).
    pub own: u64,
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
/// slices beside the base and the workload keep `kept` percent of it and
/// which holds `own` bytes of its own within it ([`Own::within`]):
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
///   whole beside it: what the compressed swap holds of it takes as much of
///   the memory as it held, where the workload chose what does not
///   compress;
/// - **what the other slices keep**: `kept` hundredths of the memory, a
///   protection the workload's bound does not leave room for being none
///   (measurement 0412) -- a hundred at the most, the whole of it;
/// - **what the machine holds of its own**, `own`: where it is more than
///   the floor, the room and what the other slices keep together, which
///   protect it, it is what the workload's bound leaves instead of them --
///   on the flagship router of 1.25 GiB the floor and the room left 463 MB
///   for all of it, which the machine's own measured 679 MB did not fit
///   in, and the kernel's killer took the base's resolver and DHCP server
///   (decision 0152 §5, amended 2026-12-27);
/// - **the workload's bound**: the memory less the greater of what the
///   floor, the room and the other slices keep together and what the
///   machine holds of its own, and less the workload's swap whole
///   ([`bound`]), none where they leave nothing;
/// - **its throttle**: a twentieth of the memory below its bound, so that a
///   workload filling the memory is reclaimed and slowed before anything is
///   killed (measurement 0140);
/// - **its tasks**: as many processes as half of its throttle holds, and
///   one at the least.
#[must_use]
pub fn of(total: u64, kept: u8, own: u64) -> Memory {
    let Reckoned {
        floor,
        kept,
        swap,
        most,
        ..
    } = reckoned(total, kept, own);
    let most = most.unwrap_or(0);
    let high = most.saturating_sub(total / THROTTLE_PARTS);
    Memory {
        total,
        floor,
        kept,
        own,
        high,
        most,
        swap,
        // One at the least: systemd reads `TasksMax=0` as no bound at all.
        tasks: (high / TASKS_OF_THE_THROTTLE / PROCESS_COST).max(1),
    }
}

/// The least memory the kubelet of a member of a site's cluster keeps free,
/// in bytes, evicting pods below it: its own default, 100 MiB.
pub const KUBELET_FREE_LEAST: u64 = 100 << 20;

/// The kubelet of a member keeps one part in this many of the memory free,
/// and [`KUBELET_FREE_LEAST`] at the least.
pub const KUBELET_FREE_PARTS: u64 = 20;

/// What the kubelet of a member of a site's cluster gives its pods
/// ([`pods`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pods {
    /// The memory that is not the workload's, in bytes, less what the
    /// kubelet keeps free (`system-reserved`'s `memory`).
    pub reserved: u64,
    /// The memory the kubelet keeps free, in bytes (`eviction-hard`).
    pub free: u64,
    /// The memory it bounds the pods' group at, in bytes: the machine's
    /// less what it reserves and k3s's own.
    pub memory: u64,
    /// The most tasks that memory holds: as many processes as half of it
    /// holds, each at [`PROCESS_COST`], as the workload's bound of tasks
    /// does of its throttle -- none where it is less than one.
    pub tasks: u64,
}

/// What the kubelet of a member of a site's cluster gives its pods on a
/// machine of `total` bytes, as [`of`] lays the workload's slice they and
/// k3s share, where k3s keeps `k3s` bytes for itself (`kube-reserved`'s
/// `memory`, decisions 0148 and 0152 §4 as amended 2026-12-31): it reserves
/// what is not the workload's, less what it keeps free, which it counts
/// apart -- so that it leaves the pods and k3s together what the
/// workload's slice holds -- and the pods' group holds what k3s's own
/// leaves of that, and no more tasks than half of it holds of a fork
/// bomb's processes. On the smallest member k3s's own leaves the pods so
/// little that the workload's tasks would outlast their memory.
///
/// ```
/// use atomos_layer_memory::{PROCESS_COST, of, pods};
///
/// // A member of 4 GiB, whose k3s keeps 836 MiB for itself.
/// let given = pods(4 << 30, 0, 0, 836 << 20);
/// let laid = of(4 << 30, 0, 0);
/// assert_eq!(given.reserved + given.free, (4 << 30) - laid.most);
/// assert_eq!(given.memory, laid.most + given.free - (836 << 20));
/// assert_eq!(given.tasks, given.memory / 2 / PROCESS_COST);
/// ```
#[must_use]
pub fn pods(total: u64, kept: u8, own: u64, k3s: u64) -> Pods {
    let laid = of(total, kept, own);
    let free = (total / KUBELET_FREE_PARTS).max(KUBELET_FREE_LEAST);
    let reserved = total.saturating_sub(laid.most).saturating_sub(free);
    let memory = total.saturating_sub(reserved).saturating_sub(k3s);
    Pods {
        reserved,
        free,
        memory,
        tasks: memory / TASKS_OF_THE_THROTTLE / PROCESS_COST,
    }
}

/// The workload's bound on a machine of `total` bytes, as [`of`] works it
/// out: `None` where the greater of what the floor, the room and the other
/// slices keep and what the machine holds of its own, with the workload's
/// swap, are more than its memory, and the bound would be less than
/// nothing -- which [`of`] lays as nothing, and the build refuses for every
/// size an image starts on (`atomos_config::requirements`).
#[must_use]
pub fn bound(total: u64, kept: u8, own: u64) -> Option<u64> {
    reckoned(total, kept, own).most
}

/// The parts of [`of`]'s rule a machine's bound is worked out of.
struct Reckoned {
    /// The base's floor.
    floor: u64,
    /// What the other slices keep.
    kept: u64,
    /// The workload's swap.
    swap: u64,
    /// The workload's bound, where there is one ([`bound`]).
    most: Option<u64>,
    /// What the machine keeps beside the workload: the greater of what the
    /// floor, the room and the other slices keep together and what it
    /// holds of its own.
    reserve: u64,
}

/// The memory left on a machine of `total` bytes once what it runs has its
/// share, as [`of`] reckons what it keeps: the memory less the greater of
/// what the floor, the room and the other slices keep together and what the
/// machine holds of its own -- the workload's bound and its swap, which the
/// workload grows into and the file cache yields to (`file_cache`, Q-518).
/// Nought where it keeps all of it.
#[must_use]
pub fn left(total: u64, kept: u8, own: u64) -> u64 {
    total.saturating_sub(reckoned(total, kept, own).reserve)
}

/// The most of ZFS's file cache on a machine of `total` bytes that keeps
/// `kept` percent beside the base and the workload and holds `own` of its
/// own ([`of`]), where its configuration gives the cache `share` percent:
/// that share of the memory [`left`] once what the machine runs has its
/// share -- so that the cache at its most and the machine's own together
/// never hold more than the memory, and the cache, which OpenZFS holds
/// outside every slice, does not take from the kernel the free memory the
/// machine's own allocations are made from (measurement 0609: on the
/// office's gateway of 1.25 GiB half of all the memory, 589 MiB, beside the
/// 679 MB of its own, filled the memory whenever its pool was written, and
/// every allocation of the base reclaimed for itself) -- and never below
/// what OpenZFS takes ([`CACHE_LEAST`]) nor at or below its floor
/// ([`CACHE_FLOOR_PARTS`], [`CACHE_FLOOR_LEAST`]), a page above the greater
/// of them where the share is less: a most OpenZFS ignores would leave it
/// its own, larger one. A share above a hundred is the whole.
#[must_use]
pub fn cache_most(total: u64, kept: u8, own: u64, share: u8) -> u64 {
    const PAGE: u64 = 4096;
    let left = left(total, kept, own);
    let share = u64::from(share.min(100));
    let shared = left / 100 * share + left % 100 * share / 100;
    let floor = (total / CACHE_FLOOR_PARTS).max(CACHE_FLOOR_LEAST);
    shared.max(CACHE_LEAST).max(floor.saturating_add(PAGE))
}

/// [`of`]'s parts on a machine of `total` bytes.
fn reckoned(total: u64, kept: u8, own: u64) -> Reckoned {
    let quarter = total / 4;
    let floor = (total / FLOOR_PARTS)
        .clamp(FLOOR_LEAST, FLOOR_MOST)
        .min(quarter);
    let swap = total / SWAP_PARTS;
    let headroom = (total / HEADROOM_PARTS).max(HEADROOM_LEAST.min(quarter));
    // A hundredth of the memory at a time, and never more than a hundred of
    // them, so that no product overflows.
    let kept = u64::from(kept.min(100));
    let kept = total / 100 * kept + total % 100 * kept / 100;
    // What the floor, the room and the other slices keep are protections of
    // what the machine holds of its own: the greater of the two is left.
    let reserve = floor.saturating_add(headroom).saturating_add(kept).max(own);
    let most = total
        .checked_sub(reserve)
        .and_then(|left| left.checked_sub(swap));
    Reckoned {
        floor,
        kept,
        swap,
        most,
        reserve,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        CACHE_FLOOR_LEAST, CACHE_FLOOR_PARTS, CACHE_LEAST, FLOOR_LEAST, FLOOR_MOST, HEADROOM_LEAST,
        KUBELET_FREE_LEAST, Memory, Own, PROCESS_COST, TASKS_OF_THE_THROTTLE, bound, cache_most,
        left, of, pods,
    };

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
            assert_eq!(megabytes(of(total, 0, 0).most), before, "{total}");
            assert_eq!(megabytes(of(total, SEAT, 0).most), now, "{total}");
        }
        assert_eq!(megabytes(of(972_488_704, SEAT, 0).high), 55);
        for (gibibytes, before, now) in [
            (4, 200, 48),
            (8, 500, 196),
            (16, 1200, 592),
            (32, 2540, 1324),
        ] {
            let total = gibibytes * GIB;
            assert_eq!(
                hundredths_of_a_gibibyte(of(total, 0, 0).most),
                before,
                "{gibibytes}"
            );
            assert_eq!(
                hundredths_of_a_gibibyte(of(total, SEAT, 0).most),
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
        assert_eq!(of(5 * GIB / 4, SEAT, 0).tasks, 163);
        assert_eq!(of(16 * GIB, SEAT, 0).tasks, 9_586);
        assert_eq!(of(16 * GIB, 0, 0).tasks, 20_971);
        // No floor but the one systemd needs to read a bound at all: a
        // machine whose throttle is nothing holds one task there.
        assert_eq!(of(0, 0, 0).tasks, 1);
        assert_eq!(of(16 * GIB, 100, 0).tasks, 1);
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3 and §4: the floor's least and a quarter as room.
    #[test]
    fn a_machine_of_one_gibibyte_keeps_its_least_floor_and_a_quarter_as_room() {
        let one = of(GIB, 0, 0);
        assert_eq!(one.floor, 128 * MIB);
        assert_eq!(one.swap, GIB / 8);
        assert_eq!(one.most, GIB - 128 * MIB - GIB / 4 - GIB / 8);
        assert_eq!(one.high, one.most - GIB / 20);
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3: an eighth, between 128 MiB and 1 GiB.
    #[test]
    fn the_floor_is_an_eighth_between_its_least_and_its_most() {
        assert_eq!(of(4 * GIB, 0, 0).floor, 512 * MIB);
        assert_eq!(
            of(4 * GIB, 0, 0).most,
            4 * GIB - 512 * MIB - GIB - 512 * MIB
        );
        assert_eq!(of(16 * GIB, 0, 0).floor, GIB);
        assert_eq!(of(256 * GIB, 0, 0).floor, GIB);
        // The room is a twentieth where that is more than a gibibyte.
        assert_eq!(
            of(256 * GIB, 0, 0).most,
            256 * GIB - GIB - 256 * GIB / 20 - 32 * GIB
        );
    }

    /// Technique: boundary value analysis -- the most memory a machine
    /// can say with the most a byte can keep. Oracle: the rule, a share
    /// beyond the whole being the whole, every byte kept and no workload.
    #[test]
    fn more_than_a_hundred_hundredths_kept_is_the_whole_even_on_the_most_memory() {
        for total in [u64::MAX, 64 * GIB] {
            let all = of(total, 100, 0);
            assert_eq!(of(total, 101, 0), all);
            assert_eq!(of(total, u8::MAX, 0), all);
            assert_eq!(all.kept, total);
            assert_eq!((all.most, all.high, all.tasks), (0, 0, 1));
        }
    }

    /// Verifies: REQ-BOOT-210. Technique: boundary. Oracle: specification,
    /// decision 0152 §3: never more than a quarter.
    #[test]
    fn a_machine_too_small_for_the_least_floor_gives_the_base_a_quarter() {
        let small = of(256 * MIB, 0, 0);
        assert_eq!(small.floor, 64 * MIB);
        assert_eq!(small.most, 256 * MIB - 64 * MIB - 64 * MIB - 32 * MIB);
        assert_eq!(
            of(0, 0, 0),
            Memory {
                total: 0,
                floor: 0,
                kept: 0,
                own: 0,
                high: 0,
                most: 0,
                swap: 0,
                tasks: 1
            }
        );
    }

    /// Verifies: REQ-BOOT-220. Technique: boundary value, at the flagship's
    /// `MemTotal`. Oracle: the rule worked out apart, by hand in Python, for
    /// 700 MB held and a 39th of the memory: 1,342,064,763 bytes installed,
    /// 627,590,162 of its own within 1,235,243,008, a bound of 453,247,470
    /// and 682 tasks -- where the floor with the room alone left
    /// 617,621,504.
    #[test]
    fn the_workload_s_bound_leaves_what_the_machine_holds_of_its_own() {
        let own = Own {
            held: 700_000_000,
            kept: vec![(39, 0)],
            above: (2 * GIB, 148_897_792),
            before: (80 * MIB, 35, 64 * MIB),
        };
        let flagship = 1_235_243_008;
        assert_eq!(own.installed(flagship), 1_342_064_763);
        assert_eq!(own.within(flagship), 627_590_162);
        let memory = of(flagship, 0, own.within(flagship));
        assert_eq!(memory.own, 627_590_162);
        assert_eq!(memory.most, 453_247_470);
        assert_eq!(memory.tasks, 682);
        assert_eq!(bound(flagship, 0, memory.own), Some(memory.most));
        assert_eq!(of(flagship, 0, 0).most, 617_621_504);
        // Where it holds less than the floor and the room, the rule is as
        // it was.
        assert_eq!(
            of(16 * GIB, 0, own.within(16 * GIB)).most,
            of(16 * GIB, 0, 0).most
        );
        // Where its own, the swap and the slices' share are more than the
        // memory, there is no bound, and nothing is laid.
        assert_eq!(bound(flagship, 100, memory.own), None);
        assert_eq!(of(flagship, 100, memory.own).most, 0);
        // Nothing held reads as nothing.
        let nothing = Own {
            held: 0,
            kept: Vec::new(),
            above: (u64::MAX, 0),
            before: (0, 0, 0),
        };
        assert_eq!(nothing.within(flagship), 0);
        // Shares summed, a part rounded up and its least kept.
        let shared = Own {
            held: 0,
            kept: vec![(3, 0), (1 << 40, 5)],
            above: (u64::MAX, 7),
            before: (0, 0, 0),
        };
        assert_eq!(shared.of_installed(10), 4 + 5);
        assert_eq!(shared.installed(10), 10);
        // And the image carries it a word for each number.
        assert_eq!(
            own.text(),
            "held 700000000\nkept 39 0\nabove 2147483648 148897792\nbefore 83886080 35 67108864\n"
        );
    }

    /// Verifies: REQ-STORAGE-156. Technique: example, at the flagship's
    /// `MemTotal` and at 16 GiB with and without a seat session. Oracle: the
    /// rule worked out apart, by hand in Python: on the office's gateway of
    /// 1.25 GiB, 679 MB of its own (decision 0152's table) leave 556,152,896
    /// bytes, half of them 278,076,448 -- where half of all the memory was
    /// 617,576,448; at 16 GiB the floor and the room leave 15,032,385,536,
    /// and with a seat's 38 % kept 8,504,035,247. Escape: ESC-133.
    #[test]
    fn the_file_cache_s_share_is_of_the_memory_left_once_the_machine_s_own_has_its_share() {
        let flagship = 1_235_152_896;
        assert_eq!(left(flagship, 0, 679_000_000), 556_152_896);
        assert_eq!(cache_most(flagship, 0, 679_000_000, 50), 278_076_448);
        assert_eq!(left(16 * GIB, 0, 0), 15_032_385_536);
        assert_eq!(cache_most(16 * GIB, 0, 0, 50), 7_516_192_768);
        assert_eq!(left(16 * GIB, SEAT, 0), 8_504_035_247);
        assert_eq!(cache_most(16 * GIB, SEAT, 0, 50), 4_252_017_623);
        // What the machine keeps beside the workload is the floor and the
        // room where its own is less: the same left for none as for a byte.
        assert_eq!(left(16 * GIB, 0, 1), left(16 * GIB, 0, 0));
    }

    /// Verifies: REQ-STORAGE-156. Technique: boundary value analysis, the
    /// most OpenZFS ignores and the floor it keeps. Oracle: OpenZFS 2.4.5's
    /// `MIN_ARC_MAX` (64 MiB) and `arc_c_min` (a 32nd of the memory, 32 MiB
    /// at the least), a most at or below either being one it does not take.
    #[test]
    fn the_file_cache_s_most_is_one_openzfs_takes() {
        const PAGE: u64 = 4096;
        // A machine whose own take all: OpenZFS's least most.
        assert_eq!(cache_most(GIB, 0, GIB, 50), CACHE_LEAST);
        assert_eq!(left(GIB, 0, 2 * GIB), 0);
        // A share whose part is below the floor: a page above the floor.
        assert_eq!(
            cache_most(16 * GIB, 0, 0, 1),
            16 * GIB / CACHE_FLOOR_PARTS + PAGE
        );
        // The floor's least, where a 32nd is less, below OpenZFS's least
        // most, which is then the most.
        const { assert!(CACHE_FLOOR_LEAST + PAGE < CACHE_LEAST) };
        assert_eq!(cache_most(GIB / 2, 0, 0, 1), CACHE_LEAST);
        // A share above a hundred is the whole of what is left.
        assert_eq!(
            cache_most(16 * GIB, 0, 0, u8::MAX),
            cache_most(16 * GIB, 0, 0, 100)
        );
        assert_eq!(cache_most(16 * GIB, 0, 0, 100), left(16 * GIB, 0, 0));
        // Nothing at all: the least most.
        assert_eq!(cache_most(0, 0, 0, 50), CACHE_LEAST);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-STORAGE-156. Technique: property. Oracle:
        /// invariant. On any machine, whatever it keeps and holds of its
        /// own and whatever the share: the cache's most is one OpenZFS
        /// takes, above its floor and at least its least most; it grows
        /// with the share; and where the share's part is that most, the
        /// cache at its most and what the machine keeps beside the workload
        /// hold no more than the memory.
        #[test]
        fn the_file_cache_at_its_most_fits_beside_what_the_machine_keeps(
            total in prop_oneof![0..=1024 * GIB, any::<u64>()],
            kept in 0_u8..=100,
            own in prop_oneof![Just(0), 0..=64 * GIB],
            share in 1_u8..=100,
        ) {
            let most = cache_most(total, kept, own, share);
            prop_assert!(most >= CACHE_LEAST);
            prop_assert!(most > (total / CACHE_FLOOR_PARTS).max(CACHE_FLOOR_LEAST));
            prop_assert!(most >= cache_most(total, kept, own, share - 1));
            let reserve = total - left(total, kept, own);
            prop_assert!(reserve >= own.min(total));
            let floored = (total / CACHE_FLOOR_PARTS).max(CACHE_FLOOR_LEAST) + 4096;
            prop_assert!(
                most == CACHE_LEAST.max(floored) || most.saturating_add(reserve) <= total
            );
        }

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
            own in prop_oneof![Just(0), 0..=64 * GIB],
        ) {
            let memory = of(total, kept, own);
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
            // What the machine holds of its own is left beside the bound
            // and the swap, where there is a bound at all.
            prop_assert!(memory.most == 0 || memory.most + memory.swap + own <= total);
            prop_assert_eq!(bound(total, kept, own).unwrap_or(0), memory.most);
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
            let less = of(total, kept, 0);
            let more = of(total, kept + 1, 0);
            prop_assert!(more.most <= less.most);
            prop_assert!(more.kept >= less.kept);
            prop_assert_eq!(more.floor, less.floor);
            prop_assert_eq!(more.swap, less.swap);
        }

        /// Verifies: REQ-BOOT-225. Technique: property. Oracle: invariant.
        /// Whatever the member and k3s's own: what the kubelet reserves,
        /// keeps free and gives the pods is no more than the machine, the
        /// pods and k3s together hold the workload's bound and what is kept
        /// free, and the pods' tasks fill no more than half of their memory.
        #[test]
        fn the_pods_are_given_the_workload_s_bound_less_k3s_s_own(
            total in prop_oneof![0..=64 * GIB, any::<u64>()],
            kept in 0_u8..=100,
            own in prop_oneof![Just(0), 0..=64 * GIB],
            k3s in prop_oneof![Just(0), 0..=4 * GIB],
        ) {
            let given = pods(total, kept, own, k3s);
            let laid = of(total, kept, own);
            prop_assert!(given.free >= KUBELET_FREE_LEAST);
            prop_assert!(given.reserved <= total);
            prop_assert!(given.memory <= total - given.reserved);
            prop_assert!(given.memory <= (laid.most + given.free).saturating_sub(k3s));
            prop_assert!(given.reserved + given.free >= total - laid.most);
            prop_assert!(given.tasks * TASKS_OF_THE_THROTTLE * PROCESS_COST <= given.memory);
            // k3s's own is the pods' loss alone.
            let none = pods(total, kept, own, 0);
            prop_assert_eq!(none.reserved, given.reserved);
            prop_assert_eq!(none.memory.saturating_sub(k3s), given.memory);
        }
    }
}

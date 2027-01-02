// SPDX-License-Identifier: MIT OR Apache-2.0

//! The evaluators of the runtime entries: one function a check, which
//! takes what the check's inputs are -- as its readers give them, in their
//! own units -- derives the reading in the base unit its rule judges, and
//! raises its entry judged. Each is the one place its entry is raised; the
//! agent and `atomos status` are to call them (decision 0302). They read
//! nothing: what is read, and when, is the caller's.
//!
//! Each takes its reading as `Option`: `None` where its source could not
//! be read, judged unknown with the check's own text of what to do then,
//! so that no caller says a reading it does not have. An input that makes
//! no reading -- a whole of nought, a part above its whole, a period of
//! nought -- is judged unknown too, never guessed.

use std::time::{Duration, SystemTime};

use super::entries::{
    BACKUP_LATE, BATTERY_LOW, CERTIFICATE_EXPIRING, CLOCK_OFFSET, CURRENT_ALARM, ESP_CARRIED_TWICE,
    FAN_ALARM, FILE_SYSTEM_ROOM, INTRUSION_DETECTED, IO_PRESSURE, MEMORY_ERRORS_CORRECTED,
    MEMORY_ERRORS_UNCORRECTED, MEMORY_PRESSURE, POD_TASKS_AT_BOUND, POOL_HEALTH, POOL_ROOM,
    PROJECT_RESOLVER_UNREACHED, SENSOR_ALARM, TEMPERATURE_HIGH, TEMPERATURE_LOW, UNIT_FAILED,
    UNIT_RESTARTING, VOLTAGE_ALARM,
};
use super::{Exact, Judged, Marked, Observed};
use crate::Entry;
use crate::status::Verdict;

/// A share as a reading: unknown where there is none, or where the part
/// is above its whole, which no share is.
fn share(part: u64, whole: u64) -> Observed<'static> {
    Exact::ratio(part, whole)
        .filter(|share| *share <= Exact::whole(1))
        .map_or(Observed::Unreadable, Observed::Exact)
}

/// The share of time stalled within a window, to the microsecond: unknown
/// for a window shorter than one, and for a stall longer than its window.
fn stalled_share(stalled: Duration, within: Duration) -> Observed<'static> {
    let micros = |duration: Duration| u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
    share(micros(stalled), micros(within))
}

/// Whole seconds from `earlier` to `later`, negative where `later` comes
/// first; a part of a second is not counted, which says a time left a
/// moment shorter than it is.
fn seconds_between(earlier: SystemTime, later: SystemTime) -> Observed<'static> {
    let seconds = match later.duration_since(earlier) {
        Ok(apart) => i64::try_from(apart.as_secs()).ok(),
        Err(before) => i64::try_from(before.duration().as_secs())
            .ok()
            .map(i64::wrapping_neg),
    };
    seconds.map_or(Observed::Unreadable, |seconds| {
        Observed::Exact(Exact::whole(seconds))
    })
}

/// `pool-room`: a pool whose datasets hold `held` bytes -- its root
/// dataset's `used` less the headroom's reservation and less what every
/// reservation keeps unwritten, what no dataset lists, a receive's hidden
/// clone or what a destroy still frees, counted held --, whose reservations
/// keep `promised` bytes unwritten, each for its own dataset, and whose
/// root dataset says `available` beside them, read as `(held, promised,
/// available)`: the larger of two shares, as the room watch fails at
/// either (`atomos_zfs_model::state::Filled`) -- what is held of what is
/// held and available (`Filled::percent`), and what the reservations keep
/// of all three (`Filled::promised_percent`), the room of a pool too small
/// for what it keeps. Never the share of the pool's blocks written
/// (measurement 0203) nor the root's `used` whole, which counts each
/// reservation whole. A room of nought, a room past what a number of bytes
/// says (`u64`) and a part past what a share's part holds (`i64`) are
/// unknown.
#[must_use]
pub fn pool_room(pool: &str, read: Option<(u64, u64, u64)>) -> Judged {
    let observed = read.map_or(Observed::Unreadable, |(held, promised, available)| {
        let Some(room) = held.checked_add(available) else {
            return Observed::Unreadable;
        };
        let Some(whole) = room.checked_add(promised) else {
            return Observed::Unreadable;
        };
        let kept = Exact::ratio(promised, whole);
        // Nothing held and nothing available: the reservations keep it
        // whole, which their share alone says.
        let taken = if room == 0 {
            kept
        } else {
            Exact::ratio(held, room)
        };
        taken
            .zip(kept)
            .map_or(Observed::Unreadable, |(taken, kept)| {
                Observed::Exact(taken.max(kept))
            })
    });
    Judged::of(&POOL_ROOM, Some(pool), &observed)
}

/// `pool-health`: a pool in the state ZFS names `state`.
#[must_use]
pub fn pool_health(pool: &str, state: Option<&str>) -> Judged {
    let observed = state.map_or(Observed::Unreadable, Observed::State);
    Judged::of(&POOL_HEALTH, Some(pool), &observed)
}

/// `file-system-room`: the file system mounted at `mount`, of `size` bytes,
/// `available` of them still available to write, read as `(available,
/// size)`.
#[must_use]
pub fn file_system_room(mount: &str, read: Option<(u64, u64)>) -> Judged {
    let observed = read.map_or(Observed::Unreadable, |(available, size)| {
        share(available, size)
    });
    Judged::of(&FILE_SYSTEM_ROOM, Some(mount), &observed)
}

/// `certificate-expiring`: the certificate for `name`, which ends at
/// `not_after`, at `now`.
#[must_use]
pub fn certificate_expiring(name: &str, not_after: Option<SystemTime>, now: SystemTime) -> Judged {
    let observed = not_after.map_or(Observed::Unreadable, |not_after| {
        seconds_between(now, not_after)
    });
    Judged::of(&CERTIFICATE_EXPIRING, Some(name), &observed)
}

/// `backup-late`: the backup `name`, asked for `every` so long, whose last
/// good copy was made at `last_good` -- for one that has never made a copy,
/// when it was first asked for -- at `now`. A last copy from the future is
/// fine: the age the record states is no later than now.
#[must_use]
pub fn backup_late(
    name: &str,
    last_good: Option<SystemTime>,
    every: Duration,
    now: SystemTime,
) -> Judged {
    let nanoseconds = |duration: Duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
    let observed = last_good.map_or(Observed::Unreadable, |last_good| {
        let age = now.duration_since(last_good).unwrap_or_default();
        share_of_periods(nanoseconds(age), nanoseconds(every))
    });
    Judged::of(&BACKUP_LATE, Some(name), &observed)
}

/// An age in periods: unknown for a period of nought. Unlike a share, it
/// may pass one.
fn share_of_periods(age: u64, every: u64) -> Observed<'static> {
    Exact::ratio(age, every).map_or(Observed::Unreadable, Observed::Exact)
}

/// `clock-offset`: the clock `offset` nanoseconds from its time sources,
/// either way.
#[must_use]
pub fn clock_offset(offset: Option<i64>) -> Judged {
    let observed = offset
        .and_then(|offset| {
            let apart = i64::try_from(offset.unsigned_abs()).unwrap_or(i64::MAX);
            Exact::fraction(apart, 1_000_000_000)
        })
        .map_or(Observed::Unreadable, Observed::Exact);
    Judged::of(&CLOCK_OFFSET, None, &observed)
}

/// `memory-pressure`: every task stalled on memory for `stalled` of
/// `within` -- the change of the kernel's `full` total over a window, or
/// its average times the window.
#[must_use]
pub fn memory_pressure(stalled: Option<Duration>, within: Duration) -> Judged {
    let observed = stalled.map_or(Observed::Unreadable, |stalled| {
        stalled_share(stalled, within)
    });
    Judged::of(&MEMORY_PRESSURE, None, &observed)
}

/// `io-pressure`: every task stalled on input and output for `stalled` of
/// `within`, as [`memory_pressure`] reads its own.
#[must_use]
pub fn io_pressure(stalled: Option<Duration>, within: Duration) -> Judged {
    let observed = stalled.map_or(Observed::Unreadable, |stalled| {
        stalled_share(stalled, within)
    });
    Judged::of(&IO_PRESSURE, None, &observed)
}

/// `battery-low`: the batteries at `percent` of their capacity, the machine
/// running on them where `on_battery`. Off its batteries -- on mains, or a
/// machine with none -- nothing is at risk: fine, whatever the charge is or
/// whether it was read. On them, a charge past a hundred is no reading.
#[must_use]
pub fn battery_low(percent: Option<u8>, on_battery: bool) -> Judged {
    let observed = percent.map_or(Observed::Unreadable, |percent| {
        share(u64::from(percent), 100)
    });
    let judged = Judged::of(&BATTERY_LOW, None, &observed);
    if on_battery {
        judged
    } else {
        Judged {
            verdict: Verdict::Fine,
            remedy: None,
            ..judged
        }
    }
}

/// `temperature-high`: the sensor `sensor`, its reading and its marks.
/// None where the sensor states no mark and raised no alarm: absent, for
/// the reason its rule's [`Marks::unmarked`](super::Marks::unmarked)
/// says, as nothing says what is too hot for it -- never judged fine.
#[must_use]
pub fn temperature_high(sensor: &str, marked: Option<Marked>) -> Option<Judged> {
    let observed = marked.map_or(Observed::Unreadable, Observed::Marked);
    let judged = Judged::of(&TEMPERATURE_HIGH, Some(sensor), &observed);
    // A reading the marks judge unknown is one that states no mark.
    (marked.is_none() || judged.verdict != Verdict::Unknown).then_some(judged)
}

/// `temperature-low`: the sensor `sensor`, its reading and its low marks
/// -- its low mark as the warning mark, its lower critical mark as the
/// critical one. None where the sensor states no low mark and raised no
/// alarm: absent, as nothing says what is too cold for it -- never judged
/// fine.
#[must_use]
pub fn temperature_low(sensor: &str, marked: Option<Marked>) -> Option<Judged> {
    let observed = marked.map_or(Observed::Unreadable, Observed::Marked);
    let judged = Judged::of(&TEMPERATURE_LOW, Some(sensor), &observed);
    // A reading the marks judge unknown is one that states no mark.
    (marked.is_none() || judged.verdict != Verdict::Unknown).then_some(judged)
}

/// An alarm of a hardware monitor, judged by the entry `entry` of its
/// sensor: `named` its word -- `clear` where it is down (`0` in its
/// attribute, a metric of it at 0), else, raised, the word its name is
/// read as, `critical` or `limit` (`atomos_hardware::hwmon::Severity`) --,
/// none where it could not be read.
fn alarm(entry: &'static Entry, sensor: &str, named: Option<&str>) -> Judged {
    let observed = named.map_or(Observed::Unreadable, Observed::State);
    Judged::of(entry, Some(sensor), &observed)
}

/// `fan-alarm`: the fan `fan`, whose alarm its driver keeps, named
/// `named`.
#[must_use]
pub fn fan_alarm(fan: &str, named: Option<&str>) -> Judged {
    alarm(&FAN_ALARM, fan, named)
}

/// `voltage-alarm`: the voltage `voltage`, whose alarm its driver keeps,
/// named `named`.
#[must_use]
pub fn voltage_alarm(voltage: &str, named: Option<&str>) -> Judged {
    alarm(&VOLTAGE_ALARM, voltage, named)
}

/// `current-alarm`: the current `current`, whose alarm its driver keeps,
/// named `named`.
#[must_use]
pub fn current_alarm(current: &str, named: Option<&str>) -> Judged {
    alarm(&CURRENT_ALARM, current, named)
}

/// `intrusion-detected`: the intrusion switch `switch`, whose alarm its
/// driver keeps, named `named`.
#[must_use]
pub fn intrusion_detected(switch: &str, named: Option<&str>) -> Judged {
    alarm(&INTRUSION_DETECTED, switch, named)
}

/// `sensor-alarm`: the sensor `sensor` of no other alarm's entry, whose
/// alarm its driver keeps, named `named`.
#[must_use]
pub fn sensor_alarm(sensor: &str, named: Option<&str>) -> Judged {
    alarm(&SENSOR_ALARM, sensor, named)
}

/// A count as a reading: one past what the catalogue's exact numbers hold
/// -- which no counter of the kernel's reaches -- read as the most they
/// hold, so that it is past every row's bound, as the count is, and never
/// judged less for being large.
fn count(count: u64) -> Observed<'static> {
    Observed::Exact(Exact::whole(i64::try_from(count).unwrap_or(i64::MAX)))
}

/// `memory-errors-corrected`: the memory controller `controller`, which
/// counted `corrected` errors it corrected since its counts were reset.
#[must_use]
pub fn memory_errors_corrected(controller: &str, corrected: Option<u64>) -> Judged {
    let observed = corrected.map_or(Observed::Unreadable, count);
    Judged::of(&MEMORY_ERRORS_CORRECTED, Some(controller), &observed)
}

/// `memory-errors-uncorrected`: the memory controller `controller`, which
/// counted `uncorrected` errors it could not correct since its counts were
/// reset.
#[must_use]
pub fn memory_errors_uncorrected(controller: &str, uncorrected: Option<u64>) -> Judged {
    let observed = uncorrected.map_or(Observed::Unreadable, count);
    Judged::of(&MEMORY_ERRORS_UNCORRECTED, Some(controller), &observed)
}

/// `unit-failed`: the unit `unit` in the active state systemd names
/// `state`.
#[must_use]
pub fn unit_failed(unit: &str, state: Option<&str>) -> Judged {
    let observed = state.map_or(Observed::Unreadable, Observed::State);
    Judged::of(&UNIT_FAILED, Some(unit), &observed)
}

/// `unit-restarting`: the unit `unit`, restarted `restarts` times within
/// the window its row reads.
#[must_use]
pub fn unit_restarting(unit: &str, restarts: Option<u32>) -> Judged {
    let observed = restarts.map_or(Observed::Unreadable, |restarts| {
        Observed::Exact(Exact::whole(i64::from(restarts)))
    });
    Judged::of(&UNIT_RESTARTING, Some(unit), &observed)
}

/// `esp-carried-twice`: `named` partitions on other disks than the one the
/// machine started from that carry the GUID of its ESP, as the journal of
/// the boot holds atomos-init's `esp-guid-on-another-disk` entries -- none
/// for a boot with no such entry.
#[must_use]
pub fn esp_carried_twice(named: Option<usize>) -> Judged {
    let observed = named
        .and_then(|named| i64::try_from(named).ok())
        .map_or(Observed::Unreadable, |named| {
            Observed::Exact(Exact::whole(named))
        });
    Judged::of(&ESP_CARRIED_TWICE, None, &observed)
}

/// `pod-tasks-at-bound`: the pod `pod`, refused a task at its bound
/// `refused` times since its group was made.
#[must_use]
pub fn pod_tasks_at_bound(pod: &str, refused: Option<u64>) -> Judged {
    let observed = refused.map_or(Observed::Unreadable, |refused| {
        i64::try_from(refused).map_or(Observed::Unreadable, |refused| {
            Observed::Exact(Exact::whole(refused))
        })
    });
    Judged::of(&POD_TASKS_AT_BOUND, Some(pod), &observed)
}

/// `project-resolver-unreached`: the project's resolver at `resolver`,
/// read from what `unbound-control dump_infra` printed, `dump`
/// ([`infra_failures`]); none where it could not be asked. Unbound counts
/// as it fails, from its own failure -- a handshake refused, a name or an
/// authority that does not hold, a time-out -- and counts nought again at
/// its next answer: a reading is its count when asked, and nothing waits
/// for one.
#[must_use]
pub fn project_resolver_unreached(resolver: &str, dump: Option<&str>) -> Judged {
    let observed = dump.map_or(Observed::Unreadable, |dump| {
        Observed::Exact(Exact::whole(i64::from(infra_failures(dump, resolver))))
    });
    Judged::of(&PROJECT_RESOLVER_UNREACHED, Some(resolver), &observed)
}

/// The tries Unbound counts of the resolver at `resolver` since it last
/// answered, in what `unbound-control dump_infra` printed, `dump`: of its
/// lines for the address on port 853 (`<address>@853 <zone> ...`), one for
/// each zone it is asked for, the least of the three kinds -- `tA`,
/// `tAAAA` and `tother`, each a word followed by its count -- summed: a
/// zone it answered for since is the resolver reached, whatever another
/// zone, not asked again yet, still counts (measured on Unbound 1.26.3,
/// 2026-12-28: once port 853 answered again, the zone asked counted nought
/// and the root's, asked before it, three). Nought where
/// no line names the address on that port: Unbound has not asked it since
/// it started, or forgot it, and remembers no try that failed -- what it
/// printed was read all the same, which an account that cannot be read is
/// not.
#[must_use]
pub fn infra_failures(dump: &str, resolver: &str) -> u32 {
    let at = format!("{resolver}@853 ");
    dump.lines()
        .filter(|line| line.starts_with(&at))
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words
                .windows(2)
                .filter(|pair| matches!(pair[0], "tA" | "tAAAA" | "tother"))
                .filter_map(|pair| pair[1].parse::<u32>().ok())
                .fold(0, u32::saturating_add)
        })
        .min()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{
        backup_late, battery_low, certificate_expiring, clock_offset, current_alarm,
        esp_carried_twice, fan_alarm, file_system_room, infra_failures, intrusion_detected,
        io_pressure, memory_errors_corrected, memory_errors_uncorrected, memory_pressure,
        pod_tasks_at_bound, pool_health, pool_room, project_resolver_unreached, sensor_alarm,
        temperature_high, temperature_low, unit_failed, unit_restarting, voltage_alarm,
    };
    use crate::runtime::Marked;
    use crate::runtime::entries::{ENTRIES, TEMPERATURE_HIGH, entry};
    use crate::runtime::{Exact, Judged, Observed, Rule};
    use crate::status::Verdict::{self, Fault, Fine, Unknown, Warning};

    /// A judged finding's entry, subject, item and verdict.
    fn said(judged: &Judged) -> (&'static str, Option<String>, Verdict) {
        (judged.entry.id, judged.item(), judged.verdict)
    }

    /// Verifies: REQ-OBSERVE-372, REQ-OBSERVE-389. Technique: boundary.
    /// Oracle: specification -- the share of bytes, by hand.
    #[test]
    fn a_pool_and_a_file_system_are_judged_by_their_share_of_bytes() {
        // Bounds of the pool's room at 80 % and 90 % of what is held and
        // `available` together, of the file system's at 10 % and 5 %
        // available; a room of nought, a room past `u64` and a held past
        // `i64`, and a part above its whole, are no reading.
        assert_eq!(
            said(&pool_room("tank", Some((799, 0, 201)))),
            ("pool-room", Some("storage.pool.tank".to_owned()), Fine)
        );
        assert_eq!(pool_room("tank", Some((800, 0, 200))).verdict, Warning);
        assert_eq!(pool_room("tank", Some((899, 0, 101))).verdict, Warning);
        assert_eq!(pool_room("tank", Some((9, 0, 1))).verdict, Fault);
        assert_eq!(pool_room("tank", Some((1, 0, 0))).verdict, Fault);
        assert_eq!(pool_room("tank", Some((0, 0, 1))).verdict, Fine);
        assert_eq!(pool_room("tank", Some((0, 0, 0))).verdict, Unknown);
        assert_eq!(pool_room("tank", Some((u64::MAX, 0, 1))).verdict, Unknown);
        assert_eq!(pool_room("tank", Some((u64::MAX, 0, 0))).verdict, Unknown);
        // What the reservations keep unwritten of all three, at the same
        // bounds: a pool too small for what it keeps (M19.83), whatever
        // little it holds; kept whole, nothing held or available, a fault.
        assert_eq!(pool_room("tank", Some((1, 799, 200))).verdict, Fine);
        assert_eq!(pool_room("tank", Some((1, 800, 199))).verdict, Warning);
        assert_eq!(pool_room("tank", Some((1, 899, 100))).verdict, Warning);
        assert_eq!(pool_room("tank", Some((1, 900, 99))).verdict, Fault);
        assert_eq!(pool_room("tank", Some((0, 7, 0))).verdict, Fault);
        assert_eq!(pool_room("tank", Some((1, u64::MAX, 0))).verdict, Unknown);
        assert_eq!(
            pool_room("tank", Some((1, i64::MAX.unsigned_abs() + 1, 0))).verdict,
            Unknown
        );
        assert_eq!(
            said(&file_system_room("/var", Some((100, 1_000)))),
            (
                "file-system-room",
                Some("storage.state".to_owned()),
                Warning
            )
        );
        assert_eq!(file_system_room("/var", Some((101, 1_000))).verdict, Fine);
        assert_eq!(
            file_system_room("/var", Some((1_001, 1_000))).verdict,
            Unknown
        );
        assert_eq!(file_system_room("/var", Some((50, 1_000))).verdict, Fault);
    }

    /// Verifies: REQ-OBSERVE-389. Technique: decision table of the root
    /// dataset's figures in the cases a pool's size, its reservations and
    /// its quotas make, and boundary value analysis at three magnitudes.
    /// Oracle: measurement 0203 -- a full pool's root dataset says its room
    /// all used where `zpool list` says 69 % -- and zfsprops(7), by which
    /// each case's figures are written: `available` is what is left after
    /// ZFS's reserve, every reservation's unwritten part and the root's own
    /// quota, which part is counted held by no dataset (M19.83: a pool its
    /// reservations keep is no full one). The check reads the figures alone;
    /// that ZFS states them so on a running machine is the QEMU scenario's
    /// to show (`filled_by_hand`, a pool filled by hand).
    #[test]
    fn a_pool_s_room_is_its_root_dataset_s_whatever_its_blocks_written() {
        const MIB: u64 = 1 << 20;
        const GIB: u64 = 1 << 30;
        const TIB: u64 = 1 << 40;
        // ZFS's reserve: a thirty-second of the pool, at least 128 MiB, at
        // most 128 GiB (`spa_get_slop_space`).
        let room = |size: u64| size - (size / 32).clamp(128 * MIB, 128 * GIB);
        // A pool whose datasets take `used` of the room a pool of `size`
        // leaves them.
        let of = |size: u64, used: u64| pool_room("data", Some((used, 0, room(size) - used)));
        let small = room(2 * GIB) / 10 * 9;
        let large = room(16 * TIB) * 9 / 10;
        assert_eq!(
            room(2 * GIB) % 10,
            0,
            "nine tenths of the small room is whole"
        );
        // Reservations not written to are neither held nor available: a
        // pool whose datasets wrote a tenth of its room and keep three
        // quarters of it reserved for the journal and the vault holds two
        // fifths of what they leave, and they keep less than eight tenths.
        let (written, reserved) = (room(2 * GIB) / 10, room(2 * GIB) / 4 * 3);
        let promised = pool_room(
            "data",
            Some((written, reserved, room(2 * GIB) - written - reserved)),
        );
        // A quota on a dataset below the root limits that dataset alone:
        // the child full at its quota of a third of the pool's room is a
        // third of the root's `used`.
        let child = room(2 * GIB) / 3;
        let table: [(&str, Judged, Verdict); 12] = [
            // 0203: a mirror of two 1 GiB disks filled until a write was
            // refused -- its blocks 69 % written, its room all used; and
            // the eleventh run's reading of it.
            (
                "0203 full",
                pool_room("data", Some((905_999_155, 0, 0))),
                Fault,
            ),
            (
                "0203 again",
                pool_room("data", Some((906_105_651, 0, 0))),
                Fault,
            ),
            // A small pool at the edge: its reserve the least, 128 MiB.
            ("small fine", of(2 * GIB, room(2 * GIB) / 5 * 4 - 1), Fine),
            ("small below", of(2 * GIB, small - 1), Warning),
            ("small at", of(2 * GIB, small), Fault),
            // A large one: its reserve the most, 128 GiB, its nine tenths
            // between two bytes, one each side.
            ("large below", of(16 * TIB, large), Warning),
            ("large past", of(16 * TIB, large + 1), Fault),
            ("reserved", promised, Fine),
            ("child at its quota", of(2 * GIB, child), Fine),
            // A quota on the root dataset is the room of every dataset:
            // the root at eight tenths and nine tenths of its quota and at
            // it, on a pool far larger.
            (
                "root near its quota",
                pool_room("data", Some((400 * MIB, 0, 100 * MIB))),
                Warning,
            ),
            (
                "root nine tenths",
                pool_room("data", Some((450 * MIB, 0, 50 * MIB))),
                Fault,
            ),
            (
                "root at its quota",
                pool_room("data", Some((500 * MIB, 0, 0))),
                Fault,
            ),
        ];
        for (case, judged, verdict) in table {
            assert_eq!(judged.verdict, verdict, "{case}");
            assert_eq!(judged.entry.id, "pool-room", "{case}");
        }
    }

    /// Verifies: REQ-OBSERVE-372. Technique: partition. Oracle: specification.
    #[test]
    fn a_pool_and_a_unit_are_judged_by_their_source_s_words() {
        // A word of each verdict and one of none.
        assert_eq!(pool_health("tank", Some("ONLINE")).verdict, Fine);
        assert_eq!(pool_health("tank", Some("DEGRADED")).verdict, Warning);
        assert_eq!(pool_health("tank", Some("SUSPENDED")).verdict, Fault);
        assert_eq!(pool_health("tank", Some("degraded")).verdict, Unknown);
        assert_eq!(
            said(&unit_failed("kea.service", Some("failed"))),
            (
                "unit-failed",
                Some("health.units.kea.service".to_owned()),
                Fault
            )
        );
        assert_eq!(unit_failed("kea.service", Some("active")).verdict, Fine);
        assert_eq!(unit_restarting("kea.service", Some(2)).verdict, Fine);
        assert_eq!(unit_restarting("kea.service", Some(3)).verdict, Warning);
        // A pod refused once is a program that did not get what it asked
        // for; a count past what a reading holds is no reading.
        assert_eq!(
            said(&pod_tasks_at_bound("shop/database-0", Some(0))),
            (
                "pod-tasks-at-bound",
                Some("applications.workloads".to_owned()),
                Fine
            )
        );
        assert_eq!(
            pod_tasks_at_bound("shop/database-0", Some(1)).verdict,
            Warning
        );
        assert_eq!(
            pod_tasks_at_bound("shop/database-0", Some(u64::MAX)).verdict,
            Unknown
        );
    }

    /// Verifies: REQ-BOOT-268. Technique: boundary -- no other carrier, one,
    /// several, and a journal that could not be read. Oracle: decision 0067
    /// as amended 2026-12-31: a machine has one ESP, and one partition more
    /// carrying its GUID is a disk to be looked at.
    #[test]
    fn a_partition_on_another_disk_carrying_the_esp_s_guid_is_a_warning_on_the_machine_s_root() {
        assert_eq!(
            said(&esp_carried_twice(Some(0))),
            ("esp-carried-twice", Some("image.root".to_owned()), Fine)
        );
        assert_eq!(esp_carried_twice(Some(1)).verdict, Warning);
        assert_eq!(esp_carried_twice(Some(2)).verdict, Warning);
        assert_eq!(esp_carried_twice(None).verdict, Unknown);
    }

    /// Verifies: REQ-OBSERVE-372. Technique: boundary. Oracle: specification
    /// -- days and seconds by hand.
    #[test]
    fn a_certificate_is_judged_by_its_time_left() {
        // 30 days and a second, 30 days, 7 days, an end passed, and the end
        // a certificate that never ends states.
        let now = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        let left = |seconds: u64| {
            certificate_expiring("example.org", Some(now + Duration::from_secs(seconds)), now)
        };
        assert_eq!(left(30 * 86_400 + 1).verdict, Fine);
        assert_eq!(left(30 * 86_400).verdict, Warning);
        assert_eq!(left(7 * 86_400).verdict, Fault);
        let ended = certificate_expiring("example.org", Some(now - Duration::from_secs(1)), now);
        assert_eq!(
            said(&ended),
            (
                "certificate-expiring",
                Some("security.certificates.example.org".to_owned()),
                Fault
            )
        );
        // RFC 5280's end of no end, 9999-12-31T23:59:59Z, is far, not
        // unknown.
        let never = certificate_expiring(
            "example.org",
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(253_402_300_799)),
            now,
        );
        assert_eq!(never.verdict, Fine);
    }

    /// Verifies: REQ-OBSERVE-372. Technique: boundary. Oracle: specification
    /// -- periods by hand.
    #[test]
    fn a_backup_is_judged_by_its_age_in_its_periods() {
        // Just under and at one and a half periods, two periods, a copy
        // from the future, and a period of nought.
        let every = Duration::from_hours(24);
        let now = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        let aged = |seconds: u64| {
            backup_late(
                "state",
                Some(now - Duration::from_secs(seconds)),
                every,
                now,
            )
        };
        assert_eq!(aged(129_599).verdict, Fine);
        assert_eq!(aged(129_600).verdict, Warning);
        assert_eq!(
            said(&aged(172_800)),
            ("backup-late", Some("backup.copies.state".to_owned()), Fault)
        );
        assert_eq!(
            backup_late("state", Some(now + every), every, now).verdict,
            Fine
        );
        assert_eq!(
            backup_late("state", Some(now), Duration::ZERO, now).verdict,
            Unknown
        );
    }

    /// Verifies: REQ-OBSERVE-372. Technique: boundary. Oracle: specification.
    #[test]
    fn a_clock_is_judged_by_its_offset_either_way() {
        // Bounds of 100 ms and 1 s, ahead and behind, and the most negative
        // offset.
        assert_eq!(
            said(&clock_offset(Some(99_999_999))),
            ("clock-offset", Some("time".to_owned()), Fine)
        );
        assert_eq!(clock_offset(Some(100_000_000)).verdict, Warning);
        assert_eq!(clock_offset(Some(-100_000_000)).verdict, Warning);
        assert_eq!(clock_offset(Some(-1_000_000_000)).verdict, Fault);
        assert_eq!(clock_offset(Some(i64::MIN)).verdict, Fault);
    }

    /// Verifies: REQ-OBSERVE-372. Technique: boundary. Oracle: specification.
    #[test]
    fn pressure_is_judged_by_the_share_of_time_stalled() {
        // 5 % and 20 % of a minute for memory, 10 % of 10 s for input and
        // output, a window shorter than a microsecond, and a stall longer
        // than its window.
        let minute = Duration::from_secs(60);
        assert_eq!(
            memory_pressure(Some(Duration::from_millis(2_999)), minute).verdict,
            Fine
        );
        assert_eq!(
            memory_pressure(Some(Duration::from_secs(3)), minute).verdict,
            Warning
        );
        assert_eq!(
            said(&memory_pressure(Some(Duration::from_secs(12)), minute)),
            ("memory-pressure", Some("health.pressure".to_owned()), Fault)
        );
        assert_eq!(
            io_pressure(Some(Duration::from_secs(1)), Duration::from_secs(10)).verdict,
            Warning
        );
        assert_eq!(
            io_pressure(Some(Duration::ZERO), Duration::from_nanos(1)).verdict,
            Unknown
        );
        assert_eq!(
            memory_pressure(Some(Duration::from_secs(61)), minute).verdict,
            Unknown
        );
    }

    /// Verifies: REQ-OBSERVE-372, REQ-OBSERVE-374. Technique: boundary,
    /// decision-table. Oracle: specification (Q-631 P-5: 20 %).
    #[test]
    fn a_battery_is_judged_only_while_the_machine_runs_on_it() {
        // On battery at 21, 20, 5 %; on mains at 3 %; a charge past a
        // hundred on either; and off the batteries -- a machine with none,
        // or on mains with its charge unread -- fine, never unknown.
        assert_eq!(battery_low(Some(21), true).verdict, Fine);
        assert_eq!(battery_low(Some(20), true).verdict, Warning);
        assert_eq!(
            said(&battery_low(Some(5), true)),
            ("battery-low", Some("health.power".to_owned()), Fault)
        );
        assert_eq!(battery_low(Some(3), false).verdict, Fine);
        assert_eq!(battery_low(Some(100), true).verdict, Fine);
        assert_eq!(battery_low(Some(101), true).verdict, Unknown);
        assert_eq!(battery_low(Some(101), false).verdict, Fine);
        assert_eq!(
            (
                battery_low(None, false).verdict,
                battery_low(None, false).remedy
            ),
            (Fine, None)
        );
    }

    /// Verifies: REQ-OBSERVE-372. Technique: decision-table. Oracle:
    /// specification.
    #[test]
    fn a_sensor_is_judged_by_its_own_marks() {
        // The reading against its high and critical marks, and the alarm;
        // the sensor is under the hardware's one line, never an item of
        // its own; a sensor that states no mark is absent, and one with an
        // alarm but no mark is judged by the alarm.
        let marked = |value: i64, alarm: bool| Marked {
            value: Exact::whole(value),
            warning: Some(Exact::whole(80)),
            critical: Some(Exact::whole(100)),
            alarm,
        };
        let verdict =
            |marked: Marked| temperature_high("s", Some(marked)).map(|judged| judged.verdict);
        assert_eq!(
            temperature_high("coretemp Package id 0", Some(marked(79, false)))
                .map(|judged| said(&judged)),
            Some(("temperature-high", Some("hardware".to_owned()), Fine))
        );
        assert_eq!(verdict(marked(80, false)), Some(Warning));
        assert_eq!(verdict(marked(100, false)), Some(Fault));
        assert_eq!(verdict(marked(20, true)), Some(Fault));
        let unmarked = |alarm: bool, mark: Option<i64>| Marked {
            value: Exact::whole(90),
            warning: mark.map(Exact::whole),
            critical: mark.map(Exact::whole),
            alarm,
        };
        assert_eq!(verdict(unmarked(false, None)), None);
        assert_eq!(verdict(unmarked(false, Some(0))), None);
        assert_eq!(verdict(unmarked(true, None)), Some(Fault));
        // Asked of the check itself, an unmarked reading says why it is
        // absent, not that the sensor could not be read.
        let check = TEMPERATURE_HIGH.check.expect("its check");
        let Rule::Marks(marks) = check.rule else {
            panic!("temperature is judged by its marks");
        };
        let absent = check.remedy(&Observed::Marked(unmarked(false, None)));
        assert_eq!(absent, Some(crate::runtime::Action::said(marks.unmarked)));
        assert_ne!(absent, Some(check.unreadable));
        assert_eq!(check.remedy(&Observed::Unreadable), Some(check.unreadable));
    }

    /// Verifies: REQ-OBSERVE-372. Technique: partition. Oracle:
    /// specification -- the health watch's judgements of the hardware as
    /// hardwarewatch made them (roadmap M7.16), now the catalogue's.
    #[test]
    fn the_hardware_s_alarms_low_marks_and_memory_errors_are_judged_by_their_entries() {
        // Each alarm by the word its name is read as, under the hardware's
        // one line, each of its own entry; an alarm that could not be read
        // is unknown with what to do then.
        for (judged, id) in [
            (fan_alarm("nct6775, fan 1", Some("critical")), "fan-alarm"),
            (
                voltage_alarm("nct6775, voltage 0", Some("critical")),
                "voltage-alarm",
            ),
            (
                current_alarm("ina3221, current 1", Some("critical")),
                "current-alarm",
            ),
            (
                intrusion_detected("nct6775, intrusion 0", Some("critical")),
                "intrusion-detected",
            ),
            (
                sensor_alarm("k10temp, temperature 1", Some("critical")),
                "sensor-alarm",
            ),
        ] {
            assert_eq!(said(&judged), (id, Some("hardware".to_owned()), Fault));
        }
        assert_eq!(voltage_alarm("in0", Some("limit")).verdict, Warning);
        let unread = intrusion_detected("intrusion0", None);
        assert_eq!(
            (unread.verdict, unread.remedy),
            (Unknown, unread.entry.check.map(|check| check.unreadable))
        );
        // Too cold by the lower critical mark; a sensor without a low mark
        // is absent, never fine.
        let cold = |value: i64, critical: Option<i64>| Marked {
            value: Exact::whole(value),
            warning: None,
            critical: critical.map(Exact::whole),
            alarm: false,
        };
        assert_eq!(
            temperature_low("k10temp, temperature 1", Some(cold(-10, Some(-5))))
                .map(|judged| said(&judged)),
            Some(("temperature-low", Some("hardware".to_owned()), Fault))
        );
        assert_eq!(
            temperature_low("s", Some(cold(20, Some(-5)))).map(|judged| judged.verdict),
            Some(Fine)
        );
        assert_eq!(temperature_low("s", Some(cold(20, None))), None);
        assert_eq!(
            temperature_low("s", None).map(|judged| judged.verdict),
            Some(Unknown)
        );
        // Any error counted: corrected a warning, uncorrected a fault; a
        // count past what an exact number holds is past every bound, judged
        // as any other count past them -- never less (review onecatalogue
        // 1, finding 9).
        assert_eq!(memory_errors_corrected("mc0", Some(0)).verdict, Fine);
        assert_eq!(memory_errors_corrected("mc0", Some(3)).verdict, Warning);
        assert_eq!(memory_errors_uncorrected("mc0", Some(1)).verdict, Fault);
        assert_eq!(
            memory_errors_uncorrected("mc0", Some(u64::MAX)).verdict,
            Fault
        );
        assert_eq!(
            memory_errors_corrected("mc0", Some(u64::MAX)).verdict,
            Warning
        );
        assert_eq!(memory_errors_corrected("mc0", None).verdict, Unknown);
    }

    /// Verifies: REQ-OBSERVE-369. Technique: exhaustive. Oracle:
    /// specification.
    #[test]
    fn every_entry_is_found_by_its_identifier_and_names_its_evaluator() {
        // Each entry by its identifier; one of none; and each evaluator
        // named is a function of this module, as its source declares it.
        let source = include_str!("evaluate.rs");
        for each in ENTRIES {
            assert_eq!(entry(each.id), Some(*each));
            let evaluator = each.check.expect("a check").evaluator;
            assert!(
                source.contains(&format!("pub fn {evaluator}(")),
                "{evaluator}"
            );
        }
        assert_eq!(entry("archive-not-asked"), None);
    }

    /// Verifies: REQ-OBSERVE-371. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_without_a_check_judges_nothing_fine() {
        // A build entry has no check: what it is asked to judge is unknown,
        // and it names no item.
        static BUILT: crate::Entry = crate::Entry {
            id: "built",
            category: crate::Category::Build,
            kind: crate::Kind::Operational,
            known: crate::Known::Operation,
            subject: None,
            title: "A finding",
            impact: None,
            check: None,
            message_id: None,
            logged: None,
        };
        let judged = Judged::of(&BUILT, None, &crate::runtime::Observed::Unreadable);
        assert_eq!((judged.verdict, judged.item()), (Unknown, None));
    }

    /// Unbound's own count read from `dump_infra` as Unbound 1.26.3 printed
    /// it in the resolvers oracle's breaker and mend (2026-12-28).
    /// Technique: equivalence partitioning -- a line of the address on port
    /// 853 failing, mended, of each kind; two zones, the most taken; a
    /// line of the address on port 53, or of another address, which is no
    /// reading; nothing printed. Oracle: the captured lines, by hand.
    #[test]
    fn unbound_s_count_of_the_resolver_on_port_853_is_read_from_its_infrastructure_cache() {
        let failing = "192.168.10.1@853 lab.example.com. ttl 899 ping 0 var 94 rtt 376 rto \
                       12032 tA 3 tAAAA 0 tother 0 ednsknown 0 edns 0 delay 14 lame dnssec 0 \
                       rec 0 A 0 other 0";
        let mended = "192.168.10.1@853 lab.example.com. ttl 885 ping 0 var 71 rtt 284 rto 284 \
                      tA 0 tAAAA 0 tother 0 ednsknown 0 edns 0 delay 0 lame dnssec 0 rec 0 A \
                      0 other 0";
        assert_eq!(infra_failures(failing, "192.168.10.1"), 3);
        assert_eq!(infra_failures(mended, "192.168.10.1"), 0);
        // Each kind counts, and the zone that failed least is the reading:
        // one answered since is the resolver reached.
        let two = format!(
            "{failing}\n192.168.10.1@853 10.168.192.in-addr.arpa. tA 1 tAAAA 1 tother 2 A 0 other 0\n"
        );
        assert_eq!(infra_failures(&two, "192.168.10.1"), 3);
        // Answered again for the zone asked, the root's not asked since:
        // reached (the breakers' mend in atomos-testd's resolvers.rs).
        let root = failing.replace(" lab.example.com. ", " . ");
        assert_eq!(
            infra_failures(&format!("{root}\n{mended}\n"), "192.168.10.1"),
            0
        );
        // Port 53, another address, nothing: no try it remembers failed.
        for none in [
            failing.replace("@853", ""),
            failing.replace("192.168.10.1", "192.168.10.2"),
            String::new(),
        ] {
            assert_eq!(infra_failures(&none, "192.168.10.1"), 0, "{none}");
        }
        // Judged: three a fault, nought fine -- and an account that names
        // it nowhere fine too: read, and nothing of it failed. One that
        // could not be read is unknown (below).
        assert_eq!(
            said(&project_resolver_unreached("192.168.10.1", Some(failing))).2,
            Fault
        );
        assert_eq!(
            said(&project_resolver_unreached("192.168.10.1", Some(mended))).2,
            Fine
        );
        assert_eq!(
            said(&project_resolver_unreached("192.168.10.1", Some(""))).2,
            Fine
        );
    }

    /// Verifies: REQ-OBSERVE-371. Technique: exhaustive. Oracle:
    /// specification -- the check's own text of what to do where its
    /// source cannot be read.
    #[test]
    fn every_evaluator_says_a_source_it_could_not_read_unknown_with_its_remedy() {
        // Each evaluator given no reading; the battery on its batteries, as
        // off them nothing is at risk.
        let now = SystemTime::UNIX_EPOCH;
        let every = Duration::from_secs(60);
        let unread = [
            pool_room("tank", None),
            pool_health("tank", None),
            file_system_room("/var", None),
            certificate_expiring("example.org", None, now),
            backup_late("state", None, every, now),
            clock_offset(None),
            memory_pressure(None, every),
            io_pressure(None, every),
            battery_low(None, true),
            temperature_high("s", None).expect("an unread sensor is judged"),
            unit_failed("kea.service", None),
            unit_restarting("kea.service", None),
            esp_carried_twice(None),
            pod_tasks_at_bound("shop/database-0", None),
            project_resolver_unreached("192.168.10.1", None),
            temperature_low("s", None).expect("an unread sensor is judged"),
            fan_alarm("s", None),
            voltage_alarm("s", None),
            current_alarm("s", None),
            intrusion_detected("s", None),
            sensor_alarm("s", None),
            memory_errors_corrected("mc0", None),
            memory_errors_uncorrected("mc0", None),
        ];
        let evaluated: std::collections::BTreeSet<&str> =
            unread.iter().map(|judged| judged.entry.id).collect();
        assert_eq!(evaluated.len(), ENTRIES.len());
        for judged in unread {
            let check = judged.entry.check.expect("a check");
            assert_eq!(
                (judged.verdict, judged.remedy),
                (Unknown, Some(check.unreadable)),
                "{}",
                judged.entry.id
            );
        }
    }

    /// Verifies: REQ-OBSERVE-369. Technique: partition. Oracle:
    /// specification -- each state's own text in the catalogue.
    #[test]
    fn a_finding_says_what_to_do_about_the_state_it_was_read_in() {
        // Two states of one verdict are mended each its own way; a fine
        // one says nothing to do; a word the list does not name says its
        // own text, not the unread one; on mains a low charge says nothing.
        let said = |state: &str| pool_health("tank", Some(state)).remedy;
        let suspended = said("SUSPENDED");
        let faulted = said("FAULTED");
        assert!(suspended.is_some_and(|action| action.text.contains("restart the machine")));
        assert!(faulted.is_some());
        assert_ne!(suspended, faulted);
        assert_eq!(said("ONLINE"), None);
        let unlisted = said("online");
        assert!(unlisted.is_some_and(|action| action.text.contains("does not know")));
        assert_ne!(unlisted, pool_health("tank", None).remedy);
        assert_eq!(battery_low(Some(3), false).remedy, None);
        assert!(battery_low(Some(3), true).remedy.is_some());
    }

    /// Verifies: REQ-OBSERVE-369. Technique: partition. Oracle:
    /// specification -- the status model's grammar of an item's
    /// identifier (decision 0302; its table's rows).
    #[test]
    fn an_item_is_its_row_and_for_a_row_of_subjects_its_subject() {
        // A row of one item for each subject, given its subject and given
        // an empty one; a row of one item given a subject it does not
        // name; a subject with dots of its own.
        assert_eq!(
            pool_room("tank", Some((1, 0, 2))).item(),
            Some("storage.pool.tank".to_owned())
        );
        assert_eq!(pool_room("", Some((1, 0, 2))).item(), None);
        assert_eq!(
            file_system_room("/var", Some((1, 2))).item(),
            Some("storage.state".to_owned())
        );
        assert_eq!(
            unit_failed("kea-dhcp4.service", Some("failed")).item(),
            Some("health.units.kea-dhcp4.service".to_owned())
        );
        assert_eq!(
            certificate_expiring("example.org", None, SystemTime::UNIX_EPOCH).item(),
            Some("security.certificates.example.org".to_owned())
        );
    }
}

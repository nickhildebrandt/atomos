// SPDX-License-Identifier: Apache-2.0

//! One profile directory swept under cargo's own lock on it: what the
//! rules say goes is removed, what stays is armed, and the sweep is
//! recorded -- or nothing goes, where the clock cannot be trusted against
//! the sweeps recorded, no read is noted, a build holds the directory, or
//! the sweep is past its bound.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{File, FileTimes};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use atomos_syscall_process::locked::Locked;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use super::lock::{Kind, opened, tried};
use super::units::{incremental_states, is_directory, listing, status, units};
use super::verdicts::{DAY, Reason, former_layout, verdicts};
use super::{Clock, Machine};

/// How long one sweep waits, in all, for builds holding profile
/// directories.
pub const LOCK_WAIT: Duration = Duration::from_secs(60);

/// The hard bound on a sweep's runtime: past it nothing more goes.
pub const BOUND: Duration = Duration::from_secs(600);

/// The sweeps' records, kept in each profile directory.
pub const STATE: &str = ".atomos-sweeps";

/// The file a sweep asks whether the file system notes reads by.
pub const PROBE: &str = ".atomos-sweeps-probe";

/// The clock may drift from the time since boot by this, in seconds, and
/// [`CLOCK_DRIFT`] of the time since.
const CLOCK_TOLERANCE: f64 = 60.0;

/// The share of the time since the last sweep the clock may drift by.
const CLOCK_DRIFT: f64 = 0.001;

/// What one profile directory's sweep counts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Count {
    /// Units, or incremental states where `true`, gone for a reason.
    Gone(Reason, bool),
    /// Parts of cargo 1.99's layout gone.
    Former,
    /// Things that should have gone and could not be removed.
    Unremovable,
    /// The sweep reached its bound.
    Bound,
    /// No read is noted here: only what stopped builds left went.
    Unnoted,
    /// The clock cannot be trusted, and why: nothing went.
    Clock(String),
}

/// A sweep's bounds: its end, and what is left of its wait for locks.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// When it must stop removing.
    pub deadline: Instant,
    /// What it may still wait for builds' locks, in all.
    pub lock_wait: Duration,
    /// Whether the run was asked to end: the sweep then stops waiting and
    /// removing at once, as a program of the run's own is ended then
    /// (decision 0200).
    pub ended: fn() -> bool,
}

impl Budget {
    /// The bounds of a sweep starting now, ended where `ended` says so.
    #[must_use]
    pub fn fresh(ended: fn() -> bool) -> Self {
        Self {
            deadline: Instant::now() + BOUND,
            lock_wait: LOCK_WAIT,
            ended,
        }
    }

    /// Whether the sweep is past its bound, or asked to end.
    fn over(&self) -> bool {
        Instant::now() >= self.deadline || (self.ended)()
    }
}

/// A sweep as recorded.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The clock's time, in seconds since 1970.
    pub wall: f64,
    /// The boot's identity, `-` where it was not known.
    pub boot: String,
    /// The time since that boot, in seconds.
    pub since_boot: f64,
}

/// The sweeps recorded in `state`; a line that cannot be read is no sweep.
#[must_use]
pub fn records_of(state: &Path) -> Vec<Record> {
    let text = if status(state).is_some_and(|found| found.file_type().is_file()) {
        std::fs::read_to_string(state).unwrap_or_default()
    } else {
        String::new()
    };
    text.lines()
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                [wall, boot, since_boot] => Some(Record {
                    wall: wall.parse().ok()?,
                    boot: boot.to_owned(),
                    since_boot: since_boot.parse().ok()?,
                }),
                _ => None,
            },
        )
        .collect()
}

/// Why the clock cannot be trusted against the recorded sweeps: it stands
/// before one of them, or moved against the time since boot since the last
/// of this boot. `None` when it can.
#[must_use]
pub fn clock_jump(records: &[Record], clock: &Clock) -> Option<String> {
    let later = records
        .iter()
        .map(|record| record.wall)
        .filter(|wall| *wall > clock.wall)
        .reduce(f64::max);
    if let Some(later) = later {
        return Some(format!(
            "the clock stands {:.0} s before a sweep it recorded",
            later - clock.wall
        ));
    }
    let last = records
        .iter()
        .filter(|record| !clock.boot.is_empty() && record.boot == clock.boot)
        .reduce(|left, right| {
            if right.since_boot > left.since_boot {
                right
            } else {
                left
            }
        })?;
    let elapsed = clock.since_boot - last.since_boot;
    let moved = (clock.wall - last.wall) - elapsed;
    (moved.abs() > CLOCK_TOLERANCE + CLOCK_DRIFT * elapsed.abs())
        .then(|| format!("the clock moved {moved:+.0} s against the time since boot"))
}

/// Cargo's own lock on the profile directory, taken: `None` where a build
/// holds it past what is left of the budget's wait, or past its bound, or it
/// is no regular file, or the kernel refused it.
fn cargo_lock(profile: &Path, budget: &mut Budget) -> Option<Locked> {
    let began = Instant::now();
    let held = loop {
        let file = opened(&profile.join(".cargo-lock"), false).ok()?;
        // The kernel's refusal is no build to wait for: none, at once.
        if let Some(held) = tried(file, Kind::Exclusive).ok()? {
            break Some(held);
        }
        if began.elapsed() >= budget.lock_wait || budget.over() {
            break None;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of cargo's lock on a profile directory a build holds, every 100 ms, within the budget's wait; the event would be the lock itself, waited for by a blocking flock(2) on a thread of its own, given up at the budget's end"
        )]
        std::thread::sleep(Duration::from_millis(100));
    };
    budget.lock_wait = budget.lock_wait.saturating_sub(began.elapsed());
    held
}

/// A tree removed, its fingerprints first -- so that a removal cut short
/// leaves a unit cargo builds anew -- a link removed as itself, never
/// followed.
///
/// # Errors
///
/// What kept it from being removed.
pub fn remove(path: &Path) -> Result<(), std::io::Error> {
    // A link's `fingerprint` is the directory it points to's: looked for
    // only below a directory that is no link.
    let fingerprint = path.join("fingerprint");
    if is_directory(path) && is_directory(&fingerprint) {
        removed(&fingerprint)?;
    }
    removed(path)
}

/// A tree or a file removed: a directory by `remove_dir_all`, which opens
/// each directory by its descriptor and so is stopped by no depth of path;
/// where a directory refuses -- one a test made read-only -- every
/// directory of the tree made the owner's to write, and asked once more;
/// and where it still refuses, the directory above it too, as Python's
/// `rmtree` made the directory above what refused writable with its
/// `onexc`. The one above is changed only where the tree's own were not
/// enough: never for a refusal deep in it.
fn removed(path: &Path) -> Result<(), std::io::Error> {
    let once = || {
        if is_directory(path) {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
    };
    let refused = |result: &Result<(), std::io::Error>| matches!(result, Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied);
    let first = once();
    if !refused(&first) {
        return first;
    }
    writable(path)?;
    let second = once();
    if !refused(&second) {
        return second;
    }
    // The root has none above it: itself, then.
    let above = path.parent().unwrap_or(path);
    #[expect(
        clippy::disallowed_methods,
        reason = "a person's command: the CI run's sweep opens the directory above a tree to \
                  remove the tree"
    )]
    std::fs::set_permissions(above, std::fs::Permissions::from_mode(0o700))?;
    once()
}

/// Every directory of a tree made the owner's to read, write and enter,
/// each before what is in it is read.
fn writable(path: &Path) -> Result<(), std::io::Error> {
    if !is_directory(path) {
        return Ok(());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "a person's command: the CI run's sweep opens a tree's directory to remove it"
    )]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    for name in listing(path) {
        writable(&path.join(name))?;
    }
    Ok(())
}

/// A fingerprint armed: its access and modification times set to what they
/// are, which moves its change time on, so that relatime notes the next
/// read of it. `false` where it could not be, or is gone; what is no longer
/// a regular file is no fingerprint to arm.
fn armed(signal: &Path) -> bool {
    let Some(found) = status(signal) else {
        return false;
    };
    if !found.file_type().is_file() {
        return true;
    }
    let accessed = system_time((found.atime(), found.atime_nsec()));
    let modified = system_time((found.mtime(), found.mtime_nsec()));
    File::open(signal)
        .and_then(|file| {
            file.set_times(
                FileTimes::new()
                    .set_accessed(accessed)
                    .set_modified(modified),
            )
        })
        .is_ok()
}

/// A time of a status, its seconds and nanoseconds since 1970, as the
/// system's: before 1970 where the seconds are negative. The nanoseconds
/// count forward from the seconds, whatever their sign, as the kernel's
/// `timespec` counts them.
fn system_time((seconds, nanoseconds): (i64, i64)) -> SystemTime {
    let whole = Duration::from_secs(seconds.unsigned_abs());
    let second = if seconds < 0 {
        SystemTime::UNIX_EPOCH - whole
    } else {
        SystemTime::UNIX_EPOCH + whole
    };
    second + Duration::from_nanos(u64::try_from(nanoseconds).unwrap_or(0))
}

/// The records kept: those of the last `days` (three at least) up to now,
/// and this sweep's where it is one, written in place of the file's.
fn recorded(profile: &Path, records: &[Record], days: u32, clock: Option<&Clock>, now: f64) {
    let since = now - f64::from(days.max(3)) * DAY;
    let mut kept: Vec<Record> = records
        .iter()
        .filter(|record| since <= record.wall && record.wall <= now)
        .cloned()
        .collect();
    if let Some(clock) = clock {
        kept.push(Record {
            wall: clock.wall,
            boot: if clock.boot.is_empty() {
                "-".to_owned()
            } else {
                clock.boot.clone()
            },
            since_boot: clock.since_boot,
        });
    }
    let mut text = String::new();
    for record in &kept {
        let _ = writeln!(
            text,
            "{:.3} {} {:.3}",
            record.wall, record.boot, record.since_boot
        );
    }
    // Its content replaced whole, never written through what is there.
    let _ = replace(
        &profile.join(STATE),
        Attributes::masked(0o666),
        Existing::Replaced,
        |mut file| std::io::Write::write_all(&mut file, text.as_bytes()),
    );
}

/// One profile directory swept under its lock: a count per what went or
/// held it back, or `None` where a build held it past the budget's wait.
/// The rules read every time through `machine`.
pub fn sweep_profile(
    profile: &Path,
    days: u32,
    members: &BTreeSet<String>,
    budget: &mut Budget,
    machine: &dyn Machine,
) -> Option<BTreeMap<Count, usize>> {
    let held = cargo_lock(profile, budget)?;
    let clock = machine.clock();
    let records = records_of(&profile.join(STATE));
    let sweeps: Vec<f64> = records.iter().map(|record| record.wall).collect();
    let mut counts: BTreeMap<Count, usize> = BTreeMap::new();
    let found = units(profile, members, machine);
    let jump = clock_jump(&records, &clock);
    // A sweep is recorded only where reads are noted: a record says that
    // every read after it was.
    let reads = machine.reads_noted(&profile.join(PROBE));
    let going = if let Some(jump) = jump {
        *counts.entry(Count::Clock(jump)).or_default() += 1;
        Vec::new()
    } else if reads {
        for part in former_layout(profile, clock.wall - f64::from(days) * DAY, machine) {
            if budget.over() {
                *counts.entry(Count::Bound).or_default() += 1;
                break;
            }
            let count = if machine.remove(&part).is_ok() {
                Count::Former
            } else {
                Count::Unremovable
            };
            *counts.entry(count).or_default() += 1;
        }
        let states = incremental_states(profile, machine);
        verdicts(&found, &states, &sweeps, clock.wall, days)
    } else {
        *counts.entry(Count::Unnoted).or_default() += 1;
        let stopped: Vec<_> = found
            .iter()
            .filter(|each| !each.complete)
            .cloned()
            .collect();
        verdicts(&stopped, &[], &sweeps, clock.wall, days)
    };
    let mut gone: BTreeSet<PathBuf> = BTreeSet::new();
    for each in going {
        if budget.over() {
            *counts.entry(Count::Bound).or_default() += 1;
            break;
        }
        if machine.remove(&each.path).is_err() {
            *counts.entry(Count::Unremovable).or_default() += 1;
            continue;
        }
        *counts
            .entry(Count::Gone(each.reason, each.incremental))
            .or_default() += 1;
        gone.insert(each.path);
    }
    // Arming sets the times the file has, not those `machine` answers: it
    // changes nothing but the change time.
    let mut all_armed = true;
    for each in found.iter().filter(|each| !gone.contains(&each.path)) {
        for signal in &each.signals {
            all_armed &= armed(signal);
        }
    }
    recorded(
        profile,
        &records,
        days,
        (all_armed && reads).then_some(&clock),
        clock.wall,
    );
    drop(held);
    Some(counts)
}

/// Seconds since 1970 of a time, as a file's status gives it.
#[must_use]
pub fn seconds(time: SystemTime) -> f64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => since.as_secs_f64(),
        Err(before) => -before.duration().as_secs_f64(),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use atomos_syscall::fs::fanotify::{self, EventFlags, InitFlags, MarkFlags};
    use atomos_syscall::fs::{Mode, OFlags};
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{
        Clock, Record, STATE, armed, clock_jump, recorded, records_of, remove, seconds, system_time,
    };

    /// A record of `boot` at `wall`, `since_boot` into it.
    fn record(wall: f64, boot: &str, since_boot: f64) -> Record {
        Record {
            wall,
            boot: boot.to_owned(),
            since_boot,
        }
    }

    /// Verifies: REQ-CI-34. Technique: boundary. Oracle: specification.
    /// The clock is trusted within a minute and a thousandth of the time
    /// since the last sweep of its boot, and not past it, nor before a
    /// sweep it recorded; another boot's sweep says nothing of the time
    /// since boot.
    #[test]
    fn the_clock_is_trusted_within_its_tolerance_and_not_past_it() {
        let records = [record(1000.0, "b", 100.0)];
        let at = |wall, boot: &str, since_boot| Clock {
            wall,
            boot: boot.to_owned(),
            since_boot,
        };
        assert_eq!(clock_jump(&records, &at(1100.0, "b", 200.0)), None);
        // 10 000 s later, the clock 70 s ahead: within 60 + 10.
        assert_eq!(clock_jump(&records, &at(11_070.0, "b", 10_100.0)), None);
        assert_eq!(
            clock_jump(&records, &at(11_071.0, "b", 10_100.0)).as_deref(),
            Some("the clock moved +71 s against the time since boot")
        );
        assert_eq!(
            clock_jump(&records, &at(999.0, "b", 200.0)).as_deref(),
            Some("the clock stands 1 s before a sweep it recorded")
        );
        assert_eq!(clock_jump(&records, &at(5000.0, "c", 1.0)), None);
        assert_eq!(clock_jump(&records, &at(5000.0, "", 1.0)), None);
        // The last sweep of the boot is the one the time is measured from.
        let two = [record(1000.0, "b", 100.0), record(2000.0, "b", 1100.0)];
        assert_eq!(clock_jump(&two, &at(2100.0, "b", 1200.0)), None);
        let swapped = [two[1].clone(), two[0].clone()];
        assert_eq!(clock_jump(&swapped, &at(2100.0, "b", 1200.0)), None);
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A record is three fields; a line otherwise, or of a number that is
    /// none, is no sweep, and a file that is not there holds none.
    #[test]
    fn a_record_is_three_fields_and_anything_else_no_sweep() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let state = directory.path().join("state");
        assert_eq!(records_of(&state), []);
        std::fs::write(&state, "1.5 b 2.5\n1 b\nx b 1\n1 b y\n3 - 4\n").expect("written");
        assert_eq!(
            records_of(&state),
            [record(1.5, "b", 2.5), record(3.0, "-", 4.0)]
        );
    }

    /// Verifies: REQ-CI-34. Technique: boundary. Oracle: specification.
    /// A time is its seconds since 1970, before it negative.
    #[test]
    fn a_time_is_its_seconds_since_1970() {
        let epoch = SystemTime::UNIX_EPOCH;
        assert!((seconds(epoch + Duration::from_millis(1500)) - 1.5).abs() < 1e-9);
        assert!((seconds(epoch - Duration::from_secs(2)) + 2.0).abs() < 1e-9);
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A tree goes whole: a read-only one under a read-only directory, one
    /// deeper than a path may be long, a file, and a link as itself, what it
    /// points to kept, its fingerprints too; a refusal deep in a tree
    /// changes nothing above it; what is not there is an error.
    #[test]
    fn a_tree_goes_whole_whatever_its_permissions_and_depth() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let mode = |path: &Path, mode| {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test closes the tree it made to provoke a refusal"
            )]
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set");
        };
        // Read-only: the unit, its fingerprints, a directory no one may
        // enter, and the package above it.
        let package = root.join("package");
        let unit = package.join("unit");
        std::fs::create_dir_all(unit.join("fingerprint")).expect("made");
        std::fs::create_dir_all(unit.join("out/closed/inside")).expect("made");
        std::fs::write(unit.join("fingerprint/lib-a"), "x").expect("written");
        mode(&unit.join("out/closed"), 0o000);
        mode(&unit.join("fingerprint"), 0o500);
        mode(&unit, 0o500);
        mode(&package, 0o500);
        remove(&unit).expect("removed");
        assert!(!unit.exists());
        // Deeper than PATH_MAX: each level made beside the tree, and moved
        // in, so that no path a call is given is long.
        let long = "d".repeat(250);
        let deep = root.join("deep");
        std::fs::create_dir(&deep).expect("made");
        for _ in 0..20 {
            let beside = root.join("beside");
            std::fs::create_dir_all(beside.join(&long)).expect("made");
            let into = beside.join(&long).join("deep");
            moved(Name::path(&deep), Name::path(&into), Existing::Replaced).expect("moved");
            moved(Name::path(&beside), Name::path(&deep), Existing::Replaced).expect("moved");
        }
        remove(&deep).expect("removed");
        assert!(!deep.exists());
        let file = root.join("file");
        std::fs::write(&file, "x").expect("written");
        remove(&file).expect("removed");
        // A link goes as itself: the fingerprints of the directory it
        // points to are that directory's, and stay.
        let pointed = root.join("pointed");
        std::fs::create_dir_all(pointed.join("fingerprint")).expect("made");
        let link = root.join("link");
        std::os::unix::fs::symlink(&pointed, &link).expect("linked");
        remove(&link).expect("removed");
        assert!(pointed.join("fingerprint").is_dir() && !link.exists());
        // A refusal deep in a tree under a writable directory leaves that
        // directory's mode as it was.
        let open = root.join("open");
        std::fs::create_dir_all(open.join("tree/sealed/inside")).expect("made");
        mode(&open.join("tree/sealed"), 0o500);
        mode(&open, 0o755);
        remove(&open.join("tree")).expect("removed");
        assert!(!open.join("tree").exists());
        assert_eq!(
            std::fs::metadata(&open)
                .expect("there")
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            remove(&root.join("gone")).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
    }

    /// A notification group of this process's, told of `file`'s opening,
    /// reading and change of metadata, or what the kernel answered
    /// instead.
    fn watched(file: &Path) -> Result<OwnedFd, Errno> {
        let group = fanotify::init(
            InitFlags::CLOEXEC | InitFlags::NONBLOCK | InitFlags::REPORT_FID,
            OFlags::RDONLY | OFlags::CLOEXEC,
        )?;
        let target =
            atomos_syscall::fs::open(file, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
        fanotify::mark(
            &group,
            MarkFlags::ADD,
            EventFlags::OPEN | EventFlags::ACCESS | EventFlags::ATTRIB,
            &target,
        )?;
        Ok(group)
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// Arming keeps a fingerprint's access and modification times and moves
    /// its change time on; what is gone is not armed, and what is no file
    /// any more is no fingerprint to arm.
    #[test]
    fn arming_keeps_a_fingerprint_s_times_and_moves_its_change_time() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let signal = directory.path().join("lib-a");
        std::fs::write(&signal, [0_u8; 16]).expect("written");
        let at = SystemTime::UNIX_EPOCH + Duration::new(1_000_000_000, 123_456_789);
        std::fs::File::open(&signal)
            .and_then(|file| {
                file.set_times(
                    std::fs::FileTimes::new()
                        .set_accessed(at)
                        .set_modified(at - Duration::from_secs(60)),
                )
            })
            .expect("set");
        // From here on any read of the file moves its access time, as the
        // sweep wants it. In some gates' runs, and in 2 of 105 of a lab's
        // under load, the time moved to the moment of a read, or of a
        // setting of it, that arming does not make (measurement 0413): a
        // group of this process's is told of every opening, reading and
        // change of metadata of the file, and a failure says each with the
        // process that made it -- this one by its ID, another by none, as
        // the kernel tells a group made without privilege. Arming's own
        // opening and setting of times are among them. One reader goes
        // untold: a fanotify listener reading through its own event's
        // descriptor, which the kernel opens unnoticed, so a red with no
        // foreign event does not prove no other reader.
        let watched = watched(&signal);
        let before = std::fs::metadata(&signal).expect("there");
        #[expect(
            clippy::disallowed_methods,
            reason = "the case's subject: the change time's clock is coarse, so a tick must pass between planting and arming, and no event marks a tick"
        )]
        std::thread::sleep(Duration::from_millis(20));
        assert!(armed(&signal));
        let after = std::fs::metadata(&signal).expect("there");
        let told = watched.and_then(|group| {
            let mut events = vec![0_u8; 4096];
            let length = atomos_syscall::io::read(&group, &mut events)?;
            Ok(fanotify::read(&events[..length]))
        });
        assert_eq!(
            (
                after.atime(),
                after.atime_nsec(),
                after.mtime(),
                after.mtime_nsec()
            ),
            (
                before.atime(),
                before.atime_nsec(),
                before.mtime(),
                before.mtime_nsec()
            ),
            "the file's opening, reading and change of metadata while it was armed, as the \
             kernel told of them, this process being {}: {told:?}",
            std::process::id()
        );
        assert!((after.ctime(), after.ctime_nsec()) > (before.ctime(), before.ctime_nsec()));
        assert!(!armed(&directory.path().join("gone")));
        assert!(armed(directory.path()));
    }

    /// Verifies: REQ-CI-34. Technique: boundary. Oracle: specification.
    /// A status's time before 1970 is the system's before it, its
    /// nanoseconds counted forward from its seconds, as `timespec` counts.
    #[test]
    fn a_time_before_1970_is_before_it() {
        assert_eq!(
            system_time((-2, 500)),
            SystemTime::UNIX_EPOCH - Duration::new(1, 999_999_500)
        );
        assert_eq!(
            system_time((3, 0)),
            SystemTime::UNIX_EPOCH + Duration::from_secs(3)
        );
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A sweep is recorded with its boot, `-` where the boot is not known,
    /// beside the sweeps of the last three days up to now.
    #[test]
    fn a_sweep_is_recorded_beside_the_last_days_sweeps() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let clock = Clock {
            wall: 1e6,
            boot: String::new(),
            since_boot: 5.0,
        };
        let records = [
            record(1e6 - 3.0 * 86_400.0 - 1.0, "b", 1.0),
            record(1e6 - 10.0, "b", 2.0),
            record(1e6 + 1.0, "b", 3.0),
        ];
        recorded(directory.path(), &records, 1, Some(&clock), clock.wall);
        assert_eq!(
            records_of(&directory.path().join(STATE)),
            [record(1e6 - 10.0, "b", 2.0), record(1e6, "-", 5.0)]
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A machine whose real-time clock ran off while it was off, set by the
//! time service once and only slewed after (decision 0207, amended
//! 2026-12-22), stage 3. Requirements: the clock is stepped at most once
//! a boot, and only before it is first set; from then on it is slewed
//! alone; `time-sync.target` is reached only once it is set; and every
//! claim of the machine's holds.
//!
//! Technique: fault injection of the real-time clock -- the pooled
//! machine of `acceptance::pooled`, a virtual machine whose time the time
//! service keeps, started with its real-time clock set by the machine's description
//! (`atomos_qemu::machine`'s `clock`) days
//! ahead or a year behind the host's, which the kernel takes as the wall
//! clock it starts with (and systemd advances to its own build's date,
//! where it is earlier). Oracles: the journal of the time service's units
//! -- the steerer's line for each step it makes and each it refuses
//! (`atomos_time::program`) -- the kernel's mark, the clock read against
//! the host's, and the claims the machine answers.
//!
//! What steps it: the machine's one network leads nowhere (`internet:
//! none`) and its project names no server, so the time service has one
//! source, the hypervisor's clock (`/dev/ptp_kvm`), which reads the host's
//! -- the clock the test compares with. The status it keeps names it. Once
//! set, the machine is paused, as a hypervisor pauses a guest: its clock
//! stops with it and runs on behind, which the time service slews away
//! (decision 0207's price).
//!
//! And the certificates' rule (decision 0207, narrowed 2026-12-22), with
//! the hypervisor's clock off: [`SKEWED_CONFIGURATION`], a machine whose
//! one source is the world's time servers over NTS, which the prober
//! serves, started as a bench -- the hypervisor hidden from it, and with
//! it its clock -- with its real-time clock past the end of the servers'
//! certificate, or a year before it began. Oracles: the steerer's and the
//! synchronising process's lines on the console, and the claims.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_config::expectations::{derive, wire as wired};
use atomos_config::schema::journal::RETENTION;
use atomos_qemu::machine::{self, Handed, Moment};
use atomos_testkit::qemu::{
    Machine, bench, booted_from, card, described, enclosing, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, reported, tail};
use crate::acceptance::building::{built, enrolled_firmware, signing_keys, started_from, wire};
use crate::acceptance::login::written_as;
use crate::acceptance::pooled::{as_root, started_on_its_pool};
use crate::acceptance::prober::PROBER_CONFIGURATION;
use crate::acceptance::shipped;
use crate::acceptance::vm::{alone_in_a_project, assembled, changed_in_its_project};

/// What the steerer says of each step it makes: the step follows, in
/// nanoseconds.
const STEPPED: &str = "the clock stepped by ";

/// What the steerer says of each step it refuses.
const REFUSED_A_STEP: &str = "refused a step of ";

/// The time service's units, whose journal is the oracle.
const UNITS: &str = "--unit=atomos-time-steer.service --unit=atomos-time.service \
                     --unit=atomos-time-wait.service";

/// What the journal holds of the boot, read whatever the step did to it:
/// the boots it lists, its files with their first and last entries' wall
/// clock and whether sealed, journald's own lines, and the boot's first
/// entries.
const ACROSS_THE_STEP: &str = "journalctl --list-boots --no-pager; ls -l --time-style=full-iso \
                               /var/log/journal/*/ /run/log/journal/*/ 2>&1; journalctl --header \
                               --no-pager | grep -E '^(File path|State|Compatible flags|Head \
                               realtime|Tail realtime|Entry objects)'; journalctl --boot \
                               --no-pager --output=short-full --unit=systemd-journald.service; \
                               journalctl --boot --no-pager --output=short-full | head -n 5";

/// What the synchronising process says of a server whose certificate it
/// took as lapsed (`atomos_time::synchronise`).
const LAPSED: &str = "'s certificate ended after the image's date";

/// How long the machine is paused once its clock is set: its clock stops
/// with it -- QEMU's `kvmclock` resumes where it stopped -- and runs on
/// that far behind the host's, past the second of error the kernel's mark
/// allows.
const PAUSED: Duration = Duration::from_secs(8);

/// How long the slew is watched: at the controller's 200 parts per million
/// at most, 12 ms of the offset are slewed away; at what was measured, 115
/// and 21 (roadmap M5.176), less.
const SLEWING: Duration = Duration::from_secs(60);

/// The most: the steerer's bound, 500 parts per million
/// (`atomos_time::steering::MOST_FREQUENCY`).
const SLEWED_AT_MOST: f64 = 500e-6;

/// What the clock may be off from the host's once it is set: the second
/// of error at most that `atomos-time wait` -- the claims' and
/// `time-sync.target`'s waiter -- takes the kernel's mark for.
const SET_WITHIN: Duration = Duration::from_secs(1);

/// How far a step may lie past what the test can bound it to: the
/// real-time clock is given in whole seconds and read by the kernel in
/// them, and QEMU starts some moment between the test's two readings.
const READ_IN_SECONDS: i128 = 2 * 1_000_000_000;

/// Which way the real-time clock is off when the machine starts, and by
/// how much.
#[derive(Clone, Copy)]
enum Off {
    /// Ahead of the host's.
    Ahead(Duration),
    /// Behind it.
    Behind(Duration),
}

impl Off {
    /// The host's clock now, moved by this, to the whole second: what the
    /// machine's starts at, as QEMU is given it.
    fn of_now(self) -> SystemTime {
        let moved = match self {
            Self::Ahead(by) => SystemTime::now() + by,
            Self::Behind(by) => SystemTime::now() - by,
        };
        let seconds = moved
            .duration_since(UNIX_EPOCH)
            .expect("a moment after 1970")
            .as_secs();
        UNIX_EPOCH + Duration::from_secs(seconds)
    }
}

/// `moment` as QEMU is told where a real-time clock starts, in UTC to the
/// second: `2026-12-25T09:00:00`.
fn as_the_clock_starts(moment: SystemTime) -> Moment {
    let recorded = atomos_engine::moment::recorded(moment);
    recorded
        .strip_suffix('Z')
        .and_then(|moment| moment.parse::<Moment>().ok())
        .unwrap_or_else(|| panic!("{recorded} is no moment a clock starts at"))
}

/// The pooled machine, built in `at` and started with its clock `off`:
/// that it was stepped once, back or forward by what the clock was off,
/// before `time-sync.target` was reached and never again; that the kernel
/// marks it set and it reads the host's time; that the hypervisor's clock
/// is what set it; that the journal on its pool holds the step; that every
/// claim it makes held; and, last, that paused and let run on, its clock is
/// slewed, not stepped ([`slewed_after_a_pause`]).
///
/// Two oracles for the steerer's lines: the console, to which journald
/// forwards every line as it takes it (`systemd.journald.forward_to_console`,
/// on the command line every test image is fitted with), and the journal
/// it writes, read back -- the first what it was told, the second the
/// step's record.
fn set_once_and_slewed_after(at: &Path, off: Off) {
    let earliest = SystemTime::now();
    let starts_at = off.of_now();
    let (machine, port, root, said) =
        started_on_its_pool(at, Some(&as_the_clock_starts(starts_at)));
    let latest = SystemTime::now();
    // What the journal kept of this boot across the step, kept as evidence
    // before anything is judged: its files and their first and last
    // moments, journald's own lines, and the boot's first entries.
    eprintln!(
        "the journal across the step:\n{}",
        as_root(port, &root, ACROSS_THE_STEP)
    );
    // The claims about the clock as the machine answered them.
    let claims: Vec<&str> = reported(&said)
        .into_iter()
        .filter(|line| line.contains(" time:"))
        .collect();
    eprintln!("the claims about the clock:\n{}", claims.join("\n"));
    for claim in ["time:kept", "time:synchronised", "time:sync_target"] {
        assert!(
            claims
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not held:\n{}",
            tail(&said)
        );
    }
    let told: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("atomos-time: "))
        .collect();
    eprintln!(
        "the time service's lines on the console:\n{}",
        told.join("\n")
    );

    // The journal of the time service's units, the clock's state as the
    // kernel and the service keep it, and when the target was reached.
    let journal = as_root(
        port,
        &root,
        &format!(
            "journalctl --boot --no-pager --output=short-monotonic {UNITS}; echo \"time-sync.target \
             $(systemctl show -P ActiveEnterTimestampMonotonic time-sync.target)\"; \
             /usr/lib/atomos/atomos-time status; /usr/lib/atomos/atomos-time wait 0 && echo \
             'marked synchronised'"
        ),
    );
    eprintln!("the time service's journal and status:\n{journal}");

    // Stepped once, by what the clock was off.
    let (step, stepped_at) = stepped_once(&told.join("\n"));
    stepped_by_what_it_was_off(step, off, starts_at, (earliest, latest));
    // Once set, slewed alone: no step asked for again, which the steerer
    // would refuse (`Refusal::AlreadySet`).
    assert!(
        !told.iter().any(|line| line.contains(REFUSED_A_STEP)),
        "a second step was asked for:\n{}",
        told.join("\n")
    );
    // `time-sync.target` reached after the step, not before.
    let reached = journal
        .lines()
        .find_map(|line| line.strip_prefix("time-sync.target "))
        .and_then(|microseconds| microseconds.trim().parse::<u64>().ok())
        .filter(|&microseconds| microseconds > 0)
        .unwrap_or_else(|| panic!("time-sync.target was never reached:\n{journal}"));
    assert!(
        stepped_at <= reached,
        "time-sync.target reached at {reached} us, before the step at {stepped_at} us"
    );
    // The kernel marks it set, the time service says so, and the hypervisor's
    // clock -- its one source -- is the one it follows.
    for said in [
        "marked synchronised",
        "synchronised yes",
        "source hypervisor kvm agreeing ",
    ] {
        assert!(journal.contains(said), "{said:?} is missing:\n{journal}");
    }
    reads_the_host_s_time(port, &root);
    // The journal on the pool holds the step as the steerer said it: the
    // record of the one change of the clock that was no slew.
    assert!(
        journal.contains(&format!("{STEPPED}{step} nanoseconds")),
        "the journal holds no step of {step} ns:\n{journal}"
    );
    // And every claim the machine makes held, the clock's among them.
    every_claim_it_makes_about_itself(&said, &[], 20);
    kept_across_the_step(step, port, &root);
    slewed_after_a_pause(&machine, port, &root);
    drop(machine);
}

/// The boot's journal from its first line: the kernel's first, as it
/// started.
const FROM_THE_START: &str = "journalctl --boot --dmesg --output=cat --quiet | head -n 1";

/// The newest entry's stamp of the journal of a boot the time service set
/// on 2026-12-01 (`atomos_testkit::stepped::SET`), in microseconds since
/// 1970: its steerer's record dates it by the clock as set, as the
/// machine's own boots are -- a journal no record dates is held, never
/// removed by its stamps (decision 0295).
const SET_NEWEST: u64 = atomos_testkit::stepped::SET_AT + 59_500_000;

/// Where that journal is laid on the machine, as journald names a file it
/// put away: its sequence, its oldest entry's number and stamp.
const SET_FILE: &str = "/var/log/journal/$(cat /etc/machine-id)/system@\
                        7bf4b1dfda9d408dad184f6c3d759721-0000000000000001-0006618735272120.journal";

/// Microseconds in a day.
const DAY: u64 = 86_400_000_000;

/// The drop-in, in `/run` as `systemctl edit --runtime` writes one, that
/// has the retention's unit keep the journal for other days.
fn kept_for_by_its_unit() -> String {
    format!("/run/systemd/system/{RETENTION}.service.d/days.conf")
}

/// The retention's unit, as the build wrote it, run once to its end with
/// its days changed to `days` -- everything else of its command line, and
/// its whole sandbox, as written -- or as written, where none: its result
/// and its run's journal lines.
fn retained_by_its_unit(port: u16, root: &Path, days: Option<u64>) -> (String, String) {
    let unit = format!("{RETENTION}.service");
    let dropped = kept_for_by_its_unit();
    // The drop-in of a run before taken away first, so that the command
    // read is the build's alone.
    let changed = days.map_or_else(String::new, |days| {
        format!(
            " && set -- $(systemctl cat {unit} | sed -n 's/^ExecStart=//p') && program=$1 \
             role=$2 && shift 3 && mkdir -p $(dirname {dropped}) && printf \
             '[Service]\\nExecStart=\\nExecStart=%s %s %s %s\\n' \"$program\" \"$role\" {days} \
             \"$*\" > {dropped} && systemctl daemon-reload"
        )
    });
    as_root(
        port,
        root,
        &format!(
            "rm -f {dropped} && systemctl daemon-reload{changed} && systemctl cat {unit} | grep \
             '^ExecStart=' >&2; systemctl start {unit}; journalctl --sync"
        ),
    );
    let result = as_root(port, root, &format!("systemctl show -P Result {unit}"));
    let lines = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager --output=cat _SYSTEMD_INVOCATION_ID=$(systemctl show -P \
             InvocationID {unit})"
        ),
    );
    (result.trim().to_owned(), lines)
}

/// That the journal kept the boot across the step (decision 0295): from
/// its first line, the kernel's, to the step's own; judged by the time
/// service's retention by the clock as it set it, so that a keep of a day
/// -- shorter than the clock was off by, longer than the boot -- removes
/// nothing of the boot, while a file of a journal truly older than a day
/// goes; journald's own limit by age off, the retention's timer started,
/// its unit -- the build's, its days changed by a drop-in -- removing the
/// file within its sandbox, saying that the running boot's clock was
/// stepped by `step` nanoseconds, and ending well; and every file of the
/// journal whole by `journalctl --verify`.
///
/// Oracles: the kernel's first line (`Linux version`), the first the boot
/// has -- journald stamps the kernel's lines as it reads them, seconds in,
/// so their own stamps say nothing of where the boot began; the
/// retention's own lines; and the journal of a boot the time service set
/// on 2026-12-01 (`atomos_testkit::stepped::SET`, in journald's format,
/// its steerer's record in it), laid beside the machine's as journald
/// names a file it put away -- stamped by a true clock, days before this
/// run, and kept for as many days as it is old and thirty more, so that
/// the keep never depends on the day the test runs.
fn kept_across_the_step(step: i128, port: u16, root: &Path) {
    let whole = |when: &str| {
        let start = as_root(port, root, FROM_THE_START);
        eprintln!("the boot's journal from its start, {when}:\n{start}");
        assert!(
            start.starts_with("Linux version "),
            "the boot's journal does not begin with the kernel's first line, {when}:\n{start}"
        );
    };
    whole("as the machine booted");
    // journald removes nothing by age itself, writes a file for a tenth of
    // the days at most, and the timer is started.
    let settings = as_root(
        port,
        root,
        &format!(
            "systemd-analyze cat-config systemd/journald.conf | grep -E \
             '^(MaxRetentionSec|MaxFileSec|SystemMaxFiles)='; systemctl is-active {RETENTION}.timer"
        ),
    );
    assert!(
        settings.lines().last() == Some("active")
            && settings.contains("MaxRetentionSec=0\n")
            && settings.contains("MaxFileSec=777600s\n"),
        "journald keeps days of its own, or the retention's timer is not started:\n{settings}"
    );
    // What a file costs, kept as evidence (the ruling of 2026-12-23 on
    // `MaxFileSec=`): each of the journal's files, its length and what it
    // takes on the pool, and how long the machine has run.
    eprintln!(
        "the journal's files and what they take:\n{}",
        as_root(
            port,
            root,
            "cat /proc/uptime; du --bytes --all /var/log/journal; du --all /var/log/journal; \
             journalctl --disk-usage"
        )
    );
    // The timer stopped while the unit is run by hand, so that no run of
    // its own joins or follows one of the test's; started again after.
    as_root(port, root, &format!("systemctl stop {RETENTION}.timer"));
    // A journal truly older than a day, put away as journald names a file.
    written_as("root", port, root, SET_FILE, atomos_testkit::stepped::SET);
    let now = as_root(port, root, "date +%s%6N");
    let now: u64 = now
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no moment: {now}"));
    let old = now.saturating_sub(SET_NEWEST).div_ceil(DAY);
    // Kept for thirty days more than it is old, it stays; kept for one, it
    // goes -- and nothing of this boot, which the clock was off by more
    // than a day for.
    let (result, said) = retained_by_its_unit(port, root, Some(old + 30));
    eprintln!("kept for {} days:\n{said}", old + 30);
    let listed = as_root(port, root, &format!("ls {SET_FILE}"));
    assert!(
        result == "success" && !said.contains("removed ") && listed.contains("/system@7bf4"),
        "a keep of {} days removed something, or failed ({result}):\n{said}",
        old + 30
    );
    let (result, said) = retained_by_its_unit(port, root, Some(1));
    eprintln!("kept for a day:\n{said}");
    assert_eq!(result, "success", "a keep of a day failed:\n{said}");
    let removed: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("atomos-time: removed "))
        .collect();
    assert!(
        removed.len() == 1 && removed[0].contains("system@7bf4b1dfda9d408dad184f6c3d759721-"),
        "a keep of a day removed other than the file of 2026-12-01:\n{said}"
    );
    // The run says how it judged the boot that runs: recorded set, by the
    // step the steerer made -- read from the journal as journald keeps the
    // steerer's line, so that nothing but a record that was read dates it.
    let boot = as_root(port, root, "cat /proc/sys/kernel/random/boot_id").replace('-', "");
    let recorded = format!(
        "atomos-time: the running boot {}'s clock was set by the time service: stepped by {step} \
         nanoseconds",
        boot.trim()
    );
    assert!(
        said.contains(&recorded),
        "the run judged the boot without its record ({recorded:?}):\n{said}"
    );
    whole("kept for a day");
    // The unit as the build wrote it, ending well, and its timer again.
    let (result, said) = retained_by_its_unit(port, root, None);
    assert_eq!(result, "success", "the retention's unit:\n{said}");
    as_root(port, root, &format!("systemctl start {RETENTION}.timer"));
    // Every file of the journal whole.
    let verified = as_root(
        port,
        root,
        "journalctl --verify --quiet 2>&1; echo \"verified $?\"",
    );
    eprintln!("the journal verified:\n{verified}");
    assert!(
        verified.contains("verified 0"),
        "the journal is not whole across the step:\n{verified}"
    );
}

/// That `step`, in nanoseconds, is what the clock was `off` by: the moment
/// QEMU started at, between the test's two readings `around` it, less the
/// moment its clock started at, `starts_at` -- back where it was ahead.
/// Forward where it was behind, by that at most: systemd advances a clock
/// that starts before the date its own build is stamped with to that date
/// as PID 1 starts (its `TIME_EPOCH`, systemd(1)), and the time service
/// steps it on from there. Measured on 2026-12-22, a clock started on
/// 2025-12-22 was advanced to 2026-04-13 and stepped by 252.8 days.
fn stepped_by_what_it_was_off(
    step: i128,
    off: Off,
    starts_at: SystemTime,
    (earliest, latest): (SystemTime, SystemTime),
) {
    let started = i128::from(shipped::nanoseconds(starts_at));
    let most = i128::from(shipped::nanoseconds(latest)) - started + READ_IN_SECONDS;
    let least = match off {
        Off::Ahead(_) => i128::from(shipped::nanoseconds(earliest)) - started - READ_IN_SECONDS,
        Off::Behind(_) => 1,
    };
    assert!(
        (least..=most).contains(&step),
        "a step of {step} ns, not between {least} and {most}"
    );
    if let Off::Ahead(_) = off {
        assert!(step < 0, "a step of {step} ns, not back");
    }
}

/// The machine behind `port`, its clock set, paused for [`PAUSED`] and let
/// run on, as a hypervisor pauses a guest: that the time service sees its
/// clock that far behind the hypervisor's, that `atomos-time wait` -- the
/// claims' -- reads it as unsynchronised, that it is slewed towards the
/// hypervisor's over [`SLEWING`], and that no step was asked for (decision
/// 0207: a clock set is never stepped again).
fn slewed_after_a_pause(machine: &Machine, port: u16, root: &Path) {
    // What the wall clock gains on the log's while the clock is kept, set:
    // the drift it is corrected by, which the slew is added to.
    let (kept, kept_within) = faster_than_the_log(port, root, 0);
    eprintln!(
        "set, the wall clock ran {kept:e} faster than the log's clock, within {kept_within:e}"
    );
    let mut monitor = machine.monitor().expect("the machine's monitor");
    monitor
        .execute(r#"{"execute":"stop"}"#)
        .expect("the machine paused");
    std::thread::sleep(PAUSED);
    monitor
        .execute(r#"{"execute":"cont"}"#)
        .expect("the machine running on");
    drop(monitor);
    // The pause less a second: what the clock is behind at least, all but
    // a slew's first moments.
    let behind_at_least = i64::try_from(PAUSED.as_nanos()).expect("seconds fit") - 1_000_000_000;
    // The hypervisor's clock is read every second, and its source filter
    // takes a jump over a few readings.
    let patience = Timeout::Scenario.duration();
    let seen_within = Instant::now() + patience;
    let (seen, asked) = loop {
        let asked = as_root(port, root, BEHIND_THE_HYPERVISOR);
        let seen = the_hypervisor_s_offset(&asked);
        if seen.is_some_and(|seen| seen >= behind_at_least) && asked.contains("waited 3") {
            break (seen.unwrap_or_default(), asked);
        }
        assert!(
            Instant::now() < seen_within,
            "the clock was not seen {behind_at_least} ns behind and unsynchronised within \
             {patience:?} of \
             the pause:\n{asked}"
        );
        std::thread::sleep(Duration::from_secs(1));
    };
    eprintln!("the time service, {seen} ns behind the hypervisor's clock:\n{asked}");
    // The slew, measured against a clock it does not move: the kernel's
    // log stamps each line with the scheduler's clock, which runs on the
    // hypervisor's (`kvmclock`) at the rate it is given, while the wall
    // clock runs at the frequency the steerer sets. What the wall clock
    // gains on it is the slew.
    let (behind, within) = behind_the_host_s(port, root);
    eprintln!("the host's clock less the machine's: {behind} ns, within {within} ns");
    let (slewing, slewing_within) = faster_than_the_log(port, root, 2);
    let (still, within) = behind_the_host_s(port, root);
    eprintln!(
        "after {SLEWING:?} of slewing, the wall clock ran {slewing:e} faster than the log's \
         clock, within {slewing_within:e}, and the host's clock less the machine's is {still} \
         ns, within {within} ns"
    );
    // Faster than while it was kept, by more than the readings can tell
    // apart, and within the steerer's bound: the direction of the slew,
    // towards the hypervisor's clock, and its limit -- not its speed, which
    // passes at the 21 parts per million measured on 2026-12-22 as at 200.
    // The speed gets an assertion of its own with roadmap M5.176, which
    // mends what the controller's frequency estimate takes of the jump.
    assert!(
        slewing - kept > slewing_within + kept_within && slewing <= SLEWED_AT_MOST + slewing_within,
        "the wall clock ran {slewing:e} faster than the log's clock (within \
         {slewing_within:e}), and {kept:e} (within {kept_within:e}) before the pause: no slew \
         towards the hypervisor's clock"
    );
    // Slewed, not stepped: behind still, by most of the pause.
    assert!(
        still > i128::from(behind_at_least) - within,
        "the machine is {still} ns behind the host after the slew: stepped"
    );
    let asked = as_root(port, root, BEHIND_THE_HYPERVISOR);
    assert!(
        asked.contains("waited 3"),
        "the clock is read as synchronised while it is {still} ns off:\n{asked}"
    );
    let journal = as_root(
        port,
        root,
        &format!("journalctl --boot --no-pager --output=short-monotonic {UNITS}"),
    );
    assert_eq!(
        journal.matches(STEPPED).count(),
        1,
        "the clock was stepped again after the pause:\n{journal}"
    );
    assert!(
        !journal.contains(REFUSED_A_STEP),
        "a step was asked for after the pause:\n{journal}"
    );
}

/// What the time service and the kernel say of the clock: the status, and
/// what `atomos-time wait 0` exits with -- 3, not yet synchronised.
const BEHIND_THE_HYPERVISOR: &str =
    "/usr/lib/atomos/atomos-time status; /usr/lib/atomos/atomos-time wait 0; echo \"waited $?\"";

/// The offset of the hypervisor's clock from the machine's in a status the
/// time service printed, in nanoseconds: `source hypervisor kvm <state>
/// <offset> <uncertainty>` -- positive where the machine's is behind.
fn the_hypervisor_s_offset(status: &str) -> Option<i64> {
    status.lines().find_map(|line| {
        let mut words = line.strip_prefix("source hypervisor ")?.split_whitespace();
        words.nth(2)?.parse().ok()
    })
}

/// The one step the steerer said in `told`, in nanoseconds, and the
/// monotonic time it was said at, in microseconds.
fn stepped_once(told: &str) -> (i128, u64) {
    let steps: Vec<(i128, u64)> = told
        .lines()
        .filter_map(|line| Some((line, line.split_once(STEPPED)?.1)))
        .map(|(line, step)| {
            let step = step
                .trim_end_matches(" nanoseconds")
                .parse()
                .unwrap_or_else(|_| panic!("no step in {line:?}"));
            let at = monotonic_microseconds(line)
                .unwrap_or_else(|| panic!("no monotonic time in {line:?}"));
            (step, at)
        })
        .collect();
    let [step] = steps[..] else {
        panic!("stepped {} times, not once:\n{told}", steps.len());
    };
    step
}

/// That the machine behind `port`, asked as root by `key`, reads the
/// host's time, within the second the kernel's mark allows.
fn reads_the_host_s_time(port: u16, key: &Path) {
    let before = SystemTime::now();
    let read = as_root(port, key, "date +%s%N");
    let after = SystemTime::now();
    let read: i128 = read
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time in {read:?}"));
    let within = i128::try_from(SET_WITHIN.as_nanos()).expect("a second fits");
    assert!(
        (i128::from(shipped::nanoseconds(before)) - within
            ..=i128::from(shipped::nanoseconds(after)) + within)
            .contains(&read),
        "the machine reads {read} ns, the host between {} and {} ns",
        i128::from(shipped::nanoseconds(before)),
        i128::from(shipped::nanoseconds(after))
    );
}

/// The host's clock less the machine's behind `port`, read as root by
/// `key`, in nanoseconds, and the half of the reading's round trip it is
/// known within.
fn behind_the_host_s(port: u16, key: &Path) -> (i128, i128) {
    let before = i128::from(shipped::nanoseconds(SystemTime::now()));
    let read = as_root(port, key, "date +%s%N");
    let after = i128::from(shipped::nanoseconds(SystemTime::now()));
    let read: i128 = read
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time in {read:?}"));
    (i128::midpoint(before, after) - read, (after - before) / 2)
}

/// How much faster the machine's wall clock runs than its kernel log's
/// clock over [`SLEWING`], read beside the log twice as root by `key`
/// behind `port`, with the marks `n` and `n + 1`; and within how much: the
/// two readings' errors over the time between them.
fn faster_than_the_log(port: u16, key: &Path, n: u32) -> (f64, f64) {
    let first = read_beside_the_log(port, key, n);
    std::thread::sleep(SLEWING);
    let second = read_beside_the_log(port, key, n + 1);
    #[expect(
        clippy::cast_precision_loss,
        reason = "nanoseconds over a minute, far within a float's 52 bits"
    )]
    let (faster, within) = {
        let logged = (second.1 - first.1) as f64;
        (
            ((second.0 - first.0) - (second.1 - first.1)) as f64 / logged,
            (first.2 + second.2) as f64 / logged,
        )
    };
    (faster, within)
}

/// The machine's wall clock and its kernel log's clock, read together as
/// root by `key` behind `port`, in nanoseconds, with the wall clock's error:
/// a line `n` written to `/dev/kmsg` between two readings of bash's
/// `EPOCHREALTIME` -- the shell's own, no process started between them --
/// the wall clock their midpoint, within half the time between them and
/// the microsecond the log stamps to.
fn read_beside_the_log(port: u16, key: &Path, n: u32) -> (i128, i128, i128) {
    let mark = format!("atomos-test-slew-{n}");
    let said = as_root(
        port,
        key,
        &format!(
            "bash -c 'before=$EPOCHREALTIME; echo {mark} > /dev/kmsg; after=$EPOCHREALTIME; \
             echo $before $after'; dmesg | grep -F {mark}"
        ),
    );
    let mut lines = said.lines();
    let (before, after) = lines
        .next()
        .and_then(|line| {
            let (before, after) = line.trim().split_once(' ')?;
            Some((microseconds(before)?, microseconds(after)?))
        })
        .unwrap_or_else(|| panic!("no wall clock in {said:?}"));
    let logged = lines
        .find_map(monotonic_microseconds)
        .unwrap_or_else(|| panic!("no stamp of the log's in {said:?}"));
    (
        i128::midpoint(before, after) * 1000,
        i128::from(logged) * 1000,
        (after - before) * 500 + 1000,
    )
}

/// bash's `EPOCHREALTIME`, `1766443200.123456`, in microseconds.
fn microseconds(read: &str) -> Option<i128> {
    let (seconds, fraction) = read.split_once('.')?;
    if fraction.len() != 6 {
        return None;
    }
    Some(seconds.parse::<i128>().ok()? * 1_000_000 + fraction.parse::<i128>().ok()?)
}

/// The monotonic time a line is stamped with, `[   12.345678]`, in
/// microseconds: the first such stamp in it, wherever the line begins --
/// a console's line may follow what a prompt left on it.
fn monotonic_microseconds(line: &str) -> Option<u64> {
    line.match_indices('[').find_map(|(at, _)| {
        let (stamp, _) = line[at + 1..].split_once(']')?;
        let (seconds, fraction) = stamp.trim().split_once('.')?;
        Some(seconds.parse::<u64>().ok()? * 1_000_000 + fraction.parse::<u64>().ok()?)
    })
}

#[test]
fn a_machine_started_with_its_clock_days_ahead_is_stepped_back_once_and_slewed_after() {
    // Decision 0207 as amended 2026-12-22: the clock three days ahead at
    // the start, as a firmware or a person left it. The time service
    // steps it back once, before `time-sync.target`; the kernel marks it
    // set, it reads the host's time within a second, every claim holds,
    // and no second step is asked for.
    let at = workspace();
    set_once_and_slewed_after(&at, Off::Ahead(Duration::from_hours(72)));
}

#[test]
fn a_machine_started_with_its_clock_a_year_behind_is_stepped_forward_once_and_slewed_after() {
    // The other way: a year behind, before the image's date, as a dead
    // battery leaves a clock (Q-244) -- and before the date systemd's own
    // build is stamped with, to which PID 1 advances it. Stepped forward
    // once from there to the host's time, and the same holds -- the
    // journal's claims among them, whose lines of the boot were written
    // before the step, with the clock as it was.
    let at = workspace();
    set_once_and_slewed_after(&at, Off::Behind(Duration::from_hours(8760)));
}

/// The machine whose clock the world's time servers alone set: on one
/// network the internet is behind, two operators' servers in its project.
const SKEWED_CONFIGURATION: &str = "data/machines/skewed/skewed.atomos.yaml";

/// The servers its project names: PTB's and Netnod's, one each.
const TWO_OPERATORS: &str = "[ptbtime1.ptb.de, sth1.nts.netnod.se]";

/// One operator's in their place: PTB's two.
const ONE_OPERATOR: &str = "[ptbtime1.ptb.de, ptbtime4.ptb.de]";

/// The machine's card on the prober's one wire, and the slot its socket
/// names.
const ITS_CARD: (&str, u8) = ("52:54:00:00:3a:01", 0x10);

/// The prober's card on that wire.
const THE_PROBER_S_CARD: &str = "52:54:00:00:3b:01";

/// How far ahead the machine's clock starts: past the end of the world's
/// clock's certificate, which `atomos_engine::world` makes for thirty days
/// from the run, so that the machine reads it as ended -- after the image's
/// date, as the run is.
const PAST_ITS_END: Duration = Duration::from_hours(60 * 24);

/// [`SKEWED_CONFIGURATION`] with `servers` in its project's place, built in
/// a directory of the test's workspace and started as a bench with its
/// clock `off`, the prober -- built in a directory of its own -- the network and the world
/// beyond it: what the machine said until its claims' summary, the moment
/// its clock started at, and the test's readings around its start.
fn kept_by_the_world(servers: &str, off: Off) -> (String, SystemTime, (SystemTime, SystemTime)) {
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SKEWED_CONFIGURATION, |fixture| fixture);
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    assert!(
        declared.contains(TWO_OPERATORS),
        "the fixture names {TWO_OPERATORS}"
    );
    std::fs::write(&project, declared.replacen(TWO_OPERATORS, servers, 1))
        .expect("the project, with its servers");
    signing_keys(&at.join("keys"));
    built(&at, &configuration.display().to_string(), true, None);

    let prober_at = workspace.directory("prober");
    let prober = alone_in_a_project(&prober_at, PROBER_CONFIGURATION);
    built(&prober_at, &prober.display().to_string(), true, None);
    let prober = Machine::start(
        &enrolled_firmware(&prober_at.join("keys"), &prober_at),
        &prober_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(1536),
            disks: vec![booted_from(&started_from(&prober_at))],
            cards: vec![card(THE_PROBER_S_CARD, None, wire(&prober_at, 0, true))],
            handed: handed_to_its_prober(&prober_at, &configuration),
            ..described(&prober_at)
        },
    );
    let standing = prober.until(&["TESTD probing"], Timeout::Boot.duration());
    assert!(
        standing.contains("TESTD probing"),
        "the prober did not stand on its wire:\n{}",
        tail(&standing)
    );

    let earliest = SystemTime::now();
    let starts_at = off.of_now();
    let skewed = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            // A bench: the processor's flag that says a hypervisor runs it
            // off, and with it KVM's clock and the hypervisor's clock
            // (`ptp_kvm`), which a Linux guest looks for only behind it.
            identity: bench(&at),
            clock: Some(as_the_clock_starts(starts_at)),
            disks: vec![booted_from(&started_from(&at))],
            cards: vec![card(
                ITS_CARD.0,
                Some(ITS_CARD.1),
                wire(&prober_at, 0, false),
            )],
            // On the prober's wire: started where both directories are.
            directory: enclosing(&[&prober_at, &at]),
            ..described(&at)
        },
    );
    let latest = SystemTime::now();
    let said = plain(&skewed.until(&["TESTD summary"], Timeout::Scenario.duration()));
    drop(skewed);
    drop(prober);
    eprintln!(
        "the time service's lines on the console:\n{}",
        the_time_service_s(&said)
    );
    (said, starts_at, (earliest, latest))
}

/// What the prober is handed for the machine of `configuration`, written
/// into `at`: the claims it asks, the machine's networks and the world it
/// expects -- its time servers among it -- the one wire, and the world's
/// names and clock signed for the run, as `atomos test` hands them.
fn handed_to_its_prober(at: &Path, configuration: &Path) -> Vec<Handed> {
    let config = assembled(configuration);
    let world = wired::world(&config);
    let read = wired::world_read(&world).expect("the machine's world");
    let signed = atomos_engine::world::signed_naming(SystemTime::now(), &read.clocks, &[], &[])
        .expect("the world, signed");
    [
        ("claims", wired::write(&derive(&config))),
        ("networks", wired::networks(&config)),
        ("world", world),
        ("wires", format!("uplink\t{THE_PROBER_S_CARD}\tuntagged\n")),
        ("zone", signed.zone),
        ("clock", signed.clock),
    ]
    .into_iter()
    .map(|(name, text)| {
        let file: PathBuf = at.join(name);
        std::fs::write(&file, text).expect("written");
        Handed {
            name: name.to_owned(),
            file,
        }
    })
    .collect()
}

/// The time service's lines in what a machine said on its console.
fn the_time_service_s(said: &str) -> String {
    said.lines()
        .filter(|line| line.contains("atomos-time: "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// That each claim of `claims` was answered held in what a machine `said`.
fn each_held(said: &str, claims: &[&str]) {
    for claim in claims {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not held:\n{}",
            tail(said)
        );
    }
}

#[test]
#[ignore = "open until the timeserver block: the test world serves NTS with atomos's own server, which it builds (M5.155), as no chrony is in any image or test"]
fn a_clock_ahead_past_its_servers_certificates_is_set_back_where_two_operators_agree() {
    // Decision 0207, narrowed 2026-12-22, end to end: the clock two months
    // ahead, past the end of every server's certificate, and the
    // hypervisor's clock off. Each server's certificate is taken as lapsed
    // while the clock is not set -- it ended after the image's date -- and
    // counts for the true time, which lies before its end; two operators
    // agree, so the clock is stepped back once, and each server is asked
    // for keys again, its certificate now judged by the clock.
    let off = Off::Ahead(PAST_ITS_END);
    let (said, starts_at, around) = kept_by_the_world(TWO_OPERATORS, off);
    let told = the_time_service_s(&said);
    for server in ["ptbtime1.ptb.de", "sth1.nts.netnod.se"] {
        for line in [
            format!("{server}{LAPSED}"),
            format!("keys are agreed with {server} again"),
        ] {
            assert!(told.contains(&line), "{line:?} was not said:\n{told}");
        }
    }
    let (step, _) = stepped_once(&told);
    stepped_by_what_it_was_off(step, off, starts_at, around);
    assert!(
        !told.contains(REFUSED_A_STEP),
        "a second step was asked for:\n{told}"
    );
    each_held(
        &said,
        &["time:kept", "time:synchronised", "time:sync_target"],
    );
}

#[test]
#[ignore = "open until the timeserver block: the test world serves NTS with atomos's own server, which it builds (M5.155), as no chrony is in any image or test"]
fn a_clock_ahead_past_its_servers_certificates_is_left_where_one_operator_alone_answers() {
    // The same clock, the same certificates, and one operator's servers
    // alone: a lapsed certificate counts only beside a second operator, so
    // nothing sets the clock -- the price decision 0207 states -- and the
    // claim that it is synchronised fails.
    let (said, ..) = kept_by_the_world(ONE_OPERATOR, Off::Ahead(PAST_ITS_END));
    let told = the_time_service_s(&said);
    for server in ["ptbtime1.ptb.de", "ptbtime4.ptb.de"] {
        assert!(
            told.contains(&format!("{server}{LAPSED}")),
            "{server}'s certificate was not taken as lapsed:\n{told}"
        );
    }
    assert!(
        !told.contains(STEPPED),
        "one operator alone stepped the clock on a lapsed certificate:\n{told}"
    );
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD failed time:synchronised ")),
        "the clock was taken as synchronised:\n{}",
        tail(&said)
    );
}

#[test]
#[ignore = "open until the timeserver block: the test world serves NTS with atomos's own server, which it builds (M5.155), as no chrony is in any image or test"]
fn a_clock_a_year_before_its_servers_certificates_began_is_set_forward_by_them() {
    // The bootstrap path, with the hypervisor's clock off: a year behind,
    // before every server's certificate began and before the image's date.
    // A certificate not valid yet is taken while the clock is not set, none
    // is lapsed, and the servers step the clock forward once.
    let off = Off::Behind(Duration::from_hours(8760));
    let (said, starts_at, around) = kept_by_the_world(TWO_OPERATORS, off);
    let told = the_time_service_s(&said);
    assert!(
        !told.contains(LAPSED),
        "a certificate was taken as lapsed:\n{told}"
    );
    let (step, _) = stepped_once(&told);
    stepped_by_what_it_was_off(step, off, starts_at, around);
    each_held(
        &said,
        &["time:kept", "time:synchronised", "time:sync_target"],
    );
}

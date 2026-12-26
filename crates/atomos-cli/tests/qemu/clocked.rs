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
//!
//! And the clock at start (decision 0207's addendum of 2026-12-22): the
//! pooled machine, whose pool keeps the time the service saved, started
//! again with its real-time clock dead and the time saved an hour or 91
//! days behind the true one, or a day ahead -- raised to it where it lies
//! within the image's dates, then stepped once by the hypervisor's clock.
//! Oracles: the steerer's lines, the boot's whole journal read back in
//! order, and the claims.
//!
//! And a claim's own mark on the clock: `updates:clock_wait_unprivileged`,
//! which needs the clock not set while it looks, taken through its
//! breaking run on the pooled machine's daemon line, leaves the clock
//! where it found it. Oracle: the time service's offset to the
//! hypervisor's clock, before and after.
//!
//! And a measurement (measurement 0401, roadmap M5.198), ignored but by
//! hand: the router of the long run on QEMU's virtual clock, its time from
//! the world's servers over NTS, the world's clock kept to the machine's as
//! `atomos test` keeps it (`atomos_qemu::timekeeping`), its offset and its
//! memory read every 15 s of its own beside chrony's figures, which are
//! cited, never run again (D-20261222-1959).

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_config::expectations::{derive, wire as wired};
use atomos_config::schema::journal::RETENTION;
use atomos_config::schema::time::{
    SYNCHRONISED_TARGET, SYNCHRONISED_WAITER_UNIT, SYNCHRONISER_UNIT,
};
use atomos_frametrace::statistics::quantile;
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{self, Handed, Moment, Network};
use atomos_qemu::timekeeping::WorldClock;
use atomos_testkit::qemu::{
    Machine, asked, bench, booted_from, card, credential, described, enclosing, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, reported, reported_at, tail};
use crate::acceptance::building::{
    build_from, built, built_answering, enrolled_firmware, on_its_floor, signing_keys,
    started_from, wire,
};
use crate::acceptance::kept::{vault_secret, with_ssh_forwarded};
use crate::acceptance::login::written_as;
use crate::acceptance::pooled::{as_root, started_on_its_pool};
use crate::acceptance::prober::{standing, the_prober_built};
use crate::acceptance::reproducible::record_of;
use crate::acceptance::shipped;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};
use crate::acceptance::vm::{assembled, changed_in_its_project, root_logs_in};
use crate::common::fixtures::{OBSERVED, OBSERVED_ADMIN, formed};
use crate::common::microseconds;

/// What the steerer says of each step it makes: the step follows, in
/// nanoseconds.
const STEPPED: &str = "the clock stepped by ";

/// What the synchronising process says once keys are agreed with a
/// server.
const KEYS_AGREED: &str = "atomos-time: keys agreed with ";

/// How long after the last keys agreed before it the step may come where
/// two operators answer over a short path: their first answers set the
/// clock (decision 0153 item 6, M5.197). Measured 2026-12-25 in 32 such starts,
/// each source order among them, on atomos-build18 and -21 under the lane's
/// load: 0.1 to 0.3 s; before the correction 7 starts of 70 took some
/// 116 s and 2 a poll later, 16 s. Ten times the most measured, and short
/// of one poll's 16 s, so that a round lost fails -- a first answer lost on
/// the virtual link fails it as well, by design.
const SET_AFTER_THE_KEYS: Duration = Duration::from_secs(3);

/// What the steerer says of each step it refuses.
const REFUSED_A_STEP: &str = "refused a step of ";

/// How the time service's units stand after the boot: the waiter's
/// result, the target's state, and what the time service says. The order
/// they started in is the journal's (`UNITS`).
const BOOT_ORDER: &str = "echo \"waiter $(systemctl show -P Result atomos-time-wait.service)\"; \
                        echo \"target $(systemctl show -P ActiveState time-sync.target)\"; \
                        /usr/lib/atomos/atomos-time status";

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

/// The least a slew is taken for, as a fraction: 10 parts per million --
/// under the slowest slew measured, 21 (roadmap M5.176), and over what the
/// drift's correction changes by between two windows a clock is kept over,
/// which the test's own control measures (a few).
const SLEWED_AT_LEAST: f64 = 10e-6;

/// How many readings beside the log are taken at each end of a window, the
/// one read closest together kept: a machine on a loaded host is
/// descheduled between two readings at times, which widens their error a
/// hundredfold (6.8e-5 of a minute on 2026-12-24, where 1.3e-5 is usual).
const READINGS: u32 = 8;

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
pub(crate) fn as_the_clock_starts(moment: SystemTime) -> Moment {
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
/// is what set it, its driver loaded by systemd's own unit as systemd
/// ships it; that the journal on its pool holds the step; that every
/// claim it makes held; and, last, that paused and let run on, its clock is
/// slewed, not stepped ([`slewed_after_a_pause`]).
///
/// Two oracles for the steerer's lines: the console, to which journald
/// forwards every line as it takes it (`systemd.journald.forward_to_console`,
/// on the command line every test image is fitted with), and the journal
/// it writes, read back -- the first what it was told, the second the
/// step's record.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn set_once_and_slewed_after(at: &Path, off: Off) {
    let earliest = SystemTime::now();
    let starts_at = off.of_now();
    // What the console said, the time service's lines among it, and what
    // its daemon answered on its own line.
    let (machine, port, root, said, answered) =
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
    let claims: Vec<&str> = reported(&answered)
        .into_iter()
        .filter(|line| line.contains(" time:"))
        .collect();
    eprintln!("the claims about the clock:\n{}", claims.join("\n"));
    for claim in [
        "time:kept",
        "time:synchronised",
        "time:sync_target",
        "time:synchronised_target",
    ] {
        assert!(
            claims
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not held:\n{}",
            tail(&answered)
        );
    }
    crate::never_said_outstanding(&said);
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
           'waited synchronised'"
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
    // The time service says it is synchronised -- which it says only where
    // the kernel marks it so too -- a wait for it ends at once, and the
    // hypervisor's clock -- its one source -- is the one it follows.
    for said in [
        "waited synchronised",
        "clock synchronised",
        "source hypervisor kvm agreeing ",
    ] {
        assert!(journal.contains(said), "{said:?} is missing:\n{journal}");
    }
    reads_the_host_s_time(port, &root);
    the_driver_is_loaded_by_systemd_s_own_unit(port, &root);
    // The journal on the pool holds the step as the steerer said it: the
    // record of the one change of the clock that was no slew.
    assert!(
        journal.contains(&format!("{STEPPED}{step} nanoseconds")),
        "the journal holds no step of {step} ns:\n{journal}"
    );
    // And every claim the machine makes held, the clock's among them.
    every_claim_it_makes_about_itself(&answered, &[], 20);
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
/// journal whole by `journalctl --verify`, put away first: a file journald
/// still writes -- the very session that verifies it adds lines -- can be
/// read between a data object and the entry it names, which the verifier
/// takes for corruption (seen once on 2026-12-24, "Data object references
/// invalid entry" in the active file, at 167 s, as the verifying session
/// opened).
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
    // Every file of the journal whole, the active ones put away first so
    // that none is verified while journald writes it.
    let verified = as_root(
        port,
        root,
        "journalctl --rotate && journalctl --verify --quiet \
       --file='/var/log/journal/*/*@*.journal' 2>&1; echo \"verified $?\"",
    );
    eprintln!("the journal verified:\n{verified}");
    assert!(
        verified.contains("verified 0"),
        "the journal is not whole across the step:\n{verified}"
    );
    // And what was verified holds the step: the steerer's line of it, and
    // so every entry written across it, lies in a file put away.
    let kept = as_root(
        port,
        root,
        &format!(
            "journalctl --no-pager --output=cat --file='/var/log/journal/*/*@*.journal' \
           --unit=atomos-time-steer.service | grep -F '{STEPPED}{step} nanoseconds'"
        ),
    );
    assert!(
        kept.contains(&format!("{STEPPED}{step} nanoseconds")),
        "no file verified holds the step of {step} ns:\n{kept}"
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

/// What the wall clock of the machine behind `port`, its clock set, gains
/// on its log's clock over [`SLEWING`], read as root by `key`: the drift it
/// is corrected by, which a slew is added to. Read only once the time
/// service says it has slewed away what the boot left
/// ([`slewed_away`]): read while a slew still ran, it holds the slew, and a
/// slew judged against it is taken off as drift (atomos-build22,
/// 2026-12-26: the 15 ms `updates:clock_wait_unprivileged` left were slewed
/// through the window, and the slew after the pause, some 100 parts per
/// million, judged as 2). Read again over a second window, the control: no
/// slew runs in either, and the two agree, either way, within what the
/// readings tell apart and the least a slew is taken for.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn drift_while_kept(port: u16, key: &Path) -> Watched {
    let waited = Instant::now();
    let status = slewed_away(
        || as_root(port, key, THE_TIME_SERVICE_S_STATUS),
        LEFT_BY_THE_BOOT / CONTROLLER_SLEW,
        a_second_s_pause,
    );
    eprintln!(
        "the time service, settled after {:?} before the drift is read:\n{status}",
        waited.elapsed()
    );
    let kept = watched_beside_the_log(port, key, 0);
    // The service's offset as the control begins and as it ends tells
    // whose clock moved where the two windows differ: the machine's wall
    // clock follows the host's through the hypervisor's clock, and its
    // log's clock runs at the host's processor's pace -- a share the
    // service steered shows as an offset grown by it over the control, one
    // of the host's own discipline as none.
    let began = as_root(port, key, THE_TIME_SERVICE_S_STATUS);
    let control = watched_beside_the_log(port, key, 2);
    let ended = as_root(port, key, THE_TIME_SERVICE_S_STATUS);
    let (unslewed, unslewed_within) = slewed_over(&kept, &control);
    eprintln!(
        "set, the wall clock ran {:e} faster than the log's clock, within {:e}; over a second \
         window it moved {unslewed} ns past that, within {unslewed_within} ns; the time service \
         as it began:\n{began}\nas it ended:\n{ended}",
        kept.rate(),
        kept.within_rate()
    );
    assert!(
        drift_held(unslewed, unslewed_within, &control),
        "the drift moved by {unslewed} ns within {unslewed_within} ns between two windows of \
         {} ns: a slew ran while it was read:\n{began}\n{ended}",
        control.logged,
    );
    kept
}

/// The machine behind `port`, its clock set, paused for [`PAUSED`] and let
/// run on, as a hypervisor pauses a guest: that the time service sees its
/// clock that far behind the hypervisor's, that `atomos-time wait` -- the
/// claims' -- reads it as unsynchronised, that it is slewed towards the
/// hypervisor's over [`SLEWING`], and that no step was asked for (decision
/// 0207: a clock set is never stepped again), judged against the drift
/// read before the pause ([`drift_while_kept`]).
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn slewed_after_a_pause(machine: &Machine, port: u16, root: &Path) {
    let kept = drift_while_kept(port, root);
    let mut monitor = machine.monitor().expect("the machine's monitor");
    monitor
        .execute(r#"{"execute":"stop"}"#)
        .expect("the machine paused");
    #[expect(
        clippy::disallowed_methods,
        reason = "the subject is a while: the machine held paused for PAUSED, so that its clock falls behind by it"
    )]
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
        #[expect(
            clippy::disallowed_methods,
            reason = "no event reaches the host when the time service's filter takes the jump: its state is asked over ssh every second until it shows it, within the scenario's bound"
        )]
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
    let slewing = watched_beside_the_log(port, root, 4);
    let (still, within) = behind_the_host_s(port, root);
    let (fell, fell_within) = slewed_over(&kept, &slewing);
    eprintln!(
        "after {SLEWING:?} of slewing, the wall clock ran {:e} faster than the log's clock, \
       within {:e}: the offset to the host's clock fell by {fell} ns past the drift's, within \
       {fell_within} ns; the host's clock less the machine's is {still} ns, within {within} ns",
        slewing.rate(),
        slewing.within_rate()
    );
    // The offset the host sees, by the log's clock, which runs at the
    // hypervisor's rate and to the microsecond: fallen by more than the
    // drift's correction moves it, past what the readings can tell apart
    // and the least a slew is taken for, and by no more than the steerer's
    // bound allows -- the direction of the slew, towards the hypervisor's
    // clock, and its limit; not its speed, which passes at the 21 parts per
    // million measured on 2026-12-22 as at 200 (roadmap M5.176). The host's
    // own reading, over ssh, is within a tenth of a second: too coarse for
    // the milliseconds a minute's slew moves, and kept as a figure.
    #[expect(
        clippy::cast_precision_loss,
        reason = "nanoseconds over a minute, far within a float's 52 bits"
    )]
    let most = SLEWED_AT_MOST * slewing.logged as f64;
    #[expect(
        clippy::cast_precision_loss,
        reason = "nanoseconds over a minute, far within a float's 52 bits"
    )]
    let fell_at_most = fell as f64 <= most + fell_within as f64;
    assert!(
        slewed(fell, fell_within, &slewing) && fell_at_most,
        "the offset to the host's clock fell by {fell} ns past the drift's, within {fell_within} \
       ns, over {} ns: no slew towards the hypervisor's clock, or one past the steerer's bound",
        slewing.logged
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

/// What the time service says of the clock: the status, and what
/// `atomos-time wait 0`, which asks it, exits with -- 3, not yet
/// synchronised.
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

/// What the time service says of the clock: its status.
const THE_TIME_SERVICE_S_STATUS: &str = "/usr/lib/atomos/atomos-time status";

/// The most the time service may still have to slew away when the drift is
/// read, in nanoseconds: a slew of it within a window of [`SLEWING`] moves
/// the wall clock by 1.7 parts per million at most, a sixth of
/// [`SLEWED_AT_LEAST`].
const SETTLED: i64 = 100_000;

/// The most the boot leaves the clock off the hypervisor's once it is set,
/// in nanoseconds: the time service's one step lands within its error,
/// which it marked 515 to 538 us in five boots of 2026-12-26
/// (atomos-build8, -build15 and -build18), and slews away in the
/// controller's 8 s. No claim moves the clock: until
/// 2026-12-26 `updates:clock_wait_unprivileged` stepped it, to the time a
/// `date` read before the process that stepped it started, and left it
/// 3.2 to 17.7 ms behind (the time service's status, 2026-12-24 and
/// 2026-12-26); since then it cuts the time service off from its sources
/// and asks it, the clock left where it stands
/// ([`a_claim_that_needs_the_clock_unset_leaves_it_where_it_found_it`]).
/// A hundredth of a second: some twenty times the most measured, slewed
/// away at the controller's rate ([`CONTROLLER_SLEW`]) in 50 s.
const LEFT_BY_THE_BOOT: i64 = 10_000_000;

/// How fast the controller slews an offset of 1.6 ms or more, in
/// nanoseconds a second: 200 parts per million (`atomos_ntp`'s
/// `slew_maximum_frequency_offset`; an offset of less is slewed in 8 s, its
/// `slew_minimum_duration`). On 2026-12-26 the 15.2 ms a claim left (its
/// status at 80.8 s of the boot) were slewed away before 187 s, where the
/// control found the drift alone: 143 parts per million at the least.
const CONTROLLER_SLEW: i64 = 200_000;

/// What `ask` -- the time service's status -- says once the hypervisor's
/// offset in it is within [`SETTLED`], asked `times` at most, with a `pause`
/// after each answer that is not: the service's own word that what the
/// boot left is slewed away. A status that names no such offset, or one never
/// within it, fails after the last, with what was said.
fn slewed_away(mut ask: impl FnMut() -> String, times: i64, mut pause: impl FnMut()) -> String {
    let mut said = String::new();
    for _ in 0..times {
        said = ask();
        if the_hypervisor_s_offset(&said).is_some_and(|offset| offset.abs() <= SETTLED) {
            return said;
        }
        pause();
    }
    panic!(
        "the time service had not slewed the clock to within {SETTLED} ns of the hypervisor's, \
         asked {times} times:\n{said}"
    );
}

/// The pause between two askings of the time service's status
/// ([`slewed_away`]): a second, as often as the controller's slew needs
/// seconds.
fn a_second_s_pause() {
    #[expect(
        clippy::disallowed_methods,
        reason = "no event reaches the host when the time service's offset falls: its status is asked over ssh every second until it shows it, as often as the controller's slew needs seconds"
    )]
    std::thread::sleep(Duration::from_secs(1));
}

/// Whether a share `moved` within `within` over `window` is no slew, either
/// way: within what the readings can tell apart and [`SLEWED_AT_LEAST`]
/// of the time -- the control's judgement, that the drift read before it
/// held.
fn drift_held(moved: i128, within: i128, window: &Watched) -> bool {
    !slewed(moved.abs(), within, window)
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

/// That the one step in `told` came within [`SET_AFTER_THE_KEYS`] of the
/// last keys agreed before it, by the console's monotonic times: a second
/// operator's key exchange asked again is its own wait, not this one.
fn stepped_soon_after_the_keys(told: &str) {
    let (_, stepped_at) = stepped_once(told);
    let keys: Vec<u64> = told
        .lines()
        .filter(|line| line.contains(KEYS_AGREED))
        .filter_map(monotonic_microseconds)
        .collect();
    assert!(!keys.is_empty(), "no keys agreed:\n{told}");
    // Lines of two processes reach the console in the order journald
    // forwards them: keys said after the step that followed them count as
    // no wait at all.
    let keys_at = keys
        .iter()
        .copied()
        .filter(|at| *at <= stepped_at)
        .max()
        .unwrap_or(stepped_at);
    let after = Duration::from_micros(stepped_at - keys_at);
    assert!(
        after <= SET_AFTER_THE_KEYS,
        "stepped {after:?} after the last keys agreed, past {SET_AFTER_THE_KEYS:?}:\n{told}"
    );
}

/// systemd's unit that loads the hypervisor clock's driver, and what
/// systemd says of it: where it was read from, what was laid over it, how
/// its command ended and what the unit's result was.
const THE_DRIVER_S_UNIT: &str = "systemctl show --property=FragmentPath --property=DropInPaths \
                                 --property=ExecMainCode --property=ExecMainStatus \
                                 --property=Result modprobe@ptp_kvm.service";

/// That the hypervisor clock's driver, on the machine behind `port` read
/// as root by `key`, was loaded by systemd's own unit as systemd ships it
/// (decision 0207, M5.7): read from systemd's template with nothing laid
/// over it, its `modprobe` run and exited 0 (`CLD_EXITED`, 1, with status
/// 0) -- on KVM the driver loads -- and the unit's result a success. A
/// one-shot unit without `RemainAfterExit=` ends `inactive (dead)` once it
/// finished, so its state says no more than that.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_driver_is_loaded_by_systemd_s_own_unit(port: u16, key: &Path) {
    let shown = as_root(port, key, THE_DRIVER_S_UNIT);
    eprintln!("the driver's unit:\n{shown}");
    let mut read: Vec<&str> = shown.lines().map(str::trim_end).collect();
    read.sort_unstable();
    assert_eq!(
        read,
        [
            "DropInPaths=",
            "ExecMainCode=1",
            "ExecMainStatus=0",
            "FragmentPath=/usr/lib/systemd/system/modprobe@.service",
            "Result=success",
        ],
        "{shown}"
    );
}

/// That the machine behind `port`, asked as root by `key`, reads the
/// host's time, within the second the kernel's mark allows.
fn reads_the_host_s_time(port: u16, key: &Path) {
    reads_the_time(port, key, Duration::ZERO);
}

/// That the machine behind `port`, read as root by `key`, reads the world's
/// time -- the host's, `ahead` -- within [`SET_WITHIN`].
fn reads_the_time(port: u16, key: &Path, ahead: Duration) {
    let before = SystemTime::now() + ahead;
    let read = as_root(port, key, "date +%s%N");
    let after = SystemTime::now() + ahead;
    let read: i128 = read
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time in {read:?}"));
    let within = i128::try_from(SET_WITHIN.as_nanos()).expect("a second fits");
    assert!(
        (i128::from(shipped::nanoseconds(before)) - within
            ..=i128::from(shipped::nanoseconds(after)) + within)
            .contains(&read),
        "the machine reads {read} ns, the world between {} and {} ns",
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

/// What the machine's wall clock and its kernel log's clock did over a
/// window: how far the wall clock moved past the log's, how long the log's
/// clock ran, and within how much, in nanoseconds.
struct Watched {
    /// How far the wall clock moved past the log's clock.
    moved: i128,
    /// How long the log's clock ran.
    logged: i128,
    /// The two readings' errors together.
    within: i128,
}

impl Watched {
    /// How much faster the wall clock ran, as a fraction.
    #[expect(
        clippy::cast_precision_loss,
        reason = "nanoseconds over a minute, far within a float's 52 bits"
    )]
    fn rate(&self) -> f64 {
        self.moved as f64 / self.logged as f64
    }

    /// Within how much, as a fraction.
    #[expect(
        clippy::cast_precision_loss,
        reason = "nanoseconds over a minute, far within a float's 52 bits"
    )]
    fn within_rate(&self) -> f64 {
        self.within as f64 / self.logged as f64
    }
}

/// The machine's wall clock against its kernel log's clock over
/// [`SLEWING`], read beside the log at each end as root by `key` behind
/// `port`, with the marks `n` and `n + 1`.
fn watched_beside_the_log(port: u16, key: &Path, n: u32) -> Watched {
    let first = read_beside_the_log(port, key, n);
    #[expect(
        clippy::disallowed_methods,
        reason = "the subject is a while: the two readings SLEWING apart, the interval the slew is measured over"
    )]
    std::thread::sleep(SLEWING);
    let second = read_beside_the_log(port, key, n + 1);
    Watched {
        moved: (second.0 - first.0) - (second.1 - first.1),
        logged: second.1 - first.1,
        within: first.2 + second.2,
    }
}

/// How far the wall clock moved past the log's over `window` beyond what
/// the drift's correction, as `kept` measured it, moves it over as long,
/// and within how much, in nanoseconds: a slew's share.
fn slewed_over(kept: &Watched, window: &Watched) -> (i128, i128) {
    let drift = kept.moved * window.logged / kept.logged;
    let drift_within = kept.within * window.logged / kept.logged;
    (window.moved - drift, window.within + drift_within)
}

/// Whether a share `moved` within `within` over `window` is a slew: past
/// what the readings can tell apart and [`SLEWED_AT_LEAST`] of the time.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a fraction of nanoseconds over a minute, far within an i128"
)]
fn slewed(moved: i128, within: i128, window: &Watched) -> bool {
    #[expect(
        clippy::cast_precision_loss,
        reason = "nanoseconds over a minute, far within a float's 52 bits"
    )]
    let least = (SLEWED_AT_LEAST * window.logged as f64) as i128;
    moved > within + least
}

/// The machine's wall clock and its kernel log's clock, read together as
/// root by `key` behind `port`, in nanoseconds, with the wall clock's error:
/// [`READINGS`] times, a line written to `/dev/kmsg` between two readings
/// of bash's `EPOCHREALTIME` -- the shell's own, no process started between
/// them -- at the debug level, `<7>`, so that the kernel does not print it
/// on the serial console inside the write (at 115200 baud, milliseconds a
/// line), and the one read closest together kept: the wall clock their
/// midpoint, within half the time between them and the microsecond the log
/// stamps to. The lines are marked `n` and their reading's number.
fn read_beside_the_log(port: u16, key: &Path, n: u32) -> (i128, i128, i128) {
    let mark = format!("atomos-test-slew-{n}-");
    let said = as_root(
        port,
        key,
        &format!(
            "bash -c 'for i in $(seq {READINGS}); do before=$EPOCHREALTIME; echo \"<7>{mark}$i\" > \
           /dev/kmsg; after=$EPOCHREALTIME; echo $i $before $after; done'; dmesg | grep -F \
           {mark}"
        ),
    );
    let read: Vec<(String, i128, i128)> = said
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (number, before, after) = (words.next()?, words.next()?, words.next()?);
            Some((
                number.to_owned(),
                microseconds(before)?,
                microseconds(after)?,
            ))
        })
        .collect();
    let (number, before, after) = read
        .iter()
        .min_by_key(|(_, before, after)| after - before)
        .unwrap_or_else(|| panic!("no wall clock in {said:?}"));
    let logged = said
        .lines()
        .filter(|line| line.trim_end().ends_with(&format!("{mark}{number}")))
        .find_map(monotonic_microseconds)
        .unwrap_or_else(|| panic!("no stamp of the log's for reading {number} in {said:?}"));
    (
        i128::midpoint(*before, *after) * 1000,
        i128::from(logged) * 1000,
        (after - before) * 500 + 1000,
    )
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_waiter_starts_before_the_time_service_and_is_released_once_it_says_the_clock_is_synchronised()
 {
    // Decision 0207 as amended for its interface (the owner's
    // D-20261224-1329-4: programs learn the clock's state through an
    // interface of the time service, not through files). Technique: the
    // boot's order as the waiter's case -- `atomos-time-wait.service`
    // starts before the synchronising process, connects to its socket,
    // which systemd holds and which starts the process (socket
    // activation), and waits on it; oracles: the units' starts and the
    // waiter's end as the journal holds them -- the waiter started first
    // and released only after the process started -- the waiter's result
    // and `time-sync.target`'s state, what the time service says, and the
    // clock's claims. Which want started the process the journal does not
    // say at its default level; the units' `TriggeredBy=` is their
    // configuration, which the module's own tests hold, and proves nothing
    // here.
    let at = workspace();
    let (machine, port, root, _, answered) = started_on_its_pool(&at, None);
    let order = as_root(port, &root, BOOT_ORDER);
    let journal = as_root(
        port,
        &root,
        &format!("journalctl --boot --no-pager --output=short-monotonic {UNITS}"),
    );
    eprintln!("the time service's units at the boot:\n{order}\n{journal}");
    // The boot's order as the journal holds it: the units' own properties
    // name their last start, and the claims after the boot start the
    // synchronising process again.
    let at = |text: &str| -> f64 {
        journal
            .lines()
            .find(|line| line.contains(text))
            .and_then(|line| line.strip_prefix('[')?.split_once(']'))
            .and_then(|(seconds, _)| seconds.trim().parse().ok())
            .unwrap_or_else(|| panic!("{text:?} never happened:\n{journal}"))
    };
    let (waiter, synchroniser, released) = (
        at("Starting atomos-time-wait.service"),
        at("Starting atomos-time.service"),
        at("Finished atomos-time-wait.service"),
    );
    assert!(
        waiter < synchroniser,
        "the waiter started at {waiter} s, after the synchronising process at {synchroniser} \
       s:\n{journal}"
    );
    // And it waited on the socket for the process: released only after the
    // process started, which answered it.
    assert!(
        synchroniser < released,
        "the waiter was released at {released} s, before the synchronising process started \
       at {synchroniser} s:\n{journal}"
    );
    for line in ["waiter success", "target active", "clock synchronised"] {
        assert!(
            order.lines().any(|said| said == line),
            "{line:?} is missing:\n{order}"
        );
    }
    each_held(
        &answered,
        &[
            "time:kept",
            "time:synchronised",
            "time:sync_target",
            "time:synchronised_target",
        ],
    );
    drop(machine);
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

/// The claim that has the time service say the clock is not synchronised
/// while it looks at what waits for it.
const ASKS_THE_CLOCK_UNSET: &str = "updates:clock_wait_unprivileged";

#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_claim_that_needs_the_clock_unset_leaves_it_where_it_found_it() {
    // Requirement (clockclaimstep, 2026-12-26): a claim leaves the
    // machine's clock as it found it. `updates:clock_wait_unprivileged`
    // needs the clock not set while it looks at the updater's wait for it;
    // until then it stepped the clock to have it so, and left it 3.2 to
    // 17.7 ms behind, which the time service slewed away for minutes,
    // through what other claims and tests measured.
    // Technique: scenario -- the pooled machine, its clock days ahead and
    // stepped once as above, settled; then the claim taken through its
    // breaking run on its daemon's line: broken, asked, mended, asked
    // again -- run twice, the time service cut off from its sources and
    // started again by each. Oracle: the time service's own offset to the hypervisor's
    // clock, before and after, within what the test takes for settled
    // ([`SETTLED`]) -- a step of the old claim's is at least thirty times
    // that; one under the controller's 1.6 ms, which it slews away in 8 s,
    // could be gone by the time the claim's own waits end and the offset
    // is read, so a step of the old claim's size is what this catches (4.6
    // ms with the old step put back, atomos-build15, 2026-12-26) -- and the
    // claim's verdicts: failed while broken, held once mended.
    let at = workspace();
    let starts_at = Off::Ahead(Duration::from_hours(72)).of_now();
    let (mut machine, port, root, _, answered) =
        started_on_its_pool(&at, Some(&as_the_clock_starts(starts_at)));
    every_claim_it_makes_about_itself(&answered, &[], 20);
    let status = || as_root(port, &root, THE_TIME_SERVICE_S_STATUS);
    let before = slewed_away(status, LEFT_BY_THE_BOOT / CONTROLLER_SLEW, a_second_s_pause);
    eprintln!("the time service, settled before the claim:\n{before}");
    let patience = Timeout::Scenario;
    let broke = machine.broke(ASKS_THE_CLOCK_UNSET, patience);
    assert_eq!(
        broke.trim_end(),
        format!("TESTD broke {ASKS_THE_CLOCK_UNSET}")
    );
    let broken = machine.asked_once(ASKS_THE_CLOCK_UNSET, patience);
    assert!(
        broken.starts_with(&format!("TESTD failed {ASKS_THE_CLOCK_UNSET} ")),
        "the claim held while broken: {broken}"
    );
    let mended = machine.mended(ASKS_THE_CLOCK_UNSET, patience);
    assert_eq!(
        mended.trim_end(),
        format!("TESTD mended {ASKS_THE_CLOCK_UNSET}")
    );
    let held = machine.asked_once(ASKS_THE_CLOCK_UNSET, patience);
    assert!(
        held.starts_with(&format!("TESTD ok {ASKS_THE_CLOCK_UNSET} ")),
        "the claim failed once mended: {held}"
    );
    let after = status();
    eprintln!(
        "the claim broken: {broken}the claim mended: {held}the time service after them:\n{after}\n\
         its journal:\n{}",
        as_root(
            port,
            &root,
            &format!("journalctl --boot --no-pager --output=short-monotonic {UNITS}")
        )
    );
    let offset = the_hypervisor_s_offset(&after)
        .unwrap_or_else(|| panic!("the time service names no hypervisor's offset:\n{after}"));
    assert!(
        offset.abs() <= SETTLED,
        "the claim left the clock {offset} ns off the hypervisor's, past {SETTLED} ns:\n\
         before it:\n{before}\nafter it:\n{after}"
    );
}

/// Where the time service keeps the time it last knew the clock at:
/// systemd's file and format, an empty file whose modification time is the
/// time -- on the pool, which keeps it across a power cut.
const SAVED: &str = "/var/lib/systemd/timesync/clock";

/// The image's date (Q-244), the modification time of systemd's
/// `clock-epoch`: the earliest PID 1 lets the clock start at, and the
/// earliest the time service raises it to.
const EPOCH: &str = "/usr/lib/clock-epoch";

/// What the steerer says of the boot's one raise: the time it was saved at
/// follows, and by how far, `by <seconds> seconds`.
const RAISED: &str = "the clock raised to the time saved at ";

/// Where a real-time clock whose battery died starts: the first moment its
/// chip counts from.
const DEAD: &str = "2000-01-01T00:00:00";

/// How long the first start is given for the time service to save the time
/// once the clock is set -- it saves at once, then at most every 60 s while
/// the clock is set (systemd-timesyncd's `SaveIntervalSec=`) -- as a machine
/// that booted answers: a boot's.
const SAVED_WITHIN: Timeout = Timeout::Boot;

/// The time `file` was last changed at on the machine behind `port`, read
/// as root by `root`, in nanoseconds since 1970.
fn changed_at(port: u16, root: &Path, file: &str) -> i128 {
    let said = as_root(port, root, &format!("date --reference={file} +%s%N"));
    said.trim()
        .parse()
        .unwrap_or_else(|_| panic!("no time in {said:?} for {file}"))
}

/// The least the time saved lies after the image's date: a test of a raise
/// asks for a time saved after it -- one before it is none the time service
/// writes -- and further after it than PID 1's start at the image's date
/// and the boot before the raise, so that the raise is told apart from both.
const AFTER_THE_IMAGE: Duration = Duration::from_hours(48);

/// The machine whose saved time its tests move: on the prober's network for
/// its time servers, and on the host's own for root's SSH between its two
/// starts.
const SAVED_CONFIGURATION: &str = "data/machines/saved/saved.atomos.yaml";

/// Its card on the host's network, and the slot its socket names.
const ITS_OWN_CARD: (&str, u8) = ("52:54:00:00:3a:02", 0x11);

/// How far the world's time is to be ahead of the host's for a machine whose
/// time was saved `behind` the world's now, by an image dated `image` --
/// both read `now`: so that the time saved lies [`AFTER_THE_IMAGE`] after
/// the image's date at the least, whatever today's date, and never behind
/// the host's (decision 0207's saved time: saved at S after the image's
/// date, off for N, the world's time is S + N).
fn world_ahead(behind: Duration, image: SystemTime, now: SystemTime) -> Duration {
    let old = now.duration_since(image).unwrap_or_default();
    (behind + AFTER_THE_IMAGE).saturating_sub(old)
}

#[test]
fn a_saved_time_s_world_is_dated_so_that_it_lies_after_the_image_s_date_and_never_behind_the_host()
{
    // Decision 0207's addendum: a time saved N before the world's now lies
    // AFTER_THE_IMAGE after the image's date at the least, whatever today's
    // date, and the world is never dated behind the host. Technique:
    // boundary-value analysis of the image's age around N and the margin --
    // a fresh image, one half that old, one exactly that old, one older,
    // and a host's clock behind the image's date -- for each N the tests
    // ask; oracle: the time saved, the host's now moved ahead and back by
    // N, at the image's date and the margin exactly while the image is
    // younger than both, and the world the host's once it is older.
    let image = SystemTime::now();
    for behind in [
        Duration::ZERO,
        Duration::from_hours(1),
        Duration::from_hours(7 * 24),
        Duration::from_hours(91 * 24),
    ] {
        let boundary = behind + AFTER_THE_IMAGE;
        for age in [
            Duration::ZERO,
            boundary / 2,
            boundary,
            boundary + AFTER_THE_IMAGE,
        ] {
            let now = image + age;
            let ahead = world_ahead(behind, image, now);
            let saved = now + ahead - behind;
            if age <= boundary {
                assert_eq!(saved, image + AFTER_THE_IMAGE, "{behind:?} at {age:?}");
            } else {
                assert_eq!(ahead, Duration::ZERO, "{behind:?} at {age:?}");
                assert!(saved > image + AFTER_THE_IMAGE, "{behind:?} at {age:?}");
            }
        }
        // A host whose clock reads before the image's date: dated the whole
        // way from there.
        assert_eq!(world_ahead(behind, image + boundary, image), boundary);
    }
}

/// The image's date of the build in `at`, as its record says it: the date
/// of the archive's state it was built from (Q-277).
fn the_image_s_date(at: &Path) -> SystemTime {
    let epoch = record_of(at)["archive"]["epoch"]
        .as_u64()
        .unwrap_or_else(|| panic!("the build in {} names no archive's date", at.display()));
    UNIX_EPOCH + Duration::from_secs(epoch)
}

/// The machine of [`SAVED_CONFIGURATION`], built in `at`, started in
/// `workspace` from its disk, its TPM and its pool as they were left: a
/// bench -- no hypervisor's clock, so that the world's time servers alone set
/// its clock -- with a card on the prober's wire in `prober_at` and one on
/// the host's network, which forwards a port to its SSH, its real-time clock
/// starting at `clock`. Once it answered its claims and root logs in: the
/// machine, that port, root's key and what its daemon answered on its own
/// line.
fn saved_started(
    (at, prober_at, workspace): (&Path, &Path, &Path),
    clock: &Moment,
) -> (Machine, u16, PathBuf, atomos_testkit::qemu::Answered) {
    let (machine, port) = saved_machine((at, prober_at, workspace), clock);
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root, answered)
}

/// [`saved_started`]'s machine as QEMU starts it, before anything of it is
/// waited for: the machine, and the port forwarded to its SSH. Its card on
/// the prober's wire is its first ([`ITS_CARD`], QEMU's `card0`).
fn saved_machine(
    (at, prober_at, workspace): (&Path, &Path, &Path),
    clock: &Moment,
) -> (Machine, u16) {
    let own = vault_secret(at, "machines/saved/passphrase");
    with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            workspace,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                identity: bench(at),
                clock: Some(clock.clone()),
                disks: vec![booted_from(&started_from(at))],
                cards: vec![
                    card(ITS_CARD.0, Some(ITS_CARD.1), wire(prober_at, 0, false)),
                    card(ITS_OWN_CARD.0, Some(ITS_OWN_CARD.1), network),
                ],
                credentials: vec![credential("atomos.vault", &own)],
                ports: vec![asked(workspace)],
                // Its TPM as it was left, in `at`: started where all three
                // are.
                tpm: described(at).tpm,
                directory: enclosing(&[at, prober_at, workspace]),
                ..described(workspace)
            },
        )
    })
}

/// The host's time now, moved `ahead`: the world's, in nanoseconds since
/// 1970.
fn the_world_s(ahead: Duration) -> i128 {
    i128::from(shipped::nanoseconds(SystemTime::now() + ahead))
}

/// Decision 0207's addendum of 2026-12-22, a dead battery after a saved
/// time: the machine of [`SAVED_CONFIGURATION`], built in a directory of
/// its test's workspace and the prober in another, in a world dated so
/// that the time it saves -- moved `saved` from the world's now -- lies
/// [`AFTER_THE_IMAGE`] after its image's date at the least
/// ([`world_ahead`]): its world's time servers, the prober's, alone set its
/// clock. Started once with its clock at the world's time and
/// kept by them, the time it saved moved by root and the machine powered off;
/// started again with its real-time clock dead, [`DEAD`]: PID 1 starts the
/// clock at the image's date ([`EPOCH`]) and says nothing else of it; the
/// time service raises it once, to the time saved, before the step; and the
/// first authenticated time steps it once to the world's, by about how far
/// the time saved was off. The whole boot's journal is read back in order
/// with nothing missing ([`journal_whole`]), and every claim it makes holds.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn started_again_with_its_battery_dead(saved: Off) {
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let behind = match saved {
        Off::Behind(by) => by,
        Off::Ahead(_) => Duration::ZERO,
    };
    let ahead = world_ahead(behind, the_image_s_date(&at), SystemTime::now());
    eprintln!("the world's time, {ahead:?} ahead of the host's");
    let prober_at = workspace.directory("prober");
    let prober = started_as_the_world(&prober_at, &configuration, ahead);

    let (moved_to, moved, epoch) = saved_and_moved((&at, &prober_at), saved, ahead);
    let again = at.join("again");
    std::fs::create_dir_all(&again).expect("a directory for the second start");
    let restarted = the_world_s(ahead);
    let dead: Moment = DEAD.parse().expect("a moment a clock starts at");
    let (machine, port, root, answered) = saved_started((&at, &prober_at, &again), &dead);
    let said = plain(&machine.said());
    // Kept as evidence before anything is judged: the journal across the
    // raise and the step, and what journald forwarded to the console as
    // it took it.
    eprintln!(
        "the journal across the step:\n{}",
        as_root(port, &root, ACROSS_THE_STEP)
    );
    eprintln!(
        "the time service's lines on the console:\n{}",
        said.lines()
            .filter(|line| line.contains("atomos-time") || line.contains("journal"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let journal = as_root(
        port,
        &root,
        &format!(
            "journalctl --boot --no-pager --output=short-monotonic {UNITS}; \
           /usr/lib/atomos/atomos-time status"
        ),
    );
    let read = the_world_s(ahead);
    eprintln!("the second start's time service:\n{journal}");
    let (step, stepped_at) = stepped_once(&journal);
    assert!(
        !journal.contains(REFUSED_A_STEP),
        "a second step was asked for:\n{journal}"
    );
    let raised = raised_once(&journal, (moved_to, moved, epoch), stepped_at);
    // The step: from the time saved to the world's, read between the
    // second start and the reading.
    let (least, most) = (
        restarted - moved - READ_IN_SECONDS,
        read - moved + READ_IN_SECONDS,
    );
    assert!(
        (least..=most).contains(&step),
        "a step of {step} ns, not between {least} and {most}:\n{journal}"
    );
    eprintln!("raised by {raised} ns, stepped by {step} ns");
    reads_the_time(port, &root, ahead);
    started_at_the_image_s_date_alone(port, &root);
    journal_whole(port, &root, (step, Some(raised)), epoch);
    every_claim_it_makes_about_itself(&answered, &[], 20);
    drop(machine);
    drop(prober);
}

/// The prober, built in `prober_at`, started as the world of the machine of
/// `configuration` -- its time `ahead` of the host's -- and standing on its
/// wire.
fn started_as_the_world(prober_at: &Path, configuration: &Path, ahead: Duration) -> Machine {
    the_prober_built(prober_at);
    standing(
        prober_at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(1536),
            disks: vec![booted_from(&started_from(prober_at))],
            cards: vec![card(THE_PROBER_S_CARD, None, wire(prober_at, 0, true))],
            handed: handed_to_its_prober(prober_at, configuration, ahead),
            ports: vec![asked(prober_at)],
            ..described(prober_at)
        },
    )
}

/// The machine built in `at` started once on the prober's wire in
/// `prober_at`, its real-time clock at the world's time -- `ahead` of the
/// host's -- its clock kept and saved by the time service, then the time
/// saved moved `saved` from the world's by root -- the service stopped
/// first, which saves once more as it stops -- and the machine powered off:
/// the moment the time saved was moved to, it in nanoseconds as the machine
/// read it back, and the image's date.
fn saved_and_moved(
    (at, prober_at): (&Path, &Path),
    saved: Off,
    ahead: Duration,
) -> (SystemTime, i128, i128) {
    let first = the_world_s(ahead);
    let (mut machine, port, root, answered) = saved_started(
        (at, prober_at, at),
        &as_the_clock_starts(SystemTime::now() + ahead),
    );
    each_held(
        &answered,
        &[
            "time:kept",
            "time:synchronised",
            "time:sync_target",
            "time:synchronised_target",
        ],
    );
    crate::never_said_outstanding(&plain(&machine.said()));
    // The time saved by the service itself, once the clock was set: a
    // time between the first start and now, in the world's time.
    let written_by = Instant::now() + SAVED_WITHIN.duration();
    loop {
        let read = as_root(
            port,
            &root,
            &format!("date --reference={SAVED} +%s%N 2>&1 || true"),
        );
        let now = the_world_s(ahead);
        if read
            .trim()
            .parse::<i128>()
            .is_ok_and(|written| (first - READ_IN_SECONDS..=now).contains(&written))
        {
            break;
        }
        assert!(
            Instant::now() < written_by,
            "the time service saved no time within {:?} of the clock set: {read}\n{}",
            SAVED_WITHIN.duration(),
            as_root(
                port,
                &root,
                &format!("journalctl --boot --no-pager --output=short-monotonic {UNITS}")
            )
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "no event reaches the host when the time service writes systemd's clock file inside the machine: its time is read over ssh every two seconds until it holds one of this boot, within SAVED_WITHIN"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
    // Moved by root, whole seconds, as the machine had left it.
    let moved_to = match saved {
        Off::Ahead(by) => UNIX_EPOCH + Duration::from_secs(world_seconds(ahead) + by.as_secs()),
        Off::Behind(by) => UNIX_EPOCH + Duration::from_secs(world_seconds(ahead) - by.as_secs()),
    };
    let to = moved_to
        .duration_since(UNIX_EPOCH)
        .expect("a moment after 1970")
        .as_secs();
    as_root(
        port,
        &root,
        &format!("systemctl stop atomos-time.service && touch --date=@{to} {SAVED}"),
    );
    let moved = changed_at(port, &root, SAVED);
    let epoch = changed_at(port, &root, EPOCH);
    assert_eq!(
        moved,
        i128::from(to) * 1_000_000_000,
        "the time saved, moved"
    );
    assert!(
        moved >= epoch + i128::try_from(AFTER_THE_IMAGE.as_nanos()).expect("it fits"),
        "the time saved, {moved} ns, lies less than {AFTER_THE_IMAGE:?} after the image's date, \
       {epoch} ns: the world was dated too early"
    );
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));
    (moved_to, moved, epoch)
}

/// The world's time now, `ahead` of the host's, in whole seconds since 1970.
fn world_seconds(ahead: Duration) -> u64 {
    (SystemTime::now() + ahead)
        .duration_since(UNIX_EPOCH)
        .expect("a moment after 1970")
        .as_secs()
}

/// How far the clock was raised, as `journal` -- the second start's time
/// service -- says: once, before the step at `stepped_at`, to the time saved
/// `moved_to` (`moved` in nanoseconds) and no later, by what lay between it
/// and PID 1's start at the image's date `epoch`.
fn raised_once(
    journal: &str,
    (moved_to, moved, epoch): (SystemTime, i128, i128),
    stepped_at: u64,
) -> i128 {
    let lines: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains(RAISED))
        .collect();
    let [raise] = lines[..] else {
        panic!("raised {} times, not once:\n{journal}", lines.len());
    };
    let raised_at =
        monotonic_microseconds(raise).unwrap_or_else(|| panic!("no monotonic time in {raise:?}"));
    assert!(
        raised_at <= stepped_at,
        "raised at {raised_at} us, after the step at {stepped_at} us:\n{journal}"
    );
    let saved_at = atomos_engine::moment::recorded(moved_to);
    assert!(
        raise.contains(&format!("{RAISED}{saved_at}, by ")),
        "not raised to {saved_at}: {raise}"
    );
    let by = raised_by(raise);
    let most = moved - epoch;
    let least = most - i128::from(raised_at) * 1000 - READ_IN_SECONDS;
    assert!(
        (least..=most + READ_IN_SECONDS).contains(&by),
        "raised by {by} ns, not between {least} and {most}:\n{journal}"
    );
    by
}

/// That PID 1, on the machine behind `port`, read as root by `root`, said of
/// the clock once this boot, and that it started it at the image's date,
/// `clock-epoch`: nothing else moved it before the time service. PID 1 says
/// it before journald runs, to the kernel's log, which journald takes in
/// under PID 1's name and number but with no `_PID` of a sender: the lines
/// are found by the name and number they are shown with.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn started_at_the_image_s_date_alone(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=short-unix --identifier=systemd \
       | sed -n 's/^[^ ]* [^ ]* systemd\\[1\\]: \\(System time .*\\)$/\\1/p'",
    );
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert!(
        matches!(
            lines[..],
            [line] if line.starts_with("System time advanced to timestamp on /usr/lib/clock-epoch: ")
        ),
        "PID 1 said of the clock otherwise than once, at the image's date: {lines:?}"
    );
    eprintln!("PID 1: {}", lines.join(" "));
}

/// How far `line`, the steerer's of a raise, says the clock was raised, in
/// nanoseconds: `by <seconds>.<milliseconds> seconds`.
fn raised_by(line: &str) -> i128 {
    let by = line
        .rsplit_once(", by ")
        .and_then(|(_, by)| by.trim().strip_suffix(" seconds"))
        .unwrap_or_else(|| panic!("no raise in {line:?}"));
    let (seconds, milliseconds) = by.split_once('.').unwrap_or((by, "0"));
    let number = |digits: &str| -> i128 {
        digits
            .parse()
            .unwrap_or_else(|_| panic!("no raise in {line:?}"))
    };
    number(seconds) * 1_000_000_000 + number(milliseconds) * 1_000_000
}

/// One entry of the journal as `journalctl --output=json` writes it: where
/// it is in the journal's sequence, its two times, and what it says.
#[derive(serde::Deserialize)]
struct Entry {
    #[serde(rename = "__SEQNUM")]
    sequence: String,
    #[serde(rename = "__SEQNUM_ID")]
    sequence_of: String,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    realtime: String,
    #[serde(rename = "__MONOTONIC_TIMESTAMP")]
    monotonic: String,
    #[serde(rename = "MESSAGE", default)]
    message: atomos_json::Value,
}

/// That the boot's whole journal on the machine behind `port` -- the
/// system's file and the file of each account it keeps apart
/// (`SplitMode=uid`, Q-557), which number their entries in one sequence --
/// read as root by `root`, is there across the clock's one step and its raise,
/// `moved` -- the step's nanoseconds, and the raise's where there was one:
/// from the kernel's first line on, in the order of the machine's monotonic
/// clock, every entry the journal numbered in its sequence without one
/// missing, and the step itself among them. The wall clock jumps between
/// two entries only by the step, the raise, or to PID 1's start at the
/// image's date, `epoch`: the lines written on the clock before the step
/// are kept, as are those after. Printed whole first, the wall clock as
/// `--output=short-unix` writes it, the evidence of what was kept.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn journal_whole(port: u16, root: &Path, (step, raised): (i128, Option<i128>), epoch: i128) {
    eprintln!(
        "the boot's journal:\n{}",
        as_root(
            port,
            root,
            "journalctl --boot --no-pager --output=short-unix"
        )
    );
    let read = as_root(
        port,
        root,
        "journalctl --boot --no-pager --output=json --output-fields=MESSAGE",
    );
    let entries: Vec<Entry> = read
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| atomos_json::from_str(line).unwrap_or_else(|why| panic!("{why}: {line}")))
        .collect();
    let number = |field: &str| -> i128 {
        field
            .parse()
            .unwrap_or_else(|_| panic!("no number in {field:?}"))
    };
    let said = |entry: &Entry| entry.message.as_str().unwrap_or_default().to_owned();
    let first = entries.first().expect("the boot's journal holds entries");
    assert!(
        said(first).starts_with("Linux version "),
        "the boot's journal begins with {:?}, not the kernel's first line",
        said(first)
    );
    let realtime = |entry: &Entry| number(&entry.realtime) * 1000;
    let monotonic = |entry: &Entry| number(&entry.monotonic) * 1000;
    let mut jumps = Vec::new();
    for pair in entries.windows(2) {
        let (before, after) = (&pair[0], &pair[1]);
        assert!(
            monotonic(before) <= monotonic(after),
            "{:?} after {:?}: out of the machine's order",
            said(after),
            said(before)
        );
        assert!(
            before.sequence_of != after.sequence_of
                || number(&after.sequence) == number(&before.sequence) + 1,
            "entries missing between {} {:?} and {} {:?}",
            before.sequence,
            said(before),
            after.sequence,
            said(after)
        );
        let jump = (realtime(after) - realtime(before)) - (monotonic(after) - monotonic(before));
        if jump.abs() > i128::try_from(SET_WITHIN.as_nanos()).expect("a second fits") {
            jumps.push((jump, realtime(after), monotonic(after), said(after)));
        }
    }
    assert!(
        entries
            .iter()
            .any(|entry| said(entry).contains(&format!("{STEPPED}{step} nanoseconds"))),
        "the journal holds no step of {step} ns"
    );
    let near = |jump: i128, by: i128| (jump - by).abs() <= READ_IN_SECONDS;
    assert!(
        jumps.iter().any(|(jump, ..)| near(*jump, step)),
        "the wall clock never jumped by the step of {step} ns: {jumps:?}"
    );
    for (jump, wall, since_start, said) in &jumps {
        let to_the_image_s_date = (epoch..=epoch + since_start + READ_IN_SECONDS).contains(wall);
        assert!(
            near(*jump, step) || raised.is_some_and(|by| near(*jump, by)) || to_the_image_s_date,
            "the wall clock jumped by {jump} ns at {said:?}: neither the step of {step} ns, the \
           raise {raised:?} nor PID 1's start at the image's date"
        );
    }
}

#[test]
fn a_machine_whose_battery_died_an_hour_after_it_saved_the_time_is_raised_to_it_then_stepped() {
    // Decision 0207's addendum of 2026-12-22: the real-time clock dead, the
    // time last saved an hour before the true time. Raised to the time
    // saved, then one authenticated step of about an hour forward.
    started_again_with_its_battery_dead(Off::Behind(Duration::from_hours(1)));
}

#[test]
fn a_machine_whose_battery_died_91_days_after_it_saved_the_time_is_stepped_once() {
    // The same, the time saved 91 days before the true time: raised to it
    // where it lies after the image's date, then stepped forward by the
    // rest -- the boot's first lines written on a clock that far back and
    // kept past the journal's 90 days of keeping (the `journal` block's `keep`). Measured
    // (QEMU run of 2026-12-23): the console said the raise, by 172924.256
    // s, and the step, by 7862426968 ms; the journal then held one file,
    // begun at the step -- journald's `MaxRetentionSec=90d` had vacuumed
    // the boot's lines before it and the boot before. Ignored until the
    // journal's keeping is settled; it runs with `--ignored`.
    started_again_with_its_battery_dead(Off::Behind(Duration::from_hours(91 * 24)));
}

#[test]
fn a_machine_whose_saved_time_was_rolled_back_a_week_is_raised_no_further_then_stepped() {
    // The time saved rolled back, a week before the last authenticated
    // time, as an old copy of the file -- or one put back -- leaves it:
    // raised only to that earlier time, where it lies after the image's
    // date, and never past it; the one authenticated step corrects the
    // rest, nothing locks the clock out, and every claim holds.
    started_again_with_its_battery_dead(Off::Behind(Duration::from_hours(7 * 24)));
}

#[test]
fn a_machine_whose_saved_time_is_a_day_ahead_is_raised_to_it_and_stepped_back_once() {
    // A time saved a day ahead of the true one, as a clock that ran fast
    // before the power cut leaves it: raised to it -- a raise is bounded by
    // the image's dates, not by the truth, which it cannot know -- and
    // stepped back once by the first authenticated time, which the raise
    // does not use up.
    started_again_with_its_battery_dead(Off::Ahead(Duration::from_hours(24)));
}

/// What systemd says as the raise of the minimum ran to its end: a pass its
/// condition let through, not one it skipped.
pub(crate) const RAISE_RAN: &str = "Finished atomos-update-raise.service";

/// The raise of the minimum's unit.
const RAISE_UNIT: &str = "atomos-update-raise.service";

/// Where the raise of the minimum leaves the count the TPM's counter was
/// last read at, as `od` prints it: the counter's day.
const COUNTED: &str = "od -An -tu8 --endian=big /run/atomos-update-floor/count | tr -d ' '";

/// Verifies: decision 0207 (amended 2026-12-26), *The target of the clock
/// synchronised*: reached once a start, as the time service says the clock
/// synchronised, and never again by a holdover, a return from it or a
/// reload. Technique: state transition. Oracle: observation (the target's
/// and the raise's journals, the waiter's properties).
#[test]
fn a_clock_that_comes_after_the_raise_s_wait_raises_the_minimum_in_the_same_start() {
    // Requirement: the brief raiseunsaid, "clock late: raised, sentence
    // gone", and the review of 2026-12-26 (1) -- a machine that takes
    // updates, whose clock its world's time servers alone set, started with
    // its cable to them pulled: its raise's five minutes for the clock run
    // out and the raise is said outstanding; the cable plugged in, the
    // servers answer, the time service says the clock synchronised, its
    // waiter ends well and its success reaches the target, which starts the
    // raise again in the same start, and the minimum is raised to the
    // version's day, nothing said outstanding after it. Then reached once:
    // the target's one line, its waiter never started again -- through a
    // holdover (the cable pulled, the time service started again on a set
    // clock it cannot synchronise), a return to synchronised and a reload,
    // after which the raise has run once.
    // Technique: state transition of the clock under PID 1 of the image --
    // what measurement 0415 measured in a user's manager. Oracles: the
    // console's lines, systemd's of the raise among them, the TPM's counter
    // as the raise last read it, the raise's unit's journal, the target's,
    // and the waiter's properties.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let ahead = world_ahead(Duration::ZERO, the_image_s_date(&at), SystemTime::now());
    let prober_at = workspace.directory("prober");
    let prober = started_as_the_world(&prober_at, &configuration, ahead);
    let (machine, port) = saved_machine(
        (&at, &prober_at, &at),
        &as_the_clock_starts(SystemTime::now() + ahead),
    );
    // Pulled before its firmware ends: no server answers its first start.
    machine.cable(0, false).expect("the cable pulled");
    let first = atomos_update::floor::day(atomos_image::floor::Floor { count: 1 });
    let unraised = format!("{}{first}, not yet raised to ", crate::OUTSTANDING);
    // The minimum's check judges at once -- a version of the minimum's
    // day -- and the raise waits five minutes for the clock.
    let said = plain(
        &machine.waiting_for(&format!("{unraised:?}"), Timeout::Scenario, |said| {
            plain(said).contains(&unraised)
        }),
    );
    let line = said
        .lines()
        .find(|line| line.contains(&unraised))
        .unwrap_or_else(|| panic!("{unraised} unsaid:\n{}", tail(&said)));
    let version = line
        .split(crate::OUTSTANDING)
        .next()
        .and_then(|before| before.rsplit(' ').next())
        .unwrap_or_else(|| panic!("no version said: {line}"));
    let built = atomos_update::floor::day_of(version)
        .unwrap_or_else(|| panic!("{version} is of no day: {line}"));
    assert!(
        line.contains(&format!("{unraised}{built}: the clock is not synchronised")),
        "{line}"
    );
    let skipped = said.len();
    machine.cable(0, true).expect("the cable plugged in again");
    // The servers asked again as the time service's pause ends -- at most
    // its longest after its last refusal, 1024 s
    // (`atomos_time::synchronise::LAST_RETRY`), under twice a scenario's
    // patience -- the clock set and said synchronised, the target reached by
    // its waiter's success, and the raise run: waited for
    // within a scenario's patience and, where it has not run by then,
    // within a second one.
    let ran = |said: &str| {
        plain(said)
            .get(skipped..)
            .is_some_and(|later| later.contains(RAISE_RAN))
    };
    let raised = plain(&match machine.try_waiting_for(Timeout::Scenario, ran) {
        Ok(said) => said,
        Err(_) => machine.waiting_for(RAISE_RAN, Timeout::Scenario, ran),
    });
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let counted = as_root(port, &root, COUNTED);
    assert_eq!(
        counted.trim(),
        atomos_image::floor::count(built.number()).to_string(),
        "the minimum, raised to {built}:\n{}",
        tail(&raised)
    );
    // The image's own claims answered first: its claim
    // `updates:clock_wait_unprivileged` starts the raise again by design
    // (`docs/modules/updates.md`), a start of the raise that is no start of
    // the target's, and one that would fall between two counts.
    reported_at(&machine, 0, Timeout::Scenario);
    outstanding_only_before_the_raise(port, &root);
    let invoked = reached_once(port, &root);
    // A holdover: the cable pulled again and the time service started
    // again, which finds the clock set (its runtime directory's `set`) and
    // marks it unsynchronised as it starts, and with no server to answer
    // it says the clock in holdover in its first status.
    machine.cable(0, false).expect("the cable pulled again");
    let held = as_root(
        port,
        &root,
        &format!("systemctl restart {SYNCHRONISER_UNIT} && {THE_TIME_SERVICE_S_STATUS}"),
    );
    assert!(
        held.lines().any(|line| line == "clock holdover"),
        "the clock is not in holdover with its servers cut off:\n{held}"
    );
    // And back: the cable plugged in, the servers asked again as the time
    // service's first pauses end -- 4 s, doubled at each refusal
    // (`atomos_time::synchronise::FIRST_RETRY`), a few at most while the
    // cable was out -- and the clock synchronised again, which the bounded
    // wait asked on the machine ends at; within a boot's patience, under
    // the scenario's the login holds the command to.
    machine
        .cable(0, true)
        .expect("the cable plugged in once more");
    as_root(
        port,
        &root,
        &format!(
            "/usr/lib/atomos/atomos-time wait {}",
            Timeout::Boot.duration().as_secs()
        ),
    );
    // A reload, which started the target again under the path unit
    // measurement 0415 measured, starts nothing.
    as_root(port, &root, "systemctl daemon-reload");
    assert_eq!(
        reached_once(port, &root),
        invoked,
        "the waiter or the raise was started again by the holdover, its end or the reload"
    );
    drop(machine);
    drop(prober);
}

/// What systemd says as it reaches the target of the clock synchronised.
fn reached() -> String {
    format!("Reached target {SYNCHRONISED_TARGET}")
}

/// That the raise's journal in the boot of the machine behind `port`, as
/// root by `root`'s key reads it, said the minimum outstanding before the
/// clock came and nothing outstanding after the raise that ran last.
fn outstanding_only_before_the_raise(port: u16, root: &Path) {
    let journal = as_root(
        port,
        root,
        &format!("journalctl --boot --no-pager -o cat --unit={RAISE_UNIT}"),
    );
    let ran = journal
        .rfind(RAISE_RAN)
        .unwrap_or_else(|| panic!("the raise's journal holds no run:\n{journal}"));
    assert!(
        journal.contains(crate::OUTSTANDING),
        "said outstanding before the clock came:\n{journal}"
    );
    assert!(
        !journal[ran..].contains(crate::OUTSTANDING),
        "said outstanding after the minimum was raised:\n{journal}"
    );
}

/// That the target of the clock synchronised was reached once in the boot
/// of the machine behind `port`, as root by `root`'s key reads it: one
/// "Reached target" line in its journal, the target active, its waiter
/// ended well and never started again (`NRestarts` 0), no job queued for
/// the target or the raise, and the raise run -- its journal's
/// [`RAISE_RAN`], once by the target and once more where the image's claim
/// `updates:clock_wait_unprivileged` started it again. How often it ran,
/// and the waiter's and the raise's invocations, which a later call
/// compares: a unit started again is a new one, and a run more counted.
fn reached_once(port: u16, root: &Path) -> String {
    let said = as_root(
        port,
        root,
        &format!(
            "journalctl --boot --no-pager -o cat --unit={SYNCHRONISED_TARGET} \
             --unit={RAISE_UNIT}; for property in 'ActiveState {SYNCHRONISED_TARGET}' \
             'Job {SYNCHRONISED_TARGET}' 'ActiveState {SYNCHRONISED_WAITER_UNIT}' \
             'Result {SYNCHRONISED_WAITER_UNIT}' 'NRestarts {SYNCHRONISED_WAITER_UNIT}' \
             'InvocationID {SYNCHRONISED_WAITER_UNIT}' 'Job {RAISE_UNIT}' \
             'InvocationID {RAISE_UNIT}'; do set -- $property; \
             echo \"$1 $2 $(systemctl show -P \"$1\" \"$2\")\"; done"
        ),
    );
    assert_eq!(
        said.matches(&reached()).count(),
        1,
        "the target of the clock synchronised reached other than once:\n{said}"
    );
    let ran = said.matches(RAISE_RAN).count();
    assert!(
        (1..=2).contains(&ran),
        "the raise of the minimum ran other than once, or once and by the claim:\n{said}"
    );
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    for stands in [
        format!("ActiveState {SYNCHRONISED_TARGET} active"),
        format!("Job {SYNCHRONISED_TARGET}"),
        format!("ActiveState {SYNCHRONISED_WAITER_UNIT} inactive"),
        format!("Result {SYNCHRONISED_WAITER_UNIT} success"),
        format!("NRestarts {SYNCHRONISED_WAITER_UNIT} 0"),
        format!("Job {RAISE_UNIT}"),
    ] {
        assert!(
            lines.contains(&stands.as_str()),
            "{stands:?} not so:\n{said}"
        );
    }
    let invocations = lines
        .iter()
        .filter(|line| line.starts_with("InvocationID "))
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    format!("ran {ran}\n{invocations}")
}

/// What systemd says as `systemd-bless-boot` marked the boot good: its run
/// at `boot-complete.target`, ended.
const MARKED_GOOD: &str = "Finished systemd-bless-boot.service";

/// What systemd says as a check `boot-complete.target` requires failed for
/// good, the boot then neither marked good nor complete.
const NOT_COMPLETE: &str = "Dependency failed for boot-complete.target";

/// Whether a start's console `said` how its boot was assessed: marked good
/// ([`MARKED_GOOD`]), or not complete ([`NOT_COMPLETE`]).
fn assessed(said: &str) -> bool {
    let said = plain(said);
    said.contains(MARKED_GOOD) || said.contains(NOT_COMPLETE)
}

/// A start as short as the brief trialoffline's: a minute after it was
/// switched on, the person stops the machine again -- [`Timeout::Start`],
/// the minute the wait for its words is given from then. The measurement's
/// power button, never a test's bound: how long a boot takes on a shared
/// machine is no verdict (CONTRIBUTING.md §5d rule 45).
const A_SHORT_START: Timeout = Timeout::Start;

/// The unit of the minimum's check, which `boot-complete.target` waits
/// for.
pub(crate) const THE_MINIMUM_S_CHECK: &str = "atomos-update-floor.service";

/// How a wait for the clock is said as it ends, by `atomos-time wait` and
/// by the minimum's check alike (`atomos_update::clock`): the clock
/// synchronised, or not. A line of either in the journal of
/// [`THE_MINIMUM_S_CHECK`] is a wait it called.
pub(crate) const A_WAIT_ENDED: [&str; 2] =
    ["the clock is synchronised", "the clock is not synchronised"];

/// The two programs that say [`A_WAIT_ENDED`], as the console names a line
/// of theirs: `atomos-time[<pid>]:`, `atomos-update[<pid>]:`. Never
/// systemd's: its line of a unit started carries the unit's description,
/// and the waiter's -- `Wait until the time service says the clock is
/// synchronised, however late`, started by `multi-user.target` whatever
/// the check does -- says the words of a wait that ended, when none did.
const THE_WAITS_SAYERS: [&str; 2] = ["atomos-time[", "atomos-update["];

/// What [`SAVED_CONFIGURATION`] is given to be a desktop: a person, and a
/// desktop session for her.
const A_DESKTOP: &str =
    "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\ndesktop:\n  users: [ada]\n";

/// The machine of `configuration` -- [`SAVED_CONFIGURATION`], or that
/// machine as a desktop where `desktop` ([`A_DESKTOP`]) -- of a project
/// that admits an administrator, built in `at`, its version laid on trial
/// as the writer leaves a version it wrote: its UKI counted with three
/// tries, and, where `before`, a copy of it named as the version before
/// the writer ranked below it, with one try -- the entry systemd-boot
/// starts once the version on trial has spent its tries. Answers the
/// version.
fn built_on_trial(at: &Path, configuration: &Path, (desktop, before): (bool, bool)) -> String {
    admitted(at.as_os_str());
    signing_keys(&at.join("keys"));
    let configuration = configuration.display().to_string();
    if desktop {
        build_from(at, &configuration);
    } else {
        built_answering(at, &configuration, (true, None), &[PASSPHRASE]);
    }
    let record = std::fs::read_to_string(at.join("image.manifest.json")).expect("the record");
    let version =
        atomos_engine::manifest::version(&record).expect("a record that names its version");
    let earlier = crate::acceptance::slots::days_before(&version, 2);
    let mut named = vec![(version.as_str(), "+3")];
    if before {
        named.push((earlier.as_str(), "+1"));
    }
    crate::acceptance::slots::counted(&started_from(at), &version, &named);
    version
}

/// The machine built in `at` ([`built_on_trial`]), started there from its
/// disk and its TPM as they were left, its firmware's variables made anew
/// from the enrolled ones (systemd-boot counts a version's tries in the
/// names of its UKIs on the disk, never in a variable): its card
/// on the network its time servers are behind with its cable pulled before
/// its first instruction -- a laptop on a train, its network not joined --
/// on the listening end of a wire, `at`'s `wire<wire>`, which no machine
/// joins, and one on the host's network, which forwards a port to its SSH; a
/// bench where `hidden`, the hypervisor hidden from it and with it its clock,
/// so that nothing it reaches sets its clock, and a virtual machine
/// otherwise, whose clock the hypervisor's sets; with a screen, a sound card
/// and the desktop's memory and processors where `desktop`. The machine,
/// and that port.
fn started_offline(at: &Path, wire_at: usize, (hidden, desktop): (bool, bool)) -> (Machine, u16) {
    let own = vault_secret(at, "machines/saved/passphrase");
    let (machine, port) = with_ssh_forwarded(|network| {
        let mut started = machine::Machine {
            memory: machine::mebibytes(2048),
            identity: if hidden {
                bench(at)
            } else {
                described(at).identity
            },
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                card(ITS_CARD.0, Some(ITS_CARD.1), wire(at, wire_at, true)),
                card(ITS_OWN_CARD.0, Some(ITS_OWN_CARD.1), network),
            ],
            credentials: vec![credential("atomos.vault", &own)],
            ports: vec![asked(at)],
            start: machine::Start::Held,
            ..described(at)
        };
        if desktop {
            started.memory = machine::mebibytes(3072);
            started.processors = std::num::NonZeroU32::new(2).expect("two");
            started.display = machine::Display::for_screen(true);
            started.sound = machine::Sound::Hda;
        }
        Machine::start(&enrolled_firmware(&at.join("keys"), at), at, &started)
    });
    machine.cable(0, false).expect("the cable pulled");
    machine
        .monitor()
        .and_then(|mut monitor| monitor.execute(r#"{"execute":"cont"}"#))
        .expect("the machine let run");
    (machine, port)
}

/// What a start of the machine says of itself, asked as root through `port`
/// by the key `root`: when `boot-complete.target` was reached, in
/// microseconds of the boot -- 0 where it was not -- `systemd-bless-boot`'s
/// status, the exit status of a wait of no time for the clock --
/// `atomos_config::schema::time::NOT_YET` where nothing set it -- and the
/// TPM's counter as the minimum's units last read it.
fn said_of_the_start(port: u16, root: &Path) -> Vec<String> {
    as_root(
        port,
        root,
        &format!(
            "systemctl show -P ActiveEnterTimestampMonotonic boot-complete.target; \
             /usr/lib/systemd/systemd-bless-boot status; {} >/dev/null 2>&1; echo $?; \
             {COUNTED}",
            atomos_config::schema::time::waited(0)
        ),
    )
    .split_whitespace()
    .map(str::to_owned)
    .collect()
}

/// How the minimum's check says its verdict on a version of the minimum's
/// day, the last line it says (`atomos-update floor held`): the minimum in
/// force, and the version that runs.
const THE_CHECK_S_VERDICT: &str = "the minimum version this machine's TPM holds is of";

/// The lines a start's console `said` while [`THE_MINIMUM_S_CHECK`] ran --
/// from systemd's start of it to the check's own last line, its verdict
/// ([`THE_CHECK_S_VERDICT`]), never systemd's "Finished": the console
/// writes systemd's line as systemd says it, and the check's as the
/// journal hands them on, which can be later (14 ms in a capture of
/// 2026-12-27), so a wait said in between would be missed -- that end a
/// wait for the clock ([`A_WAIT_ENDED`]), as the program that waited said
/// them ([`THE_WAITS_SAYERS`]): none where the check called no wait. None
/// as well where the check said no verdict, which
/// [`marked_good_without_waiting_for_the_clock`] refuses first.
fn waits_of_the_check(said: &str) -> Vec<&str> {
    let started = format!("Starting {THE_MINIMUM_S_CHECK}");
    let ran: Vec<&str> = said
        .lines()
        .skip_while(|line| !line.contains(&started))
        .collect();
    let Some(verdict) = ran
        .iter()
        .position(|line| line.contains(THE_CHECK_S_VERDICT))
    else {
        return Vec::new();
    };
    ran.into_iter()
        .take(verdict)
        .filter(|line| {
            THE_WAITS_SAYERS.iter().any(|sayer| line.contains(sayer))
                && A_WAIT_ENDED.iter().any(|wait| line.contains(wait))
        })
        .collect()
}

/// Requirement: the check's waits are read up to its own last line, its
/// verdict, never only to systemd's "Finished", which the console can
/// write first. Technique: equivalence partitioning -- a wait said before
/// systemd's line, one said between it and the verdict, one said after
/// the verdict by another program, and a check that said no verdict.
/// Oracle: the order of the lines, as a capture of 2026-12-27 wrote them.
#[test]
fn the_check_s_waits_are_read_up_to_its_verdict_not_to_systemd_s_line() {
    let verdict = format!(
        "atomos-update[788]: atomos-update: {THE_CHECK_S_VERDICT} 2026-12-26, and 20261226t1111z runs, as its image says"
    );
    let said = [
        "systemd[1]: Starting atomos-update-floor.service - Read this machine's minimum version from its TPM...",
        "atomos-update[788]: atomos-update: the clock is not synchronised",
        "systemd[1]: Finished atomos-update-floor.service - Read this machine's minimum version from its TPM.",
        "atomos-update[788]: atomos-update: the clock is synchronised",
        &verdict,
        "atomos-time[900]: atomos-time: the clock is synchronised",
    ]
    .join("\n");
    assert_eq!(
        waits_of_the_check(&said),
        [
            "atomos-update[788]: atomos-update: the clock is not synchronised",
            "atomos-update[788]: atomos-update: the clock is synchronised"
        ]
    );
    let unended = said.replace(&verdict, "atomos-update[788]: atomos-update: no verdict");
    assert_eq!(waits_of_the_check(&unended), Vec::<&str>::new());
}

/// That the start of `what`, whose console said `said` up to its boot's
/// assessment ([`assessed`]), was marked good while nothing had set its
/// clock, and its check of the minimum ended having called no wait for the
/// clock ([`waits_of_the_check`]) -- read from the console, so that a boot
/// that did not complete, which the updater starts again at once, still
/// says why; then, asked as root through `port` by the key `root` once
/// root logged in to `machine`, its minimum the count its machine's first
/// start gave the counter, raised by no clock ([`said_of_the_start`]).
/// Held by what was called, never by how long the boot took
/// (CONTRIBUTING.md §5d rule 45): that moment, systemd's of
/// `boot-complete.target`, is printed, a measurement.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn marked_good_without_waiting_for_the_clock(
    said: &str,
    (machine, port, root): (&Machine, u16, &Path),
    what: &str,
) {
    assert!(
        said.contains(&format!("Finished {THE_MINIMUM_S_CHECK}")),
        "{what}: the check of the minimum never ended:\n{}",
        tail(said)
    );
    assert!(
        said.contains(THE_CHECK_S_VERDICT),
        "{what}: the check of the minimum said no verdict on a version of the minimum's \
         day:\n{}",
        tail(said)
    );
    let waits = waits_of_the_check(said);
    assert!(
        waits.is_empty(),
        "{what}: the check of the minimum waited for the clock, which its verdict on a version \
         of the minimum's day does not need: {waits:?}"
    );
    let failed: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("Failed with result"))
        .collect();
    assert!(
        !said.contains(NOT_COMPLETE),
        "{what}: the boot did not complete, the units failed: {failed:?}\n{}",
        tail(said)
    );
    root_logs_in(machine, port, root);
    let facts = said_of_the_start(port, root);
    eprintln!(
        "{what}: boot-complete.target reached {:?} into the boot",
        facts
            .first()
            .and_then(|moment| moment.parse().ok())
            .map(Duration::from_micros)
    );
    assert_eq!(
        facts.get(1..).unwrap_or_default(),
        [
            "good".to_owned(),
            atomos_config::schema::time::NOT_YET.to_string(),
            "1".to_owned()
        ],
        "{what}: marked good, the clock not set, the minimum its first count"
    );
}

/// The entry systemd-boot started this boot from, as it told the
/// firmware's variable (`LoaderEntrySelected`: four bytes of attributes,
/// then the name in UTF-16), asked as root through `port` by the key
/// `root`: in lower case, as systemd-boot may give it. Read through a
/// pipe, as efivarfs lets no reader seek.
fn the_entry_started(port: u16, root: &Path) -> String {
    as_root(
        port,
        root,
        &format!(
            "cat /sys/firmware/efi/efivars/{} | tail -c +5 | tr -d '\\000'",
            atomos_init::slot::LOADER_ENTRY_SELECTED
        ),
    )
    .trim()
    .to_ascii_lowercase()
}

/// The start that follows a version's trial offline, of the machine built
/// in `at` with `version` on trial and `before` beside it
/// ([`built_on_trial`]): a virtual machine whose clock the hypervisor's
/// sets, its cable on `at`'s `wire<wire_at>` pulled, asked as root by the
/// key `root`. Holds that systemd-boot started the version's entry, not
/// the version before's, and that, once the raise ran, the version is
/// uncounted, its minimum raised to its day by the clock, the version
/// before untouched; `what` names the trial in what fails.
fn kept_and_raised(at: &Path, (version, before): (&str, &str), wire_at: usize, what: &str) {
    let root = at.join("keys/ssh-root");
    let (machine, port) = started_offline(at, wire_at, (false, false));
    root_logs_in(&machine, port, &root);
    let started = the_entry_started(port, &root);
    assert!(
        started.starts_with(&format!("atomos_{}", version.to_ascii_lowercase())),
        "after {what} systemd-boot started {started:?}, not {version}"
    );
    let raised = plain(&machine.waiting_for(RAISE_RAN, Timeout::Scenario, |said| {
        plain(said).contains(RAISE_RAN)
    }));
    let built = atomos_update::floor::day_of(version).expect("a version of a day");
    assert_eq!(
        as_root(
            port,
            &root,
            &format!("/usr/lib/systemd/systemd-bless-boot status; {COUNTED}; ls /efi/EFI/Linux")
        )
        .split_whitespace()
        .collect::<Vec<_>>(),
        [
            "clean".to_owned(),
            atomos_image::floor::count(built.number()).to_string(),
            format!("atomos_{before}+1.efi"),
            format!("atomos_{version}.efi")
        ],
        "after {what}: uncounted, the minimum raised to {built}, the version before \
         untouched:\n{}",
        tail(&raised)
    );
}

#[test]
fn a_version_on_trial_offline_is_marked_good_without_waiting_for_the_clock_and_raises_its_minimum_later()
 {
    // Requirement: the brief trialoffline, and decision 0078 as amended
    // 2026-12-26 (REQ-UPDATE-230) -- a version on trial proves itself
    // without a clock: the check of the minimum, which needs the clock for
    // a version of an earlier day than the minimum alone, gives its verdict
    // at once for one of the minimum's day or later, calling no wait for
    // the clock, and the version is marked good while nothing has set the
    // clock; the minimum is not raised without the clock, and is raised to
    // the version's day at the next start, whose clock is set. Before the
    // amendment the check waited up to two minutes for the clock at every
    // start. Technique: state transition over two starts of one machine that
    // takes updates, its version laid on trial as the writer leaves one it
    // wrote, the version before beside it: the first a bench, the
    // hypervisor's clock hidden, the cable of its card to its time servers
    // pulled -- offline -- the second a virtual machine whose clock the
    // hypervisor's sets. Oracles: the console (no wait for the clock said
    // while the check ran), `systemd-bless-boot`'s status, the kernel's word
    // on the clock (`atomos-time wait 0`), the TPM's counter as the
    // minimum's units last read it, the entry systemd-boot started
    // (`LoaderEntrySelected`) and the UKIs' names on the ESP. How long the
    // boot took is printed, never judged (CONTRIBUTING.md §5d rule 45); the
    // measurement of three short starts is the ignored test below.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    let version = built_on_trial(&at, &configuration, (false, true));
    let before = crate::acceptance::slots::days_before(&version, 2);
    let root = at.join("keys/ssh-root");
    let (mut machine, port) = started_offline(&at, 0, (true, false));
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot,
        assessed,
    ));
    marked_good_without_waiting_for_the_clock(&said, (&machine, port, &root), "the start offline");
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|unstopped| panic!("{unstopped:?}\n{}", tail(&said)));
    kept_and_raised(&at, (&version, &before), 1, "a start offline");
}

#[test]
#[ignore = "a measurement: run it with --ignored when a version's trial offline is in question (decision 0078, amended 2026-12-26)"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_version_on_trial_offline_is_kept_through_three_short_starts() {
    // Requirement: the brief trialoffline -- a person whose laptop starts
    // offline three times, and stops it a minute after switching it on each
    // time, keeps the version on trial: the fourth start is the version's,
    // not the version before's. A measurement, run by hand on a quiet
    // machine (CONTRIBUTING.md §5d rules 33 and 45): whether a version is
    // marked good within a minute is how fast the machine boots, which a
    // shared machine's load decides; recorded in decision 0078's amendment
    // of 2026-12-26, before and after. Technique: state transition over
    // four starts of one machine that takes updates, its version laid on
    // trial as the writer leaves one it wrote, the version before beside
    // it: the first three a bench, the hypervisor's clock hidden, its cable
    // pulled -- offline -- each stopped by its power button a minute after
    // it was switched on, or once the version is marked good, after which
    // the rest of the minute counts nothing (a start whose entry is no
    // longer counted marks nothing, and runs its minute); nobody logs in
    // until the fourth, a virtual machine whose clock the hypervisor's sets.
    // Oracles: whether each start said the version marked good within its
    // minute (printed), the entry systemd-boot started at the fourth
    // (`LoaderEntrySelected`), and the UKIs' names on the ESP.
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| fixture);
    let version = built_on_trial(&at, &configuration, (false, true));
    let before = crate::acceptance::slots::days_before(&version, 2);
    for start in 0..3 {
        let (mut machine, _) = started_offline(&at, start, (true, false));
        let switched_on = Instant::now();
        let marked = machine
            .try_waiting_for(A_SHORT_START, |said| plain(said).contains(MARKED_GOOD))
            .is_ok();
        eprintln!(
            "start {} offline, stopped {:?} after it was switched on: marked good at this start \
             {marked}",
            start + 1,
            switched_on.elapsed()
        );
        machine
            .power_off(Timeout::Boot)
            .expect("the machine shut down");
    }
    kept_and_raised(
        &at,
        (&version, &before),
        3,
        "three starts of a minute offline",
    );
}

#[test]
fn a_desktop_on_trial_offline_is_marked_good_without_waiting_for_the_clock() {
    // Requirement: the brief trialoffline, item 3, and decision 0078 as
    // amended 2026-12-26 (REQ-UPDATE-230) -- on a desktop, whose default
    // target is `graphical.target`, which `systemd-boot-check-no-failures`
    // waits for as for `multi-user.target`, the check of the minimum calls
    // no wait for a clock the version's trial does not need, and offline
    // the version is marked good while nothing has set the clock.
    // Technique: a scenario, the machine of the test above made a desktop
    // for a person, with the desktop's memory, processors, screen and sound
    // card, started once as a bench with its cable pulled. Oracles: the
    // console -- `graphical.target` reached, the check of the minimum ended
    // with no wait for the clock said while it ran, the boot assessed --
    // `systemd-bless-boot`'s status, the kernel's word on the clock, and
    // the TPM's counter as the minimum's units read it; how long the boot
    // took printed, never judged (CONTRIBUTING.md §5d rule 45).
    let workspace = workspace();
    let at = workspace.directory("machine");
    let configuration = changed_in_its_project(&at, SAVED_CONFIGURATION, |fixture| {
        format!("{fixture}\n{A_DESKTOP}")
    });
    built_on_trial(&at, &configuration, (true, false));
    let root = at.join("keys/ssh-root");
    let (machine, port) = started_offline(&at, 0, (true, true));
    let said = plain(&machine.waiting_for(
        &format!("{MARKED_GOOD}, or {NOT_COMPLETE}"),
        Timeout::Boot,
        assessed,
    ));
    assert!(
        said.contains("Reached target graphical.target"),
        "the desktop's boot never reached graphical.target:\n{}",
        tail(&said)
    );
    marked_good_without_waiting_for_the_clock(
        &said,
        (&machine, port, &root),
        "the desktop's start offline",
    );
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
/// beyond it: what the machine said on its console until its claims'
/// summary, what its daemon answered on its own line, the moment its clock
/// started at, and the test's readings around its start.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn kept_by_the_world(
    servers: &str,
    off: Off,
) -> (
    String,
    atomos_testkit::qemu::Answered,
    SystemTime,
    (SystemTime, SystemTime),
) {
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
    let prober = started_as_the_world(&prober_at, &configuration, Duration::ZERO);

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
            ports: vec![asked(&at)],
            ..described(&at)
        },
    );
    let latest = SystemTime::now();
    let answered = reported_at(&skewed, 0, Timeout::Scenario);
    let said = plain(&skewed.said());
    drop(skewed);
    // The world's time servers are atomos-time serve itself, its sockets
    // bound in the world's namespace -- at addresses only that namespace
    // has, which a socket of the prober's own could not bind.
    let serving = plain(&prober.said());
    drop(prober);
    let served = the_time_service_s(&serving);
    eprintln!("the world's time servers on the prober's console:\n{served}");
    for serves in ["answering NTP at ", "agreeing NTS keys at "] {
        assert!(
            served.contains(serves),
            "the world's time servers said nothing of {serves:?}:\n{}",
            tail(&serving)
        );
    }
    eprintln!(
        "the time service's lines on the console:\n{}",
        the_time_service_s(&said)
    );
    (said, answered, starts_at, (earliest, latest))
}

/// What the prober is handed for the machine of `configuration`, written
/// into `at`: the claims it asks, the machine's networks and the world it
/// expects -- its time servers among it -- the one wire, and the world's
/// names and clock signed for the run, as `atomos test` hands them; and,
/// where the world's time is `ahead` of the host's, how far, in its
/// `offset` line, the world's certificates dated by that time.
fn handed_to_its_prober(at: &Path, configuration: &Path, ahead: Duration) -> Vec<Handed> {
    let config = assembled(configuration);
    let mut world = wired::world(&config);
    let read = wired::world_read(&world).expect("the machine's world");
    if !ahead.is_zero() {
        let nanoseconds = ahead.as_nanos().to_string();
        world.push_str(&atomos_test_world::written(
            atomos_test_world::Kind::Offset,
            &[&nanoseconds],
        ));
    }
    let signed =
        atomos_engine::world::signed_naming(SystemTime::now() + ahead, &read.clocks, &[], &[])
            .expect("the world, signed");
    [
        ("claims", wired::write(&derive(&config))),
        (
            "networks",
            wired::networks(&config).expect("the networks written"),
        ),
        ("world", world),
        ("wires", format!("uplink\t{THE_PROBER_S_CARD}\tuntagged\n")),
        ("zone", signed.zone),
        ("clock", signed.clock),
    ]
    .into_iter()
    .map(|(name, text)| Handed {
        name: name.to_owned(),
        file: atomos_test_image::handed::written(at, name, &text).expect("handed"),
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

/// That each claim of `claims` was answered held in what a machine's daemon
/// `answered` on its own line.
fn each_held(answered: &atomos_testkit::qemu::Answered, claims: &[&str]) {
    for claim in claims {
        assert!(
            reported(answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not held:\n{}",
            tail(answered)
        );
    }
}

#[test]
fn a_clock_ahead_past_its_servers_certificates_is_set_back_where_two_operators_agree() {
    // Decision 0207, narrowed 2026-12-22, end to end: the clock two months
    // ahead, past the end of every server's certificate, and the
    // hypervisor's clock off. Each server's certificate is taken as lapsed
    // while the clock is not set -- it ended after the image's date -- and
    // counts for the true time, which lies before its end; two operators
    // agree, so the clock is stepped back once, and each server is asked
    // for keys again, its certificate now judged by the clock.
    let off = Off::Ahead(PAST_ITS_END);
    let (said, answered, starts_at, around) = kept_by_the_world(TWO_OPERATORS, off);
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
    stepped_soon_after_the_keys(&told);
    stepped_by_what_it_was_off(step, off, starts_at, around);
    assert!(
        !told.contains(REFUSED_A_STEP),
        "a second step was asked for:\n{told}"
    );
    each_held(
        &answered,
        &[
            "time:kept",
            "time:synchronised",
            "time:sync_target",
            "time:synchronised_target",
        ],
    );
    crate::never_said_outstanding(&said);
}

#[test]
fn a_clock_ahead_past_its_servers_certificates_is_left_where_one_operator_alone_answers() {
    // The same clock, the same certificates, and one operator's servers
    // alone: a lapsed certificate counts only beside a second operator, so
    // nothing sets the clock -- the price decision 0207 states -- and the
    // claim that it is synchronised fails.
    let (said, answered, ..) = kept_by_the_world(ONE_OPERATOR, Off::Ahead(PAST_ITS_END));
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
        reported(&answered)
            .iter()
            .any(|line| line.starts_with("TESTD failed time:synchronised ")),
        "the clock was taken as synchronised:\n{}",
        tail(&answered)
    );
}

#[test]
fn a_clock_a_year_before_its_servers_certificates_began_is_set_forward_by_them() {
    // The bootstrap path, with the hypervisor's clock off: a year behind,
    // before every server's certificate began and before the image's date.
    // A certificate not valid yet is taken while the clock is not set, none
    // is lapsed, and the servers step the clock forward once.
    let off = Off::Behind(Duration::from_hours(8760));
    let (said, answered, starts_at, around) = kept_by_the_world(TWO_OPERATORS, off);
    let told = the_time_service_s(&said);
    assert!(
        !told.contains(LAPSED),
        "a certificate was taken as lapsed:\n{told}"
    );
    let (step, _) = stepped_once(&told);
    stepped_soon_after_the_keys(&told);
    stepped_by_what_it_was_off(step, off, starts_at, around);
    each_held(
        &answered,
        &[
            "time:kept",
            "time:synchronised",
            "time:sync_target",
            "time:synchronised_target",
        ],
    );
    crate::never_said_outstanding(&said);
}

/// The files of the long run's project the router whose time service is
/// measured is formed from ([`OBSERVED`]).
const BEHIND_FILES: [&str; 3] = [
    "atomos.project.yaml",
    "router.atomos.yaml",
    "desk.atomos.yaml",
];

/// The router's cards, by the addresses its file binds: its way out, where
/// the prober stands as the world; the network it serves, which nobody
/// joins; and the one root logs in from.
const OBSERVED_CARDS: [&str; 3] = ["52:54:00:00:33:01", "52:54:00:00:33:02", OBSERVED_ADMIN];

/// The fewest looks the measurement takes: measurement 0120's 280, so that
/// the two compare look for look.
const LOOKS_AT_LEAST: usize = 280;

/// The least of the machine's own time the looks reach after the time
/// service first set the clock, in seconds: measurement 0120's 71 minutes.
const WATCHED_AT_LEAST: u64 = 71 * 60;

/// The units of the time service whose processes and memory are read at
/// each look: the synchronising process (with `atomos-time wait` and
/// `status`, which are no processes of their own between looks), the
/// server of the networks the router provides, and the steerer.
const TIME_UNITS: [&str; 3] = [
    "atomos-time.service",
    "atomos-time-serve.service",
    "atomos-time-steer.service",
];

/// Where the load marks its busy 20 s on the router, there while they last.
const BUSY: &str = "/run/atomos-measured-busy";

/// What root runs on the router for the whole measurement, one session
/// over SSH: a load in the background -- 100 s of the machine's own idle,
/// then 20 s of one processor busy, over and over, measurement 0120's
/// rhythm, its busy 20 s marked by [`BUSY`] -- and the looks, one every 15
/// s of the machine's own: at each, `ready`, then a line from the test,
/// which reads the world's time before it sends it, then the machine's
/// clock at once, then the rest of what it reads -- whether the load is
/// busy, the time service's status, its waiter's word, and for each of
/// [`TIME_UNITS`] its main process and how many processes it holds, with
/// the main process's resident memory -- in all, and its anonymous and
/// file-backed shares and its proportional set, which counts a page
/// shared with others by its share -- and the unit's memory as systemd
/// counts it -- and `looked`. `end` from the test ends it. Single quotes
/// are the command line's: none inside.
fn sampler() -> String {
    let units = TIME_UNITS.join(" ");
    format!(
        "exec bash -c 'exec 2>&1
( while :; do sleep 100; : > {BUSY}; timeout 20 sha256sum /dev/zero; rm -f {BUSY}; done ) >/dev/null 2>&1 &
load=$!
read -r up rest < /proc/uptime; next=$(( 10#${{up/./}} ))
while :; do
  read -r up rest < /proc/uptime; left=$(( next - 10#${{up/./}} ))
  if (( left > 0 )); then sleep $(( left / 100 )).$(( left % 100 / 10 ))$(( left % 10 )); fi
  echo ready
  read -r asked || break
  [ \"$asked\" = end ] && break
  echo \"clock $EPOCHREALTIME\"
  if [ -e {BUSY} ]; then echo \"load busy\"; else echo \"load idle\"; fi
  echo \"uptime $(cut -d \" \" -f 1 /proc/uptime)\"
  /usr/lib/atomos/atomos-time status
  /usr/lib/atomos/atomos-time wait 0 >/dev/null 2>&1; echo \"waited $?\"
  for unit in {units}; do
    pid=$(systemctl show -P MainPID $unit); group=$(systemctl show -P ControlGroup $unit)
    if [ -n \"$group\" ]; then held=$(wc -l < /sys/fs/cgroup$group/cgroup.procs); else held=0; fi
    echo \"unit $unit $pid $held $(systemctl show -P MemoryCurrent $unit) $(systemctl show -P MemoryPeak $unit)\"
    if [ \"$pid\" != 0 ]; then grep -E \"^(VmRSS|VmHWM|RssAnon|RssFile):\" /proc/$pid/status; grep -E \"^Pss:\" /proc/$pid/smaps_rollup; fi | sed \"s|^|process $unit |\"
  done
  echo looked
  next=$(( next + 1500 ))
done
kill $load; rm -f {BUSY}'"
    )
}

/// A unit of the time service at one look.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Unit {
    /// Its main process, 0 where none runs.
    pid: u32,
    /// How many processes it holds (its control group's `cgroup.procs`).
    processes: u32,
    /// Its memory now and the most it held, as systemd counts it (the
    /// cgroup's `memory.current` and `memory.peak`), in bytes.
    memory: (Option<u64>, Option<u64>),
    /// Its main process's resident memory now and the most it held
    /// (`VmRSS` and `VmHWM`), in kilobytes.
    resident: (Option<u64>, Option<u64>),
    /// Of that now, the anonymous pages, the pages of files -- shared
    /// libraries among them -- and the proportional set (`RssAnon`,
    /// `RssFile`, `Pss`), in kilobytes.
    split: (Option<u64>, Option<u64>, Option<u64>),
}

/// One look at the router's time service.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Look {
    /// The machine's clock as it was read, in nanoseconds since 1970.
    clock: i128,
    /// The world's time read before the machine was asked and after its
    /// clock was read, in nanoseconds since 1970: the bracket the reading
    /// lies in.
    world: (i128, i128),
    /// The machine's own time since it booted, in hundredths of a second.
    uptime: u64,
    /// How the time service says the clock stands.
    standing: String,
    /// Whether the load was busy as the clock was read.
    busy: bool,
    /// How far off it thinks the clock, in nanoseconds: positive where it
    /// is behind.
    offset: Option<i64>,
    /// The uncertainty of that.
    uncertainty: Option<i64>,
    /// The root dispersion it would serve with.
    root_dispersion: Option<i64>,
    /// The quorum the clock is set by.
    quorum: u32,
    /// Its sources, and how many of them agree.
    sources: (usize, usize),
    /// What `atomos-time wait 0` exited with: 0 synchronised.
    waited: Option<i32>,
    /// Each of [`TIME_UNITS`], in their order.
    units: Vec<Unit>,
}

impl Look {
    /// The machine's clock less the world's, read at once, and half the
    /// bracket's width with the millisecond the world's time is read to
    /// (QEMU's account), in nanoseconds: half the width whichever way the
    /// two readings lie, since that account goes back by milliseconds at
    /// times (measurement 0401) -- a bracket, then, and no bound.
    fn against_the_world(&self) -> (i128, i128) {
        let (before, after) = self.world;
        (
            self.clock - i128::midpoint(before, after),
            (after - before).abs() / 2 + 1_000_000,
        )
    }

    /// Whether the time service holds the clock synchronised, and its
    /// waiter says so too.
    fn synchronised(&self) -> bool {
        self.standing == "synchronised" && self.waited == Some(0)
    }
}

/// The look the router said in `said`, from its `clock` line to the line
/// before `looked`, the world's time read around it `world`.
fn looked(said: &str, world: (i128, i128)) -> Look {
    let mut look = Look {
        world,
        units: vec![Unit::default(); TIME_UNITS.len()],
        ..Look::default()
    };
    let known = |word: &str| word.parse::<i64>().ok();
    for line in said.lines() {
        let Some((key, rest)) = line.split_once(' ') else {
            continue;
        };
        match key {
            "clock" if look.standing.is_empty() && look.clock == 0 => {
                look.clock =
                    microseconds(rest).unwrap_or_else(|| panic!("no clock in {line:?}")) * 1000;
            }
            "clock" => rest
                .split(' ')
                .next()
                .unwrap_or_default()
                .clone_into(&mut look.standing),
            "load" => look.busy = rest == "busy",
            "uptime" => {
                look.uptime = rest
                    .replace('.', "")
                    .parse()
                    .unwrap_or_else(|_| panic!("no uptime in {line:?}"));
            }
            "offset" => look.offset = known(rest),
            "uncertainty" => look.uncertainty = known(rest),
            "root-dispersion" => look.root_dispersion = known(rest),
            "quorum" => look.quorum = rest.parse().unwrap_or_default(),
            "source" => {
                look.sources.0 += 1;
                if rest.split(' ').nth(2) == Some("agreeing") {
                    look.sources.1 += 1;
                }
            }
            "waited" => look.waited = rest.parse().ok(),
            "unit" | "process" => {
                // systemd's `[not set]`, one reading.
                let rest = rest.replace("[not set]", "-");
                let mut words = rest.split_whitespace();
                let at = words
                    .next()
                    .and_then(|name| TIME_UNITS.iter().position(|unit| *unit == name))
                    .unwrap_or_else(|| panic!("no unit of the time service in {line:?}"));
                let unit = &mut look.units[at];
                let number = |word: Option<&str>| word.and_then(|word| word.parse::<u64>().ok());
                if key == "unit" {
                    let mut count = || {
                        number(words.next())
                            .and_then(|count| u32::try_from(count).ok())
                            .unwrap_or_default()
                    };
                    unit.pid = count();
                    unit.processes = count();
                    unit.memory = (number(words.next()), number(words.next()));
                } else {
                    match words.next() {
                        Some("VmRSS:") => unit.resident.0 = number(words.next()),
                        Some("VmHWM:") => unit.resident.1 = number(words.next()),
                        Some("RssAnon:") => unit.split.0 = number(words.next()),
                        Some("RssFile:") => unit.split.1 = number(words.next()),
                        Some("Pss:") => unit.split.2 = number(words.next()),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    look
}

#[test]
fn a_look_at_the_time_service_is_read_from_what_the_router_says() {
    // Requirement: measurement 0401's record is read from what the router
    // said at each look, every field where it is said. Technique: one look
    // as the sampler prints it, the status as `atomos-time status` prints
    // it. Oracle: the fields written out.
    let said = "clock 1766662200.123456\nload busy\nuptime 912.34\n\
                # atomos-time status (decision 0207)\n\
                clock synchronised\noffset -1500\nuncertainty 250000\nquorum 2\nstratum 2\n\
                reference c0000201\nroot-delay 12000000\nroot-dispersion 3000000\n\
                updated 1766662199000000000\nleap none\n\
                source ptbtime1.ptb.de ptb.de agreeing 1200 300000\n\
                source sth1.nts.netnod.se netnod.se outvoted 9000 310000\n\
                waited 0\n\
                unit atomos-time.service 412 1 3145728 4194304\n\
                process atomos-time.service VmRSS:\t    5120 kB\n\
                process atomos-time.service VmHWM:\t    6144 kB\n\
                process atomos-time.service RssAnon:\t    2048 kB\n\
                process atomos-time.service RssFile:\t    3072 kB\n\
                process atomos-time.service Pss:                3500 kB\n\
                unit atomos-time-serve.service 0 0 [not set] 2097152\n\
                unit atomos-time-steer.service 98 1 524288 1048576\n\
                process atomos-time-steer.service VmRSS:\t    1024 kB\n";
    let look = looked(said, (1_766_662_200_100_000_000, 1_766_662_200_140_000_000));
    assert_eq!(
        look,
        Look {
            clock: 1_766_662_200_123_456_000,
            world: (1_766_662_200_100_000_000, 1_766_662_200_140_000_000),
            uptime: 91_234,
            standing: "synchronised".to_owned(),
            busy: true,
            offset: Some(-1500),
            uncertainty: Some(250_000),
            root_dispersion: Some(3_000_000),
            quorum: 2,
            sources: (2, 1),
            waited: Some(0),
            units: vec![
                Unit {
                    pid: 412,
                    processes: 1,
                    memory: (Some(3_145_728), Some(4_194_304)),
                    resident: (Some(5120), Some(6144)),
                    split: (Some(2048), Some(3072), Some(3500)),
                },
                Unit {
                    memory: (None, Some(2_097_152)),
                    ..Unit::default()
                },
                Unit {
                    pid: 98,
                    processes: 1,
                    memory: (Some(524_288), Some(1_048_576)),
                    resident: (Some(1024), None),
                    split: (None, None, None),
                },
            ],
        }
    );
    assert!(look.synchronised());
    // Against the world: the clock 3.456 ms past the bracket's middle,
    // known within its half, 20 ms, and the account's millisecond.
    assert_eq!(look.against_the_world(), (3_456_000, 21_000_000));
}

/// The router of [`OBSERVED`] -- the long run's, formed from its fixture
/// as `tests/validate.rs` validates it -- built in `at`, the prober in
/// `world_at`: its file and its own passphrase.
fn observed_and_its_world_built(at: &Path, world_at: &Path) -> (PathBuf, String) {
    let project = crate::acceptance::projects::with_its_vault(
        crate::acceptance::projects::BEHIND,
        &BEHIND_FILES,
        &at.join("observed"),
    );
    formed(&project, &OBSERVED);
    let router = project.join("router.atomos.yaml");
    std::thread::scope(|all| {
        let world = all.spawn(|| the_prober_built(world_at));
        built_answering(
            at,
            &router.display().to_string(),
            (true, None),
            &[PASSPHRASE],
        );
        world.join().expect("the prober built");
    });
    (router, vault_secret(&project, "machines/router/passphrase"))
}

/// The prober built in `world_at`, standing as the world of the router of
/// `router` and keeping the world's clock to the machine whose hypervisor
/// is `kept`'s (decision 0132), as `atomos test` keeps it on the virtual
/// clock: started held, its clock's port connected once its monitor greets
/// -- every device of a held machine is made by then -- answered from a
/// thread of the test's own by `atomos_qemu::timekeeping`, as `atomos test`
/// answers it, then run.
fn the_world_keeping(world_at: &Path, router: &Path, kept: &machine::Machine) -> Machine {
    let port = world_at.join("clock.sock");
    let described = machine::Machine {
        start: machine::Start::Held,
        ports: vec![machine::Port {
            name: machine::CLOCK_PORT.to_owned(),
            socket: port.clone(),
            // The clock's line says no records: nothing of it is logged.
            log: None,
        }],
        ..crate::acceptance::prober::the_world(
            world_at,
            router,
            (
                crate::acceptance::router::WAY_OUT,
                crate::acceptance::router::WORLD_CARD,
            ),
        )
    };
    let prober = Machine::start(
        &enrolled_firmware(&world_at.join("keys"), world_at),
        world_at,
        &described,
    );
    let mut monitor = prober.monitor().expect("the prober's monitor");
    let directory = Directory::open(world_at).expect("the prober's directory");
    let line = std::os::unix::net::UnixStream::connect(
        directory.address(&port).expect("the port's address"),
    )
    .expect("the prober's clock's port, made before its monitor greets");
    let clock = WorldClock::of(
        Directory::open(&kept.directory).expect("the router's directory"),
        kept.monitor.clone(),
    );
    std::thread::spawn(move || {
        // Said where the run is read: a prober that asks on and is answered
        // no more would otherwise fail its claims with no word of why.
        if let Err(error) = atomos_qemu::timekeeping::answer(line, clock) {
            eprintln!(
                "the world's clock is answered no more: {}",
                atomos_error::said(&error)
            );
        }
    });
    monitor
        .execute(r#"{"execute":"cont"}"#)
        .expect("the prober running");
    let standing = prober.until(&["TESTD probing"], Timeout::Boot);
    assert!(
        standing.contains("TESTD probing"),
        "the prober did not stand on its wire:\n{}",
        tail(&standing)
    );
    prober
}

/// The router built in `at`, opened by `own`, on the virtual clock: its
/// processor emulated, one, as measurement 0120's machine; its way out on
/// the wire of the prober in `world_at`, the network it serves on a wire
/// of its own nobody joins, and the network root logs in from `admin` --
/// on the floor its image carries, as it runs the project's Management
/// Plane, as the long run's router does ([`on_its_floor`]).
fn observed(at: &Path, world_at: &Path, own: &str, admin: Network) -> machine::Machine {
    on_its_floor(
        at,
        machine::Machine {
            accelerator: machine::Accelerator::Emulated,
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(at))],
            cards: vec![
                card(
                    OBSERVED_CARDS[0],
                    None,
                    crate::acceptance::prober::the_world_s_wire(world_at),
                ),
                card(OBSERVED_CARDS[1], None, wire(at, 0, true)),
                card(OBSERVED_CARDS[2], None, admin),
            ],
            credentials: vec![credential("atomos.vault", own)],
            ports: vec![asked(at)],
            directory: enclosing(&[world_at, at]),
            ..described(at)
        },
    )
}

/// What the looks found: each look, and the host's time from the first to
/// the turn of the one after the last.
struct Looked {
    /// Each look, in order.
    looks: Vec<Look>,
    /// The host's time from the first look to the turn of the one after
    /// the last, which is not taken.
    host: Duration,
}

/// The looks: the sampler run as root by `root` behind `port`, each look
/// bracketed by the world's time read by `world`, until there are
/// [`LOOKS_AT_LEAST`] and they reach [`WATCHED_AT_LEAST`] past `from`, the
/// machine's monotonic time in microseconds -- within `patience`, past which
/// the session is ended and the test fails. Each look is printed as the
/// router said it, the bracket beside it: the record's evidence.
fn the_looks(
    (port, root): (u16, &Path),
    world: &mut WorldClock,
    from: u64,
    patience: Timeout,
) -> Looked {
    use std::io::{BufRead as _, Write as _};

    let mut session = crate::acceptance::login::ssh_as("root", port, root, &sampler())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("ssh runs; the effect stage checks that it is installed");
    let mut asking = session.stdin.take().expect("the session's input");
    let mut said = std::io::BufReader::new(session.stdout.take().expect("the session's output"));
    let session = std::sync::Arc::new(std::sync::Mutex::new(session));
    // The session's bound: an event, the looks' end, or the patience past,
    // which ends the session and with it every read below.
    let (ended, ends) = std::sync::mpsc::channel::<()>();
    let outwaited = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watching = {
        let session = std::sync::Arc::clone(&session);
        let outwaited = std::sync::Arc::clone(&outwaited);
        std::thread::spawn(move || {
            if atomos_testkit::waited::received(&ends, patience).is_err() {
                outwaited.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = session
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .kill();
            }
        })
    };
    let mut line = String::new();
    let mut next = || {
        line.clear();
        let read = said.read_line(&mut line).expect("the session's output");
        assert!(
            read > 0,
            "the session ended before the looks did{}",
            if outwaited.load(std::sync::atomic::Ordering::SeqCst) {
                format!(
                    ": ended by the test, the looks not done within {:?}",
                    patience.duration()
                )
            } else {
                String::new()
            }
        );
        line.trim_end().to_owned()
    };
    let until = from + WATCHED_AT_LEAST * 1_000_000;
    let mut looks = Vec::new();
    let mut first = None;
    loop {
        let mut readying = next();
        while readying != "ready" {
            eprintln!("{readying}");
            readying = next();
        }
        let reached = looks
            .last()
            .is_some_and(|look: &Look| look.uptime * 10_000 >= until);
        if looks.len() >= LOOKS_AT_LEAST && reached {
            writeln!(asking, "end").expect("asked to end");
            break;
        }
        let before = world.now().expect("the world's time before the look");
        writeln!(asking, "look").expect("a look asked for");
        let clock = next();
        let after = world.now().expect("the world's time after the look");
        let started = *first.get_or_insert_with(Instant::now);
        let mut block = vec![clock];
        loop {
            let said = next();
            if said == "looked" {
                break;
            }
            block.push(said);
        }
        let block = block.join("\n");
        let bracket = (
            i128::try_from(before).expect("nanoseconds fit"),
            i128::try_from(after).expect("nanoseconds fit"),
        );
        eprintln!(
            "look {} world {} {} host {} ms\n{block}",
            looks.len(),
            bracket.0,
            bracket.1,
            started.elapsed().as_millis()
        );
        looks.push(looked(&block, bracket));
    }
    let host = first.map_or(Duration::ZERO, |first| first.elapsed());
    drop(asking);
    session_ended(said, (ended, watching), session);
    Looked { looks, host }
}

/// The sampler's session after the looks: what it says after its end,
/// `said`, read to its close, the watch still bounding it -- then the
/// session has ended, the watch is told and joined, and the session's
/// status is taken within an answer's time, which its end takes none of.
fn session_ended(
    mut said: impl std::io::Read,
    (ended, watching): (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>),
    session: std::sync::Arc<std::sync::Mutex<std::process::Child>>,
) {
    let mut rest = String::new();
    let _ = said.read_to_string(&mut rest);
    if !rest.trim().is_empty() {
        eprintln!("{rest}");
    }
    let _ = ended.send(());
    watching.join().expect("the session's watch");
    let session = std::sync::Arc::into_inner(session)
        .expect("the watch, joined, holds the session no more")
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let status = atomos_testkit::run::finished(session, Timeout::Answer)
        .expect("the session ended")
        .status;
    eprintln!("the sampler's session ended: {status}");
}

/// `samples` in microseconds as `p50 / p95 / max`, by the nearest rank
/// ([`quantile`]), to the microsecond: `-` where there are none.
fn percentiles_in_microseconds(samples: &[i64]) -> String {
    let [Some(p50), Some(p95), Some(most)] =
        [500, 950, 1000].map(|per_mille| quantile(samples, per_mille))
    else {
        return "-".to_owned();
    };
    format!("{p50} / {p95} / {most} us ({} samples)", samples.len())
}

/// `nanoseconds`, its sign dropped, in whole microseconds.
fn absolute_microseconds(nanoseconds: i128) -> i64 {
    i64::try_from(nanoseconds.unsigned_abs() / 1000).unwrap_or(i64::MAX)
}

/// The record of the looks (measurement 0401), each line `record ...`:
/// the sample sizes, how the time service kept the clock -- its offset
/// and uncertainty as it states them, the clock against the world's read
/// at once, synchronised or not, its sources and quorum -- at the load's
/// idle and busy looks apart, and each unit's memory ([`memory_recorded`]);
/// the first setting from the machine's monotonic times, in microseconds,
/// of the time service's first keys agreed, of its start and of its one
/// step.
fn the_record(looked: &Looked, (keys_at, started_at, stepped_at): (u64, u64, u64)) {
    let looks = &looked.looks;
    let (first, last) = (
        looks.first().expect("a look"),
        looks.last().expect("a look"),
    );
    #[expect(
        clippy::cast_precision_loss,
        reason = "hundredths of a second over hours, far within a float's 52 bits"
    )]
    let minutes = |hundredths: u64| hundredths as f64 / 6000.0;
    eprintln!(
        "record looks {} over {:.1} min of the machine's ({:.1} min after the first keys \
         agreed) and {:.1} min of the host's",
        looks.len(),
        minutes(last.uptime - first.uptime),
        minutes(last.uptime - keys_at / 10_000),
        looked.host.as_secs_f64() / 60.0
    );
    eprintln!(
        "record first setting: {} ms after the first keys agreed, {} ms after the time \
         service started",
        (stepped_at - keys_at) / 1000,
        (stepped_at - started_at) / 1000
    );
    // A look at the load's busy 20 s, or at its idle 100 s, as the load
    // marked them.
    for (part, chosen) in [
        ("all", &(|_: &Look| true) as &dyn Fn(&Look) -> bool),
        ("idle", &|look: &Look| !look.busy),
        ("busy", &|look: &Look| look.busy),
    ] {
        let of: Vec<&Look> = looks.iter().filter(|look| chosen(look)).collect();
        let stated: Vec<i64> = of
            .iter()
            .filter_map(|look| look.offset)
            .map(|offset| absolute_microseconds(offset.into()))
            .collect();
        let uncertain: Vec<i64> = of
            .iter()
            .filter_map(|look| look.uncertainty)
            .map(|uncertainty| absolute_microseconds(uncertainty.into()))
            .collect();
        let (against, within): (Vec<i64>, Vec<i64>) = of
            .iter()
            .map(|look| {
                let (off, within) = look.against_the_world();
                (absolute_microseconds(off), absolute_microseconds(within))
            })
            .unzip();
        eprintln!(
            "record {part} |offset| stated {}; uncertainty {}; |clock - world| {}, within {}; \
             synchronised {} of {}",
            percentiles_in_microseconds(&stated),
            percentiles_in_microseconds(&uncertain),
            percentiles_in_microseconds(&against),
            percentiles_in_microseconds(&within),
            of.iter().filter(|look| look.synchronised()).count(),
            of.len()
        );
    }
    // The world's two readings around a look, the second earlier than the
    // first: how often, and by how much at most -- the error QEMU's account
    // carries of itself.
    let back: Vec<i64> = looks
        .iter()
        .filter(|look| look.world.1 < look.world.0)
        .map(|look| absolute_microseconds(look.world.0 - look.world.1))
        .collect();
    eprintln!(
        "record the world's second reading before its first at {} of {} looks, by {}",
        back.len(),
        looks.len(),
        percentiles_in_microseconds(&back)
    );
    let signed: Vec<i128> = looks
        .iter()
        .map(|look| look.against_the_world().0)
        .collect();
    eprintln!(
        "record the clock behind the world's at {} of {} looks; clock - world on the mean {} us",
        signed.iter().filter(|off| **off < 0).count(),
        signed.len(),
        signed.iter().sum::<i128>() / i128::try_from(signed.len().max(1)).unwrap_or(1) / 1000
    );
    let dispersion: Vec<i64> = looks
        .iter()
        .filter_map(|look| look.root_dispersion)
        .map(|dispersion| absolute_microseconds(dispersion.into()))
        .collect();
    eprintln!(
        "record root dispersion {}",
        percentiles_in_microseconds(&dispersion)
    );
    let mut agreeing = std::collections::BTreeMap::<(usize, usize, u32), usize>::new();
    for look in looks {
        *agreeing
            .entry((look.sources.1, look.sources.0, look.quorum))
            .or_default() += 1;
    }
    for ((agree, of, quorum), count) in agreeing {
        eprintln!("record {agree} of {of} sources agreeing, quorum {quorum}: {count} looks");
    }
    memory_recorded(looks);
}

/// The record of each unit's memory over `looks` (measurement 0401), each
/// line `record <unit>: ...`: its main processes, and the fewest, the median
/// and the most of what each reading said.
fn memory_recorded(looks: &[Look]) {
    for (at, unit) in TIME_UNITS.iter().enumerate() {
        let read: Vec<&Unit> = looks.iter().map(|look| &look.units[at]).collect();
        let processes: std::collections::BTreeSet<u32> = read
            .iter()
            .map(|unit| unit.pid)
            .filter(|pid| *pid != 0)
            .collect();
        let held: std::collections::BTreeSet<u32> =
            read.iter().map(|unit| unit.processes).collect();
        let figures = |of: &dyn Fn(&Unit) -> Option<u64>| -> String {
            let values: Vec<i64> = read
                .iter()
                .filter_map(|unit| of(unit))
                .map(|value| i64::try_from(value).unwrap_or(i64::MAX))
                .collect();
            let [Some(fewest), Some(median), Some(most)] =
                [0, 500, 1000].map(|per_mille| quantile(&values, per_mille))
            else {
                return "-".to_owned();
            };
            format!("{fewest} / {median} / {most}")
        };
        eprintln!(
            "record {unit}: main processes {processes:?} at {} of {} looks, the unit holding \
             {held:?} processes; VmRSS kB fewest / p50 / most {}; VmHWM kB {}; RssAnon kB {}; \
             RssFile kB {}; Pss kB {}; MemoryCurrent B {}; MemoryPeak B {}",
            read.iter().filter(|unit| unit.pid != 0).count(),
            read.len(),
            figures(&|unit| unit.resident.0),
            figures(&|unit| unit.resident.1),
            figures(&|unit| unit.split.0),
            figures(&|unit| unit.split.1),
            figures(&|unit| unit.split.2),
            figures(&|unit| unit.memory.0),
            figures(&|unit| unit.memory.1)
        );
    }
}

/// The time service's units whose journal the measurement keeps beside
/// [`UNITS`]: the server's and both sockets.
const SERVED_UNITS: &str = "--unit=atomos-time-serve.service --unit=atomos-time-serve.socket \
                            --unit=atomos-time.socket";

/// The machine's monotonic time, in microseconds, of the first line of
/// `journal` that holds `said`.
fn first_said(journal: &str, said: &str) -> u64 {
    journal
        .lines()
        .filter(|line| line.contains(said))
        .find_map(monotonic_microseconds)
        .unwrap_or_else(|| panic!("{said:?} was never said:\n{journal}"))
}

#[test]
#[ignore = "a measurement: run it with --ignored when atomos-time's memory or its offset on the virtual clock is in question (measurement 0401)"]
fn the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures() {
    // Measurement 0401 (roadmap M5.198): atomos-time on the router of the
    // long run, on QEMU's virtual clock -- its processor emulated, one, its
    // clock leaping whenever it idles -- its time from the world's six time
    // servers over NTS, which the prober serves the machine's own time from
    // (decision 0132), no hypervisor's clock (none is read on an emulated
    // processor). The load and the looks of measurement 0120, whose chrony
    // stood in for this router: 100 s idle and 20 s of one processor busy,
    // over and over; a look every 15 s of the machine's own, at least 280
    // and over at least 71 of its minutes after the first keys agreed.
    // chrony's figures are cited from 0038, 0065 and 0120, never run again
    // (D-20261222-1959). Oracles: the time service's own status and its
    // waiter's word, the machine's clock read against the world's at the
    // same moment, the units' journal, each process's resident memory and
    // each unit's as systemd counts it.
    let workspace = workspace();
    let at = workspace.directory("router");
    let world_at = workspace.directory("world");
    let (router, own) = observed_and_its_world_built(&at, &world_at);
    // Where the router's hypervisor is asked, as it is started: whose
    // hypervisor the world's clock is read from.
    let kept = described(&at);
    let prober = the_world_keeping(&world_at, &router, &kept);
    let (machine, port) = with_ssh_forwarded(|admin| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &at,
            &observed(&at, &world_at, &own, admin),
        )
    });
    let said = plain(&machine.until(
        &["TESTD summary"],
        Timeout::Boot.duration() * machine::Accelerator::Emulated.slower(),
    ));
    assert!(
        said.contains("TESTD summary"),
        "the router did not answer for itself on the virtual clock:\n{}",
        tail(&said)
    );
    eprintln!(
        "the claims about the clock:\n{}\nthe time service's lines on the console:\n{}",
        reported(&said)
            .into_iter()
            .filter(|line| line.contains(" time:"))
            .collect::<Vec<_>>()
            .join("\n"),
        the_time_service_s(&said)
    );
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    let units =
        format!("journalctl --boot --no-pager --output=short-monotonic {UNITS} {SERVED_UNITS}");
    let journal = as_root(port, &root, &units);
    eprintln!("the time service's journal before the looks:\n{journal}");
    let (_, stepped_at) = stepped_once(&journal);
    // The first answer is the start the brief names, and the service says
    // no word of an answer: its first comes after its first keys agreed
    // and before its step, the two moments it says around it. So the time
    // to the first setting is counted from those keys, the most it can be,
    // and the 71 minutes are watched from the step, the least they can be.
    let keys_at = first_said(&journal, KEYS_AGREED);
    let started_at = first_said(&journal, "Starting atomos-time.service");
    let mut world = WorldClock::of(
        Directory::open(&kept.directory).expect("the router's directory"),
        kept.monitor.clone(),
    );
    let looked = the_looks((port, &root), &mut world, stepped_at, Timeout::Acceptance);
    // The record first: every figure is in hand, and a later refusal of
    // the journal's read costs no figure.
    the_record(&looked, (keys_at, started_at, stepped_at));
    let journal = as_root(port, &root, &units);
    eprintln!("the time service's journal after the looks:\n{journal}");
    // What makes the record one: enough looks over enough of the machine's
    // time, each with the synchronising process running and a clock read,
    // the clock stepped once in all of it, and kept synchronised at the end.
    let looks = &looked.looks;
    assert!(looks.len() >= LOOKS_AT_LEAST, "{} looks", looks.len());
    assert!(
        looks
            .iter()
            .all(|look| look.clock > 0 && look.units[0].pid != 0 && !look.standing.is_empty()),
        "a look read no clock, no status or no synchronising process"
    );
    stepped_once(&journal);
    assert!(
        looks.last().is_some_and(Look::synchronised),
        "the clock was not synchronised at the last look"
    );
    drop(machine);
    drop(prober);
}

#[cfg(test)]
mod tests {
    //! The drift's control and the wait for the time service, judged on
    //! the figures of the capture they were made for (atomos-build22,
    //! 2026-12-26, setupinstall2's effect stage) and on statuses that never
    //! settle -- the samples held back.

    use std::cell::Cell;

    use super::{SETTLED, Watched, drift_held, slewed, slewed_away, slewed_over};

    /// The first window, read while the 15 ms a claim left were slewed
    /// away: 89.3 parts per million, within 0.23.
    const KEPT: Watched = Watched {
        moved: 5_395_556,
        logged: 60_400_000_000,
        within: 13_999,
    };

    /// The second window, the control, after that slew ended: -7.5 parts
    /// per million, the drift.
    const CONTROL: Watched = Watched {
        moved: -452_290,
        logged: 60_400_000_000,
        within: 16_998,
    };

    /// The window after the pause: 91.6 parts per million.
    const AFTER_THE_PAUSE: Watched = Watched {
        moved: 5_534_000,
        logged: 60_438_031_000,
        within: 13_500,
    };

    /// A status of the time service's, the hypervisor `offset` from the
    /// machine's clock, in nanoseconds.
    fn status(offset: i64) -> String {
        format!("synchronised yes\noffset {offset}\nsource hypervisor kvm agreeing {offset} 261\n")
    }

    #[test]
    fn a_drift_read_while_a_slew_ran_fails_its_control_either_way() {
        // The capture's own figures: the control moved -5.85 ms past the
        // drift, within 31 us.
        let (moved, within) = slewed_over(&KEPT, &CONTROL);
        assert_eq!((moved, within), (-5_847_846, 30_997));
        assert!(!drift_held(moved, within, &CONTROL));
        // The same share the other way fails it as well.
        assert!(!drift_held(-moved, within, &CONTROL));
        // A control 9.9 parts per million off the drift, either way, within
        // its readings and the least a slew is taken for, holds.
        for off in [600_000, -600_000] {
            let near = Watched {
                moved: KEPT.moved + off,
                ..KEPT
            };
            let (moved, within) = slewed_over(&KEPT, &near);
            assert_eq!(moved, off);
            assert!(
                drift_held(moved, within, &near),
                "{moved} ns within {within}"
            );
        }
    }

    #[test]
    fn the_slew_after_the_pause_is_judged_against_the_drift_read_where_none_ran() {
        // Against the drift the control read, the slew after the pause
        // moved the clock some 6 ms in the minute, 99 parts per million.
        let (fell, within) = slewed_over(&CONTROL, &AFTER_THE_PAUSE);
        assert!(
            slewed(fell, within, &AFTER_THE_PAUSE),
            "{fell} ns within {within}"
        );
        assert!((5_900_000..6_100_000).contains(&fell), "{fell}");
        // Against the first window's, which held a slew, it is the
        // capture's verdict: 135 us, no slew.
        let (fell, within) = slewed_over(&KEPT, &AFTER_THE_PAUSE);
        assert_eq!((fell, within), (135_047, 27_507));
        assert!(!slewed(fell, within, &AFTER_THE_PAUSE));
    }

    #[test]
    fn the_wait_ends_at_the_first_status_within_its_bound() {
        let statuses = [15_212_129, 6_000_000, -SETTLED - 1, SETTLED, 4_211];
        let asked = Cell::new(0);
        let paused = Cell::new(0);
        let said = slewed_away(
            || {
                let said = status(statuses[asked.get()]);
                asked.set(asked.get() + 1);
                said
            },
            5,
            || paused.set(paused.get() + 1),
        );
        assert_eq!((asked.get(), paused.get(), said), (4, 3, status(SETTLED)));
    }

    #[test]
    #[should_panic(expected = "the time service had not slewed the clock to within 100000 ns")]
    fn the_wait_fails_at_its_bound_where_the_offset_is_never_slewed_away() {
        slewed_away(|| status(15_212_129), 3, || ());
    }

    #[test]
    #[should_panic(expected = "the time service had not slewed the clock to within 100000 ns")]
    fn the_wait_fails_at_its_bound_where_the_status_names_no_hypervisor() {
        slewed_away(|| "synchronised no\n".to_owned(), 3, || ());
    }
}

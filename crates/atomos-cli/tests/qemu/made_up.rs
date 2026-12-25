// SPDX-License-Identifier: Apache-2.0

//! A run of a calendar timer missed while the machine was off is made up
//! once as it starts again, and no more (roadmap M24.61): systemd keeps when
//! each persistent timer last fired in `/var/lib/systemd/timers`, which a
//! machine with a pool keeps on it (decision 0094, the state model's place
//! of the timers' records), and a timer that finds its moment passed since
//! then fires once as it starts (systemd.timer(5), `Persistent=`).
//!
//! The pooled machine's monthly scrub, `atomos-scrub-data.timer`, is the
//! timer: atomos's own. Each start's clock is the test's, its real-time
//! clock begun at a moment of the test's own (`Machine::clock`), on a
//! calendar of its own: the first five minutes before the scrub's moment
//! of 1 April 2027, which fires it; the second on 15 June, the moments of
//! May and June passed while the machine was off; the third an hour after
//! the second, nothing passed. Two things of systemd's own are set aside
//! for the test, each by a drop-in the test image lays over the root at
//! boot (`Fitting::Laid`) -- never by one handed as a credential, which no
//! atomos machine takes (decision 0337: systemd-debug-generator, which
//! would write it, is masked): the scrub's random
//! delay, a day, so that a run is due at its moment and at a start rather
//! than up to a day after; and atomos-time, which would set the clock to
//! the host's at once (the hypervisor's clock, `/dev/ptp_kvm`; the effect
//! run of 2026-12-25 saw it step the first start back 96 days) -- and its
//! wait with it, which would hold `time-sync.target`, and every timer after
//! it, for its whole three minutes: the claim's start of the scrub, queued
//! meanwhile, then ran a tenth of a second after the timer's own start and
//! was taken for a run made up (the QEMU run of 2026-12-25). Without the
//! wait the target is reached at once, as on a machine whose clock is set,
//! and the timers start before the daemon's claims. Neither touches the
//! record, which is what is tested. (Seen on images of develop first:
//! a clock set by hand within a start draws the random delay again from
//! the start's moment, and a record of a later moment than the clock is
//! taken as the last trigger, so a run cannot be fired within a start at a
//! moment of the test's choosing.)
//!
//! Each start is read back over the system bus and from the journal the
//! pool keeps, and every reading is printed before anything is held to it,
//! so that a run shows what each start found. A run made up is told by
//! when its start job began: within moments of the timer's own start, where
//! the claim `storage:scrubs/data` starts the service minutes later. Every
//! claim the machine makes about itself is held once, on the first start;
//! the starts after it are read as soon as their timers have started.
//!
//! Technique: a scenario test across two power cycles. Oracle: systemd's own
//! account of the timer (`LastTriggerUSec`, `NextElapseUSecRealtime` over
//! D-Bus) and the journal's start jobs of the service (the catalogue's
//! message `7d4958e842da4a758f6c1cdc7b36dcc5`, "A start job for unit has begun
//! execution"), held to systemd.timer(5): exactly one run after moments
//! missed, none without one, the last trigger kept across a start.

use std::fmt::Write as _;
use std::path::Path;

use atomos_qemu::machine::{Credential, Moment};
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{self, Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    began_at, every_claim_it_makes_about_itself, reported, reported_at, tail,
};
use crate::acceptance::pooled::{as_root, pooled_built_laying, pooled_started_as};
use crate::acceptance::vm::root_logs_in;

/// The timer: the pool `data`'s monthly scrub.
const TIMER: &str = "atomos-scrub-data.timer";

/// The service it starts.
const SERVICE: &str = "atomos-scrub-data.service";

/// The mount that holds the timers' records, as systemd names it.
const RECORDS: &str = "var-lib-systemd-timers.mount";

/// The timer's object on the system bus, its name escaped as systemd
/// escapes it (`-` as `_2d`, `.` as `_2e`).
const OBJECT: &str = "/org/freedesktop/systemd1/unit/atomos_2dscrub_2ddata_2etimer";

/// The journal's message a start job of a unit begins with, which PID 1 says
/// once for each run of a oneshot.
const STARTING: &str = "7d4958e842da4a758f6c1cdc7b36dcc5";

/// Where the first start's clock begins: five minutes before the scrub's
/// moment of 1 April 2027, in UTC, the machine's timezone -- time for the
/// firmware and the start before its timers start.
const FIRST: &str = "2027-03-31T23:55:00";

/// The scrub's moment the first start reaches, in seconds since 1970.
const APRIL: u64 = 1_806_537_600;

/// Where the second start's clock begins: the moments of 1 May and 1 June
/// passed while the machine was off.
const SECOND: &str = "2027-06-15T12:00:00";

/// The second start's moment, in seconds since 1970.
const JUNE: u64 = 1_813_060_800;

/// Where the third start's clock begins: an hour after the second's, no
/// moment of the scrub's between them.
const THIRD: &str = "2027-06-15T13:00:00";

/// The scrub's moment after the second start, 1 July 2027, in seconds since
/// 1970.
const JULY: u64 = 1_814_400_000;

/// How soon after its timer elapses a run's start job begins, at most, in
/// microseconds: PID 1 queues it as the timer elapses.
const PROMPTLY: u64 = 5_000_000;

/// The claims that fail where atomos-time is not started, each with why:
/// told the daemon as failing, so that it does not wait for them, and held
/// to fail.
const UNSTARTED: [(&str, &str); 8] = [
    (
        "time:",
        "atomos-time is not started: the clock stays where the test began it",
    ),
    (
        "hardening:running/atomos-time.service",
        "atomos-time is not started: the clock stays where the test began it",
    ),
    (
        "hardening:running/atomos-time-wait.service",
        "atomos-time's wait is not started: it would hold time-sync.target, and the timers \
         after it, for its three minutes",
    ),
    (
        "updates:units",
        "the writer's units are asked whether atomos-time has synchronised the clock, which \
         it never does where it is not started",
    ),
    (
        "updates:writer_clock",
        "the writer is not started where the time service does not say that the clock is \
         synchronised, and atomos-time, which would say it, is not started: held to the \
         claim's own words ([`REFUSED`])",
    ),
    (
        "updates:floor",
        "the minimum is raised only once atomos-time has set the clock, which it never \
         does where it is not started",
    ),
    (
        "updates:recorded",
        "the minimum is recorded only once atomos-time has set the clock, which it never \
         does where it is not started",
    ),
    (
        "updates:clock_wait_unprivileged",
        "the raise's wait asks atomos-time over its interface how the clock stands, and \
         atomos-time is not started: no service answers, so the wait says at once that it \
         would not say (1), and there is no waiting process to find",
    ),
];

/// What `updates:writer_clock` fails with where atomos-time is not
/// started, and with nothing else: the time service asked first, over its
/// interface, whether the clock is synchronised, by `atomos-time wait` --
/// no service answers, so it would not say (1) -- and the writer, which
/// would hear the same, not started to be asked (raiseunsaid, roadmap
/// M9.95) -- in the claim's own words, as the daemon says them after how
/// its command ended, not as its command line holds them.
const REFUSED: (&str, &str) = (
    "TESTD failed updates:writer_clock ",
    " exited with exit status: 1: ",
);

/// The words [`REFUSED`] holds after how the claim's command ended.
const REFUSED_WORDS: &str =
    "the time service does not say that the clock is synchronised, so the writer";

/// What PID 1 says on the console once a run of the scrub has ended: on the
/// second start, the run made up as its timer starts, the first.
const MADE_UP: &str = "Finished atomos-scrub-data.service";

/// What PID 1 says on the console once every timer has started: on the
/// third start, after which a run made up would already have begun.
const TIMERS_STARTED: &str = "Reached target timers.target";

/// How long the first start waits for the scrub's moment to come and its
/// run to end, at most, in seconds: the moment is five minutes after the
/// clock began.
const PATIENCE: u32 = 600;

#[test]
fn a_scrub_missed_while_the_machine_was_off_runs_once_as_it_starts_and_no_more() {
    let at = workspace();
    let own = pooled_built_laying(&at, &set_aside());
    // The claims that fail without atomos-time ([`UNSTARTED`]), told the
    // daemon, which reads its own credential.
    let told: Vec<Credential> = qemu::failing(&UNSTARTED.map(|(claim, _)| claim))
        .into_iter()
        .collect();

    // The first start: no record yet, so nothing made up as the timer
    // starts, and the scrub fired once, at its moment of 1 April.
    let (mut machine, port, root) = started_at_its_clock(&at, &own, FIRST, &told);
    let fired = as_root(port, &root, &fired());
    eprintln!("the first start, once the scrub fired:\n{fired}");
    let first = TimerState::of(&fired);
    assert!(
        first.last / 1_000_000 >= APRIL && first.fired() == 1 && first.made_up() == 0,
        "the scrub did not fire once at its moment, and only then, on the first start:\n{fired}"
    );
    powered_off(&mut machine);

    // The second: the scrub's moments of May and June passed while the
    // machine was off.
    let (mut machine, port, root) = restarted(&at, &own, SECOND, &told, MADE_UP);
    let said = as_root(port, &root, &readings());
    eprintln!("the second start, after two moments missed:\n{said}");
    let second = TimerState::of(&said);
    assert!(
        second.made_up() == 1 && second.fired() == 1,
        "the run missed while the machine was off was not made up once, as the timer \
         started:\n{said}"
    );
    assert!(
        second.last / 1_000_000 >= JUNE && second.next / 1_000_000 >= JULY,
        "the make-up run is not this start's, or the next is before July:\n{said}"
    );
    assert_eq!(
        second.stamp,
        Some(second.last / 1_000_000),
        "the record of the run is not systemd's last trigger:\n{said}"
    );
    assert_eq!(
        second.holds, "data/atomos-timers zfs",
        "the record is not kept on the pool:\n{said}"
    );
    assert!(
        second
            .requires
            .split_whitespace()
            .any(|unit| unit == RECORDS)
            && second.mounted > 0
            && second.mounted < second.started,
        "the timer did not start after the records' mount:\n{said}"
    );
    powered_off(&mut machine);

    // The third, an hour after: nothing missed, nothing run, and the last
    // trigger the second start's, kept across the start.
    let (mut machine, port, root) = restarted(&at, &own, THIRD, &told, TIMERS_STARTED);
    let said = as_root(port, &root, &readings());
    eprintln!("the third start, nothing missed:\n{said}");
    let third = TimerState::of(&said);
    assert_eq!(
        third.last, second.last,
        "the last trigger was not kept across the start:\n{said}"
    );
    assert_eq!(
        third.made_up(),
        0,
        "a run was made up with none missed:\n{said}"
    );
    assert!(
        third.next / 1_000_000 >= JULY,
        "the scrub is due before its next moment:\n{said}"
    );
    powered_off(&mut machine);
}

/// The drop-in the test lays over each unit it sets aside, read after the
/// image's own.
const SET_ASIDE: &str = "96-atomos-test-set-aside.conf";

/// What the test image lays over the root of every start: the scrub's
/// timer with no random delay, and atomos-time and its wait not started,
/// each a drop-in ([`SET_ASIDE`]) beside the image's units.
fn set_aside() -> Vec<Laid> {
    [
        (TIMER, "[Timer]\nRandomizedDelaySec=0\n"),
        (
            "atomos-time.service",
            "[Unit]\nConditionPathExists=/atomos-test-keeps-the-clock\n",
        ),
        (
            "atomos-time-wait.service",
            "[Unit]\nConditionPathExists=/atomos-test-keeps-the-clock\n",
        ),
    ]
    .into_iter()
    .map(|(unit, text)| {
        let path = format!("/etc/systemd/system/{unit}.d/{SET_ASIDE}");
        Laid::file(&path, 0o644, text.as_bytes().to_vec())
            .unwrap_or_else(|why| panic!("{path}: {why}"))
    })
    .collect()
}

/// The pooled machine built in `at`, started with its vault's passphrase
/// `own` and the claims `told` the daemon, its clock at `clock`, and come
/// up: every claim it makes about itself held but atomos-time's
/// ([`UNSTARTED`]), and root logged in. The machine, the port its SSH is
/// reached at, and root's key.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn started_at_its_clock(
    at: &Path,
    own: &str,
    clock: &str,
    told: &[Credential],
) -> (Machine, u16, std::path::PathBuf) {
    let clock: Moment = clock.parse().expect("a moment");
    let (machine, port) = pooled_started_as(at, at, own, (Some(&clock), told));
    // The writer's units' claim waits out its two minutes for atomos-time, and
    // the time's claims theirs: its daemon begun within a boot, and its
    // report within a scenario after.
    began_at(&machine, 0, Timeout::Boot);
    let answered = reported_at(&machine, 0, Timeout::Scenario);
    let said = plain(&machine.said());
    eprintln!("the claims answered slowly, at {clock}:\n{}", slow(&said));
    every_claim_it_makes_about_itself(&answered, &UNSTARTED, 20);
    let (failed, ended) = REFUSED;
    let refused = reported(&answered)
        .into_iter()
        .filter(|line| line.contains(failed))
        .find_map(|line| line.split_once(ended).map(|(_, why)| why));
    assert!(
        refused.is_some_and(|why| why.contains(REFUSED_WORDS)),
        "the writer's clock claim did not fail in its own words, {REFUSED_WORDS:?}: {refused:?}"
    );
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root)
}

/// The pooled machine built in `at` started again ([`started_at_its_clock`]'s
/// arguments), its claims already held on the first start: come up as far
/// as `waited_for` on its console says, and root logged in. The claims'
/// own ten minutes without atomos-time are not waited out again.
fn restarted(
    at: &Path,
    own: &str,
    clock: &str,
    told: &[Credential],
    waited_for: &str,
) -> (Machine, u16, std::path::PathBuf) {
    let clock: Moment = clock.parse().expect("a moment");
    let (machine, port) = pooled_started_as(at, at, own, (Some(&clock), told));
    let said = plain(&machine.until(&[waited_for], Timeout::Boot));
    assert!(
        said.contains(waited_for),
        "{waited_for:?} is missing at {clock}:\n{}",
        tail(&said)
    );
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root)
}

/// The machine powered off, as its power button does, and gone.
fn powered_off(machine: &mut Machine) {
    machine.power_off(Timeout::Boot).unwrap_or_else(|why| {
        panic!(
            "the machine did not power off: {why}\n{}",
            tail(&plain(&machine.said()))
        )
    });
}

/// The daemon's answers in `said` that came ten seconds or more after the
/// one before, each with how long it took, by the kernel's clock of the
/// console's lines: where a start's claims spent their time.
fn slow(said: &str) -> String {
    let mut before: Option<f64> = None;
    let mut slow = String::new();
    for line in said.lines().filter(|line| line.contains("TESTD ")) {
        let Some(at) = line
            .trim_start_matches('[')
            .split(']')
            .next()
            .and_then(|seconds| seconds.trim().parse::<f64>().ok())
        else {
            continue;
        };
        if let Some(before) = before.filter(|before| at - before >= 10.0) {
            writeln!(slow, "{:.0} s: {line}", at - before).expect("a string takes a line");
        }
        before = Some(at);
    }
    slow
}

/// What the scrub's timer is on this start, as a script root runs prints
/// it: a line each of the values held (the clock, the timer's last trigger
/// and next moment over D-Bus, the start jobs of the service this start,
/// the record's time, what holds the records' directory, what the timer
/// requires, and when the records' mount and the timer came up), then the
/// evidence read with them -- the timer's and the service's properties,
/// the records' directory, the mounts below `/var`, systemd's jobs still
/// queued, and the journal of both units this start.
fn readings() -> String {
    format!(
        "prop() {{ busctl get-property org.freedesktop.systemd1 {OBJECT} \
         org.freedesktop.systemd1.Timer \"$1\" | cut -d' ' -f2; }}; \
         echo \"now $(date -u +%s)\"; \
         echo \"last $(prop LastTriggerUSec)\"; \
         echo \"next $(prop NextElapseUSecRealtime)\"; \
         echo \"activated $(busctl get-property org.freedesktop.systemd1 {OBJECT} \
         org.freedesktop.systemd1.Unit ActiveEnterTimestamp | cut -d' ' -f2)\"; \
         echo \"starts $(journalctl -b -q --no-pager -o export _PID=1 UNIT={SERVICE} \
         MESSAGE_ID={STARTING} | sed -n 's/^__REALTIME_TIMESTAMP=//p' | tr '\\n' ' ')\"; \
         echo \"stamp $(stat -c %Y /var/lib/systemd/timers/stamp-{TIMER} 2>/dev/null || echo none)\"; \
         echo \"holds $(findmnt -n -o SOURCE,FSTYPE -T /var/lib/systemd/timers)\"; \
         echo \"requires $(systemctl show -P Requires {TIMER})\"; \
         echo \"mounted $(systemctl show -P ActiveEnterTimestampMonotonic {RECORDS})\"; \
         echo \"started $(systemctl show -P ActiveEnterTimestampMonotonic {TIMER})\"; \
         echo \"boot $(cat /proc/sys/kernel/random/boot_id)\"; \
         echo '--- the timer'; systemctl show {TIMER} --no-pager -p Persistent \
         -p RandomizedDelayUSec -p TimersCalendar -p Requires -p After -p RequiresMountsFor \
         -p DropInPaths -p LastTriggerUSec -p NextElapseUSecRealtime -p Result; \
         echo '--- the service'; systemctl show {SERVICE} --no-pager -p Result -p InvocationID \
         -p ExecMainStartTimestamp -p ExecMainExitTimestamp -p ExecMainStatus; \
         echo '--- the records'; ls -la --time-style=full-iso /var/lib/systemd/timers/; \
         echo '--- the mounts below /var'; \
         awk '$5 == \"/\" || $5 ~ \"^/var\"' /proc/self/mountinfo; \
         echo '--- the records against timers.target'; \
         systemctl show --no-pager {RECORDS} timers.target {TIMER} atomos-time.service -p Id \
         -p LoadState -p ActiveState -p ActiveEnterTimestampMonotonic; \
         echo '--- the jobs still queued'; systemctl list-jobs --no-pager; \
         echo '--- the journal'; journalctl -b --no-pager -o short-iso-precise -u {TIMER} \
         -u {SERVICE}"
    )
}

/// What waits for the scrub's moment on the first start, [`PATIENCE`]
/// seconds at most: until the timer has fired and the run it started has
/// ended. Then [`readings`], which the caller holds to it.
fn fired() -> String {
    format!(
        "prop() {{ busctl get-property org.freedesktop.systemd1 {OBJECT} \
         org.freedesktop.systemd1.Timer \"$1\" | cut -d' ' -f2; }}; \
         waited=0; \
         until [ \"$(prop LastTriggerUSec)\" != 0 ] && \
         [ \"$(systemctl show -P ActiveState {SERVICE})\" = inactive ]; do \
         waited=$((waited + 1)); \
         [ $waited -lt {PATIENCE} ] || {{ echo 'the scrub did not fire in time'; break; }}; \
         sleep 1; done; {}",
        readings()
    )
}

/// The values a [`readings`] script printed.
#[derive(Debug)]
struct TimerState {
    /// The timer's last trigger, in microseconds since 1970; 0 for none.
    last: u64,
    /// The timer's next moment, in microseconds since 1970.
    next: u64,
    /// When the timer started this start, in microseconds since 1970.
    activated: u64,
    /// When each start job of the service this start began, in
    /// microseconds since 1970: the timer's runs, and the one the claim
    /// `storage:scrubs/data` asks for at every start.
    starts: Vec<u64>,
    /// The record's time, in seconds since 1970, where there is one.
    stamp: Option<u64>,
    /// What holds the records' directory: its source and file system type.
    holds: String,
    /// The units the timer requires.
    requires: String,
    /// When the records' mount came up, in microseconds since the start;
    /// 0 where it is no unit.
    mounted: u64,
    /// When the timer came up, in microseconds since the start.
    started: u64,
}

impl TimerState {
    /// The values `said` holds, each by its name at the start of its line.
    fn of(said: &str) -> Self {
        let value = |name: &str| {
            said.lines()
                .find_map(|line| line.strip_prefix(&format!("{name} ")))
                .unwrap_or_else(|| panic!("no {name} in what the machine said:\n{said}"))
                .trim()
        };
        let number = |name: &str| {
            value(name)
                .parse::<u64>()
                .unwrap_or_else(|why| panic!("{name}: {why}\n{said}"))
        };
        Self {
            last: number("last"),
            next: number("next"),
            activated: number("activated"),
            starts: value("starts")
                .split_whitespace()
                .map(|start| {
                    start
                        .parse()
                        .unwrap_or_else(|why| panic!("starts: {why}\n{said}"))
                })
                .collect(),
            stamp: value("stamp").parse().ok(),
            holds: value("holds")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" "),
            requires: value("requires").to_owned(),
            mounted: number("mounted"),
            started: number("started"),
        }
    }

    /// The runs of the service the timer started this start: start jobs
    /// begun within [`PROMPTLY`] of its last trigger, which systemd begins
    /// as the timer elapses -- none where the last trigger was a start's
    /// before.
    fn fired(&self) -> usize {
        self.within(self.last)
    }

    /// The runs of the service made up as the timer started this start:
    /// start jobs begun within [`PROMPTLY`] of the timer's start, which
    /// systemd begins at once where a moment passed since the last trigger
    /// -- never the claim's, which comes minutes later.
    fn made_up(&self) -> usize {
        self.within(self.activated)
    }

    /// The start jobs of the service begun within [`PROMPTLY`] after
    /// `moment`, in microseconds since 1970.
    fn within(&self, moment: u64) -> usize {
        self.starts
            .iter()
            .filter(|&&start| (moment..=moment + PROMPTLY).contains(&start))
            .count()
    }
}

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
//! than up to a day after; and atomos-time, its socket with it, which
//! would set the clock to the host's at once (the hypervisor's clock,
//! `/dev/ptp_kvm`; the effect run of 2026-12-25 saw it step the first
//! start back 96 days) -- and its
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
//! so that a run shows what each start found. **A run is counted by who
//! started it, never by when.** The claim `storage:scrubs/data` starts the
//! service too, at every start, and as early as three seconds after the
//! timer (the effect run of 2026-12-27: its run began 3.1 s after the
//! timer's start, inside the claim's 123 ms, and was taken for one made
//! up). systemd 257.13 keeps no trigger of a finished run: a job's
//! `ActivationDetails` go with the job; the unit's are those of the first
//! start that had any since the manager loaded it ("older details object
//! wins", `unit_start`), never reset, and lost at every `daemon-reload`,
//! which claims' breakers make (`unit-serialize.c` keeps none); and a
//! run's `$TRIGGER_UNIT` is read from those: set on the timer's own run,
//! and on every run after it until a reload, unset on a run before it.
//! What a timer keeps of each trigger is its last one, `LastTriggerUSec`,
//! and its record's time, which it writes as it queues the run
//! (`timer_enter_running`) -- and, where there is no record yet, writes
//! as the timer starts, the moment of its start (`timer_start`), no
//! trigger. So each run says, as it begins (a step laid before it,
//! [`SET_ASIDE`]), the record's time it found and its `$TRIGGER_UNIT`: a
//! run that names the timer and finds the record moved since the run
//! before it -- or, for the first, since the start began -- is the
//! timer's; one that finds the record where it was, or that no timer
//! started, is another's, the claim's. Every claim the machine makes about
//! itself is held once, on the first start; the starts after it are read
//! as soon as their timers have started.
//!
//! Technique: a scenario test across two power cycles. Oracle: systemd's own
//! account of the timer (`LastTriggerUSec`, `NextElapseUSecRealtime` over
//! D-Bus, and the record's time it writes with each trigger, as each run of
//! the service found it), held to systemd.timer(5): exactly one run after
//! moments missed, none without one, the last trigger kept across a start.

use std::fmt::Write as _;
use std::path::Path;

use atomos_qemu::machine::{Credential, Display, Moment};
use atomos_test_image::fitting::Laid;
use atomos_testkit::qemu::{self, Machine, Machines, Transcript, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{every_claim_it_makes_about_itself, tail};
use crate::acceptance::pooled::{ORDINARY, as_root, pooled_built_laying, pooled_started_as};
use crate::acceptance::vm::root_logs_in;
use crate::common::microseconds;

/// The timer: the pool `data`'s monthly scrub.
const TIMER: &str = "atomos-scrub-data.timer";

/// The service it starts.
const SERVICE: &str = "atomos-scrub-data.service";

/// The mount that holds the timers' records, as systemd names it.
const RECORDS: &str = "var-lib-systemd-timers.mount";

/// The timer's object on the system bus, its name escaped as systemd
/// escapes it (`-` as `_2d`, `.` as `_2e`).
const OBJECT: &str = "/org/freedesktop/systemd1/unit/atomos_2dscrub_2ddata_2etimer";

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

/// The timer's record, whose time systemd sets to each trigger's as it
/// queues the run (`Persistent=`).
const RECORD: &str = "/var/lib/systemd/timers/stamp-atomos-scrub-data.timer";

/// What a run of the service says as it begins: `trigger`, the record's
/// time in seconds to the microsecond, and after [`BY`] the unit that
/// started it as systemd hands it the run (`$TRIGGER_UNIT`, empty where
/// none) -- or, where there is no record, stat's own refusal, which
/// [`readings`] reads as `none`.
const FOUND: &str = "trigger ";

/// What parts the record's time from the unit in what a run says.
const BY: &str = " by:";

/// The claims that fail where atomos-time is not started, each with why:
/// told the daemon as failing, so that it does not wait for them, and held
/// to fail. The minimum's and its record's hold without the clock: atomos
/// Setup lays both at the day of the version it installs, the one that runs
/// (decision 0094 as amended 2026-12-26).
const UNSTARTED: [(&str, &str); 7] = [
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
        "the writer is not started where the time service does not say that the clock is set, \
         and atomos-time, which sets it, is not started: held to the claim's own words \
         ([`REFUSED`])",
    ),
    (
        "updates:clock_wait_unprivileged",
        "the claim asks the time service first whether the clock is set, so that the raise \
         it starts again waits for it, and a time service that is not started says nothing: an \
         error of its own, never a clock not yet set (D-20261224-1329-4), where the record it \
         read before the interface said not yet",
    ),
    (
        "journal:keep",
        "the retention says the journal kept only on a run that judged it by a clock the time \
         service's steerer recorded set in this boot, which it never is where atomos-time is \
         not started: the running boot stays undated",
    ),
];

/// What `updates:writer_clock` fails with where atomos-time is not
/// started, and with nothing else: the time service asked first whether the
/// clock is set, by `atomos-time wait`, and the writer, which would hear the same,
/// not started to be asked (raiseunsaid, roadmap M9.95) -- in the claim's
/// own words, as the daemon says them after how its command ended, not as
/// its command line holds them.
const REFUSED: (&str, &str) = (
    "TESTD failed updates:writer_clock ",
    "exited with exit status: 1: ",
);

/// The words [`REFUSED`] holds after how the claim's command ended.
const REFUSED_WORDS: &str = "the time service does not say that the clock is set, so the writer";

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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_scrub_missed_while_the_machine_was_off_runs_once_as_it_starts_and_no_more() {
    // The pooled machine's shape, which its build's record raises
    // (`on_what_it_needs`): declared at no less than `atomos test` gives an
    // image. One at a time: each start's is gone before the next.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let own = pooled_built_laying(&at, &set_aside());
    // The claims that fail without atomos-time ([`UNSTARTED`]), told the
    // daemon, which reads its own credential.
    let told: Vec<Credential> = qemu::failing(&UNSTARTED.map(|(claim, _)| claim))
        .into_iter()
        .collect();

    // The first start: no record yet, so nothing made up as the timer
    // starts, and the scrub fired once, at its moment of 1 April.
    let (machine, port, root) = started_at_its_clock(&at, &own, FIRST, &told);
    let fired = as_root(port, &root, &fired());
    eprintln!("the first start, once the scrub fired:\n{fired}");
    let first = TimerState::of(&fired);
    assert!(
        first.fired_once_at_april(),
        "the timer did not start the scrub once at its moment, and only then, on the first \
         start:\n{fired}"
    );
    powered_off(machine);

    // The second: the scrub's moments of May and June passed while the
    // machine was off.
    let (machine, port, root) = restarted(&at, &own, SECOND, &told, MADE_UP);
    let said = as_root(port, &root, &readings());
    eprintln!("the second start, after two moments missed:\n{said}");
    let second = TimerState::of(&said);
    assert!(
        second.made_up_once_after(first.last),
        "the timer did not make up the runs missed while the machine was off once, on this \
         start:\n{said}"
    );
    assert!(
        second.next / 1_000_000 >= JULY,
        "the next run is before July:\n{said}"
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
    powered_off(machine);

    // The third, an hour after: nothing missed, nothing run, and the last
    // trigger the second start's, kept across the start.
    let (machine, port, root) = restarted(&at, &own, THIRD, &told, TIMERS_STARTED);
    let said = as_root(port, &root, &readings());
    eprintln!("the third start, nothing missed:\n{said}");
    let third = TimerState::of(&said);
    assert_eq!(
        third.last, second.last,
        "the last trigger was not kept across the start:\n{said}"
    );
    assert_eq!(
        third.timer_s_runs(Some(second.last)),
        Vec::<u64>::new(),
        "the timer started a run with none missed:\n{said}"
    );
    assert!(
        third.next / 1_000_000 >= JULY,
        "the scrub is due before its next moment:\n{said}"
    );
    powered_off(machine);
}

/// The drop-in the test lays over each unit it sets aside, read after the
/// image's own.
const SET_ASIDE: &str = "96-atomos-test-set-aside.conf";

/// What the test image lays over the root of every start: the scrub's
/// timer with no random delay; a step before each run of the scrub that
/// says the timer's record as the run found it and the unit systemd says
/// started it ([`FOUND`]) -- `stat(1)`, within the service's own
/// confinement, which reads a file anybody may, the unit expanded by
/// systemd from the run's environment, its failure where there is no
/// record let pass (`-`); and atomos-time not started -- its socket with
/// it, which would start it at the first question of its interface and,
/// the service skipped, end that question unanswered: the time service
/// there but failing at its start, where the machine is to have none at
/// all, as before the interface (D-20261224-1329-4) -- nor its wait; each
/// a drop-in ([`SET_ASIDE`]) beside the image's units.
fn set_aside() -> Vec<Laid> {
    let found = format!(
        "[Service]\nExecStartPre=-/usr/bin/stat -c '{FOUND}%%.6Y{BY}${{TRIGGER_UNIT}}' {RECORD}\n"
    );
    [
        (TIMER, "[Timer]\nRandomizedDelaySec=0\n"),
        (SERVICE, found.as_str()),
        (
            "atomos-time.socket",
            "[Unit]\nConditionPathExists=/atomos-test-keeps-the-clock\n",
        ),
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
    clippy::disallowed_macros,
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
    // the time's claims theirs.
    let said = machine.until(&["TESTD summary"], Timeout::Boot.duration() * 4);
    eprintln!(
        "the claims answered slowly, at {clock}:\n{}",
        slow(said.transcript())
    );
    every_claim_it_makes_about_itself(&said, &UNSTARTED, 20);
    let (failed, ended) = REFUSED;
    let refused = said
        .transcript()
        .lines()
        .filter(|line| line.starts_with(failed))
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
    let said = plain(&machine.until(&[waited_for], Timeout::Boot.duration()));
    assert!(
        said.contains(waited_for),
        "{waited_for:?} is missing at {clock}:\n{}",
        tail(&said)
    );
    let root = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &root);
    (machine, port, root)
}

/// The machine powered off, as its power button does, and gone: dropped,
/// its memory given back before the next start.
fn powered_off(mut machine: Machine) {
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| {
            panic!(
                "the machine did not power off: {why}\n{}",
                tail(&plain(&machine.said()))
            )
        });
    drop(machine);
}

/// The daemon's answers in what it `said`, as its transcript holds it, that
/// came ten seconds or more after the one before, each with how long it
/// took, by the moment each says it was given (`at=`, in milliseconds by the
/// machine's clock): where a start's claims spent their time.
fn slow(said: &Transcript) -> String {
    let mut before: Option<u64> = None;
    let mut slow = String::new();
    for line in said.lines() {
        let Some(at) = atomos_test_world::answer::Answer::read(line).and_then(|answer| answer.at)
        else {
            continue;
        };
        if let Some(before) = before.filter(|before| at.saturating_sub(*before) >= 10_000) {
            writeln!(slow, "{} ms: {line}", at.saturating_sub(before))
                .expect("a string takes a line");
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
    // The journal's message a start job of a unit begins with, which PID 1
    // says once for each run of a oneshot.
    let starting = atomos_journal::message::id(&atomos_catalogue::journal::systemd::UNIT_STARTING);
    format!(
        "prop() {{ busctl get-property org.freedesktop.systemd1 {OBJECT} \
         org.freedesktop.systemd1.Timer \"$1\" | cut -d' ' -f2; }}; \
         echo \"now $(date -u +%s)\"; \
         echo \"last $(prop LastTriggerUSec)\"; \
         echo \"next $(prop NextElapseUSecRealtime)\"; \
         echo \"activated $(busctl get-property org.freedesktop.systemd1 {OBJECT} \
         org.freedesktop.systemd1.Unit ActiveEnterTimestamp | cut -d' ' -f2)\"; \
         echo \"starts $(journalctl -b -q --no-pager -o export _PID=1 UNIT={SERVICE} \
         MESSAGE_ID={starting} | sed -n 's/^__REALTIME_TIMESTAMP=//p' | tr '\\n' ' ')\"; \
         echo \"found $(journalctl -b -q --no-pager -o cat _SYSTEMD_UNIT={SERVICE} \
         SYSLOG_IDENTIFIER=stat | sed -n 's/^{FOUND}//; s/{BY}/:/p; s/.*No such file.*/none/p' \
         | tr '\\n' ' ')\"; \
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
    /// What each run of the service this start found as it began, in the
    /// order of the runs: the timer's runs, and the one the claim
    /// `storage:scrubs/data` asks for at every start.
    found: Vec<Found>,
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
            found: value("found")
                .split_whitespace()
                .map(|found| Found::of(found).unwrap_or_else(|| panic!("found: {found}\n{said}")))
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

    /// The runs of the service the timer started this start, each by the
    /// record's time it found: a run that names the timer as what started
    /// it and found the record moved -- from the time the run before it
    /// found, or for the first run, from `before`, the last trigger the
    /// start began with -- is the timer's, whose trigger moved the record as
    /// it queued the run; one that found the record where it was, or that
    /// no timer started -- the record the timer wrote as it started, before
    /// any trigger, among them -- is another's, the claim's.
    fn timer_s_runs(&self, before: Option<u64>) -> Vec<u64> {
        let mut last = before;
        let mut runs = Vec::new();
        for found in &self.found {
            if found.by_the_timer && found.record != last {
                runs.extend(found.record);
            }
            last = found.record;
        }
        runs
    }

    /// Whether, on the first start -- no record before it -- the timer
    /// started the scrub once, at its moment of 1 April, and no run before
    /// it: none made up as it started.
    fn fired_once_at_april(&self) -> bool {
        self.timer_s_runs(None) == [self.last] && self.last / 1_000_000 >= APRIL
    }

    /// Whether, on a start after moments missed, the timer started the
    /// scrub once, the run made up on this start -- its trigger after the
    /// start's clock began and before the scrub's next moment, 1 July, so
    /// that no moment of its calendar fired it -- the last trigger the
    /// start began with `before`.
    fn made_up_once_after(&self, before: u64) -> bool {
        self.timer_s_runs(Some(before)) == [self.last]
            && (JUNE..JULY).contains(&(self.last / 1_000_000))
    }
}

/// What one run of the service found as it began.
#[derive(Debug)]
struct Found {
    /// The record's time, in microseconds since 1970; none where there was
    /// no record.
    record: Option<u64>,
    /// Whether systemd says the timer started the run (`$TRIGGER_UNIT`),
    /// which it says of every run after the timer's own until a reload.
    by_the_timer: bool,
}

impl Found {
    /// What [`readings`] wrote of one run: `none`, or the record's time and
    /// the unit that started the run, `1806537600.108105:<unit>`, the unit
    /// [`TIMER`] or empty. None where it is neither.
    fn of(said: &str) -> Option<Self> {
        if said == "none" {
            return Some(Self {
                record: None,
                by_the_timer: false,
            });
        }
        let (record, by) = said.split_once(':')?;
        let by_the_timer = match by {
            TIMER => true,
            "" => false,
            _ => return None,
        };
        Some(Self {
            record: Some(u64::try_from(microseconds(record)?).ok()?),
            by_the_timer,
        })
    }
}

/// The timer's runs told from the claim's by the trigger each found, never
/// by when it began: the red cases are the run the timer made up at the
/// first start, the claim's run that came after it, and a second trigger;
/// the green cases the claim's run before the timer's first and the start
/// with nothing missed.
#[cfg(test)]
mod counted {
    use super::{APRIL, JUNE, TimerState};

    /// A reading of the start whose last trigger is `last` microseconds
    /// and whose runs found `found`.
    fn reading(last: u64, found: &str) -> TimerState {
        TimerState::of(&format!(
            "now 0\nlast {last}\nnext 1809129600000000\nfound {found}\nstamp none\n\
             holds data/atomos-timers zfs\nrequires sysinit.target\nmounted 1\nstarted 2\n"
        ))
    }

    const APRIL_TRIGGER: u64 = APRIL * 1_000_000 + 108_105;

    #[test]
    fn the_claim_s_run_before_the_timer_s_at_its_moment_is_not_the_timer_s() {
        // The QEMU run of 2026-12-27 06:09: the claim's run at 23:55:14,
        // finding the record the timer wrote as it started, then the
        // timer's at 1 April.
        let first = reading(
            APRIL_TRIGGER,
            "1806537311.216000: 1806537600.108105:atomos-scrub-data.timer",
        );
        assert_eq!(first.timer_s_runs(None), [APRIL_TRIGGER]);
        assert!(first.fired_once_at_april());
    }

    #[test]
    fn a_run_the_timer_made_up_at_the_first_start_is_red_and_the_claim_s_beside_it_is_not() {
        // The timer's run at its start, 23:55:11, the claim's after it
        // finding the same trigger, then the timer's at 1 April.
        let made_up = 1_806_537_311_884_617;
        let first = reading(
            APRIL_TRIGGER,
            "1806537311.884617:atomos-scrub-data.timer 1806537311.884617:atomos-scrub-data.timer \
             1806537600.108105:atomos-scrub-data.timer",
        );
        assert_eq!(first.timer_s_runs(None), [made_up, APRIL_TRIGGER]);
        assert!(!first.fired_once_at_april());
    }

    #[test]
    fn the_run_made_up_on_a_later_start_is_one_and_the_claim_s_after_it_none() {
        let june = JUNE * 1_000_000 + 9_833_000;
        let second = reading(
            june,
            "1813060809.833000:atomos-scrub-data.timer 1813060809.833000:atomos-scrub-data.timer",
        );
        assert_eq!(second.timer_s_runs(Some(APRIL_TRIGGER)), [june]);
        assert!(second.made_up_once_after(APRIL_TRIGGER));
        // Two triggers on one start are no run made up once.
        let twice = reading(
            june,
            "1813060801.000000:atomos-scrub-data.timer 1813060809.833000:atomos-scrub-data.timer",
        );
        assert!(!twice.made_up_once_after(APRIL_TRIGGER));
        // A start with nothing missed: the claim's run alone.
        let third = reading(june, "1813060809.833000:");
        assert_eq!(third.timer_s_runs(Some(june)), Vec::<u64>::new());
        // What is no run's word is no reading.
        for said in ["1813060809.833000:other.timer", "1813060809:", "nothing"] {
            assert!(super::Found::of(said).is_none(), "{said}");
        }
    }
}

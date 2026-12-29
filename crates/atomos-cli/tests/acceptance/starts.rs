// SPDX-License-Identifier: Apache-2.0

//! The desktop's start suites (roadmap M22.32, its first part;
//! desktop-quality SP-5, SP-7, SE-3 and ST-5, the rulebook's R22.7 to
//! R22.9): an app's start warm and cold, the same under load, its launch,
//! and a hundred crashes of an app, each on the desktop machine of
//! [`super::desktop`] and with its noise model
//! ([`atomos_frametrace::suites`]).
//!
//! **A start** runs from the person's service manager starting the app's
//! process -- its unit's `ExecMainStartTimestampMonotonic`, taken as the
//! manager spawns it for the session bus's activation, before the unit's
//! directives are laid and its `execve` -- to the presentation that answers
//! the first frame callback of its window's first buffer, which the
//! compositor says with the processor time the app's process had spent by
//! then (`atomos_compositor`'s `session::first_presentation`). The app is
//! started as a person's launcher starts it, by D-Bus activation (decision
//! 0239): `org.freedesktop.Application.Activate` called on its name, which
//! the session bus starts its unit for. **Its launch** runs from the
//! launcher's `execve` to the app's own, both read from the kernel's trace
//! (`sched_process_exec`; [`atomos_frametrace::suites::launched`]).
//!
//! **The starts are a measurement** ([`the_app_starts_measured`]), ignored by
//! the stages: a speed bound judged in QEMU is liveness only, and a gate of
//! the processor time would need a quiet machine of its own and a verdict
//! that may stay undecided, neither green nor red. Each app's median of
//! [`RUNS`] quiet runs, warm and cold, is said against its last measured
//! figure, `tests/fixtures/desktop/start-figures.tsv`, beside the wall
//! clock, what a person waits. The QEMU machine draws in software, so its
//! figures are this machine's: SP-5's 220 ms warm and 320 ms cold are the
//! hardware's, claimed on the test laptop (roadmap M0.142).
//!
//! **The host's load** is guarded run by run ([`atomos_frametrace::suites::GUARD`]):
//! what the host stole from the guest's processors between the start's
//! request and its end, against the processor time the run measured; a run
//! on a loaded host is repeated, never counted, up to [`MOST_RUNS`], and
//! runs left without [`RUNS`] quiet ones are undecided. The host's
//! processors' pressure is said beside each run.
//!
//! **The crash cycle is a gate**
//! ([`a_hundred_crashes_leave_the_compositor_as_it_was`]): counts the code
//! controls, the compositor's descriptors and memory.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_frametrace::suites::{
    GUARD, Held, Leak, Load, PHASE_EVENTS, PHASE_PROBES, Runs, first_presented, launched, leaks,
    phases,
};
use atomos_journal::message::compositor::COMPOSITOR_WINDOW_FIRST_PRESENTED;
use atomos_programs::Program;
use atomos_statistics::Sample;
use atomos_testkit::contention::Contention;
use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor::{self, CompositorEntry};
use super::desktop::{as_ada, kit_apps};
use super::pooled::as_root;

/// What starts every line a suite says of what it measured.
pub(crate) const MEASURED: &str = "MEASURED starts";

/// The last measured figures, one row an app and cache.
const FIGURES: &str = include_str!("../fixtures/desktop/start-figures.tsv");

/// The quiet runs a median is taken of, desktop-quality SP-5's 15: its
/// 95 % confidence sequence bounds it on both sides from the eighth run
/// on, and decides a figure the first eight runs all lie on one side of
/// ([`atomos_frametrace::suites::judged`]).
pub(crate) const RUNS: usize = 15;

/// The most runs taken for the quiet ones: twice as many, so that a host
/// loaded for half the suite still leaves a median.
pub(crate) const MOST_RUNS: usize = 30;

/// The cache an app starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cache {
    /// Its files in the page cache, as a start after another is.
    Warm,
    /// The page cache dropped before it, as the first start after a boot.
    Cold,
}

impl Cache {
    /// The word its figure's row is written with.
    const fn word(self) -> &'static str {
        match self {
            Self::Warm => "warm",
            Self::Cold => "cold",
        }
    }
}

/// One row of the last measured figures.
#[derive(Debug)]
pub(crate) struct StartFigure {
    /// The app's program.
    program: String,
    /// The cache it starts from.
    cache: Cache,
    /// The median of its quiet runs' processor time, in microseconds.
    micros: i64,
}

/// The last measured figures, read and checked: every row has its median,
/// the VM and the number of quiet runs it rests on, a measurement of
/// `docs/measurements/` that exists, and a reason; every app of the kit
/// has a row warm and one cold, and nothing else has any.
pub(crate) fn start_figures() -> Vec<StartFigure> {
    let measurements = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/measurements");
    let mut rows = Vec::new();
    let mut header = false;
    for line in FIGURES.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if !header {
            assert_eq!(
                fields,
                [
                    "program",
                    "cache",
                    "median_us",
                    "quiet_runs",
                    "vm",
                    "measurement",
                    "reason"
                ],
                "the figures' header"
            );
            header = true;
            continue;
        }
        let [program, cache, median, quiet, vm, measurement, reason] = fields[..] else {
            panic!("a figure's row has seven columns, separated by tabs: {line:?}");
        };
        let cache = match cache {
            "warm" => Cache::Warm,
            "cold" => Cache::Cold,
            other => panic!("{program}'s cache is warm or cold, not {other:?}"),
        };
        let micros: i64 = median
            .parse()
            .unwrap_or_else(|_| panic!("{program}'s median is no whole number of us: {median:?}"));
        assert!(micros > 0, "{program}'s median is no time: {micros} us");
        assert!(
            quiet.parse::<usize>().is_ok(),
            "{program}'s quiet runs are no count: {quiet:?}"
        );
        assert!(
            vm.starts_with("atomos-build"),
            "{program}'s figure names no build VM: {vm:?}"
        );
        assert!(
            measurement
                .strip_prefix("docs/measurements/")
                .is_some_and(|record| measurements.join(record).is_file()),
            "{program}'s figure rests on no measurement of docs/measurements/: {measurement:?}"
        );
        assert!(
            !reason.trim().is_empty(),
            "{program}'s figure gives no reason"
        );
        rows.push(StartFigure {
            program: program.to_owned(),
            cache,
            micros,
        });
    }
    let mut named: Vec<(String, &str)> = rows
        .iter()
        .map(|row| (row.program.clone(), row.cache.word()))
        .collect();
    named.sort_unstable();
    let mut expected: Vec<(String, &str)> = kit_apps()
        .into_iter()
        .flat_map(|(app, _)| {
            [Cache::Cold, Cache::Warm].map(|cache| (app.name.to_owned(), cache.word()))
        })
        .collect();
    expected.sort_unstable();
    assert_eq!(
        named, expected,
        "the figures name every app of the kit, warm and cold, once"
    );
    rows
}

/// The last figure of `app` from `cache`.
fn figure_of<'a>(figures: &'a [StartFigure], app: &Program, cache: Cache) -> &'a StartFigure {
    figures
        .iter()
        .find(|row| row.program == app.name && row.cache == cache)
        .expect("every app's figures, by start_figures()")
}

/// One start of an app, as it was measured.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AppStart {
    /// The processor time its process had spent by its first frame's
    /// presentation, in microseconds.
    pub(crate) processor_us: i64,
    /// From the manager's spawn of its process to that presentation, on
    /// the guest's monotonic clock, in microseconds.
    pub(crate) wall_us: i64,
    /// From the launcher's request -- the `execve` of `busctl`, which asks
    /// the session bus for the activation -- to the app's own `execve`,
    /// both read from the kernel's trace, in microseconds: desktop-quality
    /// SE-3's launch request to `execve`, `busctl`'s own start among it.
    pub(crate) launch_us: i64,
    /// The load the run met.
    pub(crate) load: Load,
}

/// The value of `key` in `said`, `systemctl show`'s `key=value` lines.
fn numeric_property(said: &str, key: &str) -> Option<i64> {
    said.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .and_then(|value| value.trim().parse().ok())
}

/// The presentation's time and the processor time of the compositor's
/// entry of the first presentation of a window of `pid`
/// ([`COMPOSITOR_WINDOW_FIRST_PRESENTED`]), in microseconds: `text` the
/// entry's.
fn presented_of(text: &str, pid: i64) -> Option<(i64, i64)> {
    first_presented(text)
        .filter(|presented| presented.pid == pid)
        .map(|presented| (presented.at_us, presented.processor_us))
}

/// How many first presentations of a window the compositors of this boot
/// said, as root reads them.
fn presentations(port: u16, root: &Path) -> usize {
    compositor::read_through(
        &|script| as_root(port, root, script),
        &[&COMPOSITOR_WINDOW_FIRST_PRESENTED],
    )
    .len()
}

/// The compositor's entries of a first presentation past the `since` the
/// boot held ([`presentations`]), read again as its lines come on the
/// console within a start's bound until `found` finds what it looks for.
fn presented_after(
    machine: &Machine,
    (port, root): (u16, &Path),
    since: usize,
    found: impl Fn(&[CompositorEntry]) -> bool,
) -> Vec<CompositorEntry> {
    compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_WINDOW_FIRST_PRESENTED],
        Timeout::Start.duration(),
        |entries| found(entries.get(since..).unwrap_or_default()),
    )
    .into_iter()
    .skip(since)
    .collect()
}

/// Where the guest's tracefs is, and the script that empties its trace and
/// records, on the monotonic clock the compositor says its presentations
/// on, every `execve` (`sched_process_exec`) and the events of a start's
/// phases ([`PHASE_PROBES`], [`PHASE_EVENTS`]) from then on, as root, from
/// the cache `cache`; the probes a run that failed before its trace was
/// read left are removed first.
fn trace_started(cache: Cache) -> String {
    let probes = PHASE_PROBES
        .map(|probe| format!("echo '{probe}' >> kprobe_events"))
        .join(" && ");
    let enabled = PHASE_EVENTS
        .map(|events| format!("echo 1 > events/{events}/enable"))
        .join(" && ");
    let dropped = match cache {
        Cache::Warm => "",
        Cache::Cold => "sync && echo 3 > /proc/sys/vm/drop_caches && ",
    };
    format!(
        "{dropped}cd /sys/kernel/tracing && echo 0 > tracing_on && echo > trace && echo mono > \
         trace_clock && {{ {} true; }} && echo > kprobe_events && {probes} && {enabled} && echo \
         1 > events/sched/sched_switch/enable && echo 1 > events/sched/sched_process_exec/enable && echo 1 > tracing_on",
        disabled()
    )
}

/// The script that disables the events of a start's phases, each whether
/// it is there or not.
fn disabled() -> String {
    PHASE_EVENTS
        .map(|events| format!("echo 0 > events/{events}/enable 2>/dev/null;"))
        .join(" ")
}

/// The script that stops the recording, says the trace and removes the
/// probes, as root.
fn trace_read() -> String {
    format!(
        "cd /sys/kernel/tracing && echo 0 > tracing_on && cat trace && echo 0 > \
         events/sched/sched_process_exec/enable && echo 0 > events/sched/sched_switch/enable && \
         {{ {} true; }} && echo > kprobe_events",
        disabled()
    )
}

/// The launcher whose `execve` is a launch's request.
const LAUNCHER: &str = "/usr/bin/busctl";

/// What the host stole from the guest's processors by the time `said` --
/// a script's output that holds the guest's `/proc/stat` -- was read,
/// summed, as the dispatch budget's one reader of the file reads it
/// (`atomos_wayland::clients::machine::processors`); none where it holds no
/// processor's line or a malformed one.
fn stolen(said: &str) -> Option<Duration> {
    atomos_wayland::clients::machine::processors::read(said.as_bytes())
        .ok()
        .filter(|each| !each.is_empty())
        .map(|each| each.iter().sum())
}

/// The app `app`, its unit `unit`, started once in `ada`'s session on
/// `machine`, from the cache `cache`, by D-Bus activation, and measured
/// until its first frame was presented; stopped again, and gone, before
/// this returns. `ada` logs in at `port` with `key`, root with `root`.
pub(crate) fn app_started(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    (app, unit): (&Program, &str),
    cache: Cache,
) -> AppStart {
    let name = app
        .identifier
        .expect("an app of the kit has an identifier")
        .word();
    let path = atomos_activation::object_path(name);
    let _ = as_root(
        port,
        root,
        "journalctl -b -q --no-pager -n 1 -o cat --cursor-file=/root/scratch-records.cursor",
    );
    as_root(port, root, &trace_started(cache));
    let since = presentations(port, root);
    let said = as_ada(
        port,
        key,
        &format!(
            "cat /proc/stat && busctl --user call {name} {path} org.freedesktop.Application \
             Activate 'a{{sv}}' 0 >/dev/null && systemctl --user show -p MainPID -p \
             ExecMainStartTimestampMonotonic {unit}"
        ),
        &format!("{} could not be activated", app.name),
    );
    let before = stolen(&said);
    let (Some(pid), Some(exec)) = (
        numeric_property(&said, "MainPID").filter(|pid| *pid > 0),
        numeric_property(&said, "ExecMainStartTimestampMonotonic"),
    ) else {
        panic!(
            "{} was activated, and its unit says no process:\n{said}",
            app.name
        );
    };
    let found = |entries: &[CompositorEntry]| {
        entries
            .iter()
            .find_map(|entry| presented_of(&entry.text, pid))
    };
    let presented = presented_after(machine, (port, root), since, |entries| {
        found(entries).is_some()
    });
    let Some((at, processor_us)) = found(&presented) else {
        panic!(
            "{}, process {pid}, presented no window:\n{}",
            app.name,
            compositor::Listing(&presented)
        );
    };
    let after = as_ada(
        port,
        key,
        &format!(
            "cat /proc/stat && systemctl --user stop {unit} && {{ ! systemctl --user is-failed \
             --quiet {unit} || systemctl --user reset-failed {unit}; }} && systemctl --user show \
             -p ActiveState {unit}"
        ),
        &format!("{} could not be stopped", app.name),
    );
    assert!(
        after.lines().any(|line| line == "ActiveState=inactive"),
        "{} did not stop:\n{after}",
        app.name
    );
    let trace = as_root(port, root, &trace_read());
    let launch_us = launched(&trace, LAUNCHER, pid).unwrap_or_else(|| {
        panic!(
            "{}'s launch, from {LAUNCHER}'s execve to process {pid}'s, is not in the trace:\n{}",
            app.name,
            tail(&trace)
        )
    });
    if let Some(phases) = phases(&trace, pid, at) {
        println!("{MEASURED} phases: {} {}: {phases}", app.name, cache.word());
        let lines = as_root(
            port,
            root,
            &format!(
                "sleep 3; journalctl -b -q --no-pager -o cat --cursor-file=/root/scratch-records.cursor \
                 _EXE=/usr/lib/atomos/atomos-compositor --identifier={} MESSAGE_ID={}",
                super::compositor::IDENTIFIER,
                atomos_journal::message::compositor::COMPOSITOR_FRAME_RECORDS.id()
            ),
        );
        match atomos_compositor_interface::frame_record::read(&lines) {
            Ok(records) => {
                for record in records.iter().filter(|record| record.dispatch_us >= exec) {
                    println!(
                        "{MEASURED} scratch frame: {} {}: frame {} dispatched {:.1} ms from spawn \
                         (late {:.1}), cpu {:.1} ms, gpu {:?}, submitted {:?}, drawn {:?}, presented {}",
                        app.name,
                        cache.word(),
                        record.frame,
                        (record.dispatch_us - exec) as f64 / 1000.0,
                        record.lateness_us as f64 / 1000.0,
                        record.cpu_us as f64 / 1000.0,
                        record.gpu_us,
                        record.submit_us.map(|us| (us - exec) / 1000),
                        record.drawn_us.map(|us| (us - exec) / 1000),
                        record.presented.is_some(),
                    );
                }
            }
            Err(error) => println!("{MEASURED} scratch frame: unread: {}", atomos_error::said(&error)),
        }
        println!(
            "{MEASURED} scratch running: {} {}: {}",
            app.name,
            cache.word(),
            scratch_running(&trace, pid, &phases)
        );
    }
    let host = Contention::now().processors.map(|pressure| pressure.ten);
    let steal = stolen(&after)
        .zip(before)
        .and_then(|(after, before)| after.checked_sub(before));
    let start = AppStart {
        processor_us,
        wall_us: at - exec,
        launch_us,
        load: GUARD.load(
            steal,
            Duration::from_micros(u64::try_from(processor_us).unwrap_or(0)),
        ),
    };
    println!(
        "{MEASURED}: {} {}: {} us of processor time, {} us from its spawn to its first frame, \
         {} us from the request's execve to its own; {steal:?} stolen from the guest's processors, \
         the host's processors {host:?} % wanted; {:?}",
        app.name,
        cache.word(),
        start.processor_us,
        start.wall_us,
        start.launch_us,
        start.load
    );
    start
}

/// The runs of `start` until [`RUNS`] were quiet or [`MOST_RUNS`] were
/// taken: their processor times as a verdict judges them, and the quiet
/// runs themselves; each run says the load it met.
fn runs_of(mut start: impl FnMut() -> AppStart) -> (Runs, Vec<AppStart>) {
    let mut runs = Runs::default();
    let mut quiet = Vec::new();
    while !runs.ended(RUNS, MOST_RUNS) {
        let measured = start();
        runs.add(measured.processor_us, measured.load);
        if measured.load == Load::Quiet {
            quiet.push(measured);
        }
    }
    (runs, quiet)
}

/// What a regression of a start is measured against: Mesa's cache of
/// compiled shaders
/// switched off for the app, so that every shader its first frame draws
/// with is compiled again on the processor -- more work in the measured
/// span, as a regression of its own would be, and as an image whose caches
/// were not shipped ready would start (the owner, 2026-12-24 13:56).
/// Measurement 0380: 2.7 to 2.9 times the first app's processor time warm.
/// (Twice the app's scale, `GDK_SCALE=2`, changed nothing: GTK reads it on
/// X11 alone, and takes a Wayland surface's scale from the compositor.)
const BREAKER: &str = "MESA_SHADER_CACHE_DISABLE=true";

/// What `work` answers, run while `unit` has `environment` laid on it by a
/// drop-in of `ada`'s service manager, taken away after.
fn with_environment<T>(
    port: u16,
    key: &Path,
    (unit, environment): (&str, &str),
    work: impl FnOnce() -> T,
) -> T {
    let drop_in = format!("~/.config/systemd/user/{unit}.d");
    as_ada(
        port,
        key,
        &format!(
            "mkdir -p {drop_in} && printf '[Service]\\nEnvironment={environment}\\n' > \
             {drop_in}/breaker.conf && systemctl --user daemon-reload"
        ),
        "the breaker could not be laid",
    );
    let worked = work();
    as_ada(
        port,
        key,
        &format!("rm -r {drop_in} && systemctl --user daemon-reload"),
        "the breaker could not be taken away",
    );
    worked
}

/// How many times the crash cycle ends an app (desktop-quality ST-5).
pub(crate) const CRASHES: usize = 100;

/// What the compositor holds, read as root: its open descriptors and its
/// proportional set size -- read while a client of the person's is
/// connected that the compositor has answered: it answered at a dispatch
/// after every hang-up that came before the client's connection, and lets a
/// client go at the dispatch that finds its hang-up, so that what the read
/// finds holds nothing of a client already gone, by the compositor's own
/// order and no wait; the client counts alike in every read. Its SSH
/// login's words are kept in `at`. The reading comes seconds after the
/// crash -- the kill, the stop, the client's SSH login -- so that it holds
/// what the compositor holds once it handled the hang-up, and no more: a
/// resource it gave back only later would be found at the next crash's
/// reading, and one given back within those seconds is not told apart
/// from one given back at once.
fn compositor_held(port: u16, (key, root): (&Path, &Path), at: &Path) -> Held {
    let answered = super::desktop_hostile::Hostile::connected(port, key, &at.join("answered.said"));
    let said = as_root(
        port,
        root,
        "pid=$(systemctl show -p MainPID --value atomos-desktop.service) && \
         echo \"descriptors $(ls /proc/$pid/fd | wc -l)\" && grep '^Pss:' /proc/$pid/smaps_rollup",
    );
    answered.hang_up();
    let descriptors = said
        .lines()
        .find_map(|line| line.strip_prefix("descriptors "))
        .and_then(|count| count.trim().parse().ok());
    let pss_kib = said
        .lines()
        .find_map(|line| line.strip_prefix("Pss:"))
        .and_then(|value| value.split_whitespace().next()?.parse().ok());
    let (Some(descriptors), Some(pss_kib)) = (descriptors, pss_kib) else {
        panic!("the compositor's descriptors and memory could not be read:\n{said}");
    };
    Held {
        descriptors,
        pss_kib,
    }
}

/// The app crash cycle (desktop-quality ST-5): the first app started and
/// killed [`CRASHES`] times, each time once its first frame was presented;
/// after every crash the compositor holds its descriptors and memory of
/// after the first within ST-5's slack. ST-5's "released within 1 s" is
/// not measured: each reading comes after a dispatch of the compositor's
/// that followed the crash, seconds after the kill ([`compositor_held`]),
/// so that the reading holds only that what a crash left was given back by
/// then, or is found at the next crash's reading at the latest. What it
/// holds after each crash is said. And its breaker
/// ([`held_connections_are_found`]).
pub(crate) fn a_hundred_crashes_leave_the_compositor_as_it_was(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    at: &Path,
) {
    let (app, unit) = kit_apps().remove(0);
    super::desktop::every_app_stopped(machine, port, key);
    crashed(machine, port, (key, root), (app, &unit));
    let before = compositor_held(port, (key, root), at);
    let started = Instant::now();
    let mut left = Vec::new();
    let mut after = before;
    for crash in 2..=CRASHES {
        crashed(machine, port, (key, root), (app, &unit));
        after = compositor_held(port, (key, root), at);
        println!(
            "{MEASURED}: after crash {crash}: the compositor holds {} descriptors and {} KiB",
            after.descriptors, after.pss_kib
        );
        left.extend(
            leaks(before, after)
                .iter()
                .map(|leak| format!("after crash {crash}: {leak}")),
        );
    }
    println!(
        "{MEASURED}: {CRASHES} crashes of {} in {:?}: the compositor held {before:?} after the \
         first, {after:?} after the last",
        app.name,
        started.elapsed()
    );
    assert!(
        left.is_empty(),
        "the crashes left the compositor holding more:\n{}",
        left.join("\n")
    );
    held_connections_are_found(port, (key, root), at, after);
}

/// The app `app`, its unit `unit`, activated in `ada`'s session on
/// `machine` and, once its first frame was presented, killed as a crash
/// ends it -- the stop's job after the kill waits until its process is
/// gone, and cancels the restart its unit's `Restart=always` would make
/// two seconds on -- its unit's failure forgotten, so that the manager's
/// limit on starts does not count it.
fn crashed(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    (app, unit): (&Program, &str),
) {
    let name = app
        .identifier
        .expect("an app of the kit has an identifier")
        .word();
    let path = atomos_activation::object_path(name);
    let since = presentations(port, root);
    let said = as_ada(
        port,
        key,
        &format!(
            "busctl --user call {name} {path} org.freedesktop.Application Activate 'a{{sv}}' 0 \
             >/dev/null && systemctl --user show -p MainPID {unit}"
        ),
        &format!("{} could not be activated", app.name),
    );
    let pid = numeric_property(&said, "MainPID")
        .filter(|pid| *pid > 0)
        .unwrap_or_else(|| panic!("{} has no process:\n{said}", app.name));
    let presented = |entries: &[CompositorEntry]| {
        entries
            .iter()
            .any(|entry| presented_of(&entry.text, pid).is_some())
    };
    let said = presented_after(machine, (port, root), since, presented);
    assert!(
        presented(&said),
        "{} presented no window:\n{}",
        app.name,
        compositor::Listing(&said)
    );
    let ended = as_ada(
        port,
        key,
        &format!(
            "systemctl --user kill --signal=SIGKILL {unit} && systemctl --user stop {unit} && \
             systemctl --user show -p ExecMainCode -p ExecMainStatus {unit} && systemctl --user \
             reset-failed {unit} && systemctl --user show -p ActiveState {unit}"
        ),
        &format!("{} could not be killed", app.name),
    );
    // Ended by the kill, a crash -- killed (CLD_KILLED) by SIGKILL -- and
    // not by the stop after it, and gone.
    assert!(
        ["ExecMainCode=2", "ExecMainStatus=9", "ActiveState=inactive"]
            .iter()
            .all(|wanted| ended.lines().any(|line| line == *wanted)),
        "{} did not end by its kill:\n{ended}",
        app.name
    );
}

/// The crash cycle's breaker: three clients of the compositor connected
/// beside it -- each answered its registry, so served -- and held, three
/// descriptors the compositor keeps for them, are found against `after`
/// as a leak of descriptors by the same reading and judge; then hung up.
/// Their SSH logins' words are kept in `at`.
fn held_connections_are_found(port: u16, (key, root): (&Path, &Path), at: &Path, after: Held) {
    let clients: Vec<super::desktop_hostile::Hostile> = (1..=3)
        .map(|n| {
            super::desktop_hostile::Hostile::connected(
                port,
                key,
                &at.join(format!("held-{n}.said")),
            )
        })
        .collect();
    let held = compositor_held(port, (key, root), at);
    for client in clients {
        client.hang_up();
    }
    let found = leaks(after, held);
    println!("{MEASURED}: three clients held, the breaker: {found:?}");
    assert!(
        found
            .iter()
            .any(|leak| matches!(leak, Leak::Descriptors { .. })),
        "three clients held were not found as a leak of descriptors: {after:?} then {held:?}"
    );
}

/// The starts measured on a quiet machine reserved for them (§5d rule 45):
/// each app warm and cold, [`RUNS`] quiet runs, said by their spread --
/// processor time, the wall clock from the app's spawn to its first frame,
/// and from the launcher's `execve` to the app's -- and the processor
/// time's median against its last figure, undecided where the host left
/// too few quiet runs; the first app with [`BREAKER`] laid on it, against
/// the same figure; then SP-7's starts under load: workers that spin on
/// the guest's processors in each of three places -- the system's services
/// (`system.slice`), the person's background (`background.slice`) and
/// another app's unit (`app.slice`), two workers for each of the guest's
/// processors as SP-7's eight are for its four -- the first three apps
/// started [`UNDER_LOAD`] times in each, said as the share of their quiet
/// median, which SP-7 bounds at 1.25 for the first two and 1.6 for the
/// third.
pub(crate) fn the_app_starts_measured(machine: &Machine, port: u16, (key, root): (&Path, &Path)) {
    let figures = start_figures();
    let apps = kit_apps();
    super::desktop::until_logged_in(machine, port, key);
    super::desktop::every_app_stopped(machine, port, key);
    let quiet_medians: Vec<Option<i64>> = apps
        .iter()
        .map(|(app, unit)| each_start_measured(machine, port, (key, root), (app, unit), &figures))
        .collect();
    // The breaker's starts, against the first app's last warm figure.
    let (app, unit) = &apps[0];
    let figure = figure_of(&figures, app, Cache::Warm);
    let (runs, starts) = with_environment(port, key, (unit, BREAKER), || {
        runs_of(|| app_started(machine, port, (key, root), (app, unit), Cache::Warm))
    });
    let processor: Vec<i64> = starts.iter().map(|start| start.processor_us).collect();
    println!(
        "{MEASURED}: {} warm with {BREAKER}, its quiet runs' processor time: {}; against its last \
         figure of {} us: {}",
        app.name,
        spread_us(&processor),
        figure.micros,
        runs.verdict(figure.micros, RUNS)
    );
    for (place, script, bound) in PLACES {
        as_root(port, root, &workers_started(script));
        for ((app, unit), quiet) in apps.iter().zip(&quiet_medians).take(3) {
            let walls: Vec<i64> = (0..UNDER_LOAD)
                .map(|_| app_started(machine, port, (key, root), (app, unit), Cache::Warm).wall_us)
                .collect();
            let loaded = Sample::of_integers(&walls)
                .ok()
                .as_ref()
                .map(Sample::median_rounded);
            println!(
                "{MEASURED}: {} under two workers a processor in {place}: spawn to first frame {}, \
                 {loaded:?} us at the median against {quiet:?} us quiet: a share of {:?} (SP-7 \
                 bounds it at {bound})",
                app.name,
                spread_us(&walls),
                loaded
                    .zip(*quiet)
                    .map(|(loaded, quiet)| share(loaded, quiet))
            );
        }
        as_root(port, root, WORKERS_STOPPED);
    }
}

/// The app `app`, its unit `unit`, started once to warm the cache, then
/// [`RUNS`] quiet times warm and cold ([`runs_of`]), each kind said by
/// its spread and its processor time's median against its last figure in
/// `figures`; answers the median of its warm starts' wall clock.
fn each_start_measured(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    (app, unit): (&Program, &str),
    figures: &[StartFigure],
) -> Option<i64> {
    app_started(machine, port, (key, root), (app, unit), Cache::Warm);
    let mut warm = None;
    for cache in [Cache::Warm, Cache::Cold] {
        let (runs, starts) =
            runs_of(|| app_started(machine, port, (key, root), (app, unit), cache));
        let of =
            |value: fn(&AppStart) -> i64| spread_us(&starts.iter().map(value).collect::<Vec<_>>());
        let figure = figure_of(figures, app, cache);
        println!(
            "{MEASURED}: {} {}, {} quiet runs:\n  processor time: {}\n  against its last figure \
             of {} us: {}\n  spawn to first frame: {}\n  request's execve to its own: {}",
            app.name,
            cache.word(),
            starts.len(),
            of(|start| start.processor_us),
            figure.micros,
            runs.verdict(figure.micros, RUNS),
            of(|start| start.wall_us),
            of(|start| start.launch_us),
        );
        if cache == Cache::Warm {
            let walls: Vec<i64> = starts.iter().map(|start| start.wall_us).collect();
            warm = Sample::of_integers(&walls)
                .ok()
                .as_ref()
                .map(Sample::median_rounded);
        }
    }
    warm
}

/// `loaded` as a share of `quiet`.
#[expect(
    clippy::cast_precision_loss,
    reason = "a start in microseconds is far below 2^52"
)]
fn share(loaded: i64, quiet: i64) -> f64 {
    loaded as f64 / quiet as f64
}

/// What `values`, in microseconds, say: [`super::desktop::spread`] of
/// them, as runs.
fn spread_us(values: &[i64]) -> String {
    let times: Vec<Duration> = values
        .iter()
        .map(|micros| Duration::from_micros(u64::try_from(*micros).unwrap_or(0)))
        .collect();
    super::desktop::spread(&times, "runs")
}

/// How many times each of the first three apps starts under each load.
pub(crate) const UNDER_LOAD: usize = 5;

/// The three places a load runs in (SP-7), each with the command that
/// starts one worker there, given its number, and SP-7's bound on a start's
/// share under it.
const PLACES: [(&str, &str, f64); 3] = [
    (
        "the system's services",
        "systemd-run --unit=spinning-$n --slice=system.slice --quiet",
        1.25,
    ),
    (
        "the person's background",
        "systemd-run --user --machine=ada@ --unit=spinning-$n --slice=background.slice --quiet",
        1.25,
    ),
    (
        "another app's unit",
        "systemd-run --user --machine=ada@ --unit=app-spinning-$n --slice=app.slice --quiet",
        1.6,
    ),
];

/// The script that starts the workers, two for each of the guest's
/// processors -- SP-7's eight on four -- each by `start` and spinning in a
/// shell's loop, as root.
fn workers_started(start: &str) -> String {
    format!("for n in $(seq $((2 * $(nproc)))); do {start} sh -c 'while :; do :; done'; done")
}

/// The script that stops every worker, wherever it runs.
const WORKERS_STOPPED: &str = "systemctl stop 'spinning-*' ; systemctl --user --machine=ada@ \
     stop 'spinning-*' 'app-spinning-*' ; true";

/// Scratch: who ran on the guest's processors from the app's last message
/// to the compositor to the atomic commit of its first frame, by command,
/// in ms, from the trace's `sched_switch` events.
fn scratch_running(trace: &str, pid: i64, phases: &atomos_frametrace::suites::Phases) -> String {
    let time = |line: &str| -> Option<i64> {
        let head = line.split(": sched_").next()?;
        let (seconds, micros) = head.split_whitespace().last()?.trim_end_matches(':').split_once('.')?;
        Some(seconds.parse::<i64>().ok()? * 1_000_000 + micros.parse::<i64>().ok()?)
    };
    let exec = trace
        .lines()
        .filter(|line| line.contains("sched_process_exec:") && line.contains(&format!(" pid={pid} ")))
        .filter_map(time)
        .last();
    let (Some(exec), Some(last), Some((atomic, _))) = (exec, phases.sends.last(), phases.atomic) else {
        return "no window".to_owned();
    };
    let (from, to) = (exec + last, exec + atomic);
    let mut running: std::collections::BTreeMap<String, (String, i64)> = std::collections::BTreeMap::new();
    let mut spent: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    for line in trace.lines().filter(|line| line.contains(": sched_switch: ")) {
        let Some(at) = time(line) else { continue };
        let Some(cpu) = line.split_once(" [").and_then(|(_, rest)| rest.split_once(']')).map(|(cpu, _)| cpu.to_owned()) else {
            continue;
        };
        let fields = line.split_once(": sched_switch: ").map_or("", |(_, fields)| fields);
        let next = fields
            .split_once("next_comm=")
            .map_or("", |(_, rest)| rest.split(" next_pid=").next().unwrap_or(""));
        if let Some((comm, since)) = running.insert(cpu, (next.to_owned(), at)) {
            let overlap = at.min(to) - since.max(from);
            if overlap > 0 {
                *spent.entry(comm).or_default() += overlap;
            }
        }
    }
    let mut each: Vec<(i64, String)> = spent.into_iter().map(|(comm, us)| (us, comm)).collect();
    each.sort_unstable_by(|a, b| b.cmp(a));
    format!(
        "window {:.1} ms; {}",
        (to - from) as f64 / 1000.0,
        each.iter()
            .take(12)
            .map(|(us, comm)| format!("{comm} {:.1}", *us as f64 / 1000.0))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

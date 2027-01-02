// SPDX-License-Identifier: Apache-2.0

//! The top bar first (speed-r1-1, block barbeside): the moments of a
//! desktop's start after the compositor served, read from the console by
//! the kernel's stamps of their lines, as the time to serve is read
//! ([`served_as_watched`](super::desktop_served::served_as_watched)) --
//! the panel's unit begun to start, its connection, its unit started, the
//! bar revealed, the reveal's passage ended, the first of the parts that
//! start after the bar begun to start, and the overview held ready -- said
//! for each boot and across boots by the statistics every measure of the
//! desktop is said in ([`spread`]).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
)]

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use atomos_testkit::qemu::plain;
use atomos_testkit::timed::kernel_time;
use atomos_testkit::timeout::Timeout;

use super::desktop::{PASSAGE, REVEALED, REVEALED_AT_THE_DEADLINE, spread};
use super::desktop_served::SERVING;
use super::desktop_shell::first_overview::HELD_READY;
use super::desktop_shell::{
    PANEL_SERVED, READ, machine_now, next_wait, said_in_the_journal, span_of, unit,
};
use super::pooled::as_root;

/// What systemd's manager of the machine says on the console as it begins
/// a unit's start, before the unit's name.
const STARTING: &str = "systemd[1]: Starting ";

/// What it says once the unit started, before its name: a unit of
/// `Type=exec` once its program was executed, one of `Type=notify` once
/// its program said it is ready.
const STARTED: &str = "systemd[1]: Started ";

/// The units of the parts started after the bar: the switcher, the close
/// dialog and the clipboard history.
fn after_the_bar() -> [String; 3] {
    [
        unit("switcher"),
        unit("close-dialog"),
        atomos_peer::unit::session_program(atomos_programs::CLIPBOARD_HISTORY.name),
    ]
}

/// The moments of one start after the compositor served, each from the
/// serving on, by the kernel's stamps of the first line after the
/// compositor's that said it; none where no line said it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct AfterServing {
    /// The panel's unit begun to start.
    pub(crate) panel_starting: Option<Duration>,
    /// The panel connected: the compositor served it.
    pub(crate) panel_connected: Option<Duration>,
    /// The panel's unit started: its program executed, or its first frame
    /// committed where the unit waits for its word ([`STARTED`]).
    pub(crate) panel_started: Option<Duration>,
    /// The bar revealed: the compositor's word that a client drew -- or
    /// that none drew within the handover frame's deadline
    /// (`at_the_deadline`).
    pub(crate) revealed: Option<Duration>,
    /// Whether the session was revealed at the handover frame's deadline,
    /// no client drawn.
    pub(crate) at_the_deadline: bool,
    /// The reveal's passage ended.
    pub(crate) passage_ended: Option<Duration>,
    /// The first of the parts started after the bar ([`after_the_bar`])
    /// begun to start.
    pub(crate) others_starting: Option<Duration>,
    /// The overview's component held ready.
    pub(crate) overview_held: Option<Duration>,
}

/// The moments after the compositor served in `said`, a console's plain
/// text: every stamped line after the compositor's that it serves
/// ([`SERVING`]), the first of each kind; none where it never said it
/// serves.
pub(crate) fn after_serving(said: &str) -> Option<AfterServing> {
    let mut lines = said
        .lines()
        .filter_map(|line| Some((kernel_time(line)?, line)));
    let (served, _) = lines.find(|(_, line)| line.contains(SERVING))?;
    let others = after_the_bar();
    let panel = unit("panel");
    let mut after = AfterServing::default();
    for (at, line) in lines {
        let since = at.checked_sub(served);
        let first = |moment: &mut Option<Duration>, said: bool| {
            if said && moment.is_none() {
                *moment = since;
            }
        };
        let said_of = |what: &str, unit: &str| {
            line.split_once(what)
                .is_some_and(|(_, rest)| rest.starts_with(unit))
        };
        first(&mut after.panel_starting, said_of(STARTING, &panel));
        first(&mut after.panel_connected, line.contains(PANEL_SERVED));
        first(&mut after.panel_started, said_of(STARTED, &panel));
        if after.revealed.is_none() && line.contains(REVEALED_AT_THE_DEADLINE) {
            after.at_the_deadline = true;
        }
        first(
            &mut after.revealed,
            line.contains(REVEALED) || line.contains(REVEALED_AT_THE_DEADLINE),
        );
        first(&mut after.passage_ended, line.contains(PASSAGE));
        first(
            &mut after.others_starting,
            others.iter().any(|other| said_of(STARTING, other)),
        );
        first(&mut after.overview_held, line.contains(HELD_READY));
    }
    Some(after)
}

/// A moment from the serving on, in seconds to the millisecond, or `-`.
fn moment(at: Option<Duration>) -> String {
    at.map_or_else(
        || "-".to_owned(),
        |at| format!("+{:.3} s", at.as_secs_f64()),
    )
}

/// The span from `from` to `to`, where both were said and in that order.
fn span(from: Option<Duration>, to: Option<Duration>) -> Option<Duration> {
    to?.checked_sub(from?)
}

/// Each moment's name and how it is read, in the order they are said.
type MomentRead = (&'static str, fn(&AfterServing) -> Option<Duration>);

/// How many of [`MOMENTS`] are moments, said of each start; the spans
/// after them are said across starts alone.
const MOMENTS_OF_A_START: usize = 7;

/// The moments and spans said of each start and across starts.
const MOMENTS: [MomentRead; 9] = [
    ("the panel's unit starting", |after| after.panel_starting),
    ("the panel's connection", |after| after.panel_connected),
    ("the panel's unit started", |after| after.panel_started),
    ("the bar revealed", |after| after.revealed),
    ("the passage's end", |after| after.passage_ended),
    ("the first part after the bar starting", |after| {
        after.others_starting
    }),
    ("the overview held ready", |after| after.overview_held),
    (
        "from the panel's unit starting to its connection",
        |after| span(after.panel_starting, after.panel_connected),
    ),
    ("from the panel's connection to the bar revealed", |after| {
        span(after.panel_connected, after.revealed)
    }),
];

impl AfterServing {
    /// The moments in one line, each from the serving on, how the bar was
    /// revealed beside it.
    pub(crate) fn said(&self) -> String {
        let moments: Vec<String> = MOMENTS
            .iter()
            .take(MOMENTS_OF_A_START)
            .map(|(name, read)| format!("{name} {}", moment(read(self))))
            .collect();
        format!(
            "  after serving, by the console's stamps: {}; revealed {}",
            moments.join(", "),
            if self.at_the_deadline {
                "at the handover frame's deadline, no client drawn"
            } else {
                "by a client's surface"
            }
        )
    }
}

/// The spreads of each moment and span across `starts` ([`spread`]), one
/// a line, and how many were revealed at the handover frame's deadline.
pub(crate) fn after_serving_across(starts: &[&AfterServing]) -> String {
    let mut said = String::new();
    for (name, read) in MOMENTS {
        let times: Vec<Duration> = starts.iter().filter_map(|after| read(after)).collect();
        let _ = writeln!(said, "  after serving, {name}: {}", spread(&times, "boots"));
    }
    let late = starts.iter().filter(|after| after.at_the_deadline).count();
    let _ = write!(
        said,
        "  revealed at the handover frame's deadline, no client drawn: {late} of {}",
        starts.len()
    );
    said
}

/// What the units' starts say of the session's start: the compositor's
/// session, the panel, the point after the bar, and each part started
/// after it, by their names.
fn units_read() -> Vec<String> {
    [
        "atomos-desktop.service".to_owned(),
        unit("panel"),
        BAR_POINT.to_owned(),
    ]
    .into_iter()
    .chain(after_the_bar())
    .collect()
}

/// The point of the session's start after its top bar, as the image's
/// desktop module writes it (`atomos_modules::desktop`'s `AFTER_THE_BAR`).
const BAR_POINT: &str = "atomos-desktop-bar.target";

/// A unit's state and the stamps of its last start, by the kernel's
/// monotonic clock: when it left being inactive, and when it became
/// active; none for what did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamps {
    state: String,
    left_inactive: Option<Duration>,
    active: Option<Duration>,
}

/// The stamps of each of `units` as `systemctl show` said them in `said`,
/// by the units' names.
fn stamps_of(said: &str) -> std::collections::BTreeMap<String, Stamps> {
    let stamp = |value: &str| {
        value
            .parse::<u64>()
            .ok()
            .filter(|micros| *micros > 0)
            .map(Duration::from_micros)
    };
    said.split("\n\n")
        .filter_map(|block| {
            let field = |name: &str| {
                block
                    .lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            };
            Some((
                field("Id")?.to_owned(),
                Stamps {
                    state: field("ActiveState")?.to_owned(),
                    left_inactive: stamp(field("InactiveExitTimestampMonotonic")?),
                    active: stamp(field("ActiveEnterTimestampMonotonic")?),
                },
            ))
        })
        .collect()
}

/// The stamps of the session's units ([`units_read`]) on the machine
/// reached through `port` as root by `root`'s key, each said.
fn stamps(port: u16, root: &Path, what: &str) -> std::collections::BTreeMap<String, Stamps> {
    let said = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=Id,ActiveState,InactiveExitTimestampMonotonic,\
             ActiveEnterTimestampMonotonic {}",
            units_read().join(" ")
        ),
    );
    let read = stamps_of(&said);
    let at = |stamp: Option<Duration>| moment(stamp).replace('+', "@");
    for (unit, stamps) in &read {
        println!(
            "{READ} {what}: {unit} {}, started {} active {}",
            stamps.state,
            at(stamps.left_inactive),
            at(stamps.active)
        );
    }
    read
}

/// The session's unit started again on the machine reached through `port`
/// as root by `root`'s key, and waited for until each part after the bar
/// was started by it -- the journal's word of each, within `within`.
fn session_started_again(port: u16, root: &Path, within: Duration) {
    let since = machine_now(port, root);
    as_root(
        port,
        root,
        "systemctl restart --no-block atomos-desktop.service",
    );
    for unit in after_the_bar() {
        let _ = said_in_the_journal(
            port,
            root,
            since,
            &format!("systemd[1]: Starting {unit} - "),
            within,
        );
    }
}

/// The panel's unit laid over by `drop_in`, its `[Service]` section's
/// lines, in the runtime's drop-in directory -- none for the unit as the
/// image writes it --, and systemd told. A drop-in that fails the panel's
/// start is said first on the console ([`FAILED_ON_PURPOSE_FROM`]), so
/// that the failures it causes are told apart from any other
/// ([`but_the_panel_failed_on_purpose`]).
fn panel_laid(port: u16, root: &Path, drop_in: Option<&str>) {
    let directory = format!("/run/systemd/system/{}.d", unit("panel"));
    let laid = drop_in.map_or_else(String::new, |lines| {
        format!(
            "systemd-cat -t atomos-test -p notice echo '{FAILED_ON_PURPOSE_FROM}' && mkdir -p \
             {directory} && printf '[Service]\\n{lines}\\n' > {directory}/{DROP_IN} && "
        )
    });
    as_root(
        port,
        root,
        &format!("rm -f {directory}/{DROP_IN} && {laid}systemctl daemon-reload"),
    );
}

/// The drop-in's file name.
const DROP_IN: &str = "50-barbeside.conf";

/// What the test says on the console as it lays a drop-in that fails the
/// panel's start ([`panel_laid`]).
const FAILED_ON_PURPOSE_FROM: &str = "the start of the panel is failed on purpose from here";

/// What it says once the panel is as the image is again and its session
/// started anew ([`as_the_image_is`]): no start of the panel that failed on
/// purpose is left to end.
const FAILED_ON_PURPOSE_TO: &str = "the start of the panel is failed on purpose no more";

/// The panel's unit as the image writes it, on the machine reached through
/// `port` as root by `root`'s key, its session started again
/// ([`session_started_again`], within `within`), and said on the console
/// ([`FAILED_ON_PURPOSE_TO`]).
fn as_the_image_is(port: u16, root: &Path, within: Duration) {
    panel_laid(port, root, None);
    session_started_again(port, root, within);
    as_root(
        port,
        root,
        &format!("systemd-cat -t atomos-test -p notice echo '{FAILED_ON_PURPOSE_TO}'"),
    );
}

/// A panel that never draws, as systemd sees one: its program replaced by
/// one that says nothing and runs on -- a start that never tells
/// `READY=1` --, its start bound shortened to what the test waits for
/// (`TimeoutStartSec=`), the image's being sized for a slow disk.
const NEVER_DRAWS: &str = "ExecStart=\\nExecStart=/usr/bin/sleep infinity\\nTimeoutStartSec=10s";

/// A panel that fails at once at every start: its compositor's socket one
/// that is not there.
const FAILS_AT_ONCE: &str = "Environment=WAYLAND_DISPLAY=/nonexistent/atomos-barbeside/wayland";

/// The span from `from` to `to` of two units' stamps, in seconds; where
/// either is not stamped, the test fails naming both.
fn stamped_span(from: Option<Duration>, to: Option<Duration>, what: &str) -> f64 {
    match (from, to) {
        (Some(from), Some(to)) => to.as_secs_f64() - from.as_secs_f64(),
        _ => panic!("{what}: not stamped ({from:?}, {to:?})"),
    }
}

/// The panel's start bound as the machine reached through `port` says it
/// (`TimeoutStartUSec`), in seconds: the longest the parts after the bar
/// wait for it, the point after the bar having no patience of its own.
fn panel_bound(port: u16, root: &Path) -> f64 {
    span_of(
        port,
        root,
        &unit("panel"),
        "org.freedesktop.systemd1.Service TimeoutStartUSec",
    )
}

/// At the boot of the machine reached through `port` as root by `root`'s
/// key, read of its journal: the first part after the bar started once the
/// panel said its first frame is committed.
fn the_parts_after_the_bar_waited_for_it_at_the_boot(port: u16, root: &Path) {
    let booted = after_serving(&as_root(
        port,
        root,
        "journalctl -b --no-pager -q -o short-monotonic",
    ))
    .unwrap_or_else(|| panic!("the boot's journal holds no serving"));
    println!("{READ} at the boot, in the journal: {}", booted.said());
    assert!(
        stamped_span(booted.panel_started, booted.others_starting, "at the boot") >= 0.0,
        "a part after the bar started at the boot before the panel's first frame: {booted:?}"
    );
}

/// The parts after the bar wait for its first frame within the panel's
/// start bound, and no longer (block barbeside, speed-r1-1), on the
/// machine reached through `port` as root by `root`'s key:
/// - at the boot: the first part after the bar starts once the panel said
///   its first frame is committed, read of this boot's journal -- the case
///   the starts below cannot show, as the boot queues the point with its
///   first transaction;
/// - the session started again as the image is: each starts once the
///   panel's first frame is committed, the point after the bar reached
///   between;
/// - the panel failing at once: they start at its failure, well within
///   the panel's bound;
/// - the panel never drawing: they start at the panel's bound, not before,
///   and not long after, as its start fails;
/// - the panel started again within a session, never drawing: a part
///   killed meanwhile is back within its own wait and a start, not at the
///   panel's bound.
///
/// The session is started again as the image is at the end.
pub(crate) fn the_parts_after_the_bar_wait_for_it_within_their_bound(port: u16, root: &Path) {
    let within = Timeout::Start.duration();
    let panel = unit("panel");
    let session = "atomos-desktop.service";
    the_parts_after_the_bar_waited_for_it_at_the_boot(port, root);
    // As the image is.
    as_the_image_is(port, root, within);
    let bound = panel_bound(port, root);
    println!("{READ} the panel's start bound, the parts' longest wait: {bound:.3} s");
    let read = stamps(port, root, "as the image is");
    let reached = read[BAR_POINT].active;
    assert!(
        stamped_span(read[&panel].active, reached, "the panel ready to the point") >= 0.0,
        "the point after the bar was reached before the panel's first frame: {read:?}"
    );
    for part in after_the_bar() {
        assert!(
            stamped_span(reached, read[&part].left_inactive, &part) >= 0.0,
            "{part} started before the point after the bar: {read:?}"
        );
    }
    // The panel failing at once.
    panel_laid(port, root, Some(FAILS_AT_ONCE));
    session_started_again(port, root, within);
    let read = stamps(port, root, "the panel failing at once");
    let released = stamped_span(read[session].active, read[BAR_POINT].active, "the point");
    println!("{READ} the panel failing at once: the parts released {released:.3} s after serving");
    assert!(
        released < bound,
        "the parts were held to the panel's bound by a panel that failed at once: {read:?}"
    );
    // The panel never drawing.
    panel_laid(port, root, Some(NEVER_DRAWS));
    let bound = panel_bound(port, root);
    session_started_again(port, root, within);
    let read = stamps(port, root, "the panel never drawing");
    for part in after_the_bar() {
        let held = stamped_span(read[session].active, read[&part].left_inactive, &part);
        println!(
            "{READ} the panel never drawing, its bound {bound:.3} s: {part} started {held:.3} s \
             after serving"
        );
        assert!(
            held >= bound && held < 2.0 * bound,
            "{part} was not held to the panel's bound of {bound:.3} s, {held:.3} s: {read:?}"
        );
    }
    assert_eq!(
        read[BAR_POINT].state, "active",
        "the point reached as the panel's start failed: {read:?}"
    );
    a_part_started_again_waits_for_no_panel_start(port, root, bound);
    // As the image is, again.
    as_the_image_is(port, root, within);
}

/// Within a session on the machine reached through `port` as root by
/// `root`'s key, the panel started again never drawing, its start bound
/// `bound` s: the switcher killed meanwhile is back within its own wait and
/// a start, not at the panel's bound.
fn a_part_started_again_waits_for_no_panel_start(port: u16, root: &Path, bound: f64) {
    let within = Timeout::Start.duration();
    let panel = unit("panel");
    as_the_image_is(port, root, within);
    panel_laid(port, root, Some(NEVER_DRAWS));
    let since = machine_now(port, root);
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGKILL --kill-whom=main {panel}"),
    );
    let _ = said_in_the_journal(
        port,
        root,
        since,
        &format!("systemd[1]: Starting {panel} - "),
        within,
    );
    let switcher = unit("switcher");
    let wait = next_wait(port, root, &switcher);
    let since = machine_now(port, root);
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGKILL --kill-whom=main {switcher}"),
    );
    // From systemd's own word of the kill, as an ssh login to ask for it
    // may take seconds on a loaded machine.
    let killed = said_in_the_journal(
        port,
        root,
        since,
        &format!("systemd[1]: {switcher}: Sent signal SIGKILL to main process "),
        within,
    );
    let back = said_in_the_journal(
        port,
        root,
        killed,
        &format!("systemd[1]: Started {switcher} - "),
        within,
    ) - killed;
    let read = stamps(port, root, "the panel started again, never drawing");
    println!(
        "{READ} the panel started again, never drawing: {switcher} killed, back after {back:.3} \
         s, its wait {wait:.3} s"
    );
    // Back within its own wait and a start -- a quarter of the panel's
    // bound --, while the panel's start is under way: one that waited for
    // that start would come back near the panel's bound.
    assert!(
        back < wait + bound / 4.0,
        "{switcher} waited for the panel's start: back after {back:.3} s, its own wait \
         {wait:.3} s: {read:?}"
    );
    assert_eq!(read[&switcher].state, "active", "{read:?}");
}

/// The console `said` without the panel's starts the bar's breakers fail
/// on purpose: since the panel tells systemd it is ready once its first
/// frame is committed, a panel made to fail at once or never to draw failed
/// to start. Those alone are left out: the panel's failed starts between a
/// [`FAILED_ON_PURPOSE_FROM`] the test said and the next
/// [`FAILED_ON_PURPOSE_TO`]; every other failed start stays, the panel's
/// among them.
pub(crate) fn but_the_panel_failed_on_purpose(said: &str) -> String {
    let panel = unit("panel");
    let mut on_purpose = false;
    said.lines()
        .filter(|line| {
            if line.contains(FAILED_ON_PURPOSE_FROM) {
                on_purpose = true;
            } else if line.contains(FAILED_ON_PURPOSE_TO) {
                on_purpose = false;
            }
            let failed = line.contains("Failed to start ")
                && (line.contains(&panel) || line.trim_end().ends_with(", its panel."));
            !(on_purpose && failed)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// How fast QEMU lets the boot disk be read and written while the bar is
/// read on a slow disk (speed-r17-3): 4 MiB and 60 operations a second.
const SLOW_DISK: (u64, u64) = (4 * 1024 * 1024, 60);

/// The boot disk held to `bytes` and `operations` a second -- nought for
/// no bound -- by QMP's `block_set_io_throttle` through `monitor`, on the
/// device `query-block` names for the drive `disk0`, the boot disk's (the
/// first block of the list is the firmware's flash).
fn throttled(monitor: &mut atomos_qemu::monitor::Qmp, (bytes, operations): (u64, u64)) {
    let blocks = monitor
        .asked(r#"{"execute":"query-block"}"#)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let listed: atomos_json::Value = atomos_json::from_str(&blocks)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let device = listed["return"]
        .as_array()
        .and_then(|blocks| {
            blocks
                .iter()
                .find(|block| block["device"].as_str() == Some("disk0"))
        })
        .and_then(|block| block["qdev"].as_str())
        .unwrap_or_else(|| panic!("no boot disk in QEMU's blocks: {blocks}"));
    monitor
        .execute(&format!(
            r#"{{"execute":"block_set_io_throttle","arguments":{{"id":"{device}","bps":{bytes},"bps_rd":0,"bps_wr":0,"iops":{operations},"iops_rd":0,"iops_wr":0}}}}"#
        ))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    println!(
        "{READ} the boot disk {device} held to {bytes} bytes and {operations} operations a second"
    );
}

/// The desktop `machine`, reached through `port` as root by `root`'s key,
/// started again in order from a slow disk (speed-r17-3, block barbeside):
/// its boot disk held to [`SLOW_DISK`] before `systemctl reboot`, and let
/// go once each part's unit was started -- the panel's once it said its
/// first frame is committed. The bar comes --
/// the panel's unit started -- and no part's unit failed or was started
/// again: the panel's start bound is not passed, and the parts after the
/// bar start once it is drawn. The moments after serving are said, never
/// held to a bound: such a start runs minutes, and its times vary with the
/// host's load.
pub(crate) fn a_start_from_a_slow_disk_shows_the_bar_and_fails_no_part(
    machine: &atomos_testkit::qemu::Machine,
    port: u16,
    root: &Path,
) {
    let mut monitor = machine
        .monitor()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Started again in place, as a person's machine is, not ended.
    monitor
        .execute(r#"{"execute":"set-action","arguments":{"reboot":"reset"}}"#)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let served = plain(machine.said().console()).matches(SERVING).count();
    throttled(&mut monitor, SLOW_DISK);
    as_root(
        port,
        root,
        "systemd-run --quiet --no-block --on-active=1 systemctl reboot",
    );
    let parts: Vec<String> = ["panel", "overview"]
        .into_iter()
        .map(unit)
        .chain(after_the_bar())
        .collect();
    let started: Vec<String> = parts
        .iter()
        .map(|part| format!("{STARTED}{part}"))
        .collect();
    let said = plain(
        machine
            .waiting_for(
                "the parts' units started on the slow disk",
                Timeout::Scenario.duration(),
                |said| {
                    let said = plain(said.console());
                    said.match_indices(SERVING)
                        .nth(served)
                        .and_then(|(at, _)| said.get(at..))
                        .is_some_and(|after| started.iter().all(|line| after.contains(line)))
                },
            )
            .console(),
    );
    throttled(&mut monitor, (0, 0));
    let started_again = said
        .match_indices(SERVING)
        .nth(served)
        .and_then(|(at, _)| said.get(..at)?.rfind('\n'))
        .and_then(|line| said.get(line..))
        .unwrap_or_default();
    let after = after_serving(started_again).unwrap_or_default();
    println!("{READ} started again from a slow disk\n{}", after.said());
    let shown = as_root(
        port,
        root,
        &format!(
            "systemctl show --property=Id,ActiveState,Result,NRestarts {}",
            parts.join(" ")
        ),
    );
    println!("{READ} the parts started from a slow disk:\n{shown}");
    for part in shown.split("\n\n") {
        for wanted in ["ActiveState=active", "Result=success", "NRestarts=0"] {
            assert!(
                part.lines().any(|line| line == wanted),
                "{wanted}:\n{shown}"
            );
        }
    }
    assert_eq!(shown.matches("Id=").count(), parts.len(), "{shown}");
}

/// A console as speed-r1's lab read it (develop 302e55f72db, machine 2
/// started again), the switcher's and the overview's lines added where they
/// would stand.
#[cfg(test)]
const A_START: &str = "\
[    7.369101] atomos-compositor[579]: serving wayland-1 on Virtual-1, 1280x800 at 74.994 Hz
[    7.448456] systemd[1]: Starting atomos-shell-panel.service - The desktop shell, its panel...
[    7.449000] systemd[1]: Starting atomos-shell-overview.service - The desktop shell, its overview...
[    7.450100] systemd[1]: Starting atomos-shell-switcher.service - The desktop shell, its switcher...
         Starting atomos-shell-panel.service - The desktop shell, its panel...
[  OK  ] Started atomos-shell-panel.service - The desktop shell, its panel.
[    7.709229] systemd[1]: Started atomos-shell-panel.service - The desktop shell, its panel.
[    8.045759] atomos-compositor[579]: the desktop shell's panel is served, process 608 of its unit atomos-shell-panel.service
[    8.307252] atomos-compositor[579]: the desktop shell's panel is served, process 608 of its unit atomos-shell-panel.service
[    8.900000] atomos-compositor[579]: the overview's component is held ready: its first picture drawn unseen
[    9.288187] atomos-compositor[579]: a client's surface is drawn: the screen is revealed
[   10.324671] atomos-compositor[579]: the content was revealed over 758 ms in 3 frames
";

/// Verifies: M22.838. Technique: partition. Oracle: specification.
///
/// A console the lab read: the stamps as the lines say them.
#[test]
fn the_moments_after_serving_are_the_first_stamped_lines_of_each() {
    let after = after_serving(A_START).expect("the compositor served");
    let at = |micros: u64| Some(Duration::from_micros(micros));
    assert_eq!(
        after,
        AfterServing {
            panel_starting: at(79_355),
            panel_connected: at(676_658),
            panel_started: at(340_128),
            revealed: at(1_919_086),
            at_the_deadline: false,
            passage_ended: at(2_955_570),
            others_starting: at(80_999),
            overview_held: at(1_530_899),
        }
    );
    let said = after.said();
    assert!(
        said.contains("the panel's connection +0.677 s")
            && said.ends_with("revealed by a client's surface"),
        "{said}"
    );
}

/// Verifies: M22.838. Technique: boundary. Oracle: specification.
///
/// Nothing said before the serving counts, a start that never served has
/// no moments, and a part's line names its unit whole.
#[test]
fn what_came_before_the_serving_or_of_another_unit_is_no_moment() {
    assert_eq!(
        after_serving("[ 1.0] systemd[1]: Starting atomos-shell-panel.service\n"),
        None
    );
    let said = "\
[ 1.000000] systemd[1]: Starting atomos-shell-panel.service - early
[ 2.000000] atomos-compositor[1]: serving wayland-1 on Virtual-1, 1280x800 at 60 Hz
[ 2.500000] systemd[1]: Starting atomos-shell-panel-other.service - no part
[ 2.600000] systemd[1]: Starting atomos-clipboard-history.service - the history
[ 5.000000] atomos-compositor[1]: no client drew within 3000 ms of the first frame: the screen is revealed as it is
";
    let after = after_serving(said).expect("the compositor served");
    let at = |micros: u64| Some(Duration::from_micros(micros));
    // The panel's one start was said before the serving; the other line
    // names another unit.
    assert_eq!(after.panel_starting, None);
    assert_eq!(after.others_starting, at(600_000));
    assert_eq!(after.revealed, at(3_000_000));
    assert!(after.at_the_deadline);
    assert!(
        after.said().contains("the panel's connection -"),
        "{}",
        after.said()
    );
}

/// Verifies: M22.838. Technique: partition. Oracle: specification.
///
/// One line a moment, the spans where both ends were said, and the count
/// revealed at the deadline.
#[test]
fn the_moments_are_said_across_starts_each_by_its_spread() {
    let first = after_serving(A_START).expect("served");
    let late = AfterServing {
        at_the_deadline: true,
        ..AfterServing::default()
    };
    let said = after_serving_across(&[&first, &late]);
    assert_eq!(said.lines().count(), MOMENTS.len() + 1, "{said}");
    assert!(
        said.contains("from the panel's connection to the bar revealed: 1 boots")
            && said.ends_with("no client drawn: 1 of 2"),
        "{said}"
    );
}

/// Verifies: M22.838. Technique: boundary. Oracle: specification.
///
/// The panel's failed starts before the test said it fails them on
/// purpose, between that and its word that it does no more, the console's
/// shortened line among them, and after, a kill of the panel before them
/// all: what stays is every failure outside the window, the panel's and
/// any other unit's.
#[test]
fn the_panel_s_starts_failed_on_purpose_are_those_the_test_said_it_failed() {
    let said = "\
[    9.1] systemd[1]: Failed to start atomos-shell-panel.service - The desktop shell, its panel.
[   30.0] systemd[1]: atomos-shell-panel.service: Main process exited, code=killed, status=9/KILL
[   40.0] bounded atomos-test[90]: the start of the panel is failed on purpose from here
[   41.0] systemd[1]: Failed to start atomos-shell-panel.service - The desktop shell, its panel.
[FAILED] Failed to start atomos-shell-pan\u{2026}e - The desktop shell, its panel.
[   42.0] systemd[1]: Failed to start atomos-shell-switcher.service - The desktop shell, its switcher.
[   50.0] bounded atomos-test[99]: the start of the panel is failed on purpose no more
[   60.0] systemd[1]: Failed to start atomos-shell-panel.service - The desktop shell, its panel.";
    assert_eq!(
        but_the_panel_failed_on_purpose(said),
        "\
[    9.1] systemd[1]: Failed to start atomos-shell-panel.service - The desktop shell, its panel.
[   30.0] systemd[1]: atomos-shell-panel.service: Main process exited, code=killed, status=9/KILL
[   40.0] bounded atomos-test[90]: the start of the panel is failed on purpose from here
[   42.0] systemd[1]: Failed to start atomos-shell-switcher.service - The desktop shell, its switcher.
[   50.0] bounded atomos-test[99]: the start of the panel is failed on purpose no more
[   60.0] systemd[1]: Failed to start atomos-shell-panel.service - The desktop shell, its panel."
    );
}

// SPDX-License-Identifier: Apache-2.0

//! A desktop machine's person logs out and back in (roadmap M0.200): the
//! session ended as logind ends every session, by its own person's word
//! (logind's `TerminateSession` for her own session, which logind grants
//! the session's own account), with every app of the kit open; the
//! compositor, the session's leader, ended with status 0 after every step
//! of its end, each bounded in itself, the session's scope left without a
//! process, no error said anywhere on the machine; and
//! the person logged in again -- the session's unit starts it anew, the
//! automatic login's stand-in for the greeter (M22.16) -- the compositor
//! serving on the screen once more, which it does only as the card's DRM
//! master, and every app of the kit running and drawing there again.
//!
//! What only a session's end runs -- the compositor's screen given back,
//! its GBM surfaces and device dropped, EGL terminated -- is counted in a
//! measured machine as it runs (`atomos_engine::measured`), with nothing to
//! collect but what the share already holds.
//!
//! Everything the machine said from the logout to the second login is
//! printed, under lines that start [`READ`]: the service manager's word on
//! the session's unit, the compositor's own entries, each with its
//! message, logind's, the person's service manager's, every line of
//! warning or worse, and the session's scope afterwards -- so that a run
//! is read back, not only judged.
//!
//! And the compositor's crash (decision 0361): killed with a window tiled to
//! the left, it is started again by the session's unit, reads the record of
//! the windows' places its person's state directory keeps, and gives the
//! window back tiled ([`the_windows_outlive_the_compositor_s_crash`]).

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_journal::message::Message;
use atomos_journal::message::camera::CAMERA_PORTAL_ABSENT;
use atomos_journal::message::compositor::{
    COMPOSITOR_CLIENTS_LEFT, COMPOSITOR_CLIENTS_LEFT_CONNECTED, COMPOSITOR_CONCEALED_LATE,
    COMPOSITOR_CONTENT_CONCEALED, COMPOSITOR_CONTENT_REVEALED, COMPOSITOR_LAYOUTS_NOT_READ,
    COMPOSITOR_MANAGER_SILENT, COMPOSITOR_PASSAGE_JUDGED, COMPOSITOR_SERVING,
    COMPOSITOR_SESSION_END_NOT_ASKED, COMPOSITOR_SESSION_ENDING, COMPOSITOR_SESSION_STARTED,
    COMPOSITOR_STOPPING,
};
use atomos_palette::BACKGROUND;
use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::Picture;
use atomos_testkit::timeout::Timeout;

use super::booted::tail;
use super::compositor::{self, CompositorEntry, IDENTIFIER};
use super::desktop::{
    OVER, app_units, as_ada, as_ada_until, every_app_stopped, first_screen_that, quoted,
    the_session_s_apps_run,
};
use super::entries;
use super::pooled::as_root;

/// What starts every line that names a part of the readout.
pub(crate) const READ: &str = "READ logout";

/// The session's unit, which logs the person in.
const UNIT: &str = "atomos-desktop.service";

/// The entries the compositor says as its session ends, in the order it
/// does them (`atomos_compositor::ending`), each step any of its messages,
/// with what it then waits for: asked to stop, it conceals its content
/// behind the handover frame (decision 0269), asks the person's manager to
/// end the graphical session, waits for its clients, and exits. Each step
/// is bounded in the compositor itself -- the concealing by
/// `STOP_BOUND_US`, the manager's answer and the clients' leaving by
/// `ending::ASKING` and `ending::ENDING` -- so a run that never gets past
/// one is named by it.
const ENDING_STEPS: [(&[&Message], &str); 4] = [
    (&[&COMPOSITOR_STOPPING], "to be asked to stop"),
    (
        &[&COMPOSITOR_CONTENT_CONCEALED, &COMPOSITOR_CONCEALED_LATE],
        "its content concealed behind the handover frame",
    ),
    (
        &[
            &COMPOSITOR_SESSION_ENDING,
            &COMPOSITOR_SESSION_END_NOT_ASKED,
            &COMPOSITOR_MANAGER_SILENT,
        ],
        "the person's manager's answer to the end of the graphical session",
    ),
    (
        &[
            &COMPOSITOR_CLIENTS_LEFT,
            &COMPOSITOR_CLIENTS_LEFT_CONNECTED,
            &COMPOSITOR_SESSION_END_NOT_ASKED,
            &COMPOSITOR_MANAGER_SILENT,
        ],
        "its clients to leave",
    ),
];

/// What the compositor still waited for, by the first step of its ending
/// that `entries` hold none of ([`ENDING_STEPS`]): its exit once they hold
/// them all. A refusal, or no answer, of the person's manager ends the
/// wait for the clients too: they end with the compositor.
fn waiting_for(entries: &[CompositorEntry]) -> &'static str {
    ENDING_STEPS
        .iter()
        .find(|(steps, _)| {
            !entries
                .iter()
                .any(|entry| steps.iter().any(|step| entry.is(step)))
        })
        .map_or("its exit", |(_, waited)| waited)
}

/// How many entries of `message` the compositors of this boot said, as
/// root reads them.
fn how_many(port: u16, root: &Path, message: &Message) -> usize {
    compositor::read_through(&|script| as_root(port, root, script), &[message]).len()
}

/// The entries the compositor `leader` said after `cursor`, of every
/// message, as root reads them.
fn said_by(port: u16, root: &Path, cursor: &str, leader: u32) -> Vec<CompositorEntry> {
    compositor::written_entries(&as_root(
        port,
        root,
        &compositor::query_where(&format!("--after-cursor='{cursor}' _PID={leader}")),
    ))
}

/// The `short-unix` lines of the compositor's entries of `message` after
/// `cursor`, found by their identity ([`entries`]): a line each, its
/// program named.
fn lines_of(port: u16, root: &Path, cursor: &str, message: &Message) -> Vec<String> {
    let asked = entries::command(
        &format!("--after-cursor='{cursor}' SYSLOG_IDENTIFIER={IDENTIFIER}"),
        &["_PID"],
    );
    entries::instances(&as_root(port, root, &asked), &[message])
        .iter()
        .map(entries::Said::short_unix)
        .collect()
}

/// The person's session as root reads it from logind and the service
/// manager.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Session {
    /// logind's ID of the session.
    id: String,
    /// Its leader, the compositor.
    leader: u32,
    /// Its scope, `session-<id>.scope`.
    scope: String,
    /// The account's user ID.
    uid: u32,
    /// The run of the session's unit the session is of (`InvocationID`).
    invocation: String,
}

/// The value of `key=` in the lines of `said`.
fn value<'a>(said: &'a str, key: &str) -> Option<&'a str> {
    said.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// The session in front on the seat, its leader and scope, and the run of
/// the session's unit, as root reads them; `None` while the seat has no
/// session in front or the unit no run.
fn in_front(port: u16, root: &Path) -> Option<Session> {
    let said = as_root(
        port,
        root,
        &format!(
            "id=$(loginctl show-seat seat0 -p ActiveSession --value); echo \"Id=$id\"; \
             [ -n \"$id\" ] && loginctl show-session \"$id\" -p Leader -p Scope -p User; \
             echo \"Invocation=$(systemctl show -p InvocationID --value {UNIT})\""
        ),
    );
    Some(Session {
        id: value(&said, "Id")?.to_owned(),
        leader: value(&said, "Leader")?.parse().ok()?,
        scope: value(&said, "Scope")?.to_owned(),
        uid: value(&said, "User")?.parse().ok()?,
        invocation: value(&said, "Invocation")?.to_owned(),
    })
}

/// The journal's lines `filter` picks after `cursor`, with each line's
/// time in microseconds of the real-time clock, as root reads them.
fn journal(port: u16, root: &Path, cursor: &str, filter: &str) -> String {
    as_root(
        port,
        root,
        &format!("journalctl --no-pager --quiet -o short-unix --after-cursor='{cursor}' {filter}"),
    )
}

/// The time a `short-unix` line of the journal starts with, in
/// microseconds.
fn stamp(line: &str) -> Option<u64> {
    let (seconds, micros) = line.split_whitespace().next()?.split_once('.')?;
    Some(seconds.parse::<u64>().ok()? * 1_000_000 + micros.parse::<u64>().ok()?)
}

/// Each pair of consecutive lines of the `short-unix` journal `said` more
/// than `micros` apart: where the machine said nothing.
fn silences(said: &str, micros: u64) -> Vec<(&str, &str)> {
    let lines: Vec<&str> = said.lines().filter(|line| stamp(line).is_some()).collect();
    lines
        .windows(2)
        .filter(|pair| {
            stamp(pair[1])
                .zip(stamp(pair[0]))
                .is_some_and(|(after, before)| after.saturating_sub(before) > micros)
        })
        .map(|pair| (pair[0], pair[1]))
        .collect()
}

/// `ada`, with every app of the kit open, logs out of her session on the
/// machine's screen, and is logged in again: what the module says.
pub(crate) fn the_person_logs_out_and_back_in(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
    at: &Path,
) {
    // Every app of the kit open, as a person logs out with her work open.
    let units = app_units();
    as_ada(
        port,
        key,
        &format!("systemctl --user start {}", quoted(&units)),
        "the apps could not be started",
    );
    the_session_s_apps_run(machine, port, key);
    the_camera_warned_once_a_login(machine, port, root);
    let revealed = how_many(port, root, &COMPOSITOR_CONTENT_REVEALED);
    let logout = logged_out_and_in(machine, port, (key, root));
    let said = Readout::read(port, root, &logout, at);
    the_session_ended_cleanly(&logout, &said);
    // The second login: every app of the kit runs again and is drawn.
    the_session_s_apps_run(machine, port, key);
    the_apps_followed_the_compositor(port, root, &logout.cursor);
    the_windows_were_kept(port, key);
    // The second compositor revealed its content through the handover
    // frame, and an app is shown: its window covers some of the
    // background. Not waited still -- the System Monitor, on top where it
    // started last, redraws its graphs each second.
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_CONTENT_REVEALED],
        Timeout::Boot.duration(),
        |entries| entries.len() > revealed,
    );
    assert!(
        said.len() > revealed,
        "the session logged in to again revealed nothing\n{}\n{}",
        compositor::Listing(&said),
        tail(&plain(&machine.said()))
    );
    first_screen_that(
        machine,
        "an app of the session logged in to again",
        |screen| screen.share_of(BACKGROUND, 2) < 0.95,
    );
    the_camera_warned_once_a_login(machine, port, root);
    // Logged out and in again, a round each: each time a compositor of a
    // runtime directory made anew, and every app of the kit runs again for
    // it (M0.203: the second login's apps never started while a watch of
    // the socket's directory missed the new one, measurement 0364).
    for _ in 0..MORE_LOGOUTS {
        let logout = logged_out_and_in(machine, port, (key, root));
        the_session_s_apps_run(machine, port, key);
        the_apps_followed_the_compositor(port, root, &logout.cursor);
    }
}

/// How many times more than the first `ada` logs out and in, each round
/// judged by its apps alone.
const MORE_LOGOUTS: usize = 2;

/// The compositor killed without a word, as a fault or the kernel's
/// out-of-memory killer ends it: the graphical session it never ended is
/// still active in ada's manager, and each app loses its display. The
/// session's unit starts the compositor again, which serves and asks for
/// the session's start, and every app of the kit runs again, for it. The
/// machine's last step: an app started again before the new compositor
/// serves fails to start, said, which no later step is to read as the
/// machine's failure.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_compositor_killed_comes_back_with_every_app(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    let cursor = as_root(port, root, "journalctl -n 0 --show-cursor --quiet");
    let cursor = cursor
        .lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("the journal named no cursor: {cursor}"))
        .trim()
        .to_owned();
    let served = how_many(port, root, &COMPOSITOR_SERVING);
    as_root(
        port,
        root,
        &format!("systemctl kill --signal=SIGKILL {UNIT}"),
    );
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_SERVING],
        Timeout::Boot.duration(),
        |entries| entries.len() > served,
    );
    assert!(
        said.len() > served,
        "no compositor served again after the one killed\n{}\n{}",
        compositor::Listing(&said),
        tail(&plain(&machine.said()))
    );
    println!("{READ} the compositor killed: another serves");
    the_session_s_apps_run(machine, port, key);
    the_apps_followed_the_compositor(port, root, &cursor);
}

/// The places of the person's windows, kept by the compositor in the
/// person's state directory (decision 0361): the directory and its record
/// the person's alone, and every app of the kit open at the logout named
/// in it, read back as JSON -- the record is whole and outlived the
/// logout. Where each window comes back is the compositor's tests' to
/// show (`atomos-compositor`'s `tests/restoration.rs`): the screen here
/// tells no window's place from another's.
fn the_windows_were_kept(port: u16, key: &Path) {
    let said = as_ada(
        port,
        key,
        "cd ~/.local/state/atomos-compositor && stat -c '%U %a %n' . windows.json && cat windows.json",
        "the record of the windows' places could not be read",
    );
    let mut lines = said.lines();
    assert_eq!(lines.next(), Some("ada 700 ."), "{said}");
    assert_eq!(lines.next(), Some("ada 600 windows.json"), "{said}");
    let record: serde_json::Value =
        serde_json::from_str(lines.next().unwrap_or_default()).expect("the record, JSON");
    let kept: Vec<&str> = record["entries"]
        .as_array()
        .expect("the record's entries")
        .iter()
        .filter_map(|entry| entry["identity"]["application"]["app_id"].as_str())
        .collect();
    for app in atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App)
        .filter_map(|app| app.identifier.map(|name| name.word()))
    {
        assert!(kept.contains(&app), "{app} kept no window: {said}");
    }
}

/// Where the compositor keeps the record of the windows' places
/// (decision 0361), from `ada`'s home.
const RECORD: &str = "~/.local/state/atomos-compositor/windows.json";

/// The application ids whose first window the record `said` keeps tiled
/// to the left; none where it is no record.
fn tiled_left(said: &str) -> Vec<String> {
    let Ok(record) = serde_json::from_str::<serde_json::Value>(said.trim()) else {
        return Vec::new();
    };
    record["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|entry| entry["slots"][0]["arrangement"] == "tiled_left")
        .filter_map(|entry| entry["identity"]["application"]["app_id"].as_str())
        .map(str::to_owned)
        .collect()
}

/// The application id of the window the record `said` names focused; none
/// where it names none or is no record.
fn focused(said: &str) -> Option<String> {
    let record = serde_json::from_str::<serde_json::Value>(said.trim()).ok()?;
    record["scene"]["focused"]["identity"]["application"]["app_id"]
        .as_str()
        .map(str::to_owned)
}

/// Whether `screen` shows a window tiled to the left alone: the left half
/// below the top bar covered, the right half the background.
fn tiled_left_alone(screen: &Picture) -> bool {
    let rows = 120..screen.height.min(760);
    let background = |columns: std::ops::Range<usize>| {
        let near = rows
            .clone()
            .flat_map(|row| columns.clone().map(move |column| (row, column)))
            .filter(|(row, column)| {
                screen.pixels[row * screen.width + column]
                    .iter()
                    .zip(BACKGROUND)
                    .all(|(&have, want)| have.abs_diff(want) <= 2)
            })
            .count();
        near * 100 / (rows.len() * columns.len()).max(1)
    };
    let half = screen.width / 2;
    background(40..half - 40) < 5 && background(half + 60..screen.width - 40) > 95
}

/// The compositor's crash, as decision 0361 answers it: the Calculator
/// started -- the claims before close every app --, focused once the
/// record says so of what the person sees, tiled to the left by
/// Super+Left, kept so in the record and drawn so; the compositor killed
/// -- the session's unit starts it again, and every app with it -- and,
/// once it serves again and the apps but the Calculator are stopped, the
/// Calculator drawn tiled to the left again: the new compositor read the
/// record, which no line of the journal since says it could not read or
/// set aside, and gave the window back as it was, and the record still
/// keeps it so. A compositor that read no record, or kept none, would
/// have placed the Calculator anew, floating.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn the_windows_outlive_the_compositor_s_crash(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    const APP: &str = "de.ts13.atomos.Calculator";
    let read = format!("cat {RECORD}");
    // Every app closed first: the step before starts them all again, and a
    // Calculator already running would not take the focus by its start.
    // Their closing holds what the person sees as it was until the next
    // press (decision 0361), so a Shift pressed alone, which asks nothing,
    // lets the record follow the Calculator's focus.
    let _ = every_app_stopped(machine, port, key);
    machine
        .press(&["shift"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada(
        port,
        key,
        &format!("systemctl --user start app-{APP}.service"),
        "the Calculator could not be started",
    );
    as_ada_until(
        port,
        key,
        &read,
        "the record never said the Calculator has the focus",
        |said| focused(said).as_deref() == Some(APP),
    );
    machine
        .press_together(&["meta_l", "left"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let kept = as_ada_until(
        port,
        key,
        &read,
        "the Calculator was not kept tiled to the left after Super+Left",
        |said| tiled_left(said).iter().any(|app| app == APP),
    );
    println!("{READ} the record before the crash: {kept}");
    let _tiled = first_screen_that(
        machine,
        "the Calculator tiled to the left",
        tiled_left_alone,
    );
    let cursor = as_root(port, root, "journalctl -n 0 --show-cursor --quiet");
    let cursor = cursor
        .lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("the journal named no cursor: {cursor}"))
        .trim()
        .to_owned();
    let served = how_many(port, root, &COMPOSITOR_SERVING);
    as_ada(
        port,
        key,
        "kill -KILL \"$(systemctl show -p MainPID --value atomos-desktop.service)\"",
        "the compositor could not be killed",
    );
    let said = compositor::awaited(
        machine,
        (port, root),
        &[&COMPOSITOR_SERVING],
        Timeout::Boot.duration(),
        |entries| entries.len() > served,
    );
    assert!(
        said.len() > served,
        "the compositor killed was not started again\n{}\n{}",
        compositor::Listing(&said),
        tail(&plain(&machine.said()))
    );
    // The session starts every app again with its compositor (M0.203):
    // once they run, all but the Calculator are stopped, so that its window
    // is the one drawn.
    let calculator = atomos_peer::unit::app_unit(APP);
    let others: Vec<String> = the_session_s_apps_run(machine, port, key)
        .into_iter()
        .filter(|unit| *unit != calculator)
        .collect();
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", quoted(&others)),
        "the other apps could not be stopped",
    );
    let _again = first_screen_that(
        machine,
        "the Calculator given back tiled to the left after the compositor's crash",
        tiled_left_alone,
    );
    let record = as_ada(port, key, &read, "the windows' record could not be read");
    println!("{READ} the record after the crash: {record}");
    assert!(
        tiled_left(&record).iter().any(|app| app == APP),
        "the Calculator is not kept tiled after the compositor's crash: {record}"
    );
    let unread = lines_of(port, root, &cursor, &COMPOSITOR_LAYOUTS_NOT_READ);
    assert_eq!(
        unread,
        Vec::<String>::new(),
        "the record was not read after the compositor's crash"
    );
}

/// The portal's bus name, which the Camera's warning that the session bus
/// has no Camera portal (`camera-portal-absent`), as no image has one yet
/// (M22.44), names: how the console, which shows no entry's identity,
/// shows the warning among the Camera's lines.
const PORTAL: &str = "org.freedesktop.portal.Desktop";

/// The Camera's lines on the console, `said`, that name the portal's bus
/// name: its warnings of a missing portal ([`PORTAL`]).
fn unserved(said: &str) -> usize {
    said.lines()
        .filter(|line| line.contains(" atomos-camera[") && line.contains(PORTAL))
        .count()
}

/// The journal's mark of a unit's run started, said by its service manager
/// once the run's start job is done (systemd's `SD_MESSAGE_UNIT_STARTED`).
const STARTED: &str = "MESSAGE_ID=39f53479d3a045ac8e11786248231fbf";

/// The journal's mark of a unit's run ended, however it ended -- stopped,
/// failed or killed with its slice -- said by its service manager as the
/// run is gone ("Consumed ... CPU time", systemd's
/// `SD_MESSAGE_UNIT_RESOURCES`).
const ENDED: &str = "MESSAGE_ID=ae8f7b866b0347b9af31fe1c80b127c0";

/// What the machine's journal recorded this boot of the Camera's warnings
/// that the session bus has no Camera portal -- its entries of
/// `camera-portal-absent`, found by their identity -- and of the runs
/// they fall in: each a time in microseconds of the boot's monotonic clock, which
/// no step of the real-time clock -- the time service's first set among
/// them -- moves ([`monotonic`]).
#[derive(Debug, Default)]
struct Warnings {
    /// Each start of the person's graphical session: a run of the
    /// session's unit ([`UNIT`]), by the system's service manager -- the
    /// automatic login's, the one after a logout, and the one after the
    /// workload was killed and started again (`layers:lower_layers_serve`).
    sessions: Vec<u64>,
    /// Each end of a run of the Camera's unit, by the person's manager.
    ended: Vec<u64>,
    /// Each warning of the Camera's that the session bus has no portal.
    warned: Vec<u64>,
}

impl Warnings {
    /// The record as root reads it from the machine's journal, with the
    /// warnings' own lines.
    fn read(port: u16, root: &Path) -> (Self, Vec<String>) {
        let journal = |matches: &str| {
            as_root(
                port,
                root,
                &format!("journalctl --no-pager --quiet -b -o short-monotonic {matches}"),
            )
        };
        let stamps = |said: &str| -> Vec<u64> { said.lines().filter_map(monotonic).collect() };
        let camera = atomos_programs::CAMERA.identifier.map_or_else(
            || panic!("the Camera has no app ID"),
            |identifier| atomos_peer::unit::app_unit(identifier.word()),
        );
        let warnings = entries::instances(
            &as_root(port, root, &entries::command("-b -p warning..warning", &[])),
            &[&CAMERA_PORTAL_ABSENT],
        );
        let lines: Vec<String> = warnings.iter().map(entries::Said::short_unix).collect();
        let record = Self {
            sessions: stamps(&journal(&format!("{STARTED} UNIT={UNIT}"))),
            ended: stamps(&journal(&format!("{ENDED} USER_UNIT={camera}"))),
            warned: warnings
                .iter()
                .filter_map(|said| said.field("__MONOTONIC_TIMESTAMP")?.parse().ok())
                .collect(),
        };
        (record, lines)
    }
}

/// The time a `short-monotonic` line of the journal starts with, in
/// microseconds since the boot: `[    12.345678] ...`.
fn monotonic(line: &str) -> Option<u64> {
    let (time, _) = line.strip_prefix('[')?.split_once(']')?;
    let (seconds, micros) = time.trim().split_once('.')?;
    Some(seconds.parse::<u64>().ok()? * 1_000_000 + micros.parse::<u64>().ok()?)
}

/// The Camera said that the session bus has no Camera portal once a login
/// (`record`): at most once in each of the person's graphical sessions,
/// exactly once in the last, the one the test looks at; an earlier session
/// where it said nothing only where its Camera's run ended in it -- as the
/// workload killed with the session ends it -- before it spoke. `Ok` names
/// each such session; `Err` says the session that breaks it.
fn once_a_login(record: &Warnings) -> Result<Vec<String>, String> {
    let mut sessions = record.sessions.clone();
    sessions.sort_unstable();
    let Some(&last) = sessions.last() else {
        return Err("the journal names no start of the person's session".to_owned());
    };
    let mut silent = Vec::new();
    for (index, &from) in sessions.iter().enumerate() {
        let to = sessions.get(index + 1).copied().unwrap_or(u64::MAX);
        let within = |at: &&u64| (from..to).contains(*at);
        let session = format!(
            "session {} of {}, from {from} us",
            index + 1,
            sessions.len()
        );
        match record.warned.iter().filter(within).count() {
            1 => {}
            0 if from == last => {
                return Err(format!(
                    "{session}: the Camera did not say the missing portal"
                ));
            }
            0 => match record.ended.iter().find(within) {
                Some(ended) => silent.push(format!(
                    "{session}: the Camera's run ended at {ended} us, before it said the \
                     missing portal"
                )),
                None => {
                    return Err(format!(
                        "{session}: the Camera did not say the missing portal, and its run did \
                         not end in it"
                    ));
                }
            },
            more => {
                return Err(format!(
                    "{session}: the Camera said the missing portal {more} times"
                ));
            }
        }
    }
    Ok(silent)
}

/// The Camera said, once a login and at warning, that the session bus has
/// no Camera portal, naming the portal's bus name ([`once_a_login`]): the
/// last session's line waited for on the console, where the journal
/// forwards it, after the lines of the sessions before it; the record read
/// from the journal by root, and the console's lines held to it.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_camera_warned_once_a_login(machine: &Machine, port: u16, root: &Path) {
    let (before, _) = Warnings::read(port, root);
    let last = before.sessions.iter().max().copied().unwrap_or_default();
    let earlier = before.warned.iter().filter(|at| **at < last).count();
    let said = plain(&machine.waiting_for(
        &format!(
            "the Camera's warning of a missing portal, naming {PORTAL}, {} times",
            earlier + 1
        ),
        Timeout::Boot.duration(),
        |said| unserved(&plain(said)) > earlier,
    ));
    let (record, lines) = Warnings::read(port, root);
    println!(
        "{READ} the Camera's warnings of a missing portal: {record:?}\n{}",
        lines.join("\n")
    );
    assert_eq!(
        record.sessions, before.sessions,
        "a session of the person began while the Camera's warnings were read"
    );
    match once_a_login(&record) {
        Ok(silent) => {
            for session in silent {
                println!("{READ} {session}");
            }
        }
        Err(why) => panic!(
            "the Camera did not say the missing portal once a login: {why}\n{}",
            tail(&said)
        ),
    }
    assert_eq!(
        unserved(&said),
        record.warned.len(),
        "the console and the journal do not say the Camera's warnings alike\n{}",
        tail(&said)
    );
    assert!(
        lines
            .iter()
            .all(|line| line.contains(" atomos-camera[") && line.contains(PORTAL)),
        "a warning of a missing portal is not the Camera's naming the portal"
    );
}

/// The target the compositor's entry that it asked ada's manager to start
/// her session ([`COMPOSITOR_SESSION_STARTED`]) names
/// (`atomos_compositor::starting`).
const STARTS: &str = "atomos-desktop.target";

/// The compositor that served after `cursor` asked ada's manager to start
/// her session (M0.203), and how long after it served her manager started
/// the first app and had them all, printed: the start is the compositor's
/// own word once it serves and its first frame is shown, where a path unit
/// that watched for its socket
/// had started the apps 4.3 and 5.5 s late in two of six runs of
/// 2026-12-22, and never in two of 2026-12-24 (measurement 0364).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_apps_followed_the_compositor(port: u16, root: &Path, cursor: &str) {
    let said = journal(port, root, cursor, "");
    // The journal after the cursor holds this login's alone.
    let served = lines_of(port, root, cursor, &COMPOSITOR_SERVING);
    let served = served.first().map(String::as_str);
    let asked = lines_of(port, root, cursor, &COMPOSITOR_SESSION_STARTED);
    let asked = asked.first().map(String::as_str);
    let first = said
        .lines()
        .find(|line| line.contains("Starting app-") || line.contains("Started app-"));
    let reached = said
        .lines()
        .rfind(|line| line.contains("Reached target atomos-desktop.target"));
    let after = |line: Option<&str>| {
        served
            .and_then(stamp)
            .zip(line.and_then(stamp))
            .map(|(served, then)| then.saturating_sub(served))
    };
    println!(
        "{READ} the apps after the compositor served: the start asked after {:?} us, the first \
         app's start after {:?} us, the session's target reached after {:?} us\n{served:?}\n\
         {asked:?}\n{first:?}\n{reached:?}",
        after(asked),
        after(first),
        after(reached)
    );
    assert!(
        asked.is_some_and(|line| line.contains(STARTS)),
        "the compositor did not say it asked for the session's start of {STARTS}\n{said}"
    );
}

/// A logout and the login after it, as root read them.
struct Logout {
    /// The session logged out of.
    first: Session,
    /// The journal's cursor just before the logout.
    cursor: String,
    /// When the logout was asked, in microseconds of the machine's
    /// real-time clock.
    asked_at: u64,
}

/// Fails the wait of [`logged_out_and_in`] for ada's next session: whether
/// the compositor logged out of exited or still waits, with what the wait
/// asked as it stands -- the session in front, and the entries of serving
/// by their identity alone, with the program the journal names for each.
fn not_logged_in_again(
    machine: &Machine,
    (port, root): (u16, &Path),
    (first, cursor, served): (&Session, &str, usize),
) -> ! {
    let compositor = said_by(port, root, cursor, first.leader);
    let unit = journal(
        port,
        root,
        cursor,
        &format!("_PID=1 UNIT={UNIT} INVOCATION_ID={}", first.invocation),
    );
    let stage = if unit.contains("Main process exited") {
        String::from("the compositor logged out of exited, and no session came again")
    } else {
        format!(
            "the compositor logged out of still waited for {}",
            waiting_for(&compositor)
        )
    };
    let front = in_front(port, root);
    let serving: Vec<String> = entries::instances(
        &as_root(
            port,
            root,
            &format!(
                "{} || true",
                entries::command("-b", &["_EXE", "_COMM", "_PID", "_UID"])
            ),
        ),
        &[&COMPOSITOR_SERVING],
    )
    .iter()
    .map(|said| {
        format!(
            "{} (exe {:?}, comm {:?}, uid {:?})",
            said.short_unix(),
            said.field("_EXE"),
            said.field("_COMM"),
            said.field("_UID")
        )
    })
    .collect();
    let serving = serving.join("\n");
    panic!(
        "ada was not logged in again: {stage}\nin front: {front:?}\nthe compositors \
         served {served} times before the logout, {} times now; every entry of {}:\n\
         {serving}\n{}\n{unit}\n{}",
        how_many(port, root, &COMPOSITOR_SERVING),
        COMPOSITOR_SERVING.name,
        compositor::Listing(&compositor),
        tail(&plain(&machine.said()))
    );
}

/// `ada` logs out of the session in front, the service manager's level
/// raised for it -- it says how a unit's process exited at its debug level
/// alone -- and put back once she is logged in again: the unit's next run,
/// its session in front, and its compositor serving on the screen.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn logged_out_and_in(machine: &Machine, port: u16, (key, root): (&Path, &Path)) -> Logout {
    let first = in_front(port, root).unwrap_or_else(|| {
        panic!(
            "no session of the desktop is in front\n{}",
            tail(&plain(&machine.said()))
        )
    });
    println!("{READ} the session logged out of: {first:?}");
    let level = as_root(port, root, "systemd-analyze log-level");
    let level = level.trim().to_owned();
    let cursor = as_root(
        port,
        root,
        "systemd-analyze log-level debug && journalctl -n 0 --show-cursor --quiet",
    );
    as_ada(
        port,
        key,
        "systemd-analyze --user log-level debug",
        "ada's service manager's level could not be raised",
    );
    let cursor = cursor
        .lines()
        .find_map(|line| line.strip_prefix("-- cursor: "))
        .unwrap_or_else(|| panic!("the journal named no cursor: {cursor}"))
        .trim()
        .to_owned();
    // How often a compositor served so far -- a restart of the session's
    // unit before this step served once more -- so that the second login is
    // its next entry that it serves, not any second one.
    let served = how_many(port, root, &COMPOSITOR_SERVING);
    // The logout: the person's own word to logind, on her own session.
    let asked = as_ada(
        port,
        key,
        &format!("date +%s%6N && loginctl terminate-session {}", first.id),
        "ada could not log out",
    );
    let asked_at: u64 = asked
        .lines()
        .next()
        .and_then(|line| line.trim().parse().ok())
        .unwrap_or_else(|| panic!("the machine's clock was not read: {asked}"));
    let deadline = Instant::now() + Timeout::Boot.duration();
    let second = loop {
        if let Some(now) = in_front(port, root)
            && now.invocation != first.invocation
            && now.id != first.id
            && how_many(port, root, &COMPOSITOR_SERVING) > served
        {
            break now;
        }
        if Instant::now() >= deadline {
            not_logged_in_again(machine, (port, root), (&first, &cursor, served));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): ada's login again asked over ssh every 500 ms; the event it should wait on instead: logind's line of her new session, watched on the serial console as said_times waits"
        )]
        std::thread::sleep(Duration::from_millis(500));
    };
    println!("{READ} the session logged in to again: {second:?}");
    as_root(port, root, &format!("systemd-analyze log-level {level}"));
    as_ada(
        port,
        key,
        &format!("systemd-analyze --user log-level {level}"),
        "ada's service manager's level could not be put back",
    );
    Logout {
        first,
        cursor,
        asked_at,
    }
}

/// Everything the machine said from a logout on, by whom, and what root
/// reads of the session logged out of and of the card: printed as it is
/// read.
struct Readout {
    /// The service manager on the run of the session's unit logged out of.
    unit: String,
    /// The compositor of that session: its entries.
    compositor: Vec<CompositorEntry>,
    /// logind, and the service manager on logind's descriptors.
    logind: String,
    /// The person's processes and her service manager.
    person: String,
    /// The session's scope and leader, and logind's sessions.
    scope: String,
    /// The card's clients, as DRM says them: each open of it, and whether
    /// it is the card's master.
    card: String,
    /// Every line of error or worse anything on the machine said.
    errors: String,
}

impl Readout {
    /// What root reads after `logout`; the whole journal from it on, at
    /// the service managers' debug level, kept in `at` as
    /// `logout-journal.txt`, and every second in which the machine said
    /// nothing printed.
    #[expect(
        clippy::print_stdout,
        reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
    )]
    fn read(port: u16, root: &Path, logout: &Logout, at: &Path) -> Self {
        let Logout { first, cursor, .. } = logout;
        let whole = journal(port, root, cursor, "");
        let kept = at.join("logout-journal.txt");
        std::fs::write(&kept, &whole).expect("the journal kept");
        println!(
            "{READ} the whole journal, {} lines: {}",
            whole.lines().count(),
            kept.display()
        );
        for (before, after) in silences(&whole, 1_000_000) {
            println!("{READ} silent from\n{before}\nuntil\n{after}");
        }
        let unit = journal(
            port,
            root,
            cursor,
            &format!("_PID=1 UNIT={UNIT} INVOCATION_ID={}", first.invocation),
        );
        println!("{READ} the service manager on {UNIT}'s run logged out of\n{unit}");
        let compositor = said_by(port, root, cursor, first.leader);
        println!(
            "{READ} the compositor logged out of\n{}",
            compositor::Listing(&compositor)
        );
        let logind = journal(port, root, cursor, "-u systemd-logind.service");
        println!("{READ} logind\n{logind}");
        let person = journal(port, root, cursor, &format!("_UID={}", first.uid));
        println!("{READ} ada's processes and service manager\n{person}");
        let warned = journal(port, root, cursor, "-p warning");
        println!("{READ} every line of warning or worse\n{warned}");
        let scope = as_root(
            port,
            root,
            &format!(
                "systemctl show -p ActiveState -p SubState {scope}; \
                 if [ -e /proc/{leader} ]; then echo Leader=running; else echo Leader=gone; fi; \
                 loginctl list-sessions --no-legend",
                scope = first.scope,
                leader = first.leader,
            ),
        );
        println!("{READ} afterwards\n{scope}");
        let card = as_root(port, root, "cat /sys/kernel/debug/dri/0/clients");
        println!("{READ} the card's clients\n{card}");
        let errors = journal(port, root, cursor, "-p err");
        Self {
            unit,
            compositor,
            logind,
            person,
            scope,
            card,
            errors,
        }
    }
}

/// The session `logout` left ended as `said` shows: the compositor learnt
/// of the logout, concealed its content as it judged its screen's pace
/// ([`judgments`]), ended the person's
/// graphical session -- every app stopped by its manager -- waited for the
/// apps to leave, and exited with status 0, every step of its end said
/// ([`ENDING_STEPS`]); then [`it_left_nothing`].
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_session_ended_cleanly(logout: &Logout, said: &Readout) {
    let Readout {
        unit,
        compositor,
        person,
        errors,
        ..
    } = said;
    assert_eq!(errors.trim(), "", "the machine said errors at the logout");
    let shown = compositor::Listing(compositor);
    // Every step of its end said, each bounded by the compositor itself.
    assert_eq!(waiting_for(compositor), "its exit", "{shown}");
    // logind's scope is sent SIGTERM and SIGHUP, and the compositor says
    // each it reads, once, wherever it stands among its entries (`asked`).
    assert_eq!(
        asked(compositor),
        ["SIGHUP", "SIGTERM"],
        "the compositor did not say it was asked to stop:\n{shown}"
    );
    assert!(
        compositor::first(compositor, &COMPOSITOR_SESSION_ENDING)
            .is_some_and(|entry| entry.text.contains("graphical-session.target")),
        "the compositor did not end the graphical session:\n{shown}"
    );
    let apps = app_units();
    assert!(
        compositor::first(compositor, &COMPOSITOR_CLIENTS_LEFT).is_some_and(|entry| entry
            .text
            .starts_with(&format!("its {} client(s) left within ", apps.len()))),
        "the session's apps did not all leave the compositor:\n{shown}"
    );
    for unit in apps {
        assert!(
            person.contains(&format!("Stopped {unit}")),
            "{unit} was not stopped by its manager:\n{person}"
        );
    }
    let exited = unit
        .lines()
        .find(|line| line.contains("Main process exited"))
        .unwrap_or_else(|| {
            panic!("the service manager did not say how the compositor exited:\n{unit}")
        });
    // At its debug level the service manager adds how it judged the exit.
    assert!(
        exited.ends_with("Main process exited, code=exited, status=0/SUCCESS (success)"),
        "the compositor did not exit with status 0: {exited}"
    );
    // The time is the reader's, and judged by nothing (CONTRIBUTING §5d
    // rule 45): the compositor draws with the processor on this machine,
    // and its frames take as long as the machine's load lets them. What the
    // compositor controls is judged instead: each step of its end said,
    // bounded by itself, and the concealing drawn in its one frame.
    let took = Duration::from_micros(
        stamp(exited)
            .and_then(|at| at.checked_sub(logout.asked_at))
            .unwrap_or_else(|| panic!("the exit came before the logout: {exited}")),
    );
    println!("{READ} the compositor ended {took:?} after the logout");
    // The concealing judged by the compositor's own reason, not by this
    // machine's speed: drawn at once as it started, in its one frame;
    // judged to fade, through the passage -- or, judged too slow at one of
    // its frames, ended there, in two frames or more.
    let concealed = compositor::first(compositor, &COMPOSITOR_CONTENT_CONCEALED)
        .and_then(|entry| Some(entry.text.split_once(OVER)?.1))
        .unwrap_or_else(|| panic!("the compositor did not say its concealing:\n{shown}"));
    let judged = judgments(compositor);
    for line in &judged {
        println!("{READ} {line}");
    }
    println!("{READ} the content was concealed over {concealed}");
    match judged.as_slice() {
        [started] if started.starts_with(DRAWN_AT_ONCE) => assert_eq!(
            concealed, "0 ms in 1 frames",
            "the concealing took more than its one frame:\n{shown}"
        ),
        [_] => assert!(
            faded_through_the_passage(concealed),
            "the concealing did not fade through the passage:\n{shown}"
        ),
        [started, cut] if started.starts_with(FADES) && cut.starts_with(DRAWN_AT_ONCE) => {
            assert!(
                frames(concealed).is_some_and(|frames| frames >= 2),
                "the concealing was not ended at a frame of its own:\n{shown}"
            );
        }
        _ => panic!(
            "the compositor did not judge its concealing once as it started, and at most once \
             more as a frame ended it:\n{shown}"
        ),
    }
    it_left_nothing(&logout.first, said);
}

/// How the compositor's entry of a passage it judged
/// ([`COMPOSITOR_PASSAGE_JUDGED`]) starts where it judged it too slow for
/// its screen, as it starts or at one of its frames, before why
/// (`atomos_compositor::desktop::handover::Judged`): one message holds both
/// judgments, told apart by their text alone.
const DRAWN_AT_ONCE: &str = "the passage is drawn at once: ";

/// How it starts where it judged one to fade, as it starts.
const FADES: &str = "the passage fades through its ";

/// The texts of the compositor's judgments of its concealing, among its
/// `entries` ([`COMPOSITOR_PASSAGE_JUDGED`]): every judgment after it was
/// first asked to stop, the one as the concealing started first, and the
/// one of a frame that ended it after.
fn judgments(entries: &[CompositorEntry]) -> Vec<&str> {
    entries
        .iter()
        .skip_while(|entry| !entry.is(&COMPOSITOR_STOPPING))
        .filter(|entry| entry.is(&COMPOSITOR_PASSAGE_JUDGED))
        .map(|entry| entry.text.as_str())
        .collect()
}

/// The frames of `concealed`, what the compositor's entry of its
/// concealing ([`COMPOSITOR_CONTENT_CONCEALED`]) says after [`OVER`].
fn frames(concealed: &str) -> Option<u32> {
    concealed
        .split_once(" ms in ")?
        .1
        .strip_suffix(" frames")?
        .parse()
        .ok()
}

/// The signals the compositor said it was asked to stop by, among its
/// `entries` ([`COMPOSITOR_STOPPING`], each naming its signal), sorted:
/// every entry of it, wherever it stands; `-` for one that names none.
/// The two signals need not come together: systemd sends the scope's
/// processes SIGTERM and then SIGHUP, each a signal of its own, and the
/// compositor may read the first before the second is sent -- and, asked,
/// begin concealing, which on a slow screen draws a whole frame before it
/// reads its signals again. So an entry of the concealing may stand
/// between them. A signal said twice, or one not said, stays a failure of
/// the comparison with both once.
fn asked(entries: &[CompositorEntry]) -> Vec<&str> {
    let mut asked: Vec<&str> = compositor::of(entries, &COMPOSITOR_STOPPING)
        .into_iter()
        .map(|entry| {
            entry
                .text
                .split_whitespace()
                .find(|word| word.starts_with("SIG"))
                .unwrap_or("-")
        })
        .collect();
    asked.sort_unstable();
    asked
}

/// Whether `concealed`, what the compositor's entry of its concealing says
/// after [`OVER`], is a fade through the passage: its 200 ms or more, in two frames or more --
/// its start and its end.
fn faded_through_the_passage(concealed: &str) -> bool {
    let passage = atomos_motion::MICROSECONDS / 1000;
    concealed
        .split_once(" ms in ")
        .is_some_and(|(took, _)| took.parse::<i64>().is_ok_and(|took| took >= passage))
        && frames(concealed).is_some_and(|frames| frames >= 2)
}

/// The session `first` left nothing, as `said` shows: its scope holds no
/// process, its leader is gone, logind removed it and gave its card back,
/// and the card is the session in front's alone -- one client, the
/// master, logind's open of it for that session.
fn it_left_nothing(first: &Session, said: &Readout) {
    let Readout {
        logind,
        scope,
        card,
        ..
    } = said;
    assert_eq!(
        (
            value(scope, "ActiveState"),
            value(scope, "SubState"),
            value(scope, "Leader")
        ),
        (Some("inactive"), Some("dead"), Some("gone")),
        "the session logged out of left a process:\n{scope}"
    );
    assert!(
        logind.contains(&format!("Removed session {}.", first.id)),
        "logind did not remove the session:\n{logind}"
    );
    let card_given_back = format!("(session-{}-device-226-0)", first.id);
    assert!(
        logind
            .lines()
            .any(|line| line.contains("Got explicit request to remove fd")
                && line.contains(&card_given_back)),
        "the session's card was not given back:\n{logind}"
    );
    let clients: Vec<(Option<&str>, Option<&str>)> = card
        .lines()
        .skip(1)
        .map(|line| {
            let mut columns = line.split_whitespace();
            (columns.next(), columns.nth(2))
        })
        .collect();
    assert_eq!(
        clients,
        [(Some("systemd-logind"), Some("y"))],
        "the card is not the session in front's alone:\n{card}"
    );
}

/// The compositor's entry that `signal` asked it to stop
/// ([`COMPOSITOR_STOPPING`]), as `atomos_compositor::session` says it.
#[cfg(test)]
fn stopping(signal: &str) -> CompositorEntry {
    CompositorEntry::said(
        &COMPOSITOR_STOPPING,
        &format!("stopping, as {signal} asked"),
    )
}

/// Verifies: the logout's judgment that the compositor said each of
/// logind's two signals once. Technique: examples -- both together, both
/// apart with the concealing between them as a VM read them, one alone,
/// one twice, and the text of the message in an entry of another.
/// Oracle: the signals of the entries of [`COMPOSITOR_STOPPING`], sorted.
#[test]
fn the_signals_that_stop_the_compositor_are_read_wherever_they_stand() {
    // Both together, SIGHUP first, as they are read where both are pending.
    let together = [
        stopping("SIGHUP"),
        stopping("SIGTERM"),
        CompositorEntry::said(
            &COMPOSITOR_CONTENT_CONCEALED,
            "the content was concealed over 200 ms in 3 frames",
        ),
    ];
    assert_eq!(asked(&together), ["SIGHUP", "SIGTERM"]);
    // A run on a VM (2026-12-23): SIGTERM read alone, the concealing drawn
    // at once in a slow frame, SIGHUP read after it.
    let apart = [
        stopping("SIGTERM"),
        CompositorEntry::said(
            &COMPOSITOR_PASSAGE_JUDGED,
            "the passage is drawn at once: a frame of the whole screen takes 438 ms to draw, the \
             median of the last 5, the passage's 200 ms or longer",
        ),
        CompositorEntry::said(
            &COMPOSITOR_CONTENT_CONCEALED,
            "the content was concealed over 0 ms in 1 frames",
        ),
        stopping("SIGHUP"),
    ];
    assert_eq!(asked(&apart), ["SIGHUP", "SIGTERM"]);
    // One alone, or one twice: not both once.
    let alone = [
        stopping("SIGTERM"),
        CompositorEntry::said(&COMPOSITOR_SESSION_ENDING, "stopping, as SIGHUP asked"),
    ];
    assert_eq!(asked(&alone), ["SIGTERM"]);
    let twice = [stopping("SIGTERM"), stopping("SIGHUP"), stopping("SIGTERM")];
    assert_eq!(asked(&twice), ["SIGHUP", "SIGTERM", "SIGTERM"]);
}

/// Verifies: the logout's naming of the step of its ending a compositor
/// is stuck in. Technique: decision table over the steps said, the
/// clients' leaving said either way. Oracle: [`ENDING_STEPS`]' order, its
/// exit past them all.
#[test]
fn the_step_a_compositor_waits_in_is_the_first_it_did_not_say() {
    let concealed = CompositorEntry::said(
        &COMPOSITOR_CONTENT_CONCEALED,
        "the content was concealed over 0 ms in 1 frames",
    );
    let ending = CompositorEntry::said(
        &COMPOSITOR_SESSION_ENDING,
        "the person's graphical session ends: graphical-session.target stops in their service \
         manager",
    );
    assert_eq!(waiting_for(&[]), "to be asked to stop");
    assert_eq!(
        waiting_for(&[stopping("SIGTERM")]),
        "its content concealed behind the handover frame"
    );
    assert_eq!(
        waiting_for(&[stopping("SIGTERM"), concealed.clone()]),
        "the person's manager's answer to the end of the graphical session"
    );
    let ended = [stopping("SIGTERM"), concealed.clone(), ending.clone()];
    assert_eq!(waiting_for(&ended), "its clients to leave");
    for leaving in [
        CompositorEntry::said(
            &COMPOSITOR_CLIENTS_LEFT,
            "its 3 client(s) left within 160 ms",
        ),
        CompositorEntry::said(
            &COMPOSITOR_CLIENTS_LEFT_CONNECTED,
            "1 of its 3 client(s) still connected after 5 s end with the compositor",
        ),
    ] {
        let left = [
            stopping("SIGTERM"),
            concealed.clone(),
            ending.clone(),
            leaving,
        ];
        assert_eq!(waiting_for(&left), "its exit");
    }
    // The text of a step in an entry of another message is no step.
    let prose = [CompositorEntry::said(
        &COMPOSITOR_SERVING,
        "stopping, as SIGTERM asked",
    )];
    assert_eq!(waiting_for(&prose), "to be asked to stop");
}

#[test]
fn a_concealing_fades_through_the_passage_in_its_time_and_two_frames_or_more() {
    assert!(faded_through_the_passage("200 ms in 2 frames"));
    assert!(faded_through_the_passage("1300 ms in 3 frames"));
    // Shorter than the passage, or in one frame: a cut, not a fade.
    assert!(!faded_through_the_passage("199 ms in 3 frames"));
    assert!(!faded_through_the_passage("0 ms in 1 frames"));
    assert!(!faded_through_the_passage("250 ms in 1 frames"));
    // Nothing the compositor says.
    assert!(!faded_through_the_passage("200 ms"));
    assert!(!faded_through_the_passage("a ms in 2 frames"));
    assert!(!faded_through_the_passage("200 ms in two frames"));
}

#[test]
fn the_judgments_of_the_concealing_are_those_after_the_stop_was_asked() {
    // The figures of the desktop image's logout on build13 (2026-12-24):
    // a reveal at the login cut by a late frame, then the concealing judged
    // to fade as it started, by too few whole frames, and drawn at once at
    // a frame that came late.
    let judged = |text: &str| CompositorEntry::said(&COMPOSITOR_PASSAGE_JUDGED, text);
    let entries = [
        judged(
            "the passage is drawn at once: a frame came 812 ms after the one before, the \
             passage's 200 ms or longer",
        ),
        stopping("SIGTERM"),
        judged(
            "the passage fades through its 200 ms: the screen's pace is not known: 2 frame(s) \
             of the whole screen timed, 3 wanted, and 5 of a part, none of which tells it too \
             slow",
        ),
        stopping("SIGHUP"),
        judged(
            "the passage is drawn at once: a frame came 1965 ms after the one before, the \
             passage's 200 ms or longer",
        ),
        CompositorEntry::said(
            &COMPOSITOR_CONTENT_CONCEALED,
            "the content was concealed over 1972 ms in 3 frames",
        ),
        // The text of a judgment in an entry of another message is none.
        CompositorEntry::said(
            &COMPOSITOR_SERVING,
            "the passage is drawn at once: of no message's of the passage",
        ),
    ];
    assert_eq!(
        judgments(&entries),
        [entries[2].text.as_str(), entries[4].text.as_str()]
    );
    assert_eq!(frames("1972 ms in 3 frames"), Some(3));
    assert_eq!(frames("1972 ms"), None);
    assert_eq!(
        judgments(&entries[..1]),
        Vec::<&str>::new(),
        "not asked to stop"
    );
}

#[test]
fn the_camera_s_lines_naming_the_portal_are_counted_as_its_warnings() {
    // Requirement: the console's lines of the Camera's that name the
    // portal's bus name are its warnings of a missing portal; another
    // program's line naming it, and the Camera's other lines, are not.
    // Technique: equivalence. Oracle: the count.
    let said = "[ 1.0] atomos-camera[812]: the session bus has no Camera portal: no connection \
                owns org.freedesktop.portal.Desktop, and the bus can start none\n\
                [ 1.1] atomos-camera[812]: the window's state: unserved\n\
                [ 1.2] dbus-broker[300]: org.freedesktop.portal.Desktop is activatable\n\
                [ 9.0] atomos-camera[915]: the session bus has no Camera portal: no connection \
                owns org.freedesktop.portal.Desktop, and the bus can start none\n";
    assert_eq!(unserved(said), 2);
    assert_eq!(unserved(""), 0);
}

#[test]
fn the_camera_s_warnings_are_judged_once_a_login_by_the_sessions_they_fall_in() {
    // Requirement: the Camera says the missing portal once a login (M22.44),
    // a login being a start of the person's graphical session. Technique:
    // decision table over written records of two sessions, the first ended
    // at 50 us. Oracle: the verdict, and the session it names.
    let record = |ended: &[u64], warned: &[u64]| Warnings {
        sessions: vec![50, 10],
        ended: ended.to_vec(),
        warned: warned.to_vec(),
    };
    // Once in each: nothing to name.
    assert_eq!(once_a_login(&record(&[], &[20, 60])), Ok(Vec::new()));
    // Twice in one login: red, whatever the other says.
    let why = once_a_login(&record(&[], &[20, 30, 60])).expect_err("twice in one");
    assert!(why.starts_with("session 1 of 2, from 10 us: "), "{why}");
    assert!(why.ends_with("2 times"), "{why}");
    // None in the first, its Camera's run ended in it: passes, named.
    let silent = once_a_login(&record(&[40], &[60])).expect("ended before it spoke");
    assert_eq!(silent.len(), 1, "{silent:?}");
    assert!(
        silent[0].starts_with("session 1 of 2, from 10 us: "),
        "{silent:?}"
    );
    // None in the first, its Camera alive -- no end of its run in it: red.
    let why = once_a_login(&record(&[55], &[60])).expect_err("none, the Camera alive");
    assert!(why.ends_with("its run did not end in it"), "{why}");
    // None in the last, the one looked at: red, ended or not.
    let why = once_a_login(&record(&[55], &[20])).expect_err("none in the last");
    assert!(why.starts_with("session 2 of 2, from 50 us: "), "{why}");
    // No session at all: red.
    assert!(once_a_login(&Warnings::default()).is_err());
}

#[test]
fn a_monotonic_line_of_the_journal_is_read_to_its_microsecond() {
    // journalctl -o short-monotonic's lines, as a machine says them.
    assert_eq!(
        monotonic("[   52.388647] gw dbus-daemon[625]: activated"),
        Some(52_388_647)
    );
    assert_eq!(
        monotonic("[12345.000001] gw kernel: x"),
        Some(12_345_000_001)
    );
    // A short-unix line, a continuation or nothing: no time.
    assert_eq!(
        monotonic("1798147695.271842 gw atomos-camera[838]: x"),
        None
    );
    assert_eq!(monotonic("    continued"), None);
    assert_eq!(monotonic("[ a.b] x"), None);
}

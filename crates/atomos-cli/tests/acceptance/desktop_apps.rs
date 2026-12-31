// SPDX-License-Identifier: Apache-2.0

//! The apps of a desktop machine's session as its person uses them (rulebook
//! R22.63): none runs until it is opened -- the session's target wants no
//! app -- and each is opened by its name on the session bus, as a launcher
//! opens it (decision 0239) but with no activation token, the bus starting
//! its unit, its window shown without the focus (R22.88) until the person
//! gives it ([`focused_by_the_person`]); what runs, what
//! ran since a moment, read from the person's service manager and the
//! machine's journal. The steps that use them (roadmap M12.1) are here too:
//! a window gone with its ended process, an alarm that opens the Clocks,
//! and a file opened from Files in its app, which runs in its own unit --
//! apart from the session's start and its pictures ([`super::desktop`]),
//! whose helpers they use.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;
use std::time::{Duration, Instant};

use atomos_palette::BACKGROUND;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_machines::qemu::{Machine, plain};

use super::alarms::CALL;
use super::booted::tail;
use super::desktop::{
    BAR_HEIGHT, LAUNCHER_WAITS, app_identifiers, app_units, as_ada, as_ada_until, below_the_bar,
    came_up_after_the_compositor, every_app_stopped, first_screen_that, held_to_reference, quoted,
    settled, timeless, unit_property, until_logged_in,
};
use super::desktop_logout::{RECORD, focused, monotonic};
use super::desktop_overview::{course, watched};
use super::pooled::as_root;

/// What `ada` asks her service manager of every app unit of the kit: its
/// name and its state, a block each.
fn apps_state() -> String {
    format!(
        "systemctl --user show -p Id -p ActiveState {}",
        quoted(&app_units())
    )
}

/// The units of `said`, [`apps_state`]'s answer, whose state is `wanted`
/// of it, sorted.
fn apps_in(said: &str, wanted: impl Fn(&str) -> bool) -> Vec<String> {
    let mut units: Vec<String> = said
        .split("\n\n")
        .filter_map(|block| {
            unit_property(block, "ActiveState")
                .filter(|state| wanted(state))
                .and(unit_property(block, "Id"))
                .map(str::to_owned)
        })
        .collect();
    units.sort();
    units
}

/// Whether a unit in the state `state` has a process: every state but
/// `inactive` and `failed`, a unit starting or stopping too.
fn runs(state: &str) -> bool {
    !matches!(state, "inactive" | "failed")
}

/// The app units of the kit ([`app_units`]) that `ada`'s service manager
/// runs -- active, or starting or stopping ([`runs`]) -- read in one login,
/// sorted.
pub(crate) fn apps_running(port: u16, key: &Path) -> Vec<String> {
    apps_in(
        &as_ada(
            port,
            key,
            &apps_state(),
            "the apps' state could not be read",
        ),
        runs,
    )
}

/// Waits until no app of the kit runs in `ada`'s session -- each ended, as
/// an app ends with its display -- within an answer's bound
/// ([`as_ada_until`]), which an app started again outlasts, named in the
/// failure; answers the app units her service manager then holds failed,
/// each end it said a failure, sorted.
pub(crate) fn apps_failed_once_none_runs(port: u16, key: &Path) -> Vec<String> {
    let said = as_ada_until(
        port,
        key,
        &apps_state(),
        "an app of the kit still runs, or runs again",
        |said| apps_in(said, runs).is_empty(),
    );
    apps_in(&said, |state| state == "failed")
}

/// The journal's mark of a unit's run beginning, said by its service
/// manager as the start job begins (systemd's `SD_MESSAGE_UNIT_STARTING`):
/// in the journal however briefly the run lasted, and after the manager
/// let the unit go again, as it lets an inactive unit nothing refers to.
pub(crate) const STARTING: &str = "MESSAGE_ID=7d4958e842da4a758f6c1cdc7b36dcc5";

/// What root asks of the compositor that serves now and of every unit
/// started this boot: when the compositor's process started, by the
/// system's service manager, then each start either manager said this
/// boot, a `short-monotonic` line each -- on the one monotonic clock both
/// managers keep -- of which [`started_after`] keeps the apps'.
fn apps_started() -> String {
    format!(
        "systemctl show -p ExecMainStartTimestampMonotonic atomos-desktop.service && \
         journalctl --no-pager --quiet -b -o short-monotonic {STARTING}"
    )
}

/// The units of installed apps whose start `said` -- [`apps_started`]'s
/// answer -- names after `since`, in microseconds of the monotonic clock:
/// each unit whose name is an app's by systemd's convention, as the image
/// names every app's unit and every service reads it back
/// (`atomos_app_id::app_named`) -- an app of the kit or any other the
/// machine installs, one added later with no line here -- started since,
/// whether it runs now or ended again, as an app unit started by no call
/// ends by itself, its `GApplication` service unused for GLib's ten
/// seconds. A name is read without the dots that close the line where the
/// unit has no description. Each once, sorted.
fn started_after(said: &str, since: u64) -> Vec<String> {
    let mut started: Vec<String> = said
        .lines()
        .filter(|line| monotonic(line).is_some_and(|at| at > since))
        .filter_map(|line| {
            line.split_whitespace()
                .map(|word| word.trim_end_matches('.'))
                .find(|word| atomos_app_id::app_named(word).is_some())
                .map(str::to_owned)
        })
        .collect();
    started.sort();
    started.dedup();
    started
}

/// Waits until `ada`'s session's target ([`SESSION_TARGET`]) came up for
/// the compositor that serves now, within an answer's bound
/// ([`as_ada_until`]): the compositor starts it once it serves (roadmap
/// M0.203), and a target comes up only after what it wants has started.
pub(crate) fn the_session_started(port: u16, key: &Path) {
    as_ada_until(
        port,
        key,
        &format!(
            "systemctl show -p ExecMainStartTimestampMonotonic atomos-desktop.service && \
             systemctl --user show -p Id -p ActiveState -p ActiveEnterTimestampMonotonic \
             {SESSION_TARGET}"
        ),
        "the session's target did not come up for the compositor that serves now",
        |said| came_up_after_the_compositor(said) == [SESSION_TARGET],
    );
}

/// No app ran since `ada` logged in: the image's claims answered and she
/// logged in, and her session's target come up for the compositor that
/// serves ([`the_session_started`]), the journal names no start of an
/// installed app's unit this boot ([`started_after`]), held as the exact
/// set, none. Not what
/// runs now: an app unit started with the session but by no call ends by
/// itself, its `GApplication` service unused for GLib's ten seconds, long
/// before the claims are answered, and her manager then lets the unit go
/// -- its start stays in the journal. The session's target wants no app,
/// and an app starts only when it is opened (rulebook R22.63); an app unit
/// started with the session is named in the failure. Read as root with
/// `root`'s key, who reads the whole journal.
pub(crate) fn no_app_ran_since_login(machine: &Machine, port: u16, (key, root): (&Path, &Path)) {
    until_logged_in(machine, port, key);
    the_session_started(port, key);
    let said = as_root(port, root, &apps_started());
    assert_eq!(
        started_after(&said, 0),
        Vec::<String>::new(),
        "apps' units ran in the session logged in to, none opened:\n{said}"
    );
}

/// The person's session's target, which the compositor is told to start
/// once it serves (`--session-target`): where the session's own units are
/// read from ([`the_session_s_own_units_run`]).
const SESSION_TARGET: &str = "atomos-desktop.target";

/// The units `said` names, `systemctl show --value`'s answer for one
/// property or more of one unit or more -- a list of names each, separated
/// by white space, an empty line for one with none -- each once, in the
/// order said.
fn names(said: &str) -> Vec<String> {
    let mut units: Vec<String> = Vec::new();
    for unit in said.split_whitespace() {
        if !units.iter().any(|named| named == unit) {
            units.push(unit.to_owned());
        }
    }
    units
}

/// The session's own units run once `ada` is logged in, held positively
/// beside the apps that do not (rulebook R22.63), each read from the
/// machine's units as the image wrote them -- the one list of them, the
/// image's, none kept here: in her service manager the session's target
/// ([`SESSION_TARGET`]), what it binds and wants (`BindsTo=`, `Wants=`:
/// the graphical session), and what each target of those wants (the
/// session's infrastructure the image links into its `.wants`, the Clocks'
/// alarm service and the Secret Service among them); in the system's, each
/// part of the shell the session's unit upholds (`Upholds=`). Each lists
/// one unit at least. Each unit `active` -- or, for a bus's service
/// (`Type=dbus`), started and ended with success, as such a service ends
/// once idle, the alarm service with no alarm or timer set, and the bus
/// starts it again by its name -- within an answer's bound
/// ([`as_ada_until`]), a unit still starting being no failure yet.
pub(crate) fn the_session_s_own_units_run(port: u16, key: &Path) {
    let listed = |script: &str, what: &str| {
        let said = as_ada(port, key, script, &format!("{what} could not be read"));
        let units = names(&said);
        assert!(!units.is_empty(), "{what} names no unit: {said:?}");
        units
    };
    let bound = listed(
        &format!("systemctl --user show -p BindsTo -p Wants --value {SESSION_TARGET}"),
        "what the session's target binds and wants",
    );
    let targets: Vec<&str> = bound
        .iter()
        .map(String::as_str)
        .filter(|unit| unit.ends_with(".target"))
        .collect();
    let wanted = listed(
        &format!(
            "systemctl --user show -p Wants --value {}",
            targets.join(" ")
        ),
        "what the graphical session wants",
    );
    let parts = listed(
        "systemctl show -p Upholds --value atomos-desktop.service",
        "the parts of the shell the session's unit upholds",
    );
    let mut person = vec![SESSION_TARGET.to_owned()];
    for unit in bound.into_iter().chain(wanted) {
        if !person.contains(&unit) {
            person.push(unit);
        }
    }
    let properties = "-p Id -p Type -p ActiveState -p Result -p ExecMainStartTimestampMonotonic";
    // A blank line between the two managers' outputs, as between two
    // units: each block is one unit's ([`unit_states`]).
    let script = format!(
        "systemctl --user show {properties} {} && echo && systemctl show {properties} {}",
        person.join(" "),
        parts.join(" ")
    );
    let expected = person.len() + parts.len();
    let held = |said: &str| {
        let states = unit_states(said);
        states.len() == expected && not_running(&states).is_empty()
    };
    let said = as_ada_until(
        port,
        key,
        &script,
        "the session's units could not be read",
        held,
    );
    let states = unit_states(&said);
    assert!(
        held(&said),
        "the session's own units do not all run: {:?}\n{said}",
        not_running(&states)
    );
}

/// What a unit's manager said of it: `systemctl show`'s `Id`, `Type`,
/// `ActiveState`, `Result` and `ExecMainStartTimestampMonotonic`, the type
/// and the last two empty where the unit has none (a target), or where
/// they were not asked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnitState<'a> {
    pub(crate) id: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) state: &'a str,
    pub(crate) result: &'a str,
    pub(crate) started: &'a str,
}

/// The units `said` names, a block each, in order: `said` is `systemctl
/// show`'s output for several units, a blank line between two -- between
/// the two managers' outputs too, which [`the_session_s_own_units_run`]'s
/// `echo` keeps apart -- each block read by its keys ([`unit_property`]), as
/// systemd writes a service's `Result` and `ExecMainStartTimestampMonotonic`
/// before its `Id`. A block without an `Id` names no unit.
pub(crate) fn unit_states(said: &str) -> Vec<UnitState<'_>> {
    said.split("\n\n")
        .filter_map(|block| {
            Some(UnitState {
                id: unit_property(block, "Id")?,
                kind: unit_property(block, "Type").unwrap_or_default(),
                state: unit_property(block, "ActiveState").unwrap_or_default(),
                result: unit_property(block, "Result").unwrap_or_default(),
                started: unit_property(block, "ExecMainStartTimestampMonotonic")
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// The units of `states` that do not run, with their states: neither
/// `active`, nor -- for a bus's service (`Type=dbus`), which ends by itself
/// once idle and is started again by its name -- started once and ended
/// with success.
fn not_running<'a>(states: &[UnitState<'a>]) -> Vec<(&'a str, &'a str)> {
    states
        .iter()
        .filter(|unit| {
            let ended_idle = unit.kind == "dbus"
                && unit.state == "inactive"
                && unit.result == "success"
                && unit.started.parse::<u64>().is_ok_and(|at| at > 0);
            unit.state != "active" && !ended_idle
        })
        .map(|unit| (unit.id, unit.state))
        .collect()
}

/// No app ran for the compositor that serves now: the journal names no
/// start of an installed app's unit since the compositor's process started
/// ([`started_after`]), whether it runs now or ended again, held as the
/// exact set, none; `what` says the failure. Read as root with `root`'s
/// key.
pub(crate) fn no_app_ran_for_the_compositor(port: u16, root: &Path, what: &str) {
    let said = as_root(port, root, &apps_started());
    let compositor = unit_property(&said, "ExecMainStartTimestampMonotonic")
        .and_then(|at| at.parse::<u64>().ok())
        .filter(|at| *at > 0)
        .unwrap_or_else(|| panic!("the compositor's start was not read:\n{said}"));
    assert_eq!(
        started_after(&said, compositor),
        Vec::<String>::new(),
        "{what}:\n{said}"
    );
}

/// No app ran in `ada`'s session once its target came up for the
/// compositor that serves now ([`the_session_started`]): held by
/// [`no_app_ran_for_the_compositor`], `what` saying the failure.
pub(crate) fn no_app_ran_once_the_session_started(
    port: u16,
    (key, root): (&Path, &Path),
    what: &str,
) {
    the_session_started(port, key);
    no_app_ran_for_the_compositor(port, root, what);
}

/// No app of the kit runs in `ada`'s session now, held as the exact set,
/// none ([`apps_running`]); `what` says the failure, with the apps that run.
pub(crate) fn no_app_runs(port: u16, key: &Path, what: &str) {
    assert_eq!(apps_running(port, key), Vec::<String>::new(), "{what}");
}

/// The command line that opens each app of `identifiers` as a launcher opens
/// it (decision 0239), but with no activation token -- a login's call is no
/// person's act, and its window shows without the focus (R22.88):
/// `org.freedesktop.Application.Activate` called on its name, which the
/// session bus starts the app's unit for, as the app's file of the session
/// bus names it, and the app, started for the call, shows its window.
/// Each call waits for the app's answer within the start of a program,
/// `Timeout::Start`; one after the other.
pub(crate) fn activations(identifiers: &[&str]) -> String {
    identifiers
        .iter()
        .map(|identifier| {
            format!(
                "busctl --user --timeout={} call {identifier} {} org.freedesktop.Application \
                 Activate 'a{{sv}}' 0",
                Timeout::Start.duration().as_secs(),
                atomos_activation::object_path(identifier)
            )
        })
        .collect::<Vec<_>>()
        .join(" && ")
}

/// How many of `ada`'s logins open apps at once ([`opened`]): the test
/// machine's two processors, each app's start using one, and far below the
/// unauthenticated connections sshd takes from one address at once
/// (`MaxStartups`).
const OPENED_AT_ONCE: usize = 2;

/// The apps `identifiers` opened by `ada` as a launcher opens them
/// ([`activations`]), [`OPENED_AT_ONCE`] logins of hers at once, each
/// opening its share one after the other: each window shown once it is
/// drawn. Each start is the app's own since none starts at login, so they
/// share the machine's processors rather than wait on each other.
pub(crate) fn opened(port: u16, key: &Path, identifiers: &[&str]) {
    let shares: Vec<Vec<&str>> = (0..OPENED_AT_ONCE)
        .map(|share| {
            identifiers
                .iter()
                .skip(share)
                .step_by(OPENED_AT_ONCE)
                .copied()
                .collect()
        })
        .filter(|share: &Vec<&str>| !share.is_empty())
        .collect();
    // The logins run on threads the test's record does not follow, so their
    // time is marked here as the programs' it is.
    let _logins = atomos_testkit_machines::evidence::phase(
        atomos_testkit_machines::evidence::Phase::Program,
        "ssh, the apps opened by two logins at once",
    );
    std::thread::scope(|scope| {
        for share in &shares {
            scope.spawn(move || {
                as_ada(
                    port,
                    key,
                    &activations(share),
                    &format!("{share:?} could not be opened"),
                );
            });
        }
    });
}

/// The shown window of the app `identifier` given the keyboard's focus as
/// a person gives it (the rulebook's R22.88), by the application switcher:
/// Shift alone pressed first, so that the compositor's record of what the
/// person sees follows the windows again (decision 0361) -- it holds still
/// from a window's closing until her next press -- and the window waited
/// for among those the record says open; then Shift+Alt+Tab, which chooses
/// the least recently used application, as a window shown on no ground of
/// the focus is (the compositor stacks it beneath and lists it last); and
/// the record waited for until it says the window has the focus. An app
/// opened by its name on the session bus ([`opened`], [`activations`])
/// shows its window without the focus: no activation token comes with such
/// a call, as none comes with a program's in the background.
pub(crate) fn focused_by_the_person(machine: &Machine, port: u16, key: &Path, identifier: &str) {
    let read = format!("cat {RECORD} 2>/dev/null; true");
    machine
        .press(&["shift"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &read,
        &format!("the record never said a window of {identifier} open"),
        |said| open_in(said).iter().any(|app| app == identifier),
    );
    machine
        .press_together(&["shift", "alt", "tab"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &read,
        &format!("the record never said {identifier} has the focus"),
        |said| focused(said).as_deref() == Some(identifier),
    );
}

/// The application ids of the windows the compositor's record `said`
/// names open; none where it is no record.
pub(crate) fn open_in(said: &str) -> Vec<String> {
    let Ok(record) = atomos_json::from_str::<atomos_json::Value>(said.trim()) else {
        return Vec::new();
    };
    record["scene"]["open"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|held| held["identity"]["application"]["app_id"].as_str())
        .map(str::to_owned)
        .collect()
}

/// Every app of the kit open, as a person opens her work: the image's
/// claims answered and `ada` logged in first, each app that does not run
/// opened by its name on the session bus as a launcher opens it
/// ([`opened`]), the bus starting it by its unit -- one that runs is left
/// as it is, as Files would open one more window for another activation;
/// then each running for the compositor that serves now
/// ([`the_apps_opened_run`]). Their units.
pub(crate) fn every_app_opened(machine: &Machine, port: u16, key: &Path) -> Vec<String> {
    until_logged_in(machine, port, key);
    let running = apps_running(port, key);
    let closed: Vec<&str> = app_identifiers()
        .into_iter()
        .filter(|identifier| !running.contains(&atomos_app_id::app_unit(identifier)))
        .collect();
    if !closed.is_empty() {
        opened(port, key, &closed);
    }
    let units = app_units();
    the_apps_opened_run(port, key, &units);
    units
}

/// Each app of `units`, opened, running for the compositor that serves
/// now: active, and come up after the compositor's process started -- an
/// app still active from a compositor before it is none of this one's
/// (roadmap M0.203). Read once: an app opened by [`opened`] answered its
/// activation, which it does only once it owns its name on the session
/// bus and has opened the display in its start, so that no app opened is
/// still starting or yet to fail on the display.
fn the_apps_opened_run(port: u16, key: &Path, units: &[String]) {
    let said = as_ada(
        port,
        key,
        &format!(
            "systemctl show -p ExecMainStartTimestampMonotonic atomos-desktop.service && \
             systemctl --user show -p Id -p ActiveState -p ActiveEnterTimestampMonotonic {}",
            quoted(units)
        ),
        "the apps' units could not be read",
    );
    let up = came_up_after_the_compositor(&said);
    let missing: Vec<&String> = units
        .iter()
        .filter(|unit| !up.contains(&unit.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "the apps opened {missing:?} do not run for the compositor that serves now:\n{said}"
    );
}

#[test]
fn a_session_unit_runs_where_systemd_says_it_active_or_ended_idle_and_any_other_is_named() {
    // Verifies: R22.63. Technique: equivalence classes of systemd's
    // `Type`, `ActiveState` and `Result`: active; activating; inactive; a
    // bus's service, which ends once idle, ended with success after its
    // start, ended with a failure, and never started; a service of another
    // type ended with success; two managers' outputs, the blank line
    // between them; each service's `Type`, `Result` and start written
    // before its `Id`, as systemd writes them. Oracle: specification, the
    // units named.
    let said = "Id=atomos-desktop.target\nActiveState=active\n\n\
                Type=dbus\nResult=success\nExecMainStartTimestampMonotonic=14057585\n\
                Id=atomos-clocks-alarms.service\nActiveState=inactive\n\n\
                Type=dbus\nResult=success\nExecMainStartTimestampMonotonic=14000000\n\
                Id=atomos-secret-service.service\nActiveState=activating\n\n\
                Type=notify\nResult=success\nExecMainStartTimestampMonotonic=9000000\n\
                Id=atomos-shell-panel.service\nActiveState=inactive\n\n\
                Type=notify\nResult=success\nExecMainStartTimestampMonotonic=9100000\n\
                Id=atomos-shell-switcher.service\nActiveState=active\n";
    let states = unit_states(said);
    assert_eq!(states.len(), 5, "{states:?}");
    assert_eq!(
        states[0],
        UnitState {
            id: "atomos-desktop.target",
            kind: "",
            state: "active",
            result: "",
            started: "",
        }
    );
    assert_eq!(states[1].kind, "dbus");
    assert_eq!(
        not_running(&states),
        [
            ("atomos-secret-service.service", "activating"),
            ("atomos-shell-panel.service", "inactive")
        ]
    );
    // The bus's service, failed or never started, does not run either --
    // named by its own block, never by the one after it, which ran.
    for (result, started) in [("exit-code", "14057585"), ("success", "0")] {
        let said = format!(
            "Type=dbus\nResult={result}\nExecMainStartTimestampMonotonic={started}\n\
             Id=atomos-clocks-alarms.service\nActiveState=inactive\n\n\
             Type=dbus\nResult=success\nExecMainStartTimestampMonotonic=14000000\n\
             Id=atomos-secret-service.service\nActiveState=active\n"
        );
        assert_eq!(
            not_running(&unit_states(&said)),
            [("atomos-clocks-alarms.service", "inactive")],
            "{said}"
        );
    }
}

#[test]
fn the_session_s_units_are_read_each_once_in_the_order_said() {
    // Verifies: R22.63. Technique: equivalence classes of what `systemctl
    // show --value` says: two properties of one unit, the second empty;
    // one property of two units, a unit named by both; nothing. Oracle:
    // systemctl(1)'s `--value`, the names.
    assert_eq!(
        names("graphical-session.target\n\n"),
        ["graphical-session.target"]
    );
    assert_eq!(
        names(
            "atomos-clocks-alarms.service atomos-secret-service.service\n\
               atomos-secret-service.service\n"
        ),
        [
            "atomos-clocks-alarms.service",
            "atomos-secret-service.service"
        ]
    );
    assert_eq!(names("\n"), Vec::<String>::new());
}

#[test]
fn an_app_ran_where_the_journal_names_its_unit_s_start_after_the_moment_asked() {
    // Verifies: R22.63. Technique: decision table over what the two
    // managers say: the compositor's process started at 5 s; the
    // Calculator's unit started after it, twice, the Clocks' before it, a
    // unit of no app after it, an app no table of the kit names -- by its
    // unit and by a person's instance of the system's, one with no
    // description -- after it, and the Files never. Oracle: specification
    // (systemd's convention for an app's unit's name), the set.
    let said = "ExecMainStartTimestampMonotonic=5000000\n\
                [    4.900000] desktop systemd[812]: Starting app-de.ts13.atomos.Clocks.service - Clocks...\n\
                [    5.300000] desktop systemd[812]: Starting app-de.ts13.atomos.Calculator.service - Calculator...\n\
                [    5.400000] desktop systemd[812]: Starting other.service - Other...\n\
                [    6.200000] desktop systemd[812]: Starting app-org.example.Notes.service - Notes...\n\
                [    6.300000] desktop systemd[1]: Starting app-org.example.Sketch@1000.service...\n\
                [    7.100000] desktop systemd[812]: Starting app-de.ts13.atomos.Calculator.service - Calculator...\n";
    // Since the boot: every app unit the journal names, once each, sorted.
    assert_eq!(
        started_after(said, 0),
        [
            "app-de.ts13.atomos.Calculator.service",
            "app-de.ts13.atomos.Clocks.service",
            "app-org.example.Notes.service",
            "app-org.example.Sketch@1000.service"
        ]
    );
    // Since the compositor started: all but the Clocks.
    assert_eq!(
        started_after(said, 5_000_000),
        [
            "app-de.ts13.atomos.Calculator.service",
            "app-org.example.Notes.service",
            "app-org.example.Sketch@1000.service"
        ]
    );
    // None ran: the exact set, empty.
    assert_eq!(
        started_after("ExecMainStartTimestampMonotonic=5000000\n", 0),
        Vec::<String>::new()
    );
}

/// The app whose window [`an_ended_app_leaves_no_picture`] ends.
const ENDED_APP: &str = "de.ts13.atomos.Calculator";

/// An app's window leaves the screen once its process ends
/// (REQ-COMPOSITOR-2, roadmap M22.320): the Calculator, alone on the still
/// screen, is stopped first -- `SIGSTOP` to every process of its unit, its
/// connection to the compositor still open -- and its window stays,
/// unchanged, while the screen is looked at for `STILL_FOR` ([`super::desktop`]): the breaker,
/// which shows that a picture still there is seen to stay. Then the unit's
/// processes are killed (`SIGKILL`), and the screen, taken as often as QEMU
/// answers, shows the background it showed before the app within
/// [`Timeout::Answer`], a liveness bound; a window still there then is said
/// with how often the unit had started it again before the kill and says it
/// has now -- never, as an app's unit never starts it again (`Restart=no`,
/// rulebook R22.63) -- so that an app started again is not taken for the old
/// picture. The app is opened as a launcher opens it ([`opened`]), by its
/// name on the session bus. The time from the
/// kill to the first such picture is printed with each picture's time and
/// the share of the screen still the app's, for the reader of the run and
/// judged by nothing: the compositor's frames on a build VM's software
/// rasteriser take up to a second or more, and this test shares its machine
/// -- a person's wait is measured on a quiet machine (CONTRIBUTING.md §5d
/// rule 45), which no measurement has done for this yet. That the picture
/// goes with the first frame after the end is the compositor's tests'
/// (`tests/ended.rs`). The unit is stopped and its failure reset at the
/// end.
pub(crate) fn an_ended_app_leaves_no_picture(machine: &Machine, port: u16, key: &Path) {
    let empty = every_app_stopped(machine, port, key);
    let unit = atomos_app_id::app_unit(ENDED_APP);
    // Opened as a launcher opens it, by its name on the session bus: its
    // unit started alone shows no window (rulebook R22.63).
    opened(port, key, &[ENDED_APP]);
    let _drawn = first_screen_that(machine, ENDED_APP, |shown| {
        shown.share_of(BACKGROUND, 2) < 0.95
    });
    let shown = settled(machine, ENDED_APP);
    as_ada(
        port,
        key,
        &format!("systemctl --user kill --signal=SIGSTOP {unit}"),
        &format!("{ENDED_APP} could not be stopped"),
    );
    let stopped = settled(machine, "the app stopped");
    // Each picture without the bar's clock, which a minute may turn
    // between two of them ([`timeless`]).
    assert_eq!(
        timeless(&stopped).differing(&timeless(&shown), 0),
        Some(0),
        "{ENDED_APP}'s window changed while its process was stopped and its connection open"
    );
    let killed = Instant::now();
    // How often its unit started it again before, read in the kill's own
    // login: what a window seen after the kill is told against.
    let before = as_ada(
        port,
        key,
        &format!(
            "systemctl --user show -p NRestarts --value {unit}; \
             systemctl --user kill --signal=SIGKILL {unit}"
        ),
        &format!("{ENDED_APP} could not be killed"),
    );
    let sent = killed.elapsed();
    let restarts_before = before.lines().next().unwrap_or_default().trim().to_owned();
    let unchanged = timeless(&empty);
    let (taken, gone) = watched(machine, &empty, killed, Timeout::Answer.duration(), |now| {
        timeless(now).differing(&unchanged, 2) == Some(0)
    });
    let at = taken.last().map_or(Duration::ZERO, |(at, _)| *at);
    let seen = if gone {
        "gone from the screen"
    } else {
        "still on the screen"
    };
    println!(
        "an ended app's window: {seen} {}ms after its kill was asked ({}ms until the \
         machine's systemctl returned); the screen's share still the app's: {}",
        at.as_millis(),
        sent.as_millis(),
        course(&taken)
    );
    if !gone {
        // Its unit never starts the app again (`Restart=no`); were it to, a
        // window on the screen might be the new one's: said with the unit.
        let restarted = as_ada(
            port,
            key,
            &format!("systemctl --user show -p NRestarts -p ActiveEnterTimestamp {unit}"),
            &format!("{ENDED_APP}'s unit could not be read"),
        );
        panic!(
            "{ENDED_APP}'s window stayed on the screen {:?} after its processes were killed: \
             {}; its unit had been started again {restarts_before} time(s) before the kill, \
             and says now: {}",
            Timeout::Answer.duration(),
            course(&taken),
            restarted.trim().replace('\n', ", ")
        );
    }
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {unit}; systemctl --user reset-failed {unit}"),
        &format!("{ENDED_APP} could not be stopped"),
    );
}

/// An alarm rung while the Clocks are closed opens them, where no
/// notification server runs in the session to show its Stop and Snooze:
/// the stand-in until the notification daemon's unit in the session
/// (M22.382). The alarm, set through the alarm
/// service's interface to ring two minutes on, rings; the bus starts the
/// Clocks for their name by their unit, and their window -- the ringing
/// page -- is on the screen; then the alarm is stopped and taken away.
pub(crate) fn an_alarm_opens_the_clocks(machine: &Machine, port: u16, key: &Path) {
    let clocks = atomos_app_id::app_unit(atomos_config::schema::desktop::CLOCKS.word());
    let state = |what: &str| {
        as_ada(
            port,
            key,
            &format!("systemctl --user is-active '{clocks}' || true"),
            what,
        )
        .trim()
        .to_owned()
    };
    assert_eq!(
        state("the Clocks' state"),
        "inactive",
        "the Clocks are not closed"
    );
    let empty = settled(machine, "no app on the screen");
    assert!(
        below_the_bar(&empty, BAR_HEIGHT).share_of(BACKGROUND, 2) > 0.99,
        "a window is on the screen"
    );
    let id = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    let at = as_ada(port, key, "date -d '+2 min' '+%-H %-M'", "the time read");
    let (hour, minute) = at
        .trim()
        .split_once(' ')
        .unwrap_or_else(|| panic!("an hour and a minute: {at}"));
    as_ada(
        port,
        key,
        &format!(
            "{CALL} SetAlarm 'a{{sv}}' 9 id s {id} name s Tea hour x {hour} minute x {minute} \
             days ax 7 1 2 3 4 5 6 7 state s ready snooze-minutes x 5 ring-minutes x 5 \
             sound s beep-beep"
        ),
        "the alarm could not be set",
    );
    println!("the alarm rings at {hour}:{minute:0>2}");
    let deadline = Instant::now() + Timeout::Boot.duration();
    while state("the Clocks' state") != "active" {
        assert!(
            Instant::now() < deadline,
            "the Clocks were not opened for the ringing alarm:\n{}",
            as_ada(
                port,
                key,
                "journalctl --user -b -q --no-pager -u atomos-clocks-alarms.service || true",
                "the alarm service's journal",
            )
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Clocks started for the ringing alarm, their unit's state asked over ssh every two seconds; the event it should wait on instead: the unit's start as ada's service manager says it, the JobRemoved signal for it on her session bus, watched by one `busctl --user monitor` over a single ssh session"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
    let alarms = as_ada(port, key, &format!("{CALL} Get"), "the alarms read");
    assert!(
        alarms.contains("\"ringing\""),
        "opened, and the alarm not ringing: {alarms}"
    );
    let opened = loop {
        let shown = settled(machine, "the Clocks");
        if shown.share_of(BACKGROUND, 2) < 0.95 {
            break shown;
        }
        assert!(
            Instant::now() < deadline,
            "the Clocks drew no window\n{}",
            tail(&plain(&machine.said()))
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the Clocks' window drawn, the screen settled again every second until it is not the background; the event it should wait on instead: the display's updates as QEMU sends them -- the framebuffer updates a VNC client of the machine's display is told -- each picture checked as it comes"
        )]
        std::thread::sleep(Duration::from_secs(1));
    };
    println!(
        "the Clocks opened for the ringing alarm: {:.3} of the screen the background",
        opened.share_of(BACKGROUND, 2)
    );
    as_ada(
        port,
        key,
        &format!(
            "{CALL} StopAlarm s {id} && {CALL} RemoveAlarm s {id} && systemctl --user stop '{clocks}'"
        ),
        "the alarm could not be stopped",
    );
}

/// A file opened from Files in its app by D-Bus activation (decisions 0238
/// and 0239): with Files and the Text Editor closed, and a loader variable
/// set in `ada`'s service manager's environment, Files is asked by its own
/// name to show a folder that holds a text file alone, and started by the
/// bus; in its window -- its view given the keyboard as the folder loads --
/// the file is selected and opened, `Ctrl+A` and `Ctrl+O`, as a person
/// opens it, each step held to its reference picture. Files calls the Text
/// Editor's `org.freedesktop.Application.Open`; the bus starts the Text
/// Editor by its own unit, as its file of the session bus names it -- the
/// name's owner runs in that unit, without the loader's variable -- within
/// the 25 s a launcher waits, and the Text Editor shows the file: its
/// session names it, and its window is held to its reference picture -- where
/// the step that passes text between two apps left it, as the compositor
/// gives every window back its place (decision 0361) -- as is the text's own
/// context menu at its first showing, by Shift+F10 (R23.18).
pub(crate) fn a_file_opened_in_files_opens_in_its_app(machine: &Machine, port: u16, key: &Path) {
    const EDITOR: &str = "de.ts13.atomos.TextEditor";
    const FILES: &str = "de.ts13.atomos.Files";
    let editor = atomos_app_id::app_unit(EDITOR);
    let files = atomos_app_id::app_unit(FILES);
    let uri = "file:///home/ada/Opened/note.txt";
    // Every app stopped, so that the screen shows Files and the Text
    // Editor alone. A library no unit of an app may be made to load: the
    // loader's variables are unset in every app's unit (decision 0239).
    every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        "mkdir -p ~/Opened && printf 'Opened from Files\\n' > ~/Opened/note.txt && \
         systemctl --user set-environment LD_PRELOAD=/nonexistent/preloaded.so",
        "the note could not be written",
    );
    let state = as_ada(
        port,
        key,
        &format!("systemctl --user is-active '{editor}' '{files}' || true"),
        "the apps' state",
    );
    assert_eq!(
        state.lines().collect::<Vec<_>>(),
        ["inactive", "inactive"],
        "Files and the Text Editor are not closed"
    );
    // Files, asked by its name to show the folder, started by the bus.
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {FILES} {} org.freedesktop.Application Open \
             'asa{{sv}}' 1 file:///home/ada/Opened 0",
            Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(FILES)
        ),
        "Files was not asked to show the folder",
    );
    // Shown without the focus, as a window an app shows of its own: the
    // person gives it, as the keys pressed to it ask.
    let _ = settled(machine, "Files shown");
    focused_by_the_person(machine, port, key, FILES);
    held_to_reference(machine, "files-folder", &[]);
    // The file selected and opened in Files's window, as a person does.
    held_to_reference(machine, "files-selected", &["ctrl", "a"]);
    let asked = Instant::now();
    machine
        .press_together(&["ctrl", "o"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada_until(
        port,
        key,
        &format!("systemctl --user is-active '{editor}' || true"),
        "Files started no Text Editor",
        |state| state.trim() == "active",
    );
    let answered = asked.elapsed();
    println!(
        "Files opened the note in the Text Editor in {:.1} s, the bus starting it",
        answered.as_secs_f64()
    );
    assert!(
        answered < LAUNCHER_WAITS,
        "Files would have given up on the Text Editor"
    );
    ran_in_its_unit(port, key, EDITOR, &editor);
    let session = format!("~/.local/share/{EDITOR}/session.json");
    as_ada_until(
        port,
        key,
        &format!("cat {session} 2>/dev/null || true"),
        "the Text Editor's session does not name the note",
        |kept| kept.contains(uri),
    );
    held_to_reference(machine, "text-editor-opened", &[]);
    // The text's own context menu, GTK's, opened by Shift+F10 where the
    // text has the focus: its first showing, which GTK pops up as soon as
    // it makes it, held to its reference picture -- whole, its last item
    // as far above its lower edge as its first below its upper one
    // (R23.18) -- and closed by Escape.
    machine
        .press_together(&["shift", "f10"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    held_to_reference(machine, "text-editor-menu", &[]);
    machine
        .press_together(&["esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user unset-environment LD_PRELOAD && \
             systemctl --user stop '{editor}' '{files}'"
        ),
        "the apps could not be stopped",
    );
    let _ = settled(machine, "the apps gone");
}

/// That the app `name` ran in its own unit `unit`: its name owned from it
/// without the loader's variable ([`owned_from_its_unit`]), and its
/// process the app's where a service tells an app by its unit
/// ([`told_by_its_unit`]).
pub(crate) fn ran_in_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    owned_from_its_unit(port, key, name, unit);
    told_by_its_unit(port, key, name, unit);
}

/// That the name `name` is owned from the unit `unit`, as its file of the
/// session bus has the bus start it, and that the loader's variable the
/// step set in the service manager's environment is not in the unit's
/// process (decision 0239's baseline).
pub(crate) fn owned_from_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let owner = as_ada(
        port,
        key,
        &format!("busctl --user status {name}"),
        "the owner of the name",
    );
    assert!(
        owner.lines().any(|line| line == format!("UserUnit={unit}")),
        "the name is not owned from its unit:\n{owner}"
    );
    // The manager's environment holds the variable, and the app's, read
    // from its process, does not.
    let environment = as_ada(
        port,
        key,
        &format!(
            "pid=$(systemctl --user show -P MainPID '{unit}') && [ \"$pid\" -gt 0 ] && \
             systemctl --user show-environment | grep -c '^LD_PRELOAD=' && \
             {{ tr '\\0' '\\n' < /proc/$pid/environ | grep -c '^LD_PRELOAD=' || true; }}"
        ),
        "the app's environment",
    );
    assert_eq!(
        environment.lines().collect::<Vec<_>>(),
        ["1", "0"],
        "the manager's LD_PRELOAD reached {unit}"
    );
}

/// The app's process is the app `name` where a service tells an app by
/// its unit -- the portal, through `atomos-peer` (decision 0227): the
/// image's unit `unit`, read from the process's control group, has the
/// form `atomos_peer::unit` reads as that app's own (decision 0239).
fn told_by_its_unit(port: u16, key: &Path, name: &str, unit: &str) {
    let group = as_ada(
        port,
        key,
        &format!("id -u && cat /proc/$(systemctl --user show -P MainPID '{unit}')/cgroup"),
        "the app's control group",
    );
    let (uid, text) = group
        .split_once('\n')
        .unwrap_or_else(|| panic!("no control group:\n{group}"));
    let uid: u32 = uid
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("{uid}: {}", atomos_error::said(&error)));
    let placement = atomos_peer::unit::read(text, uid);
    assert!(
        matches!(&placement, Ok(Some(placed)) if name.parse::<atomos_app_id::AppId>().is_ok_and(|id| placed.app() == Ok(Some(id)))),
        "{placement:?} of {text}"
    );
}

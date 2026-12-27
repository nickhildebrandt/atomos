// SPDX-License-Identifier: Apache-2.0

//! The apps of a desktop machine's session as its person uses them (rulebook
//! R22.63): none runs until it is opened -- the session's target wants no
//! app -- and each is opened by its name on the session bus, as a launcher
//! opens it (decision 0239), the bus starting its unit; what runs, what
//! ran since a moment, read from the person's service manager and the
//! machine's journal.

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::desktop::{
    app_identifiers, app_units, as_ada, as_ada_until, came_up_after_the_compositor, quoted,
    unit_property, until_logged_in,
};
use super::desktop_logout::monotonic;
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
const STARTING: &str = "MESSAGE_ID=7d4958e842da4a758f6c1cdc7b36dcc5";

/// What root asks of the compositor that serves now and of every app unit
/// of the kit: when the compositor's process started, by the system's
/// service manager, then each start of an app unit `ada`'s manager said
/// this boot, a `short-monotonic` line each -- on the one monotonic clock
/// both managers keep.
fn apps_started() -> String {
    let units: Vec<String> = app_units()
        .iter()
        .map(|unit| format!("USER_UNIT={unit}"))
        .collect();
    format!(
        "systemctl show -p ExecMainStartTimestampMonotonic atomos-desktop.service && \
         journalctl --no-pager --quiet -b -o short-monotonic {STARTING} {}",
        units.join(" ")
    )
}

/// The app units of the kit whose start `said` -- [`apps_started`]'s
/// answer -- names after `since`, in microseconds of the monotonic clock:
/// started since, whether they run now or ended again, as an app unit
/// started by no call ends by itself, its `GApplication` service unused
/// for GLib's ten seconds. Each once, sorted.
fn started_after(said: &str, since: u64) -> Vec<String> {
    let units = app_units();
    let mut started: Vec<String> = said
        .lines()
        .filter(|line| monotonic(line).is_some_and(|at| at > since))
        .filter_map(|line| {
            line.split_whitespace()
                .find(|word| units.iter().any(|unit| unit == word))
                .map(str::to_owned)
        })
        .collect();
    started.sort();
    started.dedup();
    started
}

/// Waits until `ada`'s session's target, `atomos-desktop.target`, came up
/// for the compositor that serves now, within an answer's bound
/// ([`as_ada_until`]): the compositor starts it once it serves (roadmap
/// M0.203), and a target comes up only after what it wants has started.
pub(crate) fn the_session_started(port: u16, key: &Path) {
    as_ada_until(
        port,
        key,
        "systemctl show -p ExecMainStartTimestampMonotonic atomos-desktop.service && \
         systemctl --user show -p Id -p ActiveState -p ActiveEnterTimestampMonotonic \
         atomos-desktop.target",
        "the session's target did not come up for the compositor that serves now",
        |said| came_up_after_the_compositor(said) == ["atomos-desktop.target"],
    );
}

/// No app of the kit ran since `ada` logged in: the image's claims answered
/// and she logged in, and her session's target come up for the compositor
/// that serves ([`the_session_started`]), the journal names no start of an
/// app unit of the kit this boot, held as the exact set, none. Not what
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
        "app units of the kit ran in the session logged in to, none opened:\n{said}"
    );
}

/// The person's units of her session that start with it, and no app's
/// (rulebook R22.63): her session's target, the graphical session it binds,
/// and the session's infrastructure -- the Clocks' alarm service and the
/// Secret Service -- each with whether it ends by itself once idle, as the
/// alarm service does with no alarm or timer set
/// (`atomos-clocks-alarms`'s engine).
const SESSION_UNITS: [(&str, bool); 4] = [
    ("atomos-desktop.target", false),
    ("graphical-session.target", false),
    ("atomos-clocks-alarms.service", true),
    ("atomos-secret-service.service", false),
];

/// The session's own units run once `ada` is logged in, held positively
/// beside the apps that do not: each of [`SESSION_UNITS`] in her service
/// manager, and each part of the shell the session's unit upholds in the
/// system's, `active` -- or, for a unit that ends by itself once idle,
/// started and ended with success -- within an answer's bound
/// ([`as_ada_until`]), a unit still starting being no failure yet. The
/// shell's parts are read from the session's unit, the one list of them, of
/// which there is at least one.
pub(crate) fn the_session_s_own_units_run(port: u16, key: &Path) {
    let upheld = as_ada(
        port,
        key,
        "systemctl show -p Upholds --value atomos-desktop.service",
        "the session's unit could not be read",
    );
    let parts: Vec<&str> = upheld.split_whitespace().collect();
    assert!(
        !parts.is_empty(),
        "the session's unit upholds no part of the shell: {upheld:?}"
    );
    let properties = "-p Id -p ActiveState -p Result -p ExecMainStartTimestampMonotonic";
    // A blank line between the two managers' outputs, as between two
    // units: each block is one unit's ([`unit_states`]).
    let script = format!(
        "systemctl --user show {properties} {} && echo && systemctl show {properties} {}",
        SESSION_UNITS.map(|(unit, _)| unit).join(" "),
        parts.join(" ")
    );
    let idle_ends: Vec<&str> = SESSION_UNITS
        .iter()
        .filter(|(_, ends)| *ends)
        .map(|(unit, _)| *unit)
        .collect();
    let expected = SESSION_UNITS.len() + parts.len();
    let held = |said: &str| {
        let states = unit_states(said);
        states.len() == expected && not_running(&states, &idle_ends).is_empty()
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
        not_running(&states, &idle_ends)
    );
}

/// What a unit's manager said of it: `systemctl show`'s `Id`,
/// `ActiveState`, `Result` and `ExecMainStartTimestampMonotonic`, the last
/// two empty where the unit has none (a target).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnitState<'a> {
    pub(crate) id: &'a str,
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
                state: unit_property(block, "ActiveState").unwrap_or_default(),
                result: unit_property(block, "Result").unwrap_or_default(),
                started: unit_property(block, "ExecMainStartTimestampMonotonic")
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// The units of `states` that do not run, with their states: neither
/// `active`, nor -- for one of `idle_ends` -- started once and ended with
/// success.
fn not_running<'a>(states: &[UnitState<'a>], idle_ends: &[&str]) -> Vec<(&'a str, &'a str)> {
    states
        .iter()
        .filter(|unit| {
            let ended_idle = idle_ends.contains(&unit.id)
                && unit.state == "inactive"
                && unit.result == "success"
                && unit.started.parse::<u64>().is_ok_and(|at| at > 0);
            unit.state != "active" && !ended_idle
        })
        .map(|unit| (unit.id, unit.state))
        .collect()
}

/// No app of the kit ran for the compositor that serves now: the journal
/// names no start of an app unit of the kit since the compositor's process
/// started ([`started_after`]), whether it runs now or ended again, held as
/// the exact set, none; `what` says the failure. Read as root with
/// `root`'s key.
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

/// No app of the kit ran in `ada`'s session once its target came up for
/// the compositor that serves now ([`the_session_started`]): held by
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
/// it (decision 0239): `org.freedesktop.Application.Activate` called on its
/// name, which the session bus starts the app's unit for, as the app's file
/// of the session bus names it, and the app, started for the call, shows
/// its window. Each call waits for the app's answer within the start of a
/// program, `Timeout::Start`; one after the other.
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
    let _logins = atomos_testkit::evidence::phase(
        atomos_test_record::qemu::Activity::Program,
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
        .filter(|identifier| !running.contains(&atomos_peer::unit::app_unit(identifier)))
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
    // `ActiveState` and `Result`: active; activating; inactive; a unit that
    // ends once idle, ended with success after its start, ended with a
    // failure, and never started; two managers' outputs, the blank line
    // between them; each service's `Result` and start written before its
    // `Id`, as systemd writes them. Oracle: specification, the units named.
    let said = "Id=atomos-desktop.target\nActiveState=active\n\n\
                Result=success\nExecMainStartTimestampMonotonic=14057585\n\
                Id=atomos-clocks-alarms.service\nActiveState=inactive\n\n\
                Result=success\nExecMainStartTimestampMonotonic=14000000\n\
                Id=atomos-secret-service.service\nActiveState=activating\n\n\
                Result=success\nExecMainStartTimestampMonotonic=9000000\n\
                Id=atomos-shell-panel.service\nActiveState=inactive\n\n\
                Result=success\nExecMainStartTimestampMonotonic=9100000\n\
                Id=atomos-shell-switcher.service\nActiveState=active\n";
    let states = unit_states(said);
    assert_eq!(states.len(), 5, "{states:?}");
    assert_eq!(
        states[0],
        UnitState {
            id: "atomos-desktop.target",
            state: "active",
            result: "",
            started: "",
        }
    );
    let idle_ends = ["atomos-clocks-alarms.service"];
    assert_eq!(
        not_running(&states, &idle_ends),
        [
            ("atomos-secret-service.service", "activating"),
            ("atomos-shell-panel.service", "inactive")
        ]
    );
    // The idle one, failed or never started, does not run either -- named
    // by its own block, never by the one after it, which ran.
    for (result, started) in [("exit-code", "14057585"), ("success", "0")] {
        let said = format!(
            "Result={result}\nExecMainStartTimestampMonotonic={started}\n\
             Id=atomos-clocks-alarms.service\nActiveState=inactive\n\n\
             Result=success\nExecMainStartTimestampMonotonic=14000000\n\
             Id=atomos-secret-service.service\nActiveState=active\n"
        );
        assert_eq!(
            not_running(&unit_states(&said), &idle_ends),
            [("atomos-clocks-alarms.service", "inactive")],
            "{said}"
        );
    }
}

#[test]
fn an_app_ran_where_the_journal_names_its_unit_s_start_after_the_moment_asked() {
    // Verifies: R22.63. Technique: decision table over what the two
    // managers say: the compositor's process started at 5 s; the
    // Calculator's unit started after it, twice, the Clocks' before it, a
    // unit of no app after it, and the Files never. Oracle: specification,
    // the set.
    let said = "ExecMainStartTimestampMonotonic=5000000\n\
                [    4.900000] desktop systemd[812]: Starting app-de.ts13.atomos.Clocks.service - Clocks...\n\
                [    5.300000] desktop systemd[812]: Starting app-de.ts13.atomos.Calculator.service - Calculator...\n\
                [    5.400000] desktop systemd[812]: Starting other.service - Other...\n\
                [    7.100000] desktop systemd[812]: Starting app-de.ts13.atomos.Calculator.service - Calculator...\n";
    // Since the boot: every app unit the journal names, once each, sorted.
    assert_eq!(
        started_after(said, 0),
        [
            "app-de.ts13.atomos.Calculator.service",
            "app-de.ts13.atomos.Clocks.service"
        ]
    );
    // Since the compositor started: the Calculator alone.
    assert_eq!(
        started_after(said, 5_000_000),
        ["app-de.ts13.atomos.Calculator.service"]
    );
    // None ran: the exact set, empty.
    assert_eq!(
        started_after("ExecMainStartTimestampMonotonic=5000000\n", 0),
        Vec::<String>::new()
    );
}

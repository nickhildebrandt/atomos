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
/// (`atomos_peer::unit::app_named`) -- an app of the kit or any other the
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
                .find(|word| atomos_peer::unit::app_named(word).is_some())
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

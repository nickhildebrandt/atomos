// SPDX-License-Identifier: Apache-2.0

//! The tracing a run of the hardware harness's `app-starts` claim sets up
//! in tracefs bound to the run's life, not to its orderly end (decision
//! 0263's amendment): the run's instance and its probes, named by its
//! process, taken away by the unit that runs the claim once it stopped
//! however -- `ExecStopPost=atomos-hardware-harness sweep`, as `cargo
//! xtask machine verify` starts it on the laptop -- and, where a run had no such
//! unit, by the next claim before it runs. Each run is killed by SIGKILL
//! in the middle of its measurement, once the person's manager starts an
//! app's unit: the app the run opened by its item in the overview's dock,
//! clicked by the harness's placing pointer.
//!
//! On the laptop a run stopped so left its probes enabled, and every frame
//! claim after it ended invalid, its probes refused by tracefs ("Device or
//! resource busy"), until the machine was restarted; here the frame claim
//! after the killed run sets its recording up, and a run of `app-starts`
//! after it opens its first app by the dock and counts its starts, every
//! app's, the Console's among them; then `app-searches` opens an app by
//! its name through the search and says what the search started before
//! Return.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_frametrace::suites::FIRST_PRESENTED;
use atomos_hardware_harness::claims::app_starts::{
    GROUP_PREFIX, INSTANCE_PREFIX, INSTANCES, KPROBE_EVENTS,
};
use atomos_hardware_harness::record::Record;
use atomos_testkit_machines::qemu::Machine;

use super::desktop::{app_units, as_ada, every_app_stopped, quoted};
use super::gestures::{PROGRAM, the_harness_put_on};
use super::login::logged_in_as;
use super::pooled::as_root;

/// The unit the killed run runs in, named as `cargo xtask machine verify` names
/// a claim's.
const UNIT: &str = "atomos-hardware-harness-app-starts";

/// The longest an app's start is waited for once the claim runs, in
/// seconds: the overview given to open before the dock is clicked, and an
/// app's start on a loaded build machine.
const STARTED_WITHIN: u32 = 120;

/// Root's script that waits, within [`STARTED_WITHIN`], until the journal
/// written since `$since` -- seconds of the epoch -- holds the compositor's
/// word of an app's window first presented: the claim has set its tracing
/// up, and reads a start. Not the app's unit's start: a run killed between
/// the click and the window leaves the overview waiting on the launch, and
/// a click in the dock took the keyboard's focus from the search, so that
/// Escape no longer leaves it (a guest showed it so, 2026-12-29, runs 7
/// and 9) -- the shell's to mend, not this test's to step round silently.
fn an_app_started() -> String {
    format!(
        "timeout {STARTED_WITHIN} journalctl --follow --since=@$since --output=cat \
         | grep --max-count=1 --quiet --fixed-strings '{FIRST_PRESENTED}'"
    )
}

/// Root's script that says what tracefs holds of the harness's starts:
/// its instances, then its probes.
fn starts_tracing_listed() -> String {
    format!("ls {INSTANCES}; cat {KPROBE_EVENTS}")
}

/// The harness's `claim`, with its options, asked by root on the machine
/// reached through `port` with `root`'s key: its record, whatever its
/// verdict -- a claim that fails or is invalid ends its program with a
/// status of its own, and a guest's display fails some of a frame claim's
/// runs, which is no matter here.
fn claimed(port: u16, root: &Path, claim: &str) -> Record {
    let (_, said) = logged_in_as("root", port, root, &format!("{PROGRAM} {claim}"));
    the_harness_record(&said)
}

/// What the harness said as `said`, its record.
fn the_harness_record(said: &str) -> Record {
    let record: Record = said
        .lines()
        .find_map(|line| atomos_json::from_str(line).ok())
        .unwrap_or_else(|| panic!("the harness said no record:\n{said}"));
    println!("{}", record.line());
    record
}

/// Holds that `listed` -- what [`starts_tracing_listed`] said -- names no
/// run's instance or probe of the harness's starts.
fn nothing_of_a_run_in(listed: &str, after: &str) {
    assert!(
        !listed.contains(INSTANCE_PREFIX) && !listed.contains(GROUP_PREFIX),
        "{after}, tracefs still holds a run's tracing:\n{listed}"
    );
}

/// A run killed in its unit: the unit's stop takes its tracing away.
fn killed_in_its_unit(port: u16, root: &Path) {
    let said = as_root(
        port,
        root,
        &format!(
            "since=$(date +%s) && systemd-run --quiet --unit={UNIT} \
             --property=RemainAfterExit=yes '--property=ExecStopPost={PROGRAM} sweep' \
             {PROGRAM} app-starts --samples 1 && {} && ls -d {INSTANCES}/{INSTANCE_PREFIX}* \
             && grep --quiet {GROUP_PREFIX} {KPROBE_EVENTS} \
             && systemctl kill --signal=SIGKILL {UNIT} && systemctl stop {UNIT} \
             && systemctl show --property=Result {UNIT}",
            an_app_started()
        ),
    );
    println!("the run killed in its unit:\n{said}");
    assert!(
        said.lines().any(|line| line == "Result=signal"),
        "the run's unit did not end by the kill:\n{said}"
    );
    nothing_of_a_run_in(
        &as_root(port, root, &starts_tracing_listed()),
        "once the killed run's unit stopped",
    );
}

/// A run killed with no unit of its own: its process ID, its tracing
/// left in tracefs.
fn killed_alone(port: u16, root: &Path) -> u32 {
    let said = as_root(
        port,
        root,
        &format!(
            "since=$(date +%s); {PROGRAM} app-starts --samples 1 >/dev/null 2>&1 & run=$!; {}; \
             started=$?; kill -KILL $run; wait $run; echo run=$run started=$started; {}",
            an_app_started(),
            starts_tracing_listed()
        ),
    );
    println!("the run killed alone:\n{said}");
    let run: u32 = said
        .lines()
        .find_map(|line| {
            line.strip_prefix("run=")?
                .strip_suffix(" started=0")?
                .parse()
                .ok()
        })
        .unwrap_or_else(|| {
            panic!("the run killed alone started no app, or its process is not said:\n{said}")
        });
    assert!(
        said.contains(&format!("{INSTANCE_PREFIX}{run}"))
            && said.contains(&format!("{GROUP_PREFIX}{run}/")),
        "the run killed alone left no tracing to take away, so nothing is shown:\n{said}"
    );
    run
}

/// The session a killed run left brought back to the desktop alone: every
/// app stopped, the window the run's click opened among them, then Escape
/// twice for an overview a run left open; where none is, the Escapes go to
/// the desktop. The run is killed once its window is shown
/// ([`an_app_started`]), so that no launch is left waiting.
fn left_as_a_kill_leaves_it(machine: &Machine, port: u16, key: &Path) {
    as_ada(
        port,
        key,
        &format!("systemctl --user stop {}", quoted(&app_units())),
        "the apps could not be stopped",
    );
    machine
        .press(&["esc", "esc"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = every_app_stopped(machine, port, key);
}

/// The hardware harness's `app-starts` killed by SIGKILL in the middle of
/// its measurement on the desktop machine reached through `port` with
/// ada's `key` and root's `root` key, in its unit and with none; then a
/// frame claim and `app-starts` measure, as the module says.
pub(crate) fn a_killed_run_s_tracing_is_taken_away_and_the_next_claims_measure(
    machine: &Machine,
    port: u16,
    (key, root): (&Path, &Path),
) {
    the_harness_put_on(port, root);
    let _ = every_app_stopped(machine, port, key);
    killed_in_its_unit(port, root);
    left_as_a_kill_leaves_it(machine, port, key);
    let run = killed_alone(port, root);
    left_as_a_kill_leaves_it(machine, port, key);
    // The frame claim after it: what the gone run left is taken away first,
    // and its own recording is set up.
    let overview = claimed(port, root, "overview --samples 1");
    let swept = format!(
        "the tracing that app-starts' runs [{run}], gone, left was taken away before the claim"
    );
    assert!(
        overview.evidence.contains(&swept),
        "the frame claim did not take the killed run's tracing away: {:?}",
        overview.evidence
    );
    assert!(
        !overview
            .evidence
            .iter()
            .any(|line| line.contains("of tracefs could not be")),
        "the frame claim's recording was refused by tracefs: {:?}",
        overview.evidence
    );
    nothing_of_a_run_in(
        &as_root(port, root, &starts_tracing_listed()),
        "after the frame claim",
    );
    // And app-starts after it: its first app opened by the dock showed
    // the app's own window, and its starts were counted.
    let _ = every_app_stopped(machine, port, key);
    let starts = claimed(port, root, "app-starts --samples 1");
    assert!(
        starts
            .evidence
            .iter()
            .any(|line| line.ends_with("started once, not counted: a start shows a window")),
        "app-starts' first app, opened by the dock, showed no window of its own: {:?}",
        starts.evidence
    );
    assert!(
        starts
            .measures
            .iter()
            .any(|measure| measure.name.starts_with("starts-") && measure.value >= 1),
        "app-starts counted no start: {:?} {:?}",
        starts.measures,
        starts.evidence
    );
    assert!(
        !starts
            .evidence
            .iter()
            .any(|line| line.starts_with("nothing more is started")),
        "app-starts ended before its last app -- the Console's first tab was once read as the \
         person's app: {:?}",
        starts.evidence
    );
    nothing_of_a_run_in(
        &as_root(port, root, &starts_tracing_listed()),
        "after app-starts",
    );
    // And the search's figure: an app opened by its name says what the
    // search started before Return.
    let _ = every_app_stopped(machine, port, key);
    let searches = claimed(port, root, "app-searches --samples 1");
    assert!(
        searches
            .evidence
            .iter()
            .any(|line| line.contains("through the search, start 1: started ")),
        "app-searches read no start: {:?}",
        searches.evidence
    );
    let _ = every_app_stopped(machine, port, key);
}

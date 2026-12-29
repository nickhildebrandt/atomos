// SPDX-License-Identifier: Apache-2.0

//! systemd's manager asked on a booted machine through atomos's one client
//! of it (`atomos-systemd-client`, D-20261223-0653), by the test daemon's
//! `service-manager` on the machine: each answer held to what systemd's own
//! tools -- `systemctl`, and `busctl` for a timer's times -- and the
//! kernel's control groups read of the same unit on the same machine.
//!
//! Requirement: the client's calls and typed properties answer as systemd
//! does, and a refusal is its type (the systemdclient brief, its QEMU
//! test); a claim that starts a unit after preparing something is judged by
//! a run begun after it (the feedclaimrace brief). Techniques: a
//! differential oracle -- systemd's own tools beside the client -- over the
//! manager's units of each kind; the state transitions of a unit of the
//! test's own: started, frozen, thawed, and refused to a caller without
//! privileges; and the race made certain, a run held under way by a gate
//! the test opens, met by `systemctl start` and by the daemon's `run`.
//! And a run of its own read by its unit after the cursor the daemon's
//! `run` took (the feedclaimrace2 brief): the state transitions of the run
//! before -- none, under way, ended with its last line still in journald's
//! socket, journald held through its end -- by the new run's time -- quick,
//! or slow, its line written once the step has taken its cursor; oracle:
//! the line each run's program wrote with the run's number. Its breaker: a
//! cursor taken once the run before had ended, without journald's
//! synchronisation, after which that run's line lies.

use std::path::Path;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::login::{self, a_machine_to_log_in_to, logged_in, logged_in_as};

/// The client on the machine, as the test daemon runs it.
const ASK: &str = "/usr/lib/atomos/atomos-testd service-manager";

/// The test's own unit: a program that sleeps until it is stopped, laid in
/// the manager's runtime directory, gone with the machine.
const PROBE: &str = "atomos-client-probe.service";

/// The test's own unit whose run ends only as the test lets it: its
/// program reads [`GATE`] until it is opened for writing and closed again.
const GATED: &str = "atomos-client-gated.service";

/// The named pipe [`GATED`]'s run waits on.
const GATE: &str = "/run/atomos-client-gate";

/// The end of the run of [`GATED`] whose invocation follows, as systemd
/// says it, waited for within half a minute: its reader gone from
/// [`GATE`], so that the gate's next opening meets the next run's alone.
const ENDED: &str = "/usr/lib/atomos/atomos-testd journal-says --within 30 --contains \
                     'Deactivated successfully' -- -b _PID=1 UNIT=atomos-client-gated.service \
                     INVOCATION_ID=";

/// The gate opened and closed once, within half a minute: the one run of
/// [`GATED`] that reads it let end -- where none reads yet, the next one's
/// opening waited for.
const OPENED: &str = "timeout 30 tee /run/atomos-client-gate < /dev/null > /dev/null";

/// The test's own oneshot whose start job lasts as long as its run, which
/// reads [`GATE`] as [`GATED`]'s does: a start of a unit ordered after it
/// stays queued until the test opens the gate.
const HOLDING: &str = "atomos-client-holding.service";

/// The test's own oneshot ordered after [`HOLDING`]: its start, made while
/// [`HOLDING`]'s runs, is queued, the unit at rest.
const QUEUED: &str = "atomos-client-queued.service";

/// The test's own target ordered after [`QUEUED`], started once and active
/// from then on: its order holds [`QUEUED`] loaded between its runs, as a
/// timer holds its service. Unheld, systemd collects the unit at rest and
/// loads it again for the next start with no invocation (2026-12-27: the
/// step said `Waited=` with none, the run before forgotten).
const KEEPING: &str = "atomos-client-keeping.target";

/// The runs of [`QUEUED`] in this boot -- after the cursor in `$after`,
/// where it holds one -- one invocation a line in the order they began, as
/// systemd's lines of the unit name them, read whole by the test daemon.
const QUEUED_RUNS: &str = "/usr/lib/atomos/atomos-testd read-journal -- -b _PID=1 \
                           UNIT=atomos-client-queued.service ${after:+--after-cursor=\"$after\"} \
                           --output=export | sed -n 's/^INVOCATION_ID=//p' | awk '!seen[$0]++'";

/// The test's own template whose instance's run writes what the test hands
/// it: past its gate, `/run/atomos-client-gate-<instance>` -- an empty file,
/// or a named pipe it waits at until the test opens it --, its program,
/// `cat`, reads `/run/atomos-client-numbered-<instance>` -- a file, ending
/// at once, or a named pipe, ending once the test wrote it and closed it --
/// and writes it on its stream, as a program writes its last line as it
/// ends. A oneshot: its start's job lasts its run. Nothing holds its
/// instances between their runs, unlike [`KEEPING`] [`QUEUED`]: systemd
/// collects one at rest, and the step's own hold (`Ref`) is what keeps the
/// run it starts on the object it listens to.
const NUMBERED: &str = "atomos-client-numbered@.service";

/// The step's synchronisation waited for, within half a minute: among the
/// children of the step's daemon -- the children of the shell in `$s` that
/// runs it -- a `journalctl --sync`, blocked in `ppoll` (x86-64's system
/// call 271) for journald's answer, its request sent; said by its process
/// (`synchronising=`), or the script ended where none came. A program's
/// block in a call has no event to wait for: its state is read again, a
/// tenth of a second apart.
const SYNCHRONISING: &str = "{ n=0; asked=; while [ -z \"$asked\" ] && [ $n -lt 300 ]; \
                             do for t in $(cat /proc/$s/task/*/children 2>/dev/null); do for \
                             c in $(cat /proc/$t/task/*/children 2>/dev/null); do case $(tr \
                             '\\0' ' ' < /proc/$c/cmdline 2>/dev/null) in 'journalctl --sync \
                             '*) case $(cat /proc/$c/syscall 2>/dev/null) in '271 '*) \
                             asked=$c ;; esac ;; esac; done; done; n=$((n + 1)); [ -n \
                             \"$asked\" ] || sleep 0.1; done; [ -n \"$asked\" ] || { echo 'the \
                             step asked journald for no synchronisation within 30 s' >&2; exit \
                             1; }; echo \"synchronising=$asked\"; }";

/// The run before the step's, as the step meets it.
#[derive(Debug, Clone, Copy)]
enum Before {
    /// No run of the unit in this boot.
    None,
    /// A run under way as the step asks, which it waits out.
    UnderWay,
    /// A run ended, its line written as it ended and not yet read by
    /// journald, held from before its start until the step is asked.
    LateLines,
}

/// How long the step's own run lasts.
#[derive(Debug, Clone, Copy)]
enum Time {
    /// Its line in a file, read at once.
    Quick,
    /// Its line in a named pipe, written only once the step said its
    /// cursor: the run under way while the step waits for its end.
    Slow,
}

/// What `script` says when root runs it, failing with `what` where it
/// fails; printed, so that a run is read back, not only judged.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn root_says(port: u16, root: &Path, script: &str, what: &str) -> String {
    let (ran, said) = logged_in_as("root", port, root, script);
    println!("SERVICE-MANAGER {what}: {script}\n{said}");
    assert!(ran, "{what}: {said}");
    said
}

/// The value of `name=` among `lines`.
fn field_of<'a>(lines: &'a str, name: &str) -> &'a str {
    lines
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} in:\n{lines}"))
}

/// The unit `unit` described by the client, held to `systemctl show` of
/// the same properties -- but for `apart`, which the caller holds to
/// another oracle -- and its object as `GetUnit` answers it to the one the
/// client escapes itself. Answers what the client said.
fn described_alike(port: u16, root: &Path, unit: &str, apart: &[&str]) -> String {
    let ours = root_says(port, root, &format!("{ASK} unit {unit}"), unit);
    assert_eq!(
        field_of(&ours, "Object"),
        field_of(&ours, "Escaped"),
        "the client escapes {unit}'s object otherwise than systemd"
    );
    let mut asked: Vec<&str> = ours
        .lines()
        .filter(|line| !line.starts_with("Object=") && !line.starts_with("Escaped="))
        .filter(|line| {
            !apart
                .iter()
                .any(|name| line.starts_with(&format!("{name}=")))
        })
        .collect();
    let names: Vec<&str> = asked
        .iter()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .collect();
    let theirs = root_says(
        port,
        root,
        &format!("systemctl show -p {} {unit}", names.join(",")),
        &format!("systemctl's {unit}"),
    );
    let mut shown: Vec<&str> = theirs.lines().collect();
    asked.sort_unstable();
    shown.sort_unstable();
    assert_eq!(
        asked, shown,
        "the client reads {unit} otherwise than systemctl"
    );
    ours
}

#[test]
fn systemd_s_manager_answers_atomos_s_client_as_its_own_tools_read_it() {
    // The machine `a_machine_to_log_in_to` starts, raised to what its
    // build's record asks, which a UKI that fits its half of the ESP asks
    // no more than.
    let _machines = qemu::declared(Machines::of(
        1,
        login::MEMORY.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (mut machine, port, key) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");

    // GetUnit and the Unit interface, a service's own properties beside.
    described_alike(port, &root, "systemd-journald.service", &[]);
    described_alike(port, &root, "init.scope", &[]);

    the_timers_alike(port, &root);
    let probe = a_unit_of_the_test_s_own_started_and_placed(port, &root);
    frozen_and_thawed(port, &root, &probe);
    refused_without_privileges(port, &root, &key);
    a_run_under_way_is_waited_out_and_a_run_of_its_own_named(port, &root);
    a_queued_start_is_waited_out_and_a_run_of_its_own_named(port, &root);
    a_run_of_its_own_is_read_by_its_unit_after_the_step_s_cursor_alone(port, &root);

    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// `ListUnitsByPatterns`: the active timers, as systemctl lists them; and the
/// first one's own properties, its times held to the bus's words.
fn the_timers_alike(port: u16, root: &Path) {
    let ours = root_says(
        port,
        root,
        &format!("{ASK} list active '*.timer'"),
        "the timers",
    );
    let listed = root_says(
        port,
        root,
        "systemctl list-units --state=active --plain --no-legend --no-pager '*.timer'",
        "systemctl's timers",
    );
    let names: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    // systemctl sorts what the manager answers in its own order.
    let mut answered: Vec<&str> = ours.lines().collect();
    answered.sort_unstable();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(answered, sorted);
    let timer = names
        .first()
        .unwrap_or_else(|| panic!("no timer is active:\n{listed}"));
    let described = described_alike(
        port,
        root,
        timer,
        &["NextElapseUSecRealtime", "LastTriggerUSec"],
    );
    // Asked again beside busctl in one login, so that the timer cannot
    // elapse between the two.
    let elapses = root_says(
        port,
        root,
        &format!(
            "{ASK} unit {timer} && busctl get-property org.freedesktop.systemd1 {} \
             org.freedesktop.systemd1.Timer NextElapseUSecRealtime LastTriggerUSec",
            field_of(&described, "Object")
        ),
        "the client's and busctl's times",
    );
    let busctl: Vec<&str> = elapses
        .lines()
        .filter(|line| line.starts_with("t "))
        .collect();
    assert_eq!(
        busctl,
        [
            format!("t {}", field_of(&elapses, "NextElapseUSecRealtime")),
            format!("t {}", field_of(&elapses, "LastTriggerUSec")),
        ]
    );
}

/// `StartUnit` of a unit of the test's own, its job waited for to its end;
/// `GetUnitByPIDFD` of its main process. Answers what the client said of the
/// unit.
fn a_unit_of_the_test_s_own_started_and_placed(port: u16, root: &Path) -> String {
    root_says(
        port,
        root,
        &format!(
            "printf '[Service]\\nExecStart=/usr/bin/sleep infinity\\n' \
             > /run/systemd/system/{PROBE} && systemctl daemon-reload"
        ),
        "the probe laid",
    );
    let started = root_says(
        port,
        root,
        &format!("{ASK} start {PROBE}"),
        "the probe started",
    );
    assert_eq!(started.trim(), "Job=done");
    let active = root_says(
        port,
        root,
        &format!("systemctl is-active {PROBE}"),
        "its state",
    );
    assert_eq!(active.trim(), "active");
    let probe = described_alike(port, root, PROBE, &[]);

    // GetUnitByPIDFD of its main process names it, and its invocation.
    let placed = root_says(
        port,
        root,
        &format!("{ASK} unit-of {}", field_of(&probe, "MainPID")),
        "the probe's process placed",
    );
    let invocation = root_says(
        port,
        root,
        &format!("systemctl show -p InvocationID --value {PROBE}"),
        "its invocation",
    );
    assert_eq!(field_of(&placed, "Id"), PROBE);
    assert_eq!(field_of(&placed, "InvocationID"), invocation.trim());
    assert_eq!(field_of(&placed, "Object"), field_of(&probe, "Object"));
    probe
}

/// `FreezeUnit` and `ThawUnit` of the unit the client described as `probe`,
/// each held to systemctl and to the kernel's control group.
fn frozen_and_thawed(port: u16, root: &Path, probe: &str) {
    let events = format!(
        "/sys/fs/cgroup{}/cgroup.events",
        field_of(probe, "ControlGroup")
    );
    for (asked, state, frozen) in [("freeze", "frozen", "1"), ("thaw", "running", "0")] {
        let said = root_says(port, root, &format!("{ASK} {asked} {PROBE}"), asked);
        assert_eq!(said.trim(), format!("FreezerState={state}"));
        let shown = root_says(
            port,
            root,
            &format!("systemctl show -p FreezerState --value {PROBE}; grep '^frozen ' {events}"),
            &format!("{asked}: systemctl's and the kernel's"),
        );
        assert_eq!(
            shown.lines().collect::<Vec<_>>(),
            [state.to_owned(), format!("frozen {frozen}")]
        );
    }
}

/// A caller without privileges is refused, by the refusal's type, and the
/// unit runs on.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn refused_without_privileges(port: u16, root: &Path, key: &Path) {
    let (ran, refused) = logged_in(port, key, &format!("{ASK} freeze {PROBE}"));
    println!("SERVICE-MANAGER refused to ada:\n{refused}");
    assert!(!ran, "ada froze the probe: {refused}");
    // The system bus's policy refuses her the manager's method before
    // systemd is asked (measured 2026-12-23: "Rejected send message").
    assert!(
        refused.contains("service-manager: access-denied: "),
        "not refused by its type: {refused}"
    );
    let state = root_says(
        port,
        root,
        &format!("systemctl show -p FreezerState --value {PROBE}"),
        "after the refusal",
    );
    assert_eq!(state.trim(), "running");
}

/// The race made certain: a run of [`GATED`] held under way by its gate,
/// begun before whatever a claim would prepare. `systemctl start` joins it
/// and begins no run (the red of 2026-12-27, where `start --wait` also
/// waited for the joined run's end); the daemon's `run` says it waits it
/// out, and once the test let it end names a run begun after it, which
/// the test lets end too -- each run's end said by systemd under its own
/// invocation.
fn a_run_under_way_is_waited_out_and_a_run_of_its_own_named(port: u16, root: &Path) {
    root_says(
        port,
        root,
        &format!(
            "mkfifo {GATE} && printf '[Service]\\nType=exec\\nExecStart=/usr/bin/cat {GATE}\\n' \
             > /run/systemd/system/{GATED} && systemctl daemon-reload"
        ),
        "the gated unit laid",
    );
    let shown = format!("systemctl show -P InvocationID {GATED}");
    // Before: a start while a run is under way joins it.
    let joined = root_says(
        port,
        root,
        &format!(
            "systemctl start {GATED} && u=$({shown}) && echo \"under-way=$u\" && systemctl start \
             {GATED} && echo \"started=$({shown})\" && {OPENED} && {ENDED}\"$u\""
        ),
        "systemctl start beside a run under way",
    );
    assert_eq!(
        field_of(&joined, "started"),
        field_of(&joined, "under-way"),
        "systemctl start began a run of its own beside one under way"
    );
    // After: the daemon's step waits the run out and names its own. Its
    // `Waited=` is read before the gate opens, so the run it waited for was
    // under way when it asked.
    let named = root_says(
        port,
        root,
        &format!(
            "systemctl start {GATED} && u=$({shown}) && echo \"under-way=$u\" && mkfifo \
             /run/atomos-said || exit 1; {{ {ASK} run {GATED} 60 > /run/atomos-said; echo \
             \"exit=$?\" > /run/atomos-ran; }} & exec 3< /run/atomos-said && read -r waited <&3 && \
             echo \"$waited\" && {OPENED} && {ENDED}\"$u\" && {OPENED} && cat <&3 && wait && cat \
             /run/atomos-ran"
        ),
        "the daemon's run beside a run under way",
    );
    let under_way = field_of(&named, "under-way");
    let run = field_of(&named, "InvocationID");
    assert_eq!(field_of(&named, "Waited"), under_way);
    assert_eq!(field_of(&named, "exit"), "0");
    assert_ne!(run, under_way, "the step named the run it waited out");
    assert_eq!(run.len(), 32, "{run}");
    // Each run ended as systemd says it, under its invocation: the one
    // waited out, and the step's own.
    for invocation in [under_way, run] {
        root_says(
            port,
            root,
            &format!(
                "/usr/lib/atomos/atomos-testd journal-says --within 30 --contains \
                 'Deactivated successfully' -- -b _PID=1 INVOCATION_ID={invocation}"
            ),
            "a run's end",
        );
    }
}

/// The race made certain with a start queued, the unit at rest: a start of
/// [`QUEUED`] made while [`HOLDING`] runs waits for it -- begun before
/// whatever a claim would prepare. A second start joins that job -- the
/// same job, made before the gate opens -- and begins no run of its own:
/// one run for two starts (the red of
/// 2026-12-27, where a start queued as the claim before's run ended began
/// the run the claim was judged by). The daemon's `run` says it waits out
/// the job, naming the run the unit ended last -- [`KEEPING`] holds it --
/// then the queued start's run, and names a run begun after it: three runs,
/// the step's the last.
fn a_queued_start_is_waited_out_and_a_run_of_its_own_named(port: u16, root: &Path) {
    root_says(
        port,
        root,
        &format!(
            "printf '[Service]\\nType=oneshot\\nExecStart=/usr/bin/cat {GATE}\\n' > \
             /run/systemd/system/{HOLDING} && printf \
             '[Unit]\\nAfter={HOLDING}\\n[Service]\\nType=oneshot\\nExecStart=/usr/bin/true\\n' \
             > /run/systemd/system/{QUEUED} && printf '[Unit]\\nAfter={QUEUED}\\n' > \
             /run/systemd/system/{KEEPING} && systemctl daemon-reload && systemctl start {KEEPING}"
        ),
        "the holding, the queued and the keeping unit laid",
    );
    let queue = format!(
        "systemctl start --no-block {HOLDING} && systemctl start --no-block {QUEUED} && echo \
         \"queued=$(systemctl show -P Job {QUEUED})\""
    );
    // Before: a start beside the queued one joins its job -- made, and
    // answered, before the gate opens -- and the one run's end waited for.
    let joined = root_says(
        port,
        root,
        &format!(
            "{queue} && systemctl start --no-block {QUEUED} && echo \"joined=$(systemctl show -P \
             Job {QUEUED})\" && {OPENED} && /usr/lib/atomos/atomos-testd journal-says --within 30 \
             --contains 'Deactivated successfully' -- -b _PID=1 UNIT={QUEUED} > /dev/null && echo \
             \"runs=$({QUEUED_RUNS} | tr '\\n' ' ')\""
        ),
        "systemctl start beside a start queued",
    );
    let queued = field_of(&joined, "queued");
    assert!(!queued.is_empty(), "no start queued:\n{joined}");
    assert_eq!(
        field_of(&joined, "joined"),
        queued,
        "the second start did not join the queued one's job:\n{joined}"
    );
    let before: Vec<&str> = field_of(&joined, "runs").split_whitespace().collect();
    assert_eq!(
        before.len(),
        1,
        "two starts, the second beside a start queued, began other than one run:\n{joined}"
    );
    // After: the daemon's step waits out the job and its run, and names
    // its own. Its first `Waited=` is read before the gate opens, so the
    // job it waited for was queued when it asked.
    let named = root_says(
        port,
        root,
        &format!(
            "{queue} && mkfifo /run/atomos-said-queued || exit 1; {{ {ASK} run {QUEUED} 60 > \
             /run/atomos-said-queued; echo \"exit=$?\" > /run/atomos-ran-queued; }} & exec 3< \
             /run/atomos-said-queued && read -r waited <&3 && echo \"$waited\" && {OPENED} && \
             cat <&3 && wait && cat /run/atomos-ran-queued && echo \"runs=$({QUEUED_RUNS} | tr \
             '\\n' ' ')\""
        ),
        "the daemon's run beside a start queued",
    );
    // After the step's cursor, systemd's lines of the unit name the step's
    // run alone: the run before and the queued start's lie before it.
    let after = field_of(&named, "Cursor");
    let since = root_says(
        port,
        root,
        &format!("after='{after}' && echo \"since=$({QUEUED_RUNS} | tr '\\n' ' ')\""),
        "the queued unit's runs after the step's cursor",
    );
    let runs: Vec<&str> = field_of(&named, "runs").split_whitespace().collect();
    assert_eq!(field_of(&named, "exit"), "0");
    assert_eq!(
        runs.len(),
        3,
        "the run before, the queued start's and the step's:\n{named}"
    );
    assert_eq!(runs[0], before[0]);
    let waited: Vec<&str> = named
        .lines()
        .filter_map(|line| line.strip_prefix("Waited="))
        .collect();
    assert_eq!(
        waited,
        [runs[0], runs[1]],
        "the step did not wait out the job, naming the run the unit ended last, and then the \
         queued start's run"
    );
    assert_eq!(
        field_of(&named, "InvocationID"),
        runs[2],
        "the step named other than a run begun after the queued start's"
    );
    assert_eq!(
        field_of(&since, "since")
            .split_whitespace()
            .collect::<Vec<_>>(),
        [runs[2]],
        "after the step's cursor, other runs than the step's own:\n{since}"
    );
}

/// The state transitions of the run before the step's, by the step's own
/// run's time ([`Before`], [`Time`]): each run's program writes its line,
/// `run 1` the run before and `run 2` the step's, and the lines of the
/// unit after the step's cursor -- read by the one reader of a run's lines,
/// `reading::run_of` -- are the step's run's line alone. The run before
/// with its line late is the open point of the feedclaimrace2 brief made
/// certain: journald held from before its start (`SIGSTOP`, released on
/// every way out, as measurement 0523 held it) until the step's own
/// synchronisation waits for it -- its `journalctl --sync`, the step's
/// child, blocked in `ppoll` for journald's answer, its request sent -- the
/// line still in journald's socket once systemd said the run ended. Its
/// breaker: a cursor taken then without the synchronisation -- the run
/// waited out, as the step waits it out -- after which `run 1` lies; the
/// step's own cursor, asked while that line still lay unread, has it
/// before. Without the synchronisation the step asks none, and the case
/// fails at its wait.
fn a_run_of_its_own_is_read_by_its_unit_after_the_step_s_cursor_alone(port: u16, root: &Path) {
    let cases = [
        (Before::None, Time::Quick),
        (Before::None, Time::Slow),
        (Before::UnderWay, Time::Quick),
        (Before::UnderWay, Time::Slow),
        (Before::LateLines, Time::Quick),
        (Before::LateLines, Time::Slow),
    ];
    let instances: Vec<String> = cases
        .iter()
        .map(|(before, time)| format!("{before:?}-{time:?}").to_lowercase())
        .collect();
    root_says(
        port,
        root,
        &format!(
            "printf '[Service]\\nType=oneshot\\nExecStartPre=/usr/bin/cat \
             /run/atomos-client-gate-%%i\\nExecStart=/usr/bin/cat \
             /run/atomos-client-numbered-%%i\\n' > /run/systemd/system/{NUMBERED} && systemctl \
             daemon-reload"
        ),
        "the numbered template laid",
    );
    for ((before, time), instance) in cases.into_iter().zip(&instances) {
        let said = root_says(
            port,
            root,
            &numbered_run(instance, before, time),
            &format!("the step after a run before {before:?}, its own {time:?}"),
        );
        let what = format!("{before:?}, {time:?}");
        assert_eq!(field_of(&said, "exit"), "0", "{what}:\n{said}");
        assert_eq!(
            said.lines().any(|line| line.starts_with("Waited=")),
            matches!(before, Before::UnderWay),
            "{what}: the step waited for other than the run under way:\n{said}"
        );
        assert_eq!(
            field_of(&said, "lines"),
            "run 2,",
            "{what}: the unit's lines after the step's cursor are not its own run's \
             alone:\n{said}"
        );
        if matches!(before, Before::LateLines) {
            assert_eq!(
                field_of(&said, "unsynchronised"),
                "run 1,run 2,",
                "{what}: the run before's line did not come after a cursor taken without \
                 journald's synchronisation, so the case did not hold it late:\n{said}"
            );
        }
    }
}

/// The script of one case: the run before as `before` says, the step asked
/// for a run of `instance`'s own lasting as `time` says, and what it said,
/// its exit (`exit=`), and the unit's lines after its cursor (`lines=`,
/// each ended by a comma) -- and where the run before's line is late, after
/// a cursor taken without journald's synchronisation (`unsynchronised=`).
/// Each run passes its gate and writes what its file holds; the run before
/// under way waits at its gate, a named pipe, until the step said it waits
/// for it -- as does the step's own run then, until the step said its
/// cursor, so that each run's line is laid before it reads it and after the
/// run before read its own.
fn numbered_run(instance: &str, before: Before, time: Time) -> String {
    let unit = NUMBERED.replace("@.", &format!("@{instance}."));
    let gate = format!("/run/atomos-client-gate-{instance}");
    let fed = format!("/run/atomos-client-numbered-{instance}");
    let said = format!("/run/atomos-client-said-{instance}");
    let lines = atomos_config::expectations::reading::read(&format!(
        "--quiet --output=cat {}",
        atomos_config::expectations::reading::run_of(&unit)
    ));
    // The gate opened and closed once, within half a minute: the one run
    // waiting at it passes.
    let opened = format!("timeout 30 tee {gate} < /dev/null > /dev/null");
    // The step's own line laid: in a file, read at once; or a named pipe,
    // written once the step said its cursor.
    let own = match time {
        Time::Quick => format!("rm -f {fed} && printf 'run 2\\n' > {fed}"),
        Time::Slow => format!("rm -f {fed} && mkfifo {fed}"),
    };
    let written = match time {
        Time::Quick => String::new(),
        Time::Slow => format!(" && printf 'run 2\\n' | timeout 30 tee {fed} > /dev/null"),
    };
    let step = format!(
        "mkfifo {said} || exit 1; {{ {ASK} run {unit} 60 > {said}; echo \"exit=$?\" > \
         {said}.ran; }} & s=$!; exec 3< {said}"
    );
    let (prepared, asked, after_cursor) = match before {
        Before::None => (format!(": > {gate} && {own}"), step, String::new()),
        // The run before under way at its gate, its line in its file; the
        // gate opened once the step said it waits for it. The step's own
        // run waits at the gate in turn: its line laid once the step said
        // its cursor, the run before ended, and the gate opened again.
        Before::UnderWay => (
            format!(
                "rm -f {gate} {fed} && mkfifo {gate} && printf 'run 1\\n' > {fed} && systemctl \
                 start --no-block {unit}"
            ),
            format!("{step} && read -r waited <&3 && echo \"$waited\" && {opened}"),
            format!(" && {own} && {opened}"),
        ),
        // journald held from before the run's start, released on every way
        // out; the run ends, its line in journald's socket, and a cursor is
        // taken without synchronisation -- journalctl reads the files,
        // which journald has not written it to; journald let go only once
        // the step's synchronisation waits for its answer.
        Before::LateLines => (
            format!(
                ": > {gate} && rm -f {fed} && printf 'run 1\\n' > {fed} && j=$(systemctl show -P \
                 MainPID systemd-journald) && kill -STOP \"$j\" && trap 'kill -CONT \"$j\"' EXIT \
                 && timeout 60 systemctl start {unit} && unsynchronised=$(journalctl --quiet \
                 --show-cursor --lines=1 --output=cat | sed -n 's/^-- cursor: //p') && [ -n \
                 \"$unsynchronised\" ] && {own}"
            ),
            format!("{step} && {SYNCHRONISING} && kill -CONT \"$j\" && trap - EXIT"),
            String::new(),
        ),
    };
    let late = match before {
        Before::LateLines => {
            format!("; cursor=$unsynchronised && echo \"unsynchronised=$({lines} | tr '\\n' ,)\"")
        }
        Before::None | Before::UnderWay => String::new(),
    };
    format!(
        "{prepared} && {asked} && while read -r line <&3; do echo \"$line\"; case $line in \
         Cursor=*) cursor=${{line#Cursor=}}; break ;; esac; done && [ -n \"$cursor\" \
         ]{after_cursor}{written} && cat <&3 && wait && cat {said}.ran && echo \"lines=$({lines} \
         | tr '\\n' ,)\"{late}"
    )
}

/// Verifies: REQ-ARG-17. Technique: partition -- every question the test
/// asks the client, each as its script writes it after [`ASK`]. Oracle:
/// specification (the words the scripts write; atomos-testd's own tests
/// read the golden by its tree).
#[test]
fn every_question_is_asked_as_held_for_the_daemon_s_tree() {
    let mut starts = Vec::new();
    for (question, asked) in [
        (format!("unit {PROBE}"), "unit"),
        ("list active *.timer".to_owned(), "list"),
        (format!("start {PROBE}"), "start"),
        ("unit-of 812".to_owned(), "unit-of"),
        (format!("freeze {PROBE}"), "freeze"),
        (format!("thaw {PROBE}"), "thaw"),
    ] {
        let line = format!("{ASK} {question}");
        let words: Vec<&str> = line.split(' ').collect();
        let own = crate::acceptance::testd_held::testd_words(&words);
        assert_eq!(own[..2], ["service-manager", asked], "{line}");
        starts.push(own);
    }
    crate::acceptance::testd_held::held_by_testd("service-manager", &starts);
}

// SPDX-License-Identifier: Apache-2.0

//! A pressure trigger on a real guest's kernel (roadmap M7.93): armed on
//! the machine's own memory pressure as the node's collector arms it
//! (atomos-hardware's `pressure::Trigger`, waited on through atomos's
//! event loop), by the test daemon's `pressed` (docs/boot/testd.md), on the
//! pooled machine once every claim it makes about itself held. At rest
//! nothing wakes it; once a squeeze makes work wait for memory -- a unit
//! bounded at `MemoryHigh=` whose filler holds more than its bound, which
//! the kernel throttles and counts as memory stalled -- it fires. A
//! guest's clock is liveness only, so its speed is held to a liveness bound
//! alone: the kernel's first wake-up within two windows, the filler's start
//! and ten seconds of the squeeze's start, on the guest's own monotonic
//! clock (the coordinator's ruling of 2026-12-28).

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::tail;
use crate::acceptance::login::output_as;
use crate::acceptance::pooled::{as_root, started_on_its_pool};

/// The test daemon on the guest.
const DAEMON: &str = "/usr/lib/atomos/atomos-testd";

/// The test daemon run as the collector runs: an account of its own with
/// no capability, so that the kernel takes the trigger as unprivileged
/// (psi.rst: no `CAP_SYS_RESOURCE`, a window of whole two seconds, served
/// by the averages' work), its lines handed back to the session.
const UNPRIVILEGED: &str = "systemd-run --quiet --pipe --wait --collect --property=DynamicUser=yes /usr/lib/atomos/atomos-testd";

/// The least time between two wake-ups: the kernel wakes a trigger at
/// most once a window (psi.rst), two seconds here; half of it is held, the
/// guest's clock read after each wake-up.
const APART_US: u64 = 1_000_000;

/// The trigger's window, in microseconds: [`WATCHED`]'s two seconds.
const WINDOW_US: u64 = 2_000_000;

/// What the squeeze's filler may take before work waits: its unit started,
/// the filler run, its first 32 MiB -- the bound -- written; a second,
/// some hundred times what writing them takes.
const FILL_US: u64 = 1_000_000;

/// The slack of a guest's clock and its scheduling (the coordinator's
/// ruling): ten seconds.
const SLACK_US: u64 = 10_000_000;

/// The least time between two of the kernel's averaging updates, at which
/// alone a trigger is woken: two seconds and a tick (`psi_period`), a tick
/// a hundredth of a second at the most.
const AVERAGING_US: u64 = 2_010_000;

/// The wake-ups after its arming the trigger leaves unjudged
/// (atomos-hardware's `pressure::UNJUDGED`).
const UNJUDGED: u64 = 4;

/// The line the trigger watches and when it fires: 100 ms of a two-second
/// window in which at least one task waited for memory.
const WATCHED: &str = "memory some 100000 2";

/// The squeeze's unit.
const SQUEEZE: &str = "atomos-pressed-squeeze";

/// What starts the line of the moment the trigger was armed.
const ARMED: &str = "atomos-testd pressed armed at ";

/// What starts the line of each moment it fired: a wake-up the trigger
/// judged (`Trigger::judged`).
const FIRED: &str = "atomos-testd pressed fired at ";

/// What starts the line of each of the first four wake-ups, which the
/// trigger leaves unjudged: any wake-up at rest, of either kind, fails the
/// rest.
const UNJUDGED_AT: &str = "atomos-testd pressed woke unjudged at ";

/// What starts the line of the moment the squeeze started.
const SQUEEZED: &str = "squeezed at ";

/// The moments, in microseconds of the guest's monotonic clock, of every
/// line of `said` that starts with `marker`.
fn moments(said: &str, marker: &str) -> Vec<u64> {
    said.lines()
        .filter_map(|line| line.trim().strip_prefix(marker))
        .map(|moment| {
            moment
                .parse()
                .unwrap_or_else(|_| panic!("`{moment}` is no moment:\n{said}"))
        })
        .collect()
}

/// Every wake-up `said` names, judged or not, in order.
fn wake_ups(said: &str) -> Vec<u64> {
    let mut all = moments(said, FIRED);
    all.extend(moments(said, UNJUDGED_AT));
    all.sort_unstable();
    all
}

/// Requirement: REQ-OBSERVE-384 -- a pressure trigger wakes its holder when
/// its stall is reached within its window, and never at rest. Technique:
/// scenario, boundary -- the pooled machine booted under QEMU, the trigger
/// armed by an account without capabilities, as the collector arms it, for
/// a minute at rest, then armed again ten seconds before a unit bounded at
/// `MemoryHigh=32M` starts filling 512 MiB. Oracle: specification
/// (psi.rst: the kernel wakes a trigger's poller when the stall within the
/// window passes the threshold, at most once a window; cgroup-v2.rst,
/// "memory.high": a group over it is throttled and its processes counted
/// as stalled on memory), the kernel's first wake-up held within two
/// windows, the fill and ten seconds of the squeeze's start and the first
/// judged within the four unjudged windows more; the breaker is the rest
/// itself -- a trigger woken without a squeeze, judged or not, fails the
/// first half.
#[test]
fn a_pressure_trigger_fires_under_a_squeeze_and_never_at_rest() {
    let at = workspace();
    let (_machine, port, root, said) = started_on_its_pool(&at, None);
    // The pressure said before the trigger is armed, so that a red is
    // sorted: the kernel's stale start of an unprivileged trigger's window
    // counts every stall since the machine started (pressure.rs).
    let rest = as_root(
        port,
        &root,
        &format!("cat /proc/pressure/memory; {UNPRIVILEGED} pressed {WATCHED} 60"),
    );
    println!("at rest:\n{rest}");
    assert_eq!(
        wake_ups(&rest),
        Vec::<u64>::new(),
        "the trigger woke at rest:\n{rest}\n{}",
        tail(&said)
    );
    assert!(rest.contains("atomos-testd pressed 0 times"), "{rest}");
    let squeezed = as_root(
        port,
        &root,
        &format!(
            "systemd-run --quiet --unit={SQUEEZE} --on-active=10 --property=MemoryHigh=32M \
             --property=MemorySwapMax=0 {DAEMON} fill-memory --held 512 && \
             {UNPRIVILEGED} pressed {WATCHED} 40; \
             echo {SQUEEZED}$(systemctl show --property=ExecMainStartTimestampMonotonic \
             --value {SQUEEZE}.service); \
             systemctl stop {SQUEEZE}.service {SQUEEZE}.timer; true"
        ),
    );
    println!("squeezed:\n{squeezed}");
    let armed = moments(&squeezed, ARMED);
    let started = moments(&squeezed, SQUEEZED);
    let fired = moments(&squeezed, FIRED);
    let all = wake_ups(&squeezed);
    let (&[armed], &[started]) = (armed.as_slice(), started.as_slice()) else {
        panic!("the trigger's arming or the squeeze's start was not said:\n{squeezed}");
    };
    assert!(
        armed < started,
        "the squeeze started before the trigger was armed:\n{squeezed}"
    );
    let (Some(&first), Some(&judged)) = (all.first(), fired.first()) else {
        panic!("the trigger did not fire under the squeeze:\n{squeezed}");
    };
    assert!(
        first >= started,
        "the trigger woke before the squeeze started:\n{squeezed}"
    );
    let bound = 2 * WINDOW_US + FILL_US + SLACK_US;
    assert!(
        first - started <= bound,
        "the kernel first woke the trigger {} us after the squeeze's start, past {bound} us:\n{squeezed}",
        first - started
    );
    // Each unjudged wake-up a window after the one before, at the next
    // averaging update.
    let judged_bound = bound + UNJUDGED * (WINDOW_US + AVERAGING_US);
    assert!(
        judged - started <= judged_bound,
        "the trigger first judged a wake-up {} us after the squeeze's start, past {judged_bound} us:\n{squeezed}",
        judged - started
    );
    assert!(
        all.windows(2)
            .all(|pair| pair[1].saturating_sub(pair[0]) >= APART_US),
        "the trigger woke more often than once a window:\n{squeezed}"
    );
    println!(
        "the trigger woke {} times, first {} us after the squeeze's start; fired {} times, \
         first {} us after it",
        all.len(),
        first - started,
        fired.len(),
        judged - started
    );
}

/// Requirement: REQ-OBSERVE-384 -- never woken at rest, held over the half
/// hour the study's bound of an idle machine is taken over (whyslow §2.4).
/// Technique: scenario. Oracle: specification (psi.rst). Half an hour: the
/// release tier's alone (`RELEASE_TIER_TESTS` in ci/legacy.sh, stage 3),
/// which every other tier leaves out by its name.
#[test]
fn a_pressure_trigger_stays_quiet_through_half_an_hour_at_rest() {
    let at = workspace();
    let (_machine, port, root, _said) = started_on_its_pool(&at, None);
    // Half an hour is past a scenario's bound: the run's own, three hours.
    let rest = String::from_utf8_lossy(&output_as(
        "root",
        port,
        &root,
        &format!("cat /proc/pressure/memory; {UNPRIVILEGED} pressed {WATCHED} 1800"),
        Timeout::Acceptance,
    ))
    .into_owned();
    println!("{rest}");
    assert_eq!(wake_ups(&rest), Vec::<u64>::new(), "{rest}");
    assert!(rest.contains("atomos-testd pressed 0 times"), "{rest}");
}

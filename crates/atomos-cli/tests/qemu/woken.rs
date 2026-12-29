// SPDX-License-Identifier: Apache-2.0

//! What wakes the health watch on an idle router ([measurement
//! 0373](../../../../docs/measurements/0373-what-wakes-the-health-watch.md)):
//! the router of `acceptance::router` booted alone, its way
//! out a wire nobody joins, idle once its daemon has answered for it, and
//! its daemon asked on its line what woke `atomos-node-health.service` over
//! half an hour of the machine's own time (docs/boot/testd.md, `woken`) --
//! the watch's own count, where measurement 0166 counted the whole idle
//! router's. A measurement, never gating: run it with `--ignored`, and the
//! record is the line it prints.

use std::time::Duration;

use atomos_testkit::qemu::{Machine, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{it_handed_over, reported_at, tail};
use crate::acceptance::building::{enrolled_firmware, wire};
use crate::acceptance::kept::vault_secret;
use crate::acceptance::router::{router_building, the_router, the_router_s_project};

/// The unit whose wakes are counted.
const WATCH: &str = "atomos-node-health.service";

/// The span counted, of the machine's own time.
const SPAN: Duration = Duration::from_mins(30);

#[test]
#[ignore = "a measurement: run it with --ignored when the health watch's wakes are in question (docs/modules/health.md)"]
fn an_idle_router_s_health_watch_is_woken_as_its_hardware_asks() {
    let at = workspace();
    let (project, settings) = the_router_s_project(&at);
    router_building(&at, &project, &settings);
    let own = vault_secret(&project, "machines/router/passphrase");
    let mut router = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        // The way out a wire nobody joins: nothing of the world reaches the
        // router, and nothing it asks of the world is answered.
        &the_router(&at, &own, wire(&at, 2, true), &[]),
    );
    let answered = reported_at(&router, 0, Timeout::Boot);
    assert!(
        answered.contains("TESTD summary"),
        "the router did not answer for itself:\n{}",
        tail(&answered)
    );
    it_handed_over(&plain(&router.said()));
    // Its daemon asked on its line (docs/boot/testd.md, "Asked on its
    // line"), and its answer awaited over the span and a little after: the
    // one category longer than half an hour of the machine's time.
    let woken = router.told(
        &format!("woken {WATCH} {}", SPAN.as_secs()),
        woken_in,
        Timeout::Acceptance,
    );
    println!("{}", woken.trim_end());
    let counts: Vec<u64> = woken
        .trim_end()
        .strip_prefix(&format!("TESTD woken {WATCH} "))
        .unwrap_or_else(|| panic!("the watch's wakes were not counted: {woken}"))
        .split(' ')
        .map(|count| count.parse().expect("a count"))
        .collect();
    let [span, voluntary, involuntary, processor, created] = counts[..] else {
        panic!("five counts, not {woken}");
    };
    // Per hour of the machine's own time, the span in hundredths of a
    // second.
    let hourly = |count: u64| count * 360_000 / span.max(1);
    println!(
        "per hour: {} woken, {} switched out by the scheduler, {} us of processor, {} \
         processes created by the whole machine",
        hourly(voluntary),
        hourly(involuntary),
        hourly(processor),
        hourly(created)
    );
    assert!(
        span >= SPAN.as_secs() * 100,
        "the span counted is shorter than asked: {woken}"
    );
}

/// The daemon's answer to `woken` in what it `said` on its line, a line
/// of its own: `TESTD woken <unit> <span> <voluntary> <involuntary>
/// <processor> <processes>`, or `TESTD woken failed` and why after a tab,
/// with its line feed.
fn woken_in(said: &str) -> Option<&str> {
    said.split_inclusive('\n')
        .find(|line| line.starts_with("TESTD woken ") && line.ends_with('\n'))
}

#[test]
fn what_the_daemon_said_woke_a_unit_is_read_to_its_line_s_end() {
    let said = "TESTD booted 1\nTESTD round 1\nTESTD woken a.service 60005 6 2 900 3";
    assert_eq!(woken_in(said), None, "its line has not ended");
    assert_eq!(
        woken_in(&format!("{said}\nTESTD ok a:b [a:1]\n")),
        Some("TESTD woken a.service 60005 6 2 900 3\n")
    );
    assert_eq!(
        woken_in("TESTD woken failed\tno group\n"),
        Some("TESTD woken failed\tno group\n")
    );
    assert_eq!(woken_in("TESTD round 1\n"), None, "nothing woken");
}

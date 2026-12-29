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

use atomos_testkit::qemu::{self, Machine, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{it_handed_over, tail};
use crate::acceptance::building::{enrolled_firmware, wire};
use crate::acceptance::kept::machine_own;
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
    let (vault, own) = machine_own(&project, "router");
    // The way out a wire nobody joins: nothing of the world reaches the
    // router, and nothing it asks of the world is answered. Declared as it
    // is started, on what its floor and its build's record hold it to.
    let described = the_router(&at, (&vault, &own), wire(&at, 2, true), &[]);
    let _machines = qemu::declared(Machines::like(1, &described));
    let mut router = Machine::start(&enrolled_firmware(&at.join("keys"), &at), &at, &described);
    let said = router
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    assert!(
        said.transcript()
            .lines()
            .any(|line| line.starts_with("TESTD summary")),
        "the router did not answer for itself:\n{}",
        tail(&said)
    );
    it_handed_over(&said);
    let woken = router.woken(WATCH, SPAN, Timeout::Answer.duration());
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

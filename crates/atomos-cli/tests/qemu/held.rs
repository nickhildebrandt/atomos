// SPDX-License-Identifier: Apache-2.0

//! A unit a claim's breaker stops, held stopped while the claim is asked
//! (docs/boot/testd.md, "How each claim is broken"; measurement 0392): a
//! start of another unit that pulls it in starts it again where it is only
//! stopped, and is skipped where the daemon holds it; a start that reaches
//! it only through an active target does not start it at all. The swap of
//! 2026-12-24 itself, a generator's unit, held so too; and the journal's
//! fields the daemon reads to say what the manager said since a hold, as
//! the image's systemd writes them.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{powered_off_and_judged, tail};
use crate::acceptance::login::{a_machine_to_log_in_to, logged_in_as};

/// The claim broken: the time service's record of the clock, which its
/// breaker stops the time service for and takes the record away.
const CLAIM: &str = "time:kept";

/// The unit its breaker stops, `atomos-time.service`.
const UNIT: &str = atomos_config::schema::time::SYNCHRONISER_UNIT;

/// The directory of its drop-ins at runtime, which the daemon makes.
const DIRECTORY: &str = "/run/systemd/system/atomos-time.service.d";

/// The daemon's drop-in in it that holds it.
const HELD: &str = "/run/systemd/system/atomos-time.service.d/atomos-held.conf";

/// The compressed swap's claim, and its unit, which zram-generator makes
/// under `/run/systemd/generator`.
const SWAP_CLAIM: &str = "memory:zram/swap";
const SWAP: &str = "dev-zram0.swap";
const SWAP_HELD: &str = "/run/systemd/system/dev-zram0.swap.d/atomos-held.conf";

/// The generator's setup of the device, which the swap requires, held with
/// it: started by a start that pulled the held swap in, it made the device
/// anew and stayed active over the mend's reset (2026-12-28).
const SETUP: &str = "systemd-zram-setup@zram0.service";
const SETUP_HELD: &str = "/run/systemd/system/systemd-zram-setup@zram0.service.d/atomos-held.conf";

/// The outcome the breakers of [`CLAIM`] and [`SWAP_CLAIM`] plan, each
/// holding its units stopped: another answer (expectations/time.rs,
/// expectations/memory.rs; 2c3f263df1b).
const PLANNED: atomos_test_world::answer::Outcome = atomos_test_world::answer::Outcome::Otherwise;

/// The daemon's line of `claim` broken as its breaker plans ([`PLANNED`]).
fn broken(claim: &str) -> String {
    format!("TESTD broke {claim} {}", PLANNED.word())
}

/// What a unit of root's that wants `UNIT` -- one started after the stop,
/// as NetworkManager's dispatcher was after the swap's on 2026-12-24 --
/// leaves of it: started, `ActiveState` says so.
fn pulled_in() -> String {
    format!(
        "systemd-run --wait --quiet --property=Wants={UNIT} --property=After={UNIT} true && \
         systemctl show --property=ActiveState {UNIT}"
    )
}

/// Requirement: Q-230 and breakersheld -- a claim's breaker that stops a
/// unit keeps it stopped while the claim is asked, whatever starts a unit
/// that pulls it in, and its mend leaves no hold behind. Technique:
/// scenario on the system manager of an atomos image -- the class of the
/// swap's return of 2026-12-24 (another unit started after the stop, which
/// wants the stopped one) played once with the unit only stopped, then with
/// the claim broken on the daemon's line, asked, mended and asked again.
/// Oracle: systemd's own word -- `ActiveState` and the journal's line of a
/// start skipped for the hold's condition -- and the daemon's answers to
/// the claim. Last, the swap's device reset at every stop under a probe made
/// slow, and the power-off judged. Escape: ESC-79, ESC-91, ESC-113.
#[test]
fn a_unit_a_breaker_stops_stays_stopped_when_a_unit_that_wants_it_starts() {
    // The machine to log in to, as its build's record raises it at most.
    let raised = crate::acceptance::login::MEMORY.max(image_at_most());
    let _machines = qemu::declared(Machines::of(1, raised, Display::OF_A_MACHINE));
    let at = workspace();
    let (mut machine, port, _) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");
    let as_root = |script: &str| {
        let (ran, said) = logged_in_as("root", port, &root, script);
        assert!(ran, "{script}: {said}");
        said
    };
    let patience = Timeout::Answer.duration();

    // Only stopped, it is not started again by a unit that requires the
    // active target that wants it: that target's start is redundant, and
    // the stopped unit's start hung on it alone (measurement 0392).
    let wanted_by = as_root(&format!(
        "systemctl show --property=WantedBy --value {UNIT}"
    ));
    let target = wanted_by
        .split_whitespace()
        .find(|unit| unit.ends_with(".target"))
        .unwrap_or_else(|| panic!("no target wants {UNIT}: {wanted_by}"))
        .to_owned();
    let through_the_target = as_root(&format!(
        "systemctl stop {UNIT} && systemd-run --wait --quiet --property=Requires={target} \
         --property=After={target} true && systemctl show --property=ActiveState {UNIT}"
    ));
    assert_eq!(
        through_the_target.trim(),
        "ActiveState=inactive",
        "a start through the active {target} started it again"
    );
    // It is started again by the first unit that wants it itself.
    let came_back = as_root(&format!("systemctl stop {UNIT} && {}", pulled_in()));
    assert_eq!(
        came_back.trim(),
        "ActiveState=active",
        "the class did not happen"
    );

    // Broken by the daemon: held, and the same start skipped.
    let broke = machine.broke(CLAIM, patience);
    assert_eq!(broke.trim_end(), broken(CLAIM));
    let held = as_root(&format!(
        "{} && systemctl start {UNIT} && systemctl show --property=ActiveState {UNIT} && \
         systemctl show --property=DropInPaths --value {UNIT}",
        pulled_in()
    ));
    let lines: Vec<&str> = held.lines().collect();
    assert_eq!(
        lines.get(..2),
        Some(&["ActiveState=inactive", "ActiveState=inactive"][..]),
        "it was not held:\n{held}"
    );
    assert!(
        lines
            .get(2)
            .is_some_and(|read| read.split_whitespace().any(|path| path == HELD)),
        "systemd did not read the hold:\n{held}"
    );
    // Said as systemd 257 says it: the unit, its description, and the
    // condition.
    let skipped = format!(" skipped, unmet condition check ConditionPathExists=!{HELD}");
    let journal = as_root(&format!(
        "{} read-journal -- --boot --unit={UNIT} --output=cat",
        atomos_config::expectations::reading::TESTD
    ));
    assert!(
        journal
            .lines()
            .filter(|line| line.starts_with(&format!("{UNIT} - ")) && line.ends_with(&skipped))
            .count()
            >= 2,
        "the starts were not skipped for the hold:\n{journal}"
    );
    let asked = machine.asked_once(CLAIM, patience);
    assert!(
        asked.starts_with(&format!("TESTD failed {CLAIM} [")),
        "it did not fail while held:\n{asked}"
    );

    // Mended: started, the claim holding, and no hold left.
    let mended = machine.mended(CLAIM, patience);
    assert_eq!(mended.trim_end(), format!("TESTD mended {CLAIM}"));
    // Asked until the service has written its record again, as the
    // breaking run asks a mended claim.
    let until = std::time::Instant::now() + patience;
    let asked = loop {
        let asked = machine.asked_once(CLAIM, patience);
        if asked.starts_with(&format!("TESTD ok {CLAIM} [")) || std::time::Instant::now() > until {
            break asked;
        }
    };
    assert!(
        asked.starts_with(&format!("TESTD ok {CLAIM} [")),
        "it did not hold once mended:\n{asked}\n{}",
        tail(&plain(&machine.said()))
    );
    let released = as_root(&format!(
        "systemctl show --property=ActiveState {UNIT}; systemctl show --property=DropInPaths \
         --value {UNIT}; test ! -e {HELD} && test ! -e {DIRECTORY} && echo gone"
    ));
    let lines: Vec<&str> = released.lines().collect();
    assert_eq!(lines.first(), Some(&"ActiveState=active"), "{released}");
    assert!(
        lines
            .get(1)
            .is_some_and(|read| !read.split_whitespace().any(|path| path == HELD)),
        "systemd still reads the hold:\n{released}"
    );
    assert_eq!(lines.get(2), Some(&"gone"), "a hold was left:\n{released}");

    the_swap_is_held_and_its_device_reset(&mut machine, &as_root);
}

/// The compressed swap, a generator's unit, last: held as a unit of
/// atomos's is, said in the journal as the daemon reads it, and its device
/// reset at each stop under a slow probe, the power-off's stop too, which is
/// judged with that probe still laid.
fn the_swap_is_held_and_its_device_reset(
    machine: &mut atomos_testkit::qemu::Machine,
    as_root: &dyn Fn(&str) -> String,
) {
    the_swap_is_held_as_a_unit_of_atomos_s_is(machine, as_root);
    the_journal_says_what_the_daemon_reads_of_a_hold(as_root);
    the_swap_s_device_is_reset_however_slow_a_probe_of_it_is(as_root);
    powered_off_and_judged(machine);
}

/// How long the probe of [`SLOW_PROBE`] holds the device open, far longer
/// than the swap's stop takes to reach its reset.
const PROBE_HELD: &str = "0.3";

/// A rule of the test's own, laid at runtime: a probe of a changed zram
/// device that holds it open for [`PROBE_HELD`], as udev's own does for
/// some milliseconds.
const SLOW_PROBE: &str = "/run/udev/rules.d/62-test-slow-probe.rules";

/// How many times the swap is stopped and started under [`SLOW_PROBE`].
const STOPS: usize = 3;

/// The swap stopped, its setup resets the device and ends clean, and the
/// swap starts again, whatever a probe of a changed device takes -- by the
/// kernel's own word, the device's size (0 once reset) and what it swaps
/// to, and systemd's, the setup's result (ESC-113): no probe follows the
/// swap's end, as udev does not watch the device (the memory module's
/// rule). With udev's watch, the probe holds the device as the reset comes,
/// which the kernel refuses. No link of the device names what a probe read
/// of it: nothing would take the link away as the device is made anew.
fn the_swap_s_device_is_reset_however_slow_a_probe_of_it_is(as_root: &dyn Fn(&str) -> String) {
    let links = as_root("udevadm info --query=symlink /dev/zram0");
    assert!(
        !links.contains("by-uuid") && !links.contains("by-label"),
        "a link names what was read of the device once: {links}"
    );
    as_root(&format!(
        "mkdir -p /run/udev/rules.d && cat > {SLOW_PROBE} << 'RULE'\n\
         SUBSYSTEM==\"block\", KERNEL==\"zram*\", ACTION==\"change\", \
         PROGRAM=\"/bin/sh -c 'exec 3</dev/%k; sleep {PROBE_HELD}'\"\nRULE\n\
         udevadm control --reload"
    ));
    for stop in 1..=STOPS {
        // Every event of its start answered first: what is played is the
        // probe its stop would cause. The starts before are forgotten, as
        // the claims' are, so that systemd's start limit does not count
        // them.
        let stopped = as_root(&format!(
            "udevadm settle && systemctl reset-failed {SETUP} {SWAP}; \
             systemctl stop {SWAP} {SETUP}; \
             systemctl show --property=Result --property=ActiveState {SETUP}; \
             cat /sys/block/zram0/disksize"
        ));
        assert_eq!(
            stopped.lines().collect::<Vec<_>>(),
            ["Result=success", "ActiveState=inactive", "0"],
            "stop {stop} of the swap did not reset its device"
        );
        let started = as_root(&format!(
            "systemctl start {SWAP} && swapon --noheadings --raw --show=NAME"
        ));
        assert!(
            started.lines().any(|line| line == "/dev/zram0"),
            "the swap did not start again after stop {stop}: {started}"
        );
    }
    as_root("udevadm settle");
}

/// `memory:zram/swap` broken on the daemon's line: the generator's unit
/// held -- a start of a unit that wants it and its own start skipped, the
/// kernel swapping to nothing -- the claim failing, and once mended, the
/// swap back and the hold gone.
fn the_swap_is_held_as_a_unit_of_atomos_s_is(
    machine: &mut atomos_testkit::qemu::Machine,
    as_root: &dyn Fn(&str) -> String,
) {
    let patience = Timeout::Answer.duration();
    let broke = machine.broke(SWAP_CLAIM, patience);
    assert_eq!(broke.trim_end(), broken(SWAP_CLAIM));
    let held = as_root(&format!(
        "systemd-run --wait --quiet --property=Wants={SWAP} --property=After={SWAP} true && \
         systemctl start {SWAP} && systemctl show --property=ActiveState \
         --property=FragmentPath --property=DropInPaths {SWAP} && swapon --noheadings --raw \
         --show=NAME"
    ));
    let shown = |key: &str| {
        held.lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("no {key} of {SWAP}:\n{held}"))
            .to_owned()
    };
    assert_eq!(shown("ActiveState"), "inactive", "{held}");
    assert!(
        shown("FragmentPath").starts_with("/run/systemd/generator"),
        "{held}"
    );
    assert!(
        shown("DropInPaths")
            .split_whitespace()
            .any(|path| path == SWAP_HELD),
        "{held}"
    );
    assert!(
        !held.lines().any(|line| line == "/dev/zram0"),
        "the kernel swaps to the device:\n{held}"
    );
    // Its setup held too: the start that pulled the swap in did not make
    // the device anew.
    let setup = as_root(&format!(
        "systemctl show --property=ActiveState --property=DropInPaths {SETUP}"
    ));
    assert!(
        setup.lines().any(|line| line == "ActiveState=inactive")
            && setup.lines().any(|line| line
                .strip_prefix("DropInPaths=")
                .is_some_and(|paths| paths.split_whitespace().any(|path| path == SETUP_HELD))),
        "{setup}"
    );
    let asked = machine.asked_once(SWAP_CLAIM, patience);
    assert!(
        asked.starts_with(&format!("TESTD failed {SWAP_CLAIM} [")),
        "it did not fail while held:\n{asked}"
    );
    let mended = machine.mended(SWAP_CLAIM, patience);
    assert_eq!(mended.trim_end(), format!("TESTD mended {SWAP_CLAIM}"));
    let asked = machine.asked_once(SWAP_CLAIM, patience);
    assert!(
        asked.starts_with(&format!("TESTD ok {SWAP_CLAIM} [")),
        "it did not hold once mended:\n{asked}"
    );
    let released = as_root(&format!(
        "systemctl show --property=ActiveState {SWAP}; test ! -e {SWAP_HELD} && \
         test ! -e {SETUP_HELD} && echo gone"
    ));
    assert_eq!(
        released.lines().collect::<Vec<_>>(),
        ["ActiveState=active", "gone"],
        "{released}"
    );
}

/// The fields of PID 1's journal entries the daemon says what the manager
/// said since a hold by (`atomos-testd`'s `held::Held::said`), as systemd
/// 257 writes them: a held unit's skip under `UNIT` with its
/// `__MONOTONIC_TIMESTAMP`, and every unit's start under `MESSAGE_ID`.
fn the_journal_says_what_the_daemon_reads_of_a_hold(as_root: &dyn Fn(&str) -> String) {
    let testd = atomos_config::expectations::reading::TESTD;
    let entries = |matches: &str| -> Vec<atomos_json::Value> {
        as_root(&format!(
            "{testd} read-journal -- --boot --output=json _PID=1 {matches}"
        ))
        .lines()
        .filter_map(|line| atomos_json::from_str(line).ok())
        .collect()
    };
    let skipped = format!(" skipped, unmet condition check ConditionPathExists=!{SWAP_HELD}");
    let swap = entries(&format!("UNIT={SWAP}"));
    assert!(
        swap.iter().any(|entry| {
            entry["MESSAGE"]
                .as_str()
                .is_some_and(|message| message.ends_with(&skipped))
                && entry["__MONOTONIC_TIMESTAMP"]
                    .as_str()
                    .is_some_and(|micros| micros.parse::<u64>().is_ok())
        }),
        "no skip of {SWAP} read as the daemon reads it: {swap:?}"
    );
    // A unit's start, systemd's `SD_MESSAGE_UNIT_STARTING`, which the daemon
    // reads the starts beside a held unit by.
    let starting = atomos_journal::message::id(&atomos_catalogue::journal::systemd::UNIT_STARTING);
    let starts = entries(&format!("MESSAGE_ID={starting}"));
    assert!(
        starts
            .iter()
            .any(|entry| entry["UNIT"].as_str() == Some(UNIT)),
        "no start of {UNIT} read as the daemon reads it: {starts:?}"
    );
}

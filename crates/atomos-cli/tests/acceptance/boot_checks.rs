// SPDX-License-Identifier: Apache-2.0

//! A version on trial whose boot's assessment reads what is late, or fails:
//! each check of the assessment ordered after what it reads and judged once
//! (decision 0078, amended 2026-12-23) -- the scenarios of the update slots
//! ([`super::slots`]) that hold a check's order and its failure.

use std::path::Path;
use std::time::Duration;

use atomos_testkit::qemu::plain;
use atomos_testkit::timeout::Timeout;

use super::booted::{reported, tail};
use super::slots::{
    Started, Update, after_the_last, held, held_with_the_updater, starting, until_said, updated,
    writes_said,
};

/// What holds the TPM's resource manager's device back from systemd on a
/// version on trial: udev runs `sleep` for the event that adds it, and
/// systemd has the device unit only once udev is done with that event
/// ([`TPM_HELD`]) -- as a udev rule that takes long leaves it. The node in
/// `/dev` is there from the kernel's start all the same, so that a check
/// started before the device unit would read the TPM and pass: what the
/// test holds is the order, the device found before the check starts.
pub(crate) const TPM_LATE: (&str, &str) = (
    "/etc/udev/rules.d/99-atomos-test-tpm-late.rules",
    "ACTION==\"add\", SUBSYSTEM==\"tpmrm\", RUN+=\"/usr/bin/sleep 30\"\n",
);

/// How long [`TPM_LATE`] holds the device back at least.
const TPM_HELD: Duration = Duration::from_secs(30);

/// A ruleset nftables does not load, laid over the version on trial's: a
/// rule that jumps to a chain nothing declares.
pub(crate) const RULESET_UNLOADABLE: (&str, &str) = (
    "/etc/nftables.conf",
    "flush ruleset\ntable inet atomos_test {\n\tchain held {\n\t\tjump nowhere\n\t}\n}\n",
);

/// A drop-in that has `nftables.service` -- a check of the boot's
/// assessment -- started again after a failure, its run after one in debug
/// (`RestartMode=debug`), as the unit builder has every service of atomos's
/// own that restarts after a failure (D-20261224-1434-20): a run in debug
/// passes through the failed state as one in `normal` does
/// (systemd.service(5)), so that the check's first failure starts the
/// fallback all the same (the claim `updates:checks_fall_back`).
pub(crate) const CHECK_RESTARTED_IN_DEBUG: (&str, &str) = (
    "/etc/systemd/system/nftables.service.d/99-atomos-test-debug.conf",
    "[Service]\nRestart=on-failure\nRestartMode=debug\n",
);

/// What systemd says, in the journal the console carries, as it does
/// `what` with `unit`: `Starting`, `Found device`.
fn systemd_did(what: &str, unit: &str) -> String {
    format!("systemd[1]: {what} {unit}")
}

/// What systemd says, in the journal the console carries, of `unit`'s
/// state: `Failed with result`, `Triggering OnFailure= dependencies.`.
fn systemd_of(unit: &str, said: &str) -> String {
    format!("systemd[1]: {unit}: {said}")
}

/// A version pushed whose test image holds the TPM's device back
/// ([`TPM_LATE`]), onto a machine of `at`: written, started after the
/// restart, its minimum's read -- a check of the boot's assessment that
/// reads the TPM, ordered after its device -- started once the device is
/// there and only once, and the version marked good and kept (decision
/// 0078, amended 2026-12-23). What the trial's boot said, for the record.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn with_its_tpm_late_marked_good(at: &Path) -> String {
    let update = updated(at, Update::LaidOver(&[TPM_LATE]));
    let Started { machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let started = starting(&update.after);
    until_said(&machine, &started, Timeout::Scenario.duration());
    let said = machine.waiting_for(
        "the trial's boot to its summary",
        Timeout::Boot.duration(),
        |said| after_the_last(&plain(said), &started).contains("TESTD summary"),
    );
    let booted = after_the_last(&plain(&said), &started).to_owned();
    eprintln!("the trial's boot:\n{booted}");
    // The device came late: udev held it for as long as the rule sleeps,
    // by the kernel's clock from udev's start to systemd's finding it.
    let found = systemd_did("Found device", "dev-tpmrm0.device");
    let stamped = |marker: &str| {
        booted
            .lines()
            .find(|line| line.contains(marker))
            .and_then(atomos_testkit::timed::kernel_time)
    };
    let udev = stamped("systemd[1]: Started systemd-udevd.service");
    assert!(
        matches!((udev, stamped(&found)), (Some(udev), Some(device)) if device >= udev + TPM_HELD),
        "the TPM's device was not held back {TPM_HELD:?} past udev's start ({udev:?}):\n{}",
        tail(&booted)
    );
    // The check waited for it, and started once: its first start its verdict.
    let floor = systemd_did("Starting", atomos_config::schema::update::FLOOR);
    let (device, read) = (booted.find(&found), booted.find(&floor));
    assert!(
        device.is_some() && read.is_some() && device < read,
        "the minimum's read did not start after the TPM's device was there:\n{}",
        tail(&booted)
    );
    assert_eq!(
        booted.matches(&floor).count(),
        1,
        "the minimum's read started more than once:\n{}",
        tail(&booted)
    );
    held_with_the_updater(&booted, &["updates:blessed", "updates:floor"]);
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(&booted)
    );
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
    booted
}

/// A version pushed whose ruleset does not load ([`RULESET_UNLOADABLE`]),
/// onto a machine of `at`: on each of its tries, `nftables.service` -- a
/// check of the boot's assessment -- fails at its first start, never
/// started again, and the fallback starts the machine again at once, a try
/// counted off; once the tries are spent, the version before starts,
/// marked good as it was, and the publication says it fell back (decision
/// 0078, amended 2026-12-23). What the fallback's boot said.
pub(crate) fn with_its_ruleset_unloadable_fell_back(at: &Path) -> String {
    fell_back(at, &[RULESET_UNLOADABLE], false)
}

/// [`with_its_ruleset_unloadable_fell_back`], the check started again
/// after a failure, in debug ([`CHECK_RESTARTED_IN_DEBUG`]): on each try
/// its first failure starts the fallback before any start of it again --
/// as `RestartMode=normal` would, where `direct` would start none -- and
/// the machine starts again; the version before then starts, kept (the
/// claim `updates:checks_fall_back`, the coordinator's ruling of
/// 2026-12-29). What the fallback's boot said.
pub(crate) fn with_its_check_restarted_in_debug_fell_back(at: &Path) -> String {
    fell_back(at, &[RULESET_UNLOADABLE, CHECK_RESTARTED_IN_DEBUG], true)
}

/// A version pushed laying `laid` over itself, whose ruleset does not load,
/// onto a machine of `at`: each try's check failed, the fallback started at
/// its first failure and the machine started again at once, three tries,
/// then the version before, kept. A check `restarted` may start again
/// after the fallback started, before the machine stops; one not, never.
/// What the fallback's boot said.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn fell_back(at: &Path, laid: &'static [(&'static str, &'static str)], restarted: bool) -> String {
    let update = updated(at, Update::LaidOver(laid));
    let Started { machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    let publishing = update.publishing(port);
    let (before, started) = (starting(&update.before), starting(&update.after));
    let said = plain(&machine.waiting_for(
        "three tries, then the version before to its summary",
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started)
                && after_the_last(&said, &started).contains(&before)
                && after_the_last(&said, &before).contains("TESTD summary")
        },
    ));
    let back = after_the_last(&said, &started);
    assert!(
        back.contains(&before) && after_the_last(back, &before).contains("TESTD summary"),
        "the version before did not start again:\n{}",
        tail(&said)
    );
    // Each try: the check's first start failed, the fallback started at
    // that failure, and the machine started again at once, nothing marked
    // good -- one not restarted started once, the fallback started once.
    let failed = systemd_of("nftables.service", "Failed with result");
    let starts = systemd_did("Starting", "nftables.service");
    let fallen = systemd_of("nftables.service", "Triggering OnFailure= dependencies.");
    let tries: Vec<&str> = said
        .split(&started)
        .skip(1)
        .map(|boot| boot.split(&before).next().unwrap_or(boot))
        .collect();
    // systemd-boot's three tries of a version on trial (`+3`), each spent.
    assert_eq!(tries.len(), 3, "{}", tail(&said));
    for (number, boot) in tries.iter().enumerate() {
        eprintln!("try {}:\n{boot}", number + 1);
        if restarted {
            // The first failure started the fallback before the check
            // started again, if it did before the machine stopped.
            let first = |marker: &str| boot.find(marker);
            let again = boot.match_indices(&starts).nth(1).map(|(again, _)| again);
            assert!(
                matches!(
                    (first(&starts), first(&failed), first(&fallen)),
                    (Some(start), Some(failure), Some(fallback))
                        if start < failure
                            && failure < fallback
                            && again.is_none_or(|again| fallback < again)
                ),
                "try {}: the check's first failure did not start the fallback:\n{}",
                number + 1,
                tail(boot)
            );
        } else {
            assert_eq!(
                (
                    boot.matches(&starts).count(),
                    boot.matches(&failed).count(),
                    boot.matches(&fallen).count()
                ),
                (1, 1, 1),
                "try {}: the check did not fail once, at its one start, and start the fallback:\n{}",
                number + 1,
                tail(boot)
            );
        }
        assert!(
            boot.contains("reboot: Restarting system")
                && !reported(boot)
                    .iter()
                    .any(|line| line.starts_with("TESTD ok updates:blessed ")),
            "try {}: not started again at once, or marked good:\n{}",
            number + 1,
            tail(boot)
        );
    }
    let booted = after_the_last(back, &before).to_owned();
    held(&booted, &["updates:blessed"]);
    assert_eq!(writes_said(&said), 1, "written again after its tries");
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", update.before)),
        "{publication}"
    );
    booted
}

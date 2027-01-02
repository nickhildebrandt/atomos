// SPDX-License-Identifier: Apache-2.0

//! A version on trial whose boot's assessment reads what is late, or fails:
//! each check of the assessment ordered after what it reads and judged once
//! (decision 0078, amended 2026-12-23) -- the scenarios of the update slots
//! ([`super::slots`]) that hold a check's order and its failure.

use std::path::Path;
use std::time::Duration;

use atomos_testkit::qemu::{Said, plain};
use atomos_testkit::timeout::Timeout;

use super::booted::{reported, tail};
use super::slots::{
    Started, Update, after_the_last, held, held_with_the_updater, of_the_start, starting,
    until_said, updated, writes_said,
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

/// A declaration the firewall's owner does not load, laid over the version
/// on trial's: a file of no ruleset, which its one reader refuses before
/// anything reaches the kernel (roadmap M21.57).
pub(crate) const RULESET_UNLOADABLE: (&str, &str) =
    ("/etc/atomos-firewall/declaration.json", "{}\n");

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
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn with_its_tpm_late_marked_good(at: &Path) -> Said {
    let update = updated(at, Update::LaidOver(&[TPM_LATE]));
    let Started { machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Taken before the update that restarts it is pushed: what its daemon
    // says from here on is the trial's start's.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    let started = starting(&update.after);
    until_said(&machine, &started, Timeout::Scenario.duration());
    let said = machine
        .waiting_for(
            "the trial's boot to its summary",
            Timeout::Boot.duration(),
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    let booted = of_the_start(&said, &started, from);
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
/// onto a machine of `at`: on each of its tries, `atomos-firewall.service`
/// -- a check of the boot's assessment -- fails at its first start, which
/// starts the fallback before anything starts it again (the owner's own
/// `Restart=` may, as a daemon's stays its own), and the fallback starts
/// the machine again at once, a try counted off; once the tries are spent,
/// the version before starts, marked good as it was, and the publication
/// says it fell back (decision 0078, amended 2026-12-23). What the
/// fallback's boot said.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn with_its_ruleset_unloadable_fell_back(at: &Path) -> Said {
    let update = updated(at, Update::LaidOver(&[RULESET_UNLOADABLE]));
    let Started { machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Taken before the update that restarts it is pushed: what its daemon
    // says from here on is the tries'.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    let (before, started) = (starting(&update.before), starting(&update.after));
    let back_in = machine.waiting_for(
        "three tries, then the version before",
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started) && after_the_last(&said, &started).contains(&before)
        },
    );
    // What the daemon said on the tries: its transcript as `atomos-init`
    // began the version before, whose daemon starts long after; and from
    // there on, the version before's start's.
    let in_the_tries = back_in.transcript().since(from);
    let returned = back_in.transcript().len();
    let said = machine
        .waiting_for(
            "the version before to its summary",
            Timeout::Boot.duration(),
            |said| said.transcript()[returned..].contains("TESTD summary"),
        )
        .plain();
    let back = after_the_last(&said, &started);
    assert!(
        back.contains(&before),
        "the version before did not start again:\n{}",
        tail(&said)
    );
    // Each try: the check's first start failed and started the fallback
    // before any later start -- its first verdict stands (decision 0078,
    // amended 2026-12-23: a daemon's own `Restart=` stays its own and
    // turns no failure into a pass) -- and the machine started again at
    // once.
    let failed = systemd_of("atomos-firewall.service", "Failed with result");
    let starts = systemd_did("Starting", "atomos-firewall.service");
    let fallen = systemd_of(
        "atomos-firewall.service",
        "Triggering OnFailure= dependencies.",
    );
    let tries: Vec<&str> = said
        .split(&started)
        .skip(1)
        .map(|boot| boot.split(&before).next().unwrap_or(boot))
        .collect();
    // systemd-boot's three tries of a version on trial (`+3`), each spent.
    assert_eq!(tries.len(), 3, "{}", tail(&said));
    for (number, boot) in tries.iter().enumerate() {
        eprintln!("try {}:\n{boot}", number + 1);
        assert!(
            judged_at_its_first_start(boot, &starts, &failed, &fallen),
            "try {}: the check did not fail at its first start and start the fallback before \
             another start:\n{}",
            number + 1,
            tail(boot)
        );
        assert!(
            boot.contains("reboot: Restarting system"),
            "try {}: not started again at once:\n{}",
            number + 1,
            tail(boot)
        );
    }
    // None of the tries marked good, as their daemon said it, if it began.
    assert!(
        !reported(&in_the_tries)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "a try marked good:\n{}",
        tail(&in_the_tries)
    );
    let booted = of_the_start(&said, &before, returned);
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

/// Whether `boot`'s journal has the check started (`starts`), failed
/// (`failed`) and the fallback triggered (`fallen`), in that order, each
/// before the check's second start, if there is one.
fn judged_at_its_first_start(boot: &str, starts: &str, failed: &str, fallen: &str) -> bool {
    // What the journal says from the first start to the second, or to its
    // end: the second part split at each start, the one before the first
    // start aside.
    boot.split(starts)
        .nth(1)
        .and_then(|first| first.split_once(failed))
        .is_some_and(|(_, after)| after.contains(fallen))
}

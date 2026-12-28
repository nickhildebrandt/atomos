// SPDX-License-Identifier: Apache-2.0

//! A version on trial whose boot's assessment reads what is late, or fails:
//! each check of the assessment ordered after what it reads and judged once
//! (decision 0078, amended 2026-12-23) -- the scenarios of the update slots
//! ([`super::slots`]) that hold a check's order and its failure.

use std::path::Path;
use std::time::Duration;

use atomos_testkit::qemu::plain;
use atomos_testkit::timeout::Timeout;

use super::booted::{reported, reported_at, starts_answered, tail};
use super::slots::{
    Started, Update, after_the_last, held, held_with_the_updater, said_whole, starting, updated,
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
pub(crate) fn with_its_tpm_late_marked_good(at: &Path) -> String {
    let update = updated(at, Update::LaidOver(&[TPM_LATE]));
    let Started { machine, port } = update.started(at);
    // Its first start reported; the trial's is its daemon's second, nothing
    // started between.
    reported_at(&machine, 0, Timeout::Boot);
    let publishing = update.publishing(port);
    let started = starting(&update.after);
    said_whole(&machine, &started, Timeout::Scenario);
    let answered = reported_at(&machine, 1, Timeout::Boot);
    let booted = after_the_last(&plain(&machine.said()), &started).to_owned();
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
    held_with_the_updater(&answered, &["updates:blessed", "updates:floor"]);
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
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn with_its_ruleset_unloadable_fell_back(at: &Path) -> String {
    let update = updated(at, Update::LaidOver(&[RULESET_UNLOADABLE]));
    let Started { machine, port } = update.started(at);
    // Its first start reported: its daemon's first.
    reported_at(&machine, 0, Timeout::Boot);
    let publishing = update.publishing(port);
    let (before, started) = (starting(&update.before), starting(&update.after));
    // The version before said started again after the last try, in that
    // start's first stage: the last try's daemon ended with the reset
    // before it, and the fallback's begins only once its start has come up
    // -- so the starts its daemon has said it began by then are the first
    // and the tries' that came as far as it. A try the fallback restarted
    // before its daemon began is no start of its (`answer::boots`): how
    // many of the three did is not the test's to know.
    let begun = std::cell::Cell::new(None);
    let tried = plain(&machine.waiting_for(
        "three tries, then the version before started again",
        Timeout::Scenario,
        |said| {
            let said = plain(said);
            let back = said.contains(&started) && after_the_last(&said, &started).contains(&before);
            if back && begun.get().is_none() {
                begun.set(Some(starts_answered(&machine)));
            }
            back
        },
    ));
    let begun = begun.get().unwrap_or_default();
    assert!(
        after_the_last(&tried, &started).contains(&before),
        "the version before did not start again:\n{}",
        tail(&tried)
    );
    let answered = reported_at(&machine, begun, Timeout::Boot);
    let said = plain(&machine.said());
    let back = after_the_last(&said, &started);
    // What the daemon answered on the tries, whichever came as far as it:
    // none marked good.
    let on_trial: atomos_testkit::qemu::Answered = machine
        .answered()
        .boots()
        .into_iter()
        .take(begun)
        .skip(1)
        .collect();
    assert!(
        !reported(&on_trial)
            .iter()
            .any(|line| line.starts_with("TESTD ok updates:blessed ")),
        "a try marked good:\n{}",
        tail(&on_trial)
    );
    // Each try: one start of the check, failed, and the machine started
    // again at once -- no restart in between; nothing marked good, above.
    let failed = systemd_of("nftables.service", "Failed with result");
    let check_starts = systemd_did("Starting", "nftables.service");
    let fallen = systemd_of("nftables.service", "Triggering OnFailure= dependencies.");
    let tries: Vec<&str> = tried
        .split(&started)
        .skip(1)
        .map(|boot| boot.split(&before).next().unwrap_or(boot))
        .collect();
    // systemd-boot's three tries of a version on trial (`+3`), each spent.
    assert_eq!(tries.len(), 3, "{}", tail(&tried));
    for (number, boot) in tries.iter().enumerate() {
        eprintln!("try {}:\n{boot}", number + 1);
        assert_eq!(
            (
                boot.matches(&check_starts).count(),
                boot.matches(&failed).count(),
                boot.matches(&fallen).count()
            ),
            (1, 1, 1),
            "try {}: the check did not fail once, at its one start, and start the fallback:\n{}",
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
    let booted = after_the_last(back, &before).to_owned();
    held(&answered, &["updates:blessed"]);
    assert_eq!(writes_said(&said), 1, "written again after its tries");
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(!published, "{publication}");
    assert!(
        publication.contains(&format!("flipped fell back to {}", update.before)),
        "{publication}"
    );
    booted
}

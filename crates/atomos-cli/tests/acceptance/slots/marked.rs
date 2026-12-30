// SPDX-License-Identifier: Apache-2.0

//! A newer version pushed onto a machine of [`super`]'s, started after the
//! restart, marked good and kept, on a disk laid out in either sector size.

use std::path::Path;

use atomos_image::sector::Size;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::building::after_sealing;

use super::{
    Laying, Started, Update, has_entry, held_with_the_updater, of_the_start, plain, tail,
    until_said, updated_on, writes_said,
};

/// A newer version pushed onto a machine whose disk is laid out in, and
/// presented in, `sector` sectors -- by the installer, where `laying` says
/// so: written, started after the restart, marked good and kept, the
/// publication waiting for it.
pub(crate) fn pushed_started_and_marked_good(at: &Path, laid: (Size, Laying)) {
    let update = updated_on(at, Update::AsBuilt, laid);
    let Started { machine, port } = update.started(at);
    // Each start told by the root hash atomos-init reads its system against,
    // the root hash of the signed command line of the UKI it started (decision
    // 0078 as amended 2026-12-23): the update's another than the version
    // before's.
    let (before, started) = (update.verified_before(), update.verified_after());
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // Taken before the update that restarts it is pushed: what its daemon
    // says from here on is the update's start's.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    // Again after atomos Setup's start, which its stand-in ended by starting
    // the machine again ([`after_sealing`]).
    let said = plain(&machine.waiting_for(
        &format!("{started:?}, or {before:?} again"),
        Timeout::Scenario.duration(),
        |said| {
            let said = plain(said);
            said.contains(&started) || after_sealing(&said).matches(&before).count() > 1
        },
    ));
    let (first, after) = (said.find(&before), said.find(&started));
    let again = format!(
        "restarted into {} again, not {}",
        update.before, update.after
    );
    assert!(after.is_some(), "{again}:\n{}", tail(&said));
    assert!(first.is_some() && first < after, "{}", tail(&said));
    assert!(
        has_entry(&said, "update-written", &[&update.after, "tester"]),
        "{}",
        tail(&said)
    );
    let said = machine
        .waiting_for(
            &format!("TESTD summary after {started:?}"),
            Timeout::Boot.duration(),
            |said| said.transcript()[from..].contains("TESTD summary"),
        )
        .plain();
    let booted = of_the_start(&said, &started, from);
    held_with_the_updater(
        &booted,
        &[
            "updates:slot",
            "updates:blessed",
            "updates:floor",
            "updates:recorded",
            "updates:unpinned",
            "target:root/slot",
        ],
    );
    assert!(
        !booted.contains("reboot: Restarting system"),
        "{}",
        tail(&booted)
    );
    assert_eq!(writes_said(&said), 1);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    // The report the machine's reporter read in its own sandbox says the
    // update runs only where the root hash it read of the verified root is
    // the one `atomos publish` reads in the pushed UKI's `.cmdline` -- and
    // the writer, which reads it the same way, told the update apart from
    // the version that ran.
    assert!(
        publication.contains(&format!(
            "{} runs {}, marked good",
            update.slotted.machine(),
            update.after
        )),
        "{publication}"
    );
}

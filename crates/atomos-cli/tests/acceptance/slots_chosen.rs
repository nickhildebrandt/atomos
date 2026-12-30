// SPDX-License-Identifier: Apache-2.0

//! A machine of [`super`]'s started into the version before, chosen at the
//! boot loader's menu for one start ([`super::Updated::started_choosing`]),
//! and then pushed the same version again.

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use super::{
    Started, Update, held_with_the_updater, of_the_start, plain, tail, until_said, updated,
    writes_said,
};

/// Decision 0067, stage 3, as amended 2026-12-27 (roadmap M9.84): a machine
/// of `at` pushed the version after its own, which is written -- the
/// machine's start after the write ends QEMU, rather than start it -- and
/// started again with the version before chosen at the boot loader's menu
/// for that start ([`Updated::started_choosing`]): the new version in place
/// and never started, the version before running and counting no boots.
/// Pushed the same version again, the writer writes nothing and starts the
/// machine again into it, as after a write: on trial, marked good, and the
/// publication ends on it.
pub(crate) fn started_into_once_the_version_before_was_chosen(at: &Path) {
    let update = updated(at, Update::AsBuilt);
    let (before, after) = (update.verified_before(), update.verified_after());
    let Started { mut machine, port } = update.started(at);
    until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    // The guest's start again after the write ends QEMU.
    machine
        .monitor()
        .and_then(|mut monitor| {
            monitor.execute(r#"{"execute":"set-action","arguments":{"reboot":"shutdown"}}"#)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let publishing = update.publishing(port);
    let written = plain(&machine.finished(Timeout::Scenario.duration()));
    let _cut = publishing.cut_off();
    assert_eq!(writes_said(&written), 1, "{}", tail(&written));
    assert!(!written.contains(&after), "{}", tail(&written));
    drop(machine);
    // The version before chosen at the menu once: started, counting no
    // boots, the new version beside it never started. Chosen by its system
    // entry's ID: the `.conf`'s name, no count in it.
    let chosen =
        format!("atomos_{}{}", update.before, atomos_image::entries::ENDING).to_ascii_lowercase();
    let Started { machine, port } = update.started_choosing(at, &chosen);
    let again = until_said(&machine, "TESTD summary", Timeout::Boot.duration());
    assert!(
        again.contains(&before) && !again.contains(&after),
        "{}",
        tail(&again)
    );
    // The pass: nothing written, the machine started again into the new
    // version, on trial, and marked good. Taken before the pass that
    // restarts it: what its daemon says from here on is the new version's
    // start's.
    let from = machine.transcript().len();
    let publishing = update.publishing(port);
    let said = machine
        .waiting_for(
            &format!("{after:?}, and TESTD summary after it"),
            Timeout::Scenario.duration(),
            |said| {
                plain(said).contains(&after) && said.transcript()[from..].contains("TESTD summary")
            },
        )
        .plain();
    let pass = &said[..said.find(&after).unwrap_or(said.len())];
    assert_eq!(writes_said(pass), 1, "{}", tail(pass));
    assert!(pass.contains("reboot: Restarting system"), "{}", tail(pass));
    let booted = of_the_start(&said, &after, from);
    held_with_the_updater(&booted, &["updates:slot", "updates:blessed"]);
    let (published, publication) = publishing.ended(Timeout::Scenario);
    assert!(published, "{publication}");
    assert!(
        publication.contains(&format!("flipped runs {}, marked good", update.after)),
        "{publication}"
    );
}

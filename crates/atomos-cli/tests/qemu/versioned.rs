// SPDX-License-Identifier: Apache-2.0

//! What a booted image says it is, stage 3 (decision 0078, amended
//! 2026-12-23): the version is the image's own, stamped by its build into
//! `/usr/lib/os-release` -- in the root dm-verity verifies -- and into its
//! UKI's signed `.osrel`; `/etc/os-release` is the image's link to it, and
//! nothing writes it at start. And the root hash the machine's report
//! says, read by `atomos-update report` in its own unit's sandbox from the
//! identifier the kernel shows of the verified root, is the `roothash=` of
//! the UKI's signed command line. Each oracle read here, on the host, from
//! the UKI the machine started ([`atomos_update::release`]). Each boots a
//! machine of `acceptance::slots`.

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;
use atomos_update::release::{Stated, root_hash};
use atomos_update::report::Boot;

use crate::acceptance::booted::{reported_at, tail};
use crate::acceptance::slots::{
    PROJECT_AND_MACHINE, Started, Update, held_with_the_updater, said_whole, updated,
};

#[test]
fn a_booted_image_says_through_its_os_release_link_the_version_its_signed_uki_states() {
    let at = workspace();
    let update = updated(&at, Update::AsBuilt);
    // Oracle: the `.osrel` of the UKI the disk starts, signed with the
    // build's db key -- the version the test asked the build for.
    let stated = Stated::of_uki(&update.installed).expect("the UKI carries an .osrel");
    assert_eq!(
        stated.version.as_deref(),
        Some(update.before.as_str()),
        "the version the build stamped into the UKI's .osrel"
    );
    let Started { machine, .. } = update.started(&at);
    // Its claims as its daemon answered them on its own line.
    let answered = reported_at(&machine, 0, Timeout::Boot);
    // `/etc/os-release` the link to `/usr/lib/os-release`, read back on the
    // machine (`identity:os_release`); the version it names there is the
    // name of the UKI systemd-boot started (`updates:slot`), and the
    // minimum's unit read it from the verified root, as its image says it --
    // on the console, where `atomos-init` and that unit say what they read.
    held_with_the_updater(&answered, &["identity:os_release", "updates:slot"]);
    let running = format!("and {} runs, as its image says", update.before);
    let said = said_whole(&machine, &running, Timeout::Boot);
    assert!(
        said.contains(&update.verified_before()),
        "the system read against the UKI's root hash:\n{}",
        tail(&said)
    );
}

#[test]
fn the_report_says_the_root_hash_of_the_signed_command_line_as_its_sandboxed_reporter_reads_it() {
    let at = workspace();
    let update = updated(&at, Update::AsBuilt);
    let Started { machine, port } = update.started(&at);
    let answered = reported_at(&machine, 0, Timeout::Boot);
    held_with_the_updater(&answered, &["updates:slot", "updates:blessed"]);
    // Read over mutual TLS with the machine's receiver, which hands the
    // connection to the report's socket: `atomos-update report` in its own
    // unit's sandbox reads the root hash from the kernel's identifier of the
    // verified root, the version from the root's own `os-release`.
    let report = update.report(port);
    // Oracle: the signed command line and `.osrel` of the UKI the disk
    // starts, read here.
    let (project, named) = PROJECT_AND_MACHINE;
    assert_eq!(
        (report.project.as_str(), report.machine.as_str()),
        (project, named)
    );
    assert_eq!(
        Some(report.root_hash),
        root_hash(&update.installed),
        "the root hash the report says, {}",
        hex::encode(report.root_hash)
    );
    assert_eq!(
        Some(report.version.clone()),
        Stated::of_uki(&update.installed).and_then(|stated| stated.version)
    );
    assert_eq!(report.version, update.before);
    assert_eq!(report.boot, Boot::Good, "installed, counted by nothing");
}

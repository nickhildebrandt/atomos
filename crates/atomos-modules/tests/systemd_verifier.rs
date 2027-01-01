// SPDX-License-Identifier: Apache-2.0

//! What systemd's verifier reads of the machine that runs it: the units an
//! image has, looked up where an image has them, and nothing the machine
//! configured for itself (`atomos_testkit::systemd`) -- while every flaw of
//! a unit atomos writes is still said.

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service};
use atomos_program_manifest::ProgramManifest;

/// What `systemd-analyze` says to `argv`, a command line of
/// `atomos_testkit::systemd`'s: whether it ended 0, and its standard output
/// and error together.
fn verifier_said(argv: &[std::ffi::OsString]) -> (bool, String) {
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_units_looked_up_where_an_image_has_them_alone() {
    // The path systemd's own lookup makes of the verifier's environment:
    // the vendor directory, and nothing of /etc or /run -- where a
    // machine's administrator, or a foreign package's script, enables a
    // unit -- nor any default of systemd's.
    let mut argv = atomos_testkit::systemd::verify::<&std::path::Path>(&[]);
    let verb = argv
        .iter_mut()
        .find(|word| *word == "verify")
        .expect("the verb");
    *verb = "unit-paths".into();
    assert_eq!(
        verifier_said(&argv),
        (true, format!("{}\n", atomos_testkit::systemd::VENDOR_UNITS))
    );
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_a_unit_atomos_writes_and_says_its_every_flaw() {
    // A service as the unit module writes it, its default dependencies
    // reaching sockets.target and whatever the machine enabled there:
    // nothing of the machine's own is said -- on the build VMs, Defender's
    // socket was (2026-12-18).
    let temporary = tempfile::Builder::new()
        .prefix("atomos-verifier-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let mut rootfs = Rootfs::new();
    systemd::install(
        &mut rootfs,
        atomos_modules::systemd::ID,
        &Service::declared(
            ProgramManifest::new("thing", "Do the thing")
                .running(&["/usr/bin/true"])
                .bounded(atomos_program_manifest::Limits::throttled(1 << 20, 4)),
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/thing.service")
            .expect("the unit is written")
            .to_vec(),
    )
    .expect("a unit is text");
    let unit = temporary.path().join("thing.service");
    std::fs::write(&unit, &written).expect("the unit is written");
    let verify = atomos_testkit::systemd::verify(&[&unit]);
    assert_eq!(verifier_said(&verify), (true, String::new()));
    // The flaw Defender's socket was said for, a path under the legacy
    // /var/run, and a word systemd does not know, each the first line of
    // the unit's [Service]: said, by its file and line.
    let line = 2 + written
        .lines()
        .position(|line| line == "[Service]")
        .expect("a [Service] section");
    for (flaw, said) in [
        (
            "PIDFile=/var/run/thing.pid",
            "PIDFile= references a path below legacy directory /var/run/",
        ),
        (
            "PrivateNetwrk=yes",
            "Unknown key 'PrivateNetwrk' in section [Service], ignoring.",
        ),
    ] {
        std::fs::write(
            &unit,
            written.replacen("\n[Service]\n", &format!("\n[Service]\n{flaw}\n"), 1),
        )
        .expect("the unit is written");
        let (_, complaint) = verifier_said(&verify);
        assert!(
            complaint.contains(&format!("{}:{line}: {said}", unit.display())),
            "{flaw}: {complaint}"
        );
    }
}

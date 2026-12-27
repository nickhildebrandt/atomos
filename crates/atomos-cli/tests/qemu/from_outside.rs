// SPDX-License-Identifier: Apache-2.0

//! What a machine takes from outside its image (decision 0337): handed every
//! kind of systemd's own credential a hypervisor or the firmware can hand it
//! -- by the SMBIOS table or QEMU's firmware configuration device -- it takes
//! none of them, and the one atomos reads, the keyring's, still reaches it.

use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, asked, booted_from, credential, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    every_claim_it_makes_about_itself, it_handed_over, nothing_failed_to_start, reported,
    reported_at, tail,
};
use crate::acceptance::building::{build_from, enrolled_firmware, signing_keys, started_from};
use crate::acceptance::vm::{VM_CONFIGURATION, in_its_project};

/// Each credential of systemd's handed to the machine by SMBIOS, with the
/// operator's test that holds where it changed nothing, in the
/// configuration's words: a name of the test's own, `atomos-mark`, wherever
/// the credential names one. Each that would run something runs a mark into
/// `/run`, so that what is asked is its effect, not one place it would
/// have been written to.
const HANDED: &[(&str, &str, &str, &str)] = &[
    (
        // A unit of its own, which systemd-debug-generator would write, and
        // which marks that it ran.
        "systemd.extra-unit.atomos-mark.service",
        "[Service]\nType=oneshot\nExecStart=/usr/bin/touch /run/atomos-mark-unit\n",
        "no-unit-from-a-credential",
        "file: '/run/systemd/generator.early/atomos-mark.service'\n    holds: false",
    ),
    (
        // A drop-in over a unit of the machine's, which the same generator
        // would lay, and which would start the unit above.
        "systemd.unit-dropin.multi-user.target~atomos-mark",
        "[Unit]\nWants=atomos-mark.service\n",
        "no-drop-in-from-a-credential",
        "file: '/run/systemd/generator.early/multi-user.target.d/atomos-mark.conf'\n    \
         holds: false",
    ),
    (
        // A file root would write.
        "tmpfiles.extra",
        "f /run/atomos-mark-tmpfiles 0644 root root - marked\n",
        "no-file-from-a-credential",
        "file: '/run/atomos-mark-tmpfiles'\n    holds: false",
    ),
    (
        // A mount, which systemd-fstab-generator would make.
        "fstab.extra",
        "tmpfs /run/atomos-mark-fstab tmpfs nosuid,nodev 0 0\n",
        "no-mount-from-a-credential",
        "mount: '/run/atomos-mark-fstab'\n    holds: false",
    ),
    (
        // A rule of udev's, whose RUN would run as root at every device
        // added, the coldplug's among them.
        "udev.rules.99-atomos-mark",
        "ACTION==\"add\", RUN+=\"/usr/bin/touch /run/atomos-mark-udev\"\n",
        "no-udev-rule-from-a-credential",
        "file: '/run/udev/rules.d/99-atomos-mark.rules'\n    holds: false",
    ),
    (
        // A login at the console without a password: the console's getty
        // is given no credential at all.
        "agetty.autologin",
        "root",
        "no-autologin-from-a-credential",
        "directory: '/run/credentials/getty@tty1.service'\n    holds: false",
    ),
    (
        // A key that would let root in over SSH.
        "ssh.authorized_keys.root",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGF0b21vcyBtYXJrIGF0b21vcyBtYXJrIGF0b21v mark\n",
        "no-root-key-from-a-credential",
        "file: '/root/.ssh/authorized_keys'\n    holds: false",
    ),
    (
        // A kernel setting the hardening holds.
        "sysctl.extra",
        "kernel.dmesg_restrict=0\n",
        "no-setting-from-a-credential",
        "sysctl: kernel.dmesg_restrict\n    value: \"1\"",
    ),
];

/// What the credentials above would have run, asked by its effect: the
/// unit's and the udev rule's marks, and the unit known to systemd at all
/// (`systemctl cat` fails for a unit of no file, `LoadState=not-found`) --
/// beside a unit that is known, so that the command's failure is the
/// unit's and not `systemctl`'s.
const RAN: &str = "  - name: no-unit-from-a-credential-ran
    file: '/run/atomos-mark-unit'
    holds: false
  - name: no-unit-from-a-credential-known
    command: [/usr/bin/systemctl, cat, --, atomos-mark.service]
    holds: false
  - name: a-unit-of-the-image-s-known
    command: [/usr/bin/systemctl, cat, --, getty@tty1.service]
  - name: no-udev-rule-from-a-credential-ran
    file: '/run/atomos-mark-udev'
    holds: false
";

/// The credential handed by QEMU's firmware configuration instead,
/// `opt/io.systemd.credentials/<name>`, a hypervisor's other road, which
/// systemd 257 takes as early as SMBIOS (under KVM or QEMU its PID 1 loads
/// `qemu_fw_cfg` itself to read it, `kmod-setup.c`): a rule of udev's
/// whose `RUN` would mark that it ran, under a name of the 28 bytes at most
/// the firmware configuration leaves.
const CONFIGURED: (&str, &str) = (
    "udev.rules.98-atomos-fw",
    "ACTION==\"add\", RUN+=\"/usr/bin/touch /run/atomos-mark-fw\"\n",
);

/// The operator's tests, in the configuration's own words: one for each of
/// [`HANDED`], one that each reached the machine -- without it, a machine
/// handed nothing would pass -- the effects of [`RAN`], one that the
/// console's getty runs, and [`CONFIGURED`]: in systemd's store, and of no
/// effect.
fn tests() -> String {
    use std::fmt::Write as _;
    let mut out = String::from("\ntests:\n");
    for (_, _, name, test) in HANDED {
        let _ = writeln!(out, "  - name: {name}\n    {test}");
    }
    for (credential, _, name, _) in HANDED {
        let _ = writeln!(
            out,
            "  - name: handed-{name}\n    file: '/run/credentials/@system/{credential}'"
        );
    }
    out.push_str(RAN);
    // And the console's getty runs, so that its credentials' absence is its
    // own and not a getty's that never started.
    out.push_str("  - name: the-console-s-getty-runs\n    unit: getty@tty1.service\n");
    let (configured, _) = CONFIGURED;
    let _ = writeln!(
        out,
        "  - name: handed-by-the-firmware-configuration\n    \
         file: '/run/credentials/@system/{configured}'\n  \
         - name: no-udev-rule-from-the-firmware-configuration\n    \
         file: '/run/udev/rules.d/98-atomos-fw.rules'\n    holds: false\n  \
         - name: no-udev-rule-from-the-firmware-configuration-ran\n    \
         file: '/run/atomos-mark-fw'\n    holds: false"
    );
    out
}

/// Every operator's test of [`tests`] by its name, each to hold.
fn operator_tests_named() -> Vec<String> {
    HANDED
        .iter()
        .flat_map(|(_, _, name, _)| [(*name).to_owned(), format!("handed-{name}")])
        .chain(
            [
                "no-unit-from-a-credential-ran",
                "no-unit-from-a-credential-known",
                "a-unit-of-the-image-s-known",
                "no-udev-rule-from-a-credential-ran",
                "the-console-s-getty-runs",
                "handed-by-the-firmware-configuration",
                "no-udev-rule-from-the-firmware-configuration",
                "no-udev-rule-from-the-firmware-configuration-ran",
            ]
            .map(str::to_owned),
        )
        .collect()
}

/// Requirement: decision 0337 -- systemd's credentials that write units,
/// files, mounts, rules, logins, keys and kernel settings are taken by no
/// atomos machine, from wherever they come: here QEMU's SMBIOS table
/// (type 11), as a hypervisor or a physical machine's firmware hands them,
/// and QEMU's firmware configuration device. Technique: scenario, with
/// positive controls -- the machine is handed one credential of each kind,
/// each of which systemd 257 would act on as root at boot, eight by SMBIOS
/// and a udev rule by the firmware configuration. Oracle: each credential is
/// in systemd's own store (`/run/credentials/@system`), so the machine was
/// handed it; what it would have made is nowhere, and what it would have run
/// left no mark -- the unit unknown to systemd, beside one that is known
/// (the operator's tests, run as root by the test daemon); the hardening's
/// claims, `hardening:dmesg` among them, hold over it; nothing failed to
/// start.
#[test]
fn a_machine_handed_systemd_s_credentials_from_outside_takes_none_of_them() {
    let at = workspace();
    in_its_project(&at, VM_CONFIGURATION);
    let configuration = at.join("runner.atomos.yaml");
    std::fs::write(
        &configuration,
        format!(
            "{}{}",
            std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VM_CONFIGURATION)
            )
            .expect("the example"),
            tests()
        ),
    )
    .expect("a writable configuration");
    // Its pool is OpenZFS's, whose module loads under `module.sig_enforce=1`
    // signed alone: built with a db key, and started on firmware that
    // enrols it.
    signing_keys(&at.join("keys"));
    build_from(&at, &configuration.display().to_string());

    let mut machine = Machine::start(
        &enrolled_firmware(&at.join("keys"), &at),
        &at,
        &machine::Machine {
            memory: atomos_qemu::machine::mebibytes(2048),
            disks: vec![booted_from(&started_from(&at))],
            credentials: HANDED
                .iter()
                .map(|(name, value, _, _)| credential(name, value))
                .chain([machine::Credential::Configured {
                    name: CONFIGURED.0.to_owned(),
                    value: CONFIGURED.1.to_owned(),
                }])
                .collect(),
            // Its daemon's line, which what it answers comes back on.
            ports: vec![asked(&at)],
            ..described(&at)
        },
    );
    // Its claims as its daemon answered them on its own line; the console
    // for what systemd says of the start.
    let answered = reported_at(&machine, 0, Timeout::Boot);
    let said = plain(&machine.until(&["Reached target multi-user.target"], Timeout::Boot));
    it_handed_over(&said);
    // What the machine said of each, kept in the test's output.
    for line in reported(&answered)
        .iter()
        .filter(|line| line.contains(" tests:") || line.contains(" hardening:"))
    {
        println!("{line}");
    }
    for test in operator_tests_named() {
        assert!(
            reported(&answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok tests:{test} "))),
            "tests:{test} did not hold:\n{}",
            tail(&answered)
        );
    }
    for claim in [
        "hardening:dmesg",
        "hardening:generator_masked/systemd-debug-generator",
        "hardening:generator_masked/systemd-fstab-generator",
        "hardening:unit_masked/debug-shell.service",
        "hardening:credentials_refused/getty@.service",
        "hardening:importer_not_shipped/systemd-network-generator.service",
        "hardening:importer_not_shipped/systemd-networkd.service",
        "hardening:varlink_for_root/systemd-creds.socket",
    ] {
        assert!(
            reported(&answered)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not answered:\n{}",
            tail(&answered)
        );
    }
    nothing_failed_to_start(&said);
    every_claim_it_makes_about_itself(&answered, &[], 30);
    machine
        .power_off(Timeout::Boot)
        .unwrap_or_else(|why| panic!("{why}"));
}

// SPDX-License-Identifier: Apache-2.0

//! The machine watching its own hardware (V5): `smartd` over the disks that
//! answer SMART, on real hardware, each of the disks atomos holds whole given
//! its self-tests (roadmap M7.92), and the temperatures, the fans and the
//! memory controllers' error counters watched by `atomos-node-health`.

mod common;

use common::build;
use common::files::text;
use common::sandboxes::Nothing;

#[test]
fn smartd_reads_every_disk_changes_none_and_mails_nothing() {
    // Roadmap M7.92: every disk smartd finds is read, all of SMART asked, a
    // sleeping one left asleep and that not said -- and given no self-test,
    // no off-line collection, no autosave, no setting: it may be another
    // system's.
    let image = build("", &Nothing);
    let watched = text(&image, "/etc/smartd.conf");
    assert_eq!(
        watched
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        ["DEVICESCAN -a -n standby,q"],
        "{watched}"
    );
    assert!(!watched.contains("-m "), "nothing mailed:\n{watched}");
    assert!(
        text(&image, "/etc/default/smartmontools").contains("smartd_opts=\"-q never\""),
        "kept waiting where there is no disk to watch"
    );
    // Real hardware alone: Debian's condition is not laid over.
    assert!(
        image
            .read("/etc/systemd/system/smartmontools.service.d/10-atomos.conf")
            .is_none()
    );
    let confined = text(
        &image,
        "/etc/systemd/system/smartmontools.service.d/90-atomos-hardening.conf",
    );
    for line in [
        "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_RAWIO\n",
        "DeviceAllow=block-sd r\n",
        "DeviceAllow=char-nvme r\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "ProtectSystem=strict\n",
    ] {
        assert!(confined.contains(line), "{line:?} in:\n{confined}");
    }
    assert!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/smartmontools.service")
            .is_some(),
        "enabled"
    );
}

// Requirement: no configuration gives smartd a self-test or a setting
// (roadmap M7.92). Technique: example -- a router, a file server, a CI
// runner, a kiosk. Oracle: the one line of what reads.
#[test]
fn no_machine_s_smartd_tests_or_sets_a_disk() {
    for example in [
        "office/gw01.atomos.yaml",
        "office/files.atomos.yaml",
        "ci/runner.atomos.yaml",
        "lobby/kiosk01.atomos.yaml",
    ] {
        let (_, image) = common::example(example);
        let watched = text(&image, "/etc/smartd.conf");
        assert_eq!(
            watched
                .lines()
                .filter(|line| !line.starts_with('#'))
                .collect::<Vec<_>>(),
            ["DEVICESCAN -a -n standby,q"],
            "{example}: {watched}"
        );
    }
}

// Requirement: each of the disks atomos holds whole is given a short self-test
// every Sunday at three and an extended one on the fifteenth at four, by
// atomos-disk-self-test under least privilege, on real hardware alone
// (roadmap M7.92). Technique: example, both kinds. Oracle: the units, as
// systemd.unit(5), systemd.exec(5) and systemd.timer(5) read them.
#[test]
fn the_held_disks_are_given_their_self_tests_by_a_program_granted_what_a_command_takes() {
    let image = build("", &Nothing);
    for (kind, calendar) in [
        ("short", "OnCalendar=Sun *-*-* 03:00:00\n"),
        ("extended", "OnCalendar=*-*-15 04:00:00\n"),
    ] {
        let service = text(
            &image,
            &format!("/etc/systemd/system/atomos-disk-self-test-{kind}.service"),
        );
        for line in [
            "Type=oneshot\n",
            "ConditionVirtualization=no\n",
            &format!("ExecStart=/usr/lib/atomos/atomos-disk-self-test {kind}\n"),
            "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_RAWIO\n",
            "DeviceAllow=block-sd r\n",
            "DeviceAllow=block-blkext r\n",
            "DeviceAllow=block-virtblk r\n",
            "DeviceAllow=block-mmc r\n",
            "PrivateNetwork=yes\n",
        ] {
            assert!(service.contains(line), "{line:?} in:\n{service}");
        }
        assert!(!service.contains("/bin/sh"), "{service}");
        // Both due at once, the extended test starts first; the short one
        // finds it running and leaves it.
        assert_eq!(
            service.contains("After=atomos-disk-self-test-extended.service\n"),
            kind == "short",
            "{service}"
        );
        let timer = text(
            &image,
            &format!("/etc/systemd/system/atomos-disk-self-test-{kind}.timer"),
        );
        assert!(timer.contains(calendar), "{calendar:?} in:\n{timer}");
        assert!(timer.contains("Persistent=yes\n"), "{timer}");
        assert!(
            image
                .entry(&format!(
                    "/etc/systemd/system/timers.target.wants/atomos-disk-self-test-{kind}.timer"
                ))
                .is_some(),
            "enabled"
        );
    }
}

#[test]
fn a_panic_s_record_goes_into_the_journal_and_out_of_the_firmware_s_store() {
    // Decision 0250: systemd-pstore writes each record into the journal and
    // keeps no copy beside it, in memory; and takes it out of the store,
    // which keeps room for the next.
    let image = build("", &Nothing);
    let told = text(&image, "/etc/systemd/pstore.conf.d/atomos.conf");
    assert!(told.starts_with("# Written by atomos: "), "{told}");
    let lines: Vec<&str> = told.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(
        lines,
        ["[PStore]", "Storage=journal", "Unlink=yes"],
        "{told}"
    );
}

#[test]
fn systemd_keeps_the_hardware_watchdog_a_minute() {
    let image = build("", &Nothing);
    let kept = text(&image, "/etc/systemd/system.conf.d/90-atomos-watchdog.conf");
    assert!(kept.contains("[Manager]\n"), "{kept}");
    assert!(kept.contains("RuntimeWatchdogSec=1min\n"), "{kept}");
}

/// Verifies: REQ-OBSERVE-8. Technique: partition. Oracle: specification.
/// The watch's one unit, as the unit builder writes it on every image:
/// systemd told it is ready and alive and watching it, a user of the
/// moment granted nothing, `/sys` read-only under the kernel's tunables, a
/// network namespace of its own with local sockets and netlink alone, a
/// runtime directory kept over a restart and gone when it stops, started
/// with the machine; and no shell anywhere in it.
#[test]
fn the_hardware_is_watched_by_one_program_granted_nothing() {
    let image = build("", &Nothing);
    let unit = text(&image, "/etc/systemd/system/atomos-node-health.service");
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-node-health\n",
        "Type=notify\n",
        "WatchdogSec=3min\n",
        "DynamicUser=yes\n",
        "PrivateNetwork=yes\n",
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
        "RuntimeDirectory=atomos-node-health\n",
        "RuntimeDirectoryPreserve=restart\n",
        "CapabilityBoundingSet=\n",
        "ProtectKernelTunables=yes\n",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(!unit.contains("/bin/sh"), "{unit}");
    assert!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/atomos-node-health.service")
            .is_some()
    );
}

// Requirement: the self-tests' units under their exposure ceiling, the one
// the running machine is held to
// (`hardening:confined/atomos-disk-self-test-<kind>.service`). Technique:
// example, both kinds. Oracle: `systemd-analyze security --offline`.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_the_self_tests_under_their_ceiling() {
    use atomos_config::expectations::DISK_SELF_TEST_EXPOSURE;
    let image = build("", &Nothing);
    for kind in atomos_config::expectations::SELF_TESTS {
        let unit = atomos_config::expectations::self_test_unit(kind);
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-disk-self-test-unit-{kind}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let root = temporary.path();
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        std::fs::write(
            units.join(&unit),
            text(&image, &format!("/etc/systemd/system/{unit}")),
        )
        .expect("the unit");
        let program = root.join(&atomos_programs::DISK_SELF_TEST.path[1..]);
        std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
        std::fs::write(&program, b"").expect("the program");
        let out = atomos_testkit::run::pinned("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={DISK_SELF_TEST_EXPOSURE}"))
            .arg(&unit)
            .env("LANG", "C")
            .output()
            .expect("systemd-analyze runs");
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
        eprintln!("{unit}: {score}");
        assert!(
            out.status.success(),
            "{unit}: over {DISK_SELF_TEST_EXPOSURE}: {score}"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The machine watching its own hardware (V5): `smartd` over the disks that
//! answer SMART, on real hardware, read alone (roadmap M7.92), and the
//! temperatures, the fans and the memory controllers' error counters
//! watched by `atomos-node-health`.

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

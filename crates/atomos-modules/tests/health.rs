// SPDX-License-Identifier: Apache-2.0

//! The machine watching its own hardware (V5): `smartd` over the disks that
//! answer SMART, on real hardware, and the memory controllers' error counters
//! checked every day.

mod common;

use common::build;
use common::files::text;
use common::sandboxes::Nothing;

#[test]
fn smartd_watches_every_disk_tests_each_and_mails_nothing() {
    let image = build("", &Nothing);
    let watched = text(&image, "/etc/smartd.conf");
    for part in [
        "DEVICESCAN",
        " -a ",
        // A sleeping disk left asleep, and that not said.
        "-n standby,q",
        // Short on Sundays, long in the middle of the month, away from the
        // pools' scrub at its turn.
        "-s (S/../../7/03|L/../15/./04)",
    ] {
        assert!(watched.contains(part), "{part:?} in:\n{watched}");
    }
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

#[test]
fn the_memory_s_error_counters_are_checked_every_day_by_a_user_granted_nothing() {
    let image = build("", &Nothing);
    let check = text(&image, "/etc/systemd/system/atomos-memory-errors.service");
    for line in [
        "Type=oneshot\n",
        "DynamicUser=yes\n",
        "PrivateNetwork=yes\n",
        "RestrictAddressFamilies=none\n",
        "CapabilityBoundingSet=\n",
    ] {
        assert!(check.contains(line), "{line:?} in:\n{check}");
    }
    // Both counts of every controller, `$` doubled for systemd.
    for count in [
        "/sys/devices/system/edac/mc/mc*/ce_count",
        "/sys/devices/system/edac/mc/mc*/ue_count",
    ] {
        assert!(check.contains(count), "{count} in:\n{check}");
    }
    assert!(check.contains("exit $$found"), "{check}");
    assert!(!check.contains("ReadWritePaths="), "{check}");
    let timer = text(&image, "/etc/systemd/system/atomos-memory-errors.timer");
    assert!(timer.contains("OnCalendar=daily\n"), "{timer}");
    assert!(
        image
            .entry("/etc/systemd/system/timers.target.wants/atomos-memory-errors.timer")
            .is_some(),
        "enabled"
    );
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

/// Requirement: a virtual machine with no watchdog loads the kernel's
/// software watchdog at boot, which systemd then keeps; a physical one, or
/// one whose hypervisor gives it a watchdog, does not (decision 0127,
/// stateless-ha §2.4). Technique: the drop-ins read. Oracle:
/// systemd.unit(5)'s conditions, and systemd's `modprobe@.service`.
#[test]
fn a_virtual_machine_with_no_watchdog_loads_the_software_one_at_boot() {
    let image = build("", &Nothing);
    let asked = text(
        &image,
        "/etc/systemd/system/modprobe@softdog.service.d/10-atomos.conf",
    );
    for condition in [
        "ConditionCapability=CAP_SYS_MODULE\n",
        "ConditionVirtualization=vm\n",
        "ConditionPathExistsGlob=!/dev/watchdog*\n",
    ] {
        assert!(asked.contains(condition), "{condition}: {asked}");
    }
    let wanted = text(
        &image,
        "/etc/systemd/system/sysinit.target.d/20-atomos-softdog.conf",
    );
    assert!(
        wanted.contains("Wants=modprobe@softdog.service\n"),
        "{wanted}"
    );
}

/// What the sensors' script says over `tree`, laid out as the kernel's
/// `hwmon`: its first minute, the script stopped before the next.
fn said_over(tree: &[(&str, &str)]) -> String {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-hwmon-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let root = temporary.path().join("hwmon");
    for (path, value) in tree {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(&file, format!("{value}\n")).expect("written");
    }
    let script = atomos_modules::health::SENSORS_WATCHED
        .replace("/sys/class/hwmon", &root.display().to_string());
    let out = atomos_testkit::run::command("timeout")
        .args(["2", "sh", "-c", &script])
        .output()
        .expect("sh runs");
    String::from_utf8(out.stdout).expect("text")
}

#[test]
fn a_sensor_past_its_limit_is_said_at_its_level_and_one_within_it_not_at_all() {
    // A processor at 95 degrees against a critical 90, a fan whose driver
    // raised its alarm: each named by its device, at the journal's critical
    // level.
    let past = said_over(&[
        ("hwmon0/name", "k10temp"),
        ("hwmon0/temp1_input", "95000"),
        ("hwmon0/temp1_crit", "90000"),
        ("hwmon1/name", "nct6775"),
        ("hwmon1/fan1_alarm", "1"),
        ("hwmon1/fan2_alarm", "0"),
    ]);
    assert_eq!(
        past,
        "<2>past its critical limit: nct6775:fan1_alarm k10temp:temp1_input=95000/90000\n"
    );
    // A memory module's sensor past its high mark, which its driver latches
    // until read: a warning, not a critical word.
    let warm = said_over(&[
        ("hwmon0/name", "spd5118"),
        ("hwmon0/temp1_input", "34750"),
        ("hwmon0/temp1_crit", "85000"),
        ("hwmon0/temp1_max_alarm", "1"),
        ("hwmon0/temp1_crit_alarm", "0"),
    ]);
    assert_eq!(warm, "<4>past its limit: spd5118:temp1_max_alarm\n");
    // Within every limit, nothing is said: a minute's check is quiet.
    let within = said_over(&[
        ("hwmon0/name", "k10temp"),
        ("hwmon0/temp1_input", "45000"),
        ("hwmon0/temp1_crit", "90000"),
        ("hwmon1/name", "nct6775"),
        ("hwmon1/fan1_alarm", "0"),
    ]);
    assert_eq!(within, "");
    // A machine with no sensors at all says nothing either.
    assert_eq!(said_over(&[]), "");
}

#[test]
fn the_sensors_are_watched_by_a_service_granted_nothing() {
    let image = build("", &Nothing);
    let unit = text(&image, "/etc/systemd/system/atomos-sensors.service");
    for line in [
        "Type=simple\n",
        "DynamicUser=yes\n",
        "PrivateNetwork=yes\n",
        "CapabilityBoundingSet=\n",
        "WantedBy=multi-user.target\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/atomos-sensors.service")
            .is_some()
    );
}

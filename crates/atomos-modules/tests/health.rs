// SPDX-License-Identifier: Apache-2.0

//! The machine watching its own hardware (V5): `smartd` over the disks that
//! answer SMART, on real hardware, each of the disks atomos holds whole given its
//! self-tests (roadmap M7.92), and the memory controllers' error counters
//! checked every day.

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

// Requirement: the self-tests' units under their exposure ceiling, the one
// the running machine is held to
// (`hardening:confined/atomos-disk-self-test-<kind>.service`). Technique:
// example, both kinds. Oracle: `systemd-analyze security --offline`.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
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

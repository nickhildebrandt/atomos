// SPDX-License-Identifier: Apache-2.0

//! The machine watching its own hardware (V5): `smartd` over the disks that
//! answer SMART, on real hardware, and the memory controllers' error counters
//! checked every day.

mod base;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::{Rootfs, Sources};

fn built() -> Rootfs {
    let config = parse("gw.yaml", "name: plain\n").expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &base::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn text(image: &Rootfs, path: &str) -> String {
    String::from_utf8(
        image
            .read(path)
            .unwrap_or_else(|| panic!("{path} is not a file in the image"))
            .to_vec(),
    )
    .expect("a text file")
}

#[test]
fn smartd_watches_every_disk_tests_each_and_mails_nothing() {
    let image = built();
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
    let image = built();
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
fn systemd_keeps_the_hardware_watchdog_a_minute() {
    let image = built();
    let kept = text(&image, "/etc/systemd/system.conf.d/90-atomos-watchdog.conf");
    assert!(kept.contains("[Manager]\n"), "{kept}");
    assert!(kept.contains("RuntimeWatchdogSec=1min\n"), "{kept}");
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon on the power service itself (decision 0215, the
//! coordinator's decision 4 of settingsd1's fix round): `atomos-power`'s
//! own program served on a test's machine -- its supplies a sysfs tree in
//! the machine's directory, its socket the test's, bound and handed as
//! systemd's socket unit hands it -- and the daemon subscribed to it, as on
//! the target, before the service runs. What the service says reaches the daemon's notices and its
//! interface: the low battery, the empty one the service powers the
//! machine off for, and mains plugged in, which calls that off. The test's
//! machine has supplies and no processor's knobs -- those are the
//! service's alone to name (decision 0202) -- so the service offers no
//! profile and places
//! no power-saver for the battery, though it says the battery is low: the
//! notice must then not say power-saver is on. Power-saver chosen, held and
//! placed is read from the service's own code in `tests/power.rs`.

mod common;

use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_dbus::value::Value;
use atomos_device_place::laying::{self, ACPI_ADAPTER, ACPI_BATTERY};
use atomos_journal::notify::Told;
use atomos_power::program::{Kernel, Pace, Places, serve};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;

use common::awaited;
use common::machine::{Machine, Setup, Socket};

/// `text` written at `place` under `root`, whole at once, as the kernel's
/// attributes are read.
fn write(root: &Path, place: &str, text: &str) {
    let file = root.join(place);
    let parent = file.parent().expect("a directory");
    std::fs::create_dir_all(parent).expect("its directory");
    let beside = parent.join(".written");
    std::fs::write(&beside, text).expect("written");
    // Over what was said before.
    moved(Name::path(&beside), Name::path(&file), Existing::Replaced).expect("in place");
}

/// The laptop's supplies under `sysfs`, each where its kernel lays it --
/// the adapter on the platform bus, the battery in the ACPI namespace, so
/// that the power service counts both as the machine's: its adapter on line
/// or not, and its battery of 50 Wh holding `energy` µWh, charging or
/// discharging.
fn supplies(sysfs: &Path, online: bool, energy: u64) {
    laying::member(sysfs, "power_supply", "AC", ACPI_ADAPTER).expect("laid");
    laying::member(sysfs, "power_supply", "BAT0", ACPI_BATTERY).expect("laid");
    write(
        sysfs,
        "class/power_supply/AC/uevent",
        &format!(
            "POWER_SUPPLY_NAME=AC\nPOWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE={}\n",
            u8::from(online)
        ),
    );
    let status = if online { "Charging" } else { "Discharging" };
    write(
        sysfs,
        "class/power_supply/BAT0/uevent",
        &format!(
            "POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS={status}\n\
             POWER_SUPPLY_PRESENT=1\nPOWER_SUPPLY_ENERGY_FULL=50000000\n\
             POWER_SUPPLY_ENERGY_NOW={energy}\n"
        ),
    );
}

/// The power service's places on the machine under `root`: at 15 % on
/// battery, the test's process in the person's session in front of the
/// machine.
fn places_on_battery(root: &Path) -> Places {
    let sysfs = root.join("sys");
    supplies(&sysfs, false, 7_500_000);
    let user = std::fs::metadata(root).expect("the directory").uid();
    let peers = atomos_testkit::peers::written(&root.join("peers"), (user, 0), &[], Some("active"));
    atomos_testkit::peers::session(
        &peers,
        "c1",
        user,
        "CLASS=user\nSERVICE=atomos-desktop\nLEADER=7\nSTATE=active\nSEAT=seat0\nREMOTE=0\n",
        &[std::process::id()],
    );
    std::fs::create_dir_all(root.join("state")).expect("its state's directory");
    Places {
        sysfs,
        peers: atomos_peer::Roots {
            groups: peers.groups,
            users: peers.users,
            sessions: peers.sessions,
        },
        remembered: root.join("state/profile"),
        // No system bus: the empty battery is held longer than the test
        // waits, and nothing is powered off.
        manager: "unix:path=/nonexistent/dbus/system_bus_socket".to_owned(),
    }
}

/// Requirement: the daemon's subscription made on the socket systemd holds
/// before the service runs is served once systemd starts the service, and
/// what the service says reaches the notices and the interface (decision
/// 0215 as amended 2026-12-24, roadmap M12.50). Technique: scenario, the
/// service's own program handed the socket the daemon connected to, as
/// systemd's socket unit hands it. Oracle: systemd.socket(5), a listening
/// socket queues a connection until it is accepted; GNOME's notices'
/// words; the published battery.
#[test]
fn the_power_service_s_own_states_reach_the_notices_and_the_interface() {
    // The socket bound and listening as systemd holds it from
    // `sockets.target` on: the daemon subscribes at its start, and its
    // connection waits in the socket's queue for the service.
    let mut machine = Machine::serving(Setup {
        power: Socket::Held,
        ..Setup::laptop()
    });
    let socket = OwnedFd::from(machine.held.take().expect("the socket systemd holds"));
    let places = places_on_battery(machine.directory.path());
    let sysfs = places.sysfs.clone();
    let (announcing, heard) = UnixStream::pair().expect("the kernel's announcements");
    let told = Told::default();
    let mut telling = told.clone();
    // Looked at again every twentieth of a second on battery, not every
    // minute, so that the test sees the adapter plugged in.
    let pace = Pace {
        look: Duration::from_millis(50),
        retry: Timeout::Answer.duration(),
        patience: Timeout::Answer.duration(),
        hold: Timeout::Answer.duration(),
        again: Timeout::Answer.duration(),
        answer: Timeout::Answer.duration(),
        distrust: Duration::ZERO,
    };
    let service = std::thread::spawn(move || {
        let mut journal = Vec::new();
        let kernel = Kernel::over(OwnedFd::from(heard), atomos_testkit::uevent::played)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // No signal stops it: it ends when the kernel's announcements do.
        let code = serve(
            &places,
            Ok(socket),
            &mut telling,
            Ok(kernel),
            &mut journal,
            pace,
            &[],
        );
        (code, String::from_utf8_lossy(&journal).into_owned())
    });
    let first = told
        .awaited_where("a first state", Timeout::Start.duration(), |states| {
            !states.is_empty()
        })
        .expect("told");
    assert_eq!(first[0], "READY=1");
    // The low battery: no power-saver to place, and none said.
    awaited("the low battery", || {
        machine
            .notified("Notify")
            .first()
            .is_some_and(|notice| notice[4] == Value::from("15% battery remaining"))
    });
    let read = |machine: &mut Machine| {
        ["Battery", "Charging", "OnBattery", "Warning"].map(|name| machine.property(name))
    };
    assert_eq!(
        read(&mut machine),
        [Value::Int32(15), false.into(), true.into(), "low".into()]
    );
    // No power-saver in force: on battery, the dim at half the idle delay.
    awaited("the battery's dim", || {
        machine.compositor.asked().first() == Some(&150_000)
    });
    // Empty: the service holds it to power the machine off, and the notice
    // says so in GNOME's words, in the battery's slot.
    supplies(&sysfs, false, 500_000);
    awaited("the empty battery", || {
        machine.notified("Notify").iter().any(|notice| {
            (&notice[3], &notice[4])
                == (
                    &Value::from("Battery is Empty"),
                    &Value::from("This device is about to shutdown"),
                )
        })
    });
    assert_eq!(
        read(&mut machine),
        [Value::Int32(1), false.into(), true.into(), "action".into()]
    );
    // Plugged in: the power-off called off, the warning withdrawn, the
    // battery charging.
    supplies(&sysfs, true, 500_000);
    // The played server answers each notification with an id of its own:
    // the empty battery's, which replaced the low one's, is the second.
    awaited("the warning withdrawn", || {
        machine.notified("CloseNotification") == [vec![Value::from(2_u32)]]
    });
    assert_eq!(
        read(&mut machine),
        [Value::Int32(1), true.into(), false.into(), "none".into()]
    );
    // The kernel's announcements ended, the service ends, failed, as it
    // does without them.
    drop(announcing);
    let (code, said) = service.join().expect("the service's thread");
    assert_eq!(code, 1, "{said}");
}

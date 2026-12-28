// SPDX-License-Identifier: Apache-2.0

//! The system bus's service files in a finished image: one the bus would
//! start outside systemd, or would not read, is refused, naming the file
//! and why.

use atomos_engine::audit;

use super::bus_service;

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_system_bus_service_systemd_does_not_start_is_refused() {
    // As NetworkManager's: the bus asks systemd for the unit.
    assert!(
        bus_service(
            "org.freedesktop.NetworkManager",
            "[D-BUS Service]\nName=org.freedesktop.NetworkManager\nExec=/bin/false\nUser=root\n\
             SystemdService=dbus-org.freedesktop.NetworkManager.service\n",
        )
        .is_ok()
    );
    // systemd's own, which the bus waits for and never starts.
    assert!(
        bus_service(
            "org.freedesktop.systemd1",
            "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n",
        )
        .is_ok()
    );
    // As cups-pk-helper's: started by the set-user-ID helper alone.
    for text in [
        "[D-BUS Service]\nName=org.opensuse.CupsPkHelper.Mechanism\n\
         Exec=/usr/libexec/cups-pk-helper-mechanism\nUser=root\n",
        "[D-BUS Service]\nName=org.opensuse.CupsPkHelper.Mechanism\nSystemdService=\n",
    ] {
        let Err(audit::Carries::Unactivatable { path, why }) =
            bus_service("org.opensuse.CupsPkHelper.Mechanism", text)
        else {
            panic!("a service only the activation helper starts: {text}");
        };
        assert_eq!(
            path,
            "/usr/share/dbus-1/system-services/org.opensuse.CupsPkHelper.Mechanism.service"
        );
        assert!(
            why.starts_with(
                "it names no unit (SystemdService=), so org.opensuse.CupsPkHelper.Mechanism"
            ),
            "{why}"
        );
    }
    // A file not named for its name, one that is no service file, and one
    // dbus-daemon does not read as GLib does: each refused naming the file,
    // and a text's refusal its line and how the daemon reads it (decision
    // 0342, amended 2026-12-27: the stricter reading, the coordinator's
    // acceptance of the review's finding 3).
    for (text, said) in [
        (
            "[D-BUS Service]\nName=org.example.Other\nSystemdService=other.service\n",
            "it gives the name org.example.Other, and is not named org.example.Other.service",
        ),
        (
            "Name=org.example.Named\n",
            "it does not read as a key file in dbus-daemon's dialect: line 1: a key before any \
             group",
        ),
        (
            "[D-BUS Service]\nName=org.example.Named\n\tSystemdService=named.service\n",
            "it does not read as a key file in dbus-daemon's dialect: line 3: dbus-daemon 1.16 \
             does not read it as GLib does: it begins with a blank, and dbus-daemon passes no \
             blank over before a line",
        ),
    ] {
        let Err(audit::Carries::Unactivatable { path, why }) =
            bus_service("org.example.Named", text)
        else {
            panic!("no service file a bus reads: {text}");
        };
        assert_eq!(
            path,
            "/usr/share/dbus-1/system-services/org.example.Named.service"
        );
        assert_eq!(why, said);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The names the build and the ingress program's units share (decision
//! 0086): each unit, the account the program runs as, where the program
//! lies, the rule of udev's that starts a network's unit again, and the
//! device each network's unit is upheld by. The build writes the units by
//! them (atomos-modules' `ingress`), the configuration's expectations ask
//! the machine for them, and the program and the test daemon name them
//! alike.

/// The unit that loads and pins the program.
pub const UNIT: &str = "atomos-ingress.service";

/// The unit that writes the clients that hold a lease into the program's
/// table (atomos-ingress's `clients`).
pub const CLIENTS: &str = "atomos-ingress-clients.service";

/// The unit that assesses at boot what the program protects
/// (atomos-ingress's `assessment`).
pub const ASSESSMENT: &str = "atomos-ingress-assessment.service";

/// The account the program is loaded and attached as: the owner of what is
/// pinned, which outlives each run.
pub const ACCOUNT: &str = "atomos-ingress";

/// Where the program is on the machine: beside the other programs atomos
/// ships, in the verified system.
pub const PROGRAM: &str = atomos_programs::INGRESS.path;

/// The rule of udev's that reloads a network's unit whenever a card of its
/// bond appears anew, which the build writes.
pub const RULES: &str = "/etc/udev/rules.d/90-atomos-ingress.rules";

/// The unit systemd has for the network device `interface`, its name
/// escaped as systemd escapes a path's: a `-` is `\x2d`.
#[must_use]
pub fn device(interface: &str) -> String {
    format!(
        "sys-subsystem-net-devices-{}.device",
        interface.replace('-', "\\x2d")
    )
}

/// The drop-in by which the device of `interface` upholds the network's
/// unit (`Upholds=`): while the device is there, systemd starts the unit
/// whenever it finds it stopped -- at boot, as the interface appears anew,
/// and once a stop the interface's going queued has run, though the
/// interface came back before it did.
#[must_use]
pub fn upholding(interface: &str) -> String {
    format!(
        "/etc/systemd/system/{}.d/10-atomos-upholds.conf",
        device(interface)
    )
}

/// The unit that protects the network whose interface is `interface`: one
/// for each network, started as its interface appears.
#[must_use]
pub fn instance(interface: &str) -> String {
    format!("atomos-ingress@{interface}.service")
}

/// The unit that waits, before the network's [`instance`], for the cards
/// of the bond the network whose interface is `interface` is on: one for
/// each network the machine's binding gives a card, with no capability.
#[must_use]
pub fn cards(interface: &str) -> String {
    format!("atomos-ingress-cards@{interface}.service")
}

#[cfg(test)]
mod tests {
    use super::{cards, device, instance, upholding};

    #[test]
    fn each_network_has_a_unit_of_its_own() {
        assert_eq!(instance("lan"), "atomos-ingress@lan.service");
        assert_eq!(cards("lan"), "atomos-ingress-cards@lan.service");
    }

    #[test]
    fn a_network_s_device_is_named_as_systemd_escapes_it() {
        assert_eq!(device("lan"), "sys-subsystem-net-devices-lan.device");
        assert_eq!(
            device("lan-ber"),
            "sys-subsystem-net-devices-lan\\x2dber.device"
        );
        assert_eq!(
            upholding("lan-ber"),
            "/etc/systemd/system/sys-subsystem-net-devices-lan\\x2dber.device.d/\
             10-atomos-upholds.conf"
        );
    }
}

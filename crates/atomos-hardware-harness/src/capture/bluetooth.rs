// SPDX-License-Identifier: Apache-2.0

//! `capture bluetooth`: what the machine's Bluetooth adapters are -- the
//! decemberplan's #18, for M22.20's `BlueZ` stand-in and the inventory
//! (M17.3, M8.40).
//!
//! - each adapter's sysfs description and where its device sits (the USB
//!   interface the devices capture describes);
//! - what the kernel's debugfs says of the controller (`HCI` version and
//!   revision, its maker, its LMP features, its supported LE states, its
//!   class) -- an allowlist, [`CONTROLLER`]: never its addresses, its
//!   keys (`link_keys`, `long_term_keys`, `identity_resolving_keys`), the
//!   devices it knows (`accept_list`, `inquiry_cache`, `device_list`) or
//!   its identity;
//! - each radio's switch (`rfkill`): its kind, its name and whether it is
//!   blocked, by software or by hardware.
//!
//! The controller's firmware file is the `firmware` capture's.

use std::fmt::Write as _;

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// Where the adapters are listed.
pub const ADAPTERS: &str = "/sys/class/bluetooth";

/// Where the kernel's debugfs describes each controller.
pub const DEBUG: &str = "/sys/kernel/debug/bluetooth";

/// What sysfs says of an adapter.
pub const ADAPTER: [&str; 1] = ["uevent"];

/// What debugfs says of a controller that is kept: what it is and what it
/// can, nothing it was told or has met.
pub const CONTROLLER: [&str; 16] = [
    "manufacturer",
    "hci_version",
    "hci_revision",
    "features",
    "supported_states",
    "dev_class",
    "voice_setting",
    "uuids",
    "adv_channel_map",
    "sc_only_mode",
    "use_debug_keys",
    "ssp_debug_mode",
    "conn_info_min_age",
    "conn_info_max_age",
    "sniff_min_interval",
    "sniff_max_interval",
];

/// Where the radios' switches are listed.
pub const SWITCHES: &str = "/sys/class/rfkill";

/// What sysfs says of a switch.
pub const SWITCH: [&str; 5] = ["type", "name", "soft", "hard", "state"];

/// The Bluetooth adapters captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let mut archive = Archive::default();
    let adapters: Vec<String> = machine
        .names(ADAPTERS)
        .into_iter()
        .filter(|name| name.starts_with("hci") && !name.contains(':'))
        .collect();
    let switches = machine.names(SWITCHES);
    for switch in &switches {
        archive.copied_all(machine, &format!("{SWITCHES}/{switch}"), &SWITCH);
    }
    if adapters.is_empty() {
        return Captured {
            archive,
            evidence: Vec::new(),
            unmet: Some("the machine has no Bluetooth adapter".to_owned()),
        };
    }
    let mut places = String::from("adapter\tdevice\n");
    let mut evidence = Vec::new();
    for adapter in &adapters {
        archive.copied_all(machine, &format!("{ADAPTERS}/{adapter}"), &ADAPTER);
        let device = std::fs::read_link(machine.path(&format!("{ADAPTERS}/{adapter}/device")))
            .map_or_else(|_| "-".to_owned(), |target| target.display().to_string());
        let _ = writeln!(places, "{adapter}\t{device}");
        let described = archive.copied_all(machine, &format!("{DEBUG}/{adapter}"), &CONTROLLER);
        evidence.push(format!(
            "{adapter}: {described} of the controller's {} descriptions in debugfs",
            CONTROLLER.len()
        ));
    }
    archive.put("capture/bluetooth/adapters.tsv", places.into_bytes());
    evidence.push(format!("{} radio switches", switches.len()));
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

#[cfg(test)]
mod tests {
    use super::captured;
    use crate::machine::Machine;

    #[test]
    fn an_adapter_is_captured_by_what_it_is_and_never_by_what_it_knows() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for path in [
            "/sys/class/bluetooth/hci0",
            "/sys/class/bluetooth/hci0:256",
            "/sys/kernel/debug/bluetooth/hci0",
            "/sys/class/rfkill/rfkill0",
            "/sys/devices/usb3/3-10/3-10:1.0",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, text) in [
            ("/sys/class/bluetooth/hci0/uevent", "DEVTYPE=host\n"),
            ("/sys/kernel/debug/bluetooth/hci0/manufacturer", "2\n"),
            ("/sys/kernel/debug/bluetooth/hci0/hci_version", "12\n"),
            (
                "/sys/kernel/debug/bluetooth/hci0/link_keys",
                "e4:17:d8:01:02:03 4 0011223344556677\n",
            ),
            (
                "/sys/kernel/debug/bluetooth/hci0/identity",
                "a0:b1:c2:d3:e4:f5 (type 0)\n",
            ),
            ("/sys/class/rfkill/rfkill0/type", "bluetooth\n"),
            ("/sys/class/rfkill/rfkill0/soft", "0\n"),
        ] {
            machine.write(path, text).expect("written");
        }
        std::os::unix::fs::symlink(
            "../../../devices/usb3/3-10/3-10:1.0",
            machine.path("/sys/class/bluetooth/hci0/device"),
        )
        .expect("linked");
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        let members: Vec<(&str, String)> = captured
            .archive
            .members()
            .map(|(name, bytes)| (name, String::from_utf8_lossy(bytes).into_owned()))
            .collect();
        assert_eq!(
            members,
            [
                (
                    "capture/bluetooth/adapters.tsv",
                    "adapter\tdevice\nhci0\t../../../devices/usb3/3-10/3-10:1.0\n".to_owned()
                ),
                (
                    "sys/class/bluetooth/hci0/uevent",
                    "DEVTYPE=host\n".to_owned()
                ),
                ("sys/class/rfkill/rfkill0/soft", "0\n".to_owned()),
                ("sys/class/rfkill/rfkill0/type", "bluetooth\n".to_owned()),
                (
                    "sys/kernel/debug/bluetooth/hci0/hci_version",
                    "12\n".to_owned()
                ),
                (
                    "sys/kernel/debug/bluetooth/hci0/manufacturer",
                    "2\n".to_owned()
                ),
            ]
        );
        assert_eq!(
            captured.evidence,
            [
                "hci0: 2 of the controller's 16 descriptions in debugfs",
                "1 radio switches"
            ]
        );
    }

    #[test]
    fn a_machine_without_an_adapter_is_unmet_and_an_adapter_without_a_device_says_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class/rfkill/rfkill1")).expect("laid out");
        machine
            .write("/sys/class/rfkill/rfkill1/type", "wlan\n")
            .expect("written");
        let captured = captured(&machine);
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no Bluetooth adapter")
        );
        assert_eq!(captured.archive.len(), 1);
        std::fs::create_dir_all(machine.path("/sys/class/bluetooth/hci1")).expect("laid out");
        let captured = super::captured(&machine);
        assert_eq!(captured.unmet, None);
        assert!(
            captured
                .archive
                .members()
                .any(|(name, bytes)| name == "capture/bluetooth/adapters.tsv"
                    && bytes == b"adapter\tdevice\nhci1\t-\n")
        );
    }
}

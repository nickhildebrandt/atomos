// SPDX-License-Identifier: Apache-2.0

//! `capture display`: the panel and its connectors -- the decemberplan's
//! #4, for the EDID reader's seed (`read_edid`, M22.9), an EDID put into
//! a QEMU guest (`drm.edid_firmware=`), kms2's "to verify on the HP
//! laptop" and M22.33's PSR row.
//!
//! - each connector's `status`, `enabled`, `dpms` and `modes`, and its
//!   EDID with the panel's serial taken out by the one reader of EDIDs
//!   ([`atomos_hardware::edid`]); an EDID that does not read is not
//!   captured at all, as its serial could not be found to take out, nor
//!   one with a `DisplayID` extension, whose own serial is not taken out;
//! - each card's device: its PCI ids and its driver's name;
//! - the panel self refresh's state as i915 says it in debugfs, read-only
//!   files, which the kernel's lockdown leaves readable.

use atomos_hardware::edid;

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// What the kernel says of a connector, besides its EDID.
pub const CONNECTOR: [&str; 4] = ["status", "enabled", "dpms", "modes"];

/// What identifies a card's device.
pub const DEVICE: [&str; 6] = [
    "vendor",
    "device",
    "subsystem_vendor",
    "subsystem_device",
    "revision",
    "class",
];

/// The debugfs of the DRM devices.
pub const DEBUG: &str = "/sys/kernel/debug/dri";

/// The display captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    let mut connectors = 0;
    for name in machine.names("/sys/class/drm") {
        let at = format!("/sys/class/drm/{name}");
        if name.contains('-') && !name.starts_with("version") {
            connectors += 1;
            archive.copied_all(machine, &at, &CONNECTOR);
            match std::fs::read(machine.path(&format!("{at}/edid"))) {
                Ok(bytes) if bytes.is_empty() => {}
                Ok(bytes) => match edid::read(&bytes).and_then(|read| read.scrubbed()) {
                    Ok(scrubbed) => {
                        archive.put(
                            format!("{}/edid", at.trim_start_matches('/')),
                            scrubbed.into_bytes(),
                        );
                        evidence.push(format!(
                            "{name}'s EDID, {} bytes, its serial taken out",
                            bytes.len()
                        ));
                    }
                    Err(error) => evidence.push(format!(
                        "{name}'s EDID is not captured: {}",
                        atomos_error::said(&error)
                    )),
                },
                Err(_) => {}
            }
        } else if name.starts_with("card") {
            archive.copied_all(machine, &format!("{at}/device"), &DEVICE);
            if let Ok(driver) = std::fs::read_link(machine.path(&format!("{at}/device/driver")))
                && let Some(driver) = driver.file_name()
            {
                archive.put(
                    format!("capture/display/{name}/driver"),
                    format!("{}\n", driver.to_string_lossy()).into_bytes(),
                );
            }
        }
    }
    evidence.push(format!("{connectors} connectors"));
    let mut self_refresh = 0;
    // A device's directory is named for its bus address (`0000:00:02.0`);
    // its minors (`0`, `128`) link to it, and are not copied again.
    for minor in machine.names(DEBUG) {
        let at = format!("{DEBUG}/{minor}");
        if machine.path(&at).is_symlink() {
            continue;
        }
        for name in machine.names(&at) {
            let path = format!("{at}/{name}");
            if name.contains("psr") || name == "i915_dmc_info" {
                self_refresh += usize::from(archive.copied(machine, &path));
            } else if machine.path(&path).is_dir() {
                for inner in machine.names(&path) {
                    if inner.contains("psr") {
                        self_refresh +=
                            usize::from(archive.copied(machine, &format!("{path}/{inner}")));
                    }
                }
            }
        }
    }
    evidence.push(if self_refresh == 0 {
        "debugfs said nothing of the panel self refresh: not mounted, or no i915 there".to_owned()
    } else {
        format!(
            "{self_refresh} of debugfs's files of the panel self refresh and the display's firmware"
        )
    });
    let unmet = (connectors == 0).then(|| "the machine has no display connector".to_owned());
    Captured {
        archive,
        evidence,
        unmet,
    }
}

#[cfg(test)]
mod tests {
    use atomos_hardware::edid;

    use super::captured;
    use crate::machine::Machine;

    /// A panel's base block with `serial`, its checksum right.
    fn panel(serial: u32) -> Vec<u8> {
        let mut bytes = vec![0_u8; 128];
        bytes[..8].copy_from_slice(&edid::HEADER);
        bytes[12..16].copy_from_slice(&serial.to_le_bytes());
        let sum = bytes.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
        bytes[127] = 0_u8.wrapping_sub(sum);
        bytes
    }

    #[test]
    fn a_panel_is_captured_with_its_serial_taken_out_and_its_card_by_its_ids() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for path in [
            "/sys/class/drm/card1-eDP-1",
            "/sys/class/drm/card1-HDMI-A-1",
            "/sys/class/drm/card1-DP-2",
            "/sys/class/drm/card1-Virtual-1",
            "/sys/class/drm/card1/device",
            "/sys/class/drm/card2/device",
            "/sys/class/drm/renderD128",
            "/sys/devices/i915",
            "/sys/kernel/debug/dri/1/eDP-1",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        std::os::unix::fs::symlink(
            machine.path("/sys/devices/i915"),
            machine.path("/sys/class/drm/card1/device/driver"),
        )
        .expect("linked");
        std::fs::write(
            machine.path("/sys/class/drm/card1-eDP-1/edid"),
            panel(0x1234_5678),
        )
        .expect("written");
        std::fs::write(machine.path("/sys/class/drm/card1-HDMI-A-1/edid"), b"").expect("written");
        std::fs::write(machine.path("/sys/class/drm/card1-DP-2/edid"), [1, 2, 3]).expect("written");
        for (path, text) in [
            ("/sys/class/drm/card1-eDP-1/status", "connected\n"),
            ("/sys/class/drm/card1-eDP-1/modes", "1920x1080\n"),
            ("/sys/class/drm/card1/device/vendor", "0x8086\n"),
            ("/sys/class/drm/version", "drm 1.1.0 20060810\n"),
            (
                "/sys/kernel/debug/dri/1/i915_edp_psr_status",
                "Sink support: PSR = yes\n",
            ),
            ("/sys/kernel/debug/dri/1/i915_dmc_info", "fw loaded: yes\n"),
            ("/sys/kernel/debug/dri/1/i915_gem_objects", "not this\n"),
            (
                "/sys/kernel/debug/dri/1/eDP-1/i915_psr_status",
                "PSR mode: PSR1 enabled\n",
            ),
            (
                "/sys/kernel/debug/dri/1/eDP-1/i915_hdcp_sink_capability",
                "not this\n",
            ),
        ] {
            machine.write(path, text).expect("written");
        }
        std::os::unix::fs::symlink("1", machine.path("/sys/kernel/debug/dri/128")).expect("linked");
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "capture/display/card1/driver",
                "sys/class/drm/card1-eDP-1/edid",
                "sys/class/drm/card1-eDP-1/modes",
                "sys/class/drm/card1-eDP-1/status",
                "sys/class/drm/card1/device/vendor",
                "sys/kernel/debug/dri/1/eDP-1/i915_psr_status",
                "sys/kernel/debug/dri/1/i915_dmc_info",
                "sys/kernel/debug/dri/1/i915_edp_psr_status",
            ]
        );
        let scrubbed = captured
            .archive
            .members()
            .find(|(name, _)| name.ends_with("eDP-1/edid"))
            .map(|(_, bytes)| bytes.to_vec())
            .expect("the EDID");
        assert_eq!(edid::read(&scrubbed).expect("an EDID").serial(), None);
        assert_eq!(
            captured.evidence,
            [
                "card1-DP-2's EDID is not captured: an EDID of 3 bytes is shorter than its base block of 128",
                "card1-eDP-1's EDID, 128 bytes, its serial taken out",
                "4 connectors",
                "3 of debugfs's files of the panel self refresh and the display's firmware",
            ]
        );
    }

    #[test]
    fn a_monitor_s_edid_with_a_display_id_extension_is_not_captured() {
        // Its DisplayID block holds a serial of its own, which the scrub
        // does not take out: the EDID is left out, and said.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class/drm/card1-DP-1")).expect("laid out");
        let mut bytes = panel(0x1234_5678);
        // One extension block counted, the base block's checksum made
        // again for it, as a monitor's own EDID has it.
        bytes[126] = 1;
        bytes[127] = 0_u8.wrapping_sub(
            bytes[..127]
                .iter()
                .fold(0_u8, |sum, byte| sum.wrapping_add(*byte)),
        );
        let mut extension = vec![0_u8; edid::BLOCK];
        extension[..5].copy_from_slice(&[edid::DISPLAY_ID, 0x13, 0x0c, 0x00, 0x00]);
        extension[13..17].copy_from_slice(&0x0bad_cafe_u32.to_le_bytes());
        bytes.extend(extension);
        std::fs::write(machine.path("/sys/class/drm/card1-DP-1/edid"), &bytes).expect("written");
        let captured = captured(&machine);
        assert!(
            captured
                .archive
                .members()
                .all(|(name, _)| !name.ends_with("edid")),
            "{:?}",
            captured
                .archive
                .members()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            captured.evidence[0],
            "card1-DP-1's EDID is not captured: the EDID's extension block 1 is DisplayID's, whose own serial is not taken out: it is not kept"
        );
    }

    #[test]
    fn a_machine_without_a_connector_is_unmet_and_says_debugfs_was_silent() {
        let directory = tempfile::tempdir().expect("a directory");
        let captured = captured(&Machine::under(directory.path()));
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no display connector")
        );
        assert_eq!(
            captured.evidence,
            [
                "0 connectors",
                "debugfs said nothing of the panel self refresh: not mounted, or no i915 there",
            ]
        );
    }
}

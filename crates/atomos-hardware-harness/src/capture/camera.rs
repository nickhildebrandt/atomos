// SPDX-License-Identifier: Apache-2.0

//! `capture camera`: what the machine's cameras are and what they offer --
//! the decemberplan's #16, for the UVC gadget a QEMU replay stands up on
//! `dummy_hcd` (M22.178) and the camera's offers (`describe_camera`,
//! M22.92). Never a frame: nothing is opened that streams.
//!
//! - each V4L2 node's name, index and description in sysfs, and the
//!   driver its device is bound to;
//! - for a USB camera, its device's identity and its descriptors as the
//!   camera sent them (`descriptors`): the device's and its
//!   configurations', with UVC's class-specific descriptors -- the video
//!   control unit's controls (`bmControls`), each format's GUID and each
//!   frame's size and intervals -- which are what a UVC gadget is made
//!   from and what `uvcvideo` makes its V4L2 formats of. Its `serial`
//!   never.
//!
//! V4L2's own enumeration (`VIDIOC_ENUM_FMT` and its sizes and intervals)
//! is `uvcvideo`'s reading of those same descriptors; it is not asked
//! here, since the harness has no V4L2 request (§3: a new one is an
//! `unsafe` site of `atomos-syscall`'s).

use std::fmt::Write as _;
use std::path::PathBuf;

use super::Captured;
use super::archive::Archive;
use crate::claims::camera::NODES;
use crate::machine::Machine;

/// What sysfs says of a V4L2 node.
pub const NODE: [&str; 4] = ["name", "index", "dev_debug", "uevent"];

/// What sysfs says of a USB camera's device, its serial never.
pub const USB_DEVICE: [&str; 7] = [
    "idVendor",
    "idProduct",
    "bcdDevice",
    "manufacturer",
    "product",
    "speed",
    "descriptors",
];

/// The cameras captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let mut archive = Archive::default();
    let nodes = machine.names(NODES);
    if nodes.is_empty() {
        return Captured {
            archive,
            evidence: Vec::new(),
            unmet: Some("the machine has no V4L2 node".to_owned()),
        };
    }
    let mut table = String::from("node\tdevice\tdriver\n");
    let mut cameras: Vec<String> = Vec::new();
    for node in &nodes {
        let at = format!("{NODES}/{node}");
        archive.copied_all(machine, &at, &NODE);
        let device = std::fs::read_link(machine.path(&format!("{at}/device")));
        let driver = std::fs::read_link(machine.path(&format!("{at}/device/driver")))
            .ok()
            .and_then(|target| {
                target
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "-".to_owned());
        let _ = writeln!(
            table,
            "{node}\t{}\t{driver}",
            device
                .as_ref()
                .map_or_else(|_| "-".to_owned(), |target| target.display().to_string())
        );
        // The node's `device` links to its USB interface, relative to where
        // sysfs keeps the node (`../../../3-1:1.0`), so it is resolved
        // whole; the interface's USB device is the directory above it,
        // taken only where that directory is named as the interface's
        // name before its colon says (`3-1`).
        let resolved = std::fs::canonicalize(machine.path(&format!("{at}/device")));
        if let Some(usb) = resolved.ok().and_then(|target| usb_device(&target)) {
            let path = format!("{at}/device/..");
            if !cameras.contains(&usb) {
                for name in USB_DEVICE {
                    let from = format!("{path}/{name}");
                    if let Ok(bytes) = std::fs::read(machine.path(&from)) {
                        archive.put(format!("capture/camera/usb/{usb}/{name}"), bytes);
                    }
                }
                cameras.push(usb);
            }
        }
    }
    archive.put("capture/camera/nodes.tsv", table.into_bytes());
    let evidence = vec![format!(
        "{} V4L2 nodes, of {} USB cameras",
        nodes.len(),
        cameras.len()
    )];
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// The USB device a node's device `target` -- the whole path its link
/// leads to -- is the interface of (`.../usb3/3-6/3-6:1.0`): the
/// interface's name before its colon, where the directory above it is
/// named so.
fn usb_device(target: &std::path::Path) -> Option<String> {
    let interface = target.file_name()?.to_str()?;
    let (device, _) = interface.split_once(':')?;
    let parent: PathBuf = target.parent()?.to_path_buf();
    (parent.file_name()?.to_str()? == device).then(|| device.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{captured, usb_device};
    use crate::machine::Machine;

    #[test]
    fn a_usb_camera_is_captured_by_its_nodes_and_descriptors_and_never_its_serial() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        // Laid out as sysfs lays it out: each node a directory below its
        // interface, the class's entry a link to it, and the node's
        // `device` a link up to the interface, relative to the node.
        let camera = "/sys/devices/pci0000:00/0000:00:14.0/usb3/3-6";
        for path in [
            "/sys/class/video4linux",
            "/sys/bus/usb/drivers/uvcvideo",
            &format!("{camera}/3-6:1.0/video4linux/video0"),
            &format!("{camera}/3-6:1.0/video4linux/video1"),
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for node in ["video0", "video1"] {
            std::os::unix::fs::symlink(
                format!(
                    "../../devices/pci0000:00/0000:00:14.0/usb3/3-6/3-6:1.0/video4linux/{node}"
                ),
                machine.path(&format!("/sys/class/video4linux/{node}")),
            )
            .expect("linked");
            std::os::unix::fs::symlink(
                "../../../3-6:1.0",
                machine.path(&format!("{camera}/3-6:1.0/video4linux/{node}/device")),
            )
            .expect("linked");
        }
        for (path, text) in [
            (
                "/sys/class/video4linux/video0/name".to_owned(),
                "HP HD Camera: HP HD Camera\n",
            ),
            ("/sys/class/video4linux/video0/index".to_owned(), "0\n"),
            ("/sys/class/video4linux/video1/index".to_owned(), "1\n"),
            (format!("{camera}/idVendor"), "0408\n"),
            (format!("{camera}/serial"), "0001\n"),
            (format!("{camera}/descriptors"), "\x12\x01\x00\x02"),
        ] {
            machine.write(&path, text).expect("written");
        }
        std::os::unix::fs::symlink(
            "../../../../../../bus/usb/drivers/uvcvideo",
            machine.path(&format!("{camera}/3-6:1.0/driver")),
        )
        .expect("linked");
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        let members: Vec<(&str, Vec<u8>)> = captured
            .archive
            .members()
            .map(|(name, bytes)| (name, bytes.to_vec()))
            .collect();
        let names: Vec<&str> = members.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "capture/camera/nodes.tsv",
                "capture/camera/usb/3-6/descriptors",
                "capture/camera/usb/3-6/idVendor",
                "sys/class/video4linux/video0/index",
                "sys/class/video4linux/video0/name",
                "sys/class/video4linux/video1/index",
            ]
        );
        assert_eq!(members[1].1, b"\x12\x01\x00\x02");
        assert_eq!(
            String::from_utf8_lossy(&members[0].1),
            "node\tdevice\tdriver\n\
             video0\t../../../3-6:1.0\tuvcvideo\n\
             video1\t../../../3-6:1.0\tuvcvideo\n"
        );
        assert_eq!(captured.evidence, ["2 V4L2 nodes, of 1 USB cameras"]);
    }

    #[test]
    fn a_machine_without_a_node_is_unmet_and_a_node_of_no_usb_device_is_said_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(
            captured(&machine).unmet.as_deref(),
            Some("the machine has no V4L2 node")
        );
        std::fs::create_dir_all(machine.path("/sys/class/video4linux/video0")).expect("laid out");
        let captured = captured(&machine);
        assert_eq!(captured.evidence, ["1 V4L2 nodes, of 0 USB cameras"]);
        assert_eq!(usb_device(std::path::Path::new("../platform/ipu6")), None);
        assert_eq!(
            usb_device(std::path::Path::new("../usb3/3-7/3-6:1.0")),
            None
        );
        assert_eq!(usb_device(std::path::Path::new("/")), None);
        assert_eq!(
            usb_device(std::path::Path::new("../usb3/3-6/3-6:1.0")).as_deref(),
            Some("3-6")
        );
    }
}

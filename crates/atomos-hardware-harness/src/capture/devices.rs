// SPDX-License-Identifier: Apache-2.0

//! `capture devices`: the machine's PCI and USB trees -- the decemberplan's
//! #19, for M17.3's and M8.40's inventory, the USB descriptor reader's
//! seeds (`read_usb_descriptors`), and the cameras and radios a QEMU
//! replay stands in for (M22.178, M22.20).
//!
//! - each PCI function's identity, class, link and power state as sysfs
//!   says them, its driver by name, where it sits in the tree, and its
//!   configuration space's standard header -- the first 64 bytes, never the
//!   extended capabilities after them, where a function may carry a serial
//!   number of its own (`PCIe`'s Device Serial Number) the check does not
//!   gather;
//! - each USB device's identity, strings and descriptors (`descriptors`:
//!   the device's descriptor and its configurations' as the device sent
//!   them, a camera's UVC formats and frame sizes among them), each
//!   interface's class and driver -- never a device's `serial`, which the
//!   check gathers as the `USB device serial` it is;
//! - the processor: which of its features atomos's cryptography chooses by
//!   (`aes`, `vaes`, `vpclmulqdq`, `avx2`, `sha_ni`), and whether its cores
//!   are of two kinds (`cpu_core` and `cpu_atom`), for M19.28's key
//!   derivation and cipher measurements.

use std::fmt::Write as _;

use atomos_syscall_process::bounded;

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// Where the PCI functions are listed.
pub const PCI: &str = "/sys/bus/pci/devices";

/// Where the USB devices and their interfaces are listed.
pub const USB: &str = "/sys/bus/usb/devices";

/// What sysfs says of a PCI function.
pub const PCI_FILES: [&str; 16] = [
    "vendor",
    "device",
    "subsystem_vendor",
    "subsystem_device",
    "class",
    "revision",
    "modalias",
    "uevent",
    "current_link_speed",
    "current_link_width",
    "max_link_speed",
    "max_link_width",
    "d3cold_allowed",
    "power_state",
    "power/control",
    "power/runtime_status",
];

/// How many bytes of a function's configuration space are kept: the
/// standard header (PCI Local Bus 3.0, section 6.1).
pub const CONFIGURATION_HEADER: usize = 64;

/// What sysfs says of a USB device, its serial never.
pub const USB_DEVICE_FILES: [&str; 21] = [
    "idVendor",
    "idProduct",
    "bcdDevice",
    "bDeviceClass",
    "bDeviceSubClass",
    "bDeviceProtocol",
    "bMaxPacketSize0",
    "bNumConfigurations",
    "bConfigurationValue",
    "bNumInterfaces",
    "bMaxPower",
    "bmAttributes",
    "manufacturer",
    "product",
    "speed",
    "version",
    "maxchild",
    "removable",
    "descriptors",
    "power/control",
    "power/autosuspend_delay_ms",
];

/// What sysfs says of a USB interface.
pub const USB_INTERFACE_FILES: [&str; 8] = [
    "bInterfaceNumber",
    "bAlternateSetting",
    "bInterfaceClass",
    "bInterfaceSubClass",
    "bInterfaceProtocol",
    "bNumEndpoints",
    "interface",
    "modalias",
];

/// The processor's features the cryptography chooses by.
pub const FEATURES: [&str; 5] = ["aes", "vaes", "vpclmulqdq", "avx2", "sha_ni"];

/// Where the kernel lists a hybrid processor's two kinds of core.
pub const CORE_KINDS: [&str; 2] = ["/sys/devices/cpu_core/cpus", "/sys/devices/cpu_atom/cpus"];

/// The PCI and USB trees captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    let functions = machine.names(PCI);
    let mut table = String::from("address\tplace\tdriver\n");
    for function in &functions {
        let at = format!("{PCI}/{function}");
        archive.copied_all(machine, &at, &PCI_FILES);
        if let Ok(header) = header(machine, &format!("{at}/config")) {
            archive.put(format!("capture/devices/pci/{function}.config"), header);
        }
        let _ = writeln!(
            table,
            "{function}\t{}\t{}",
            linked(machine, &at),
            linked_name(machine, &format!("{at}/driver"))
        );
    }
    archive.put("capture/devices/pci.tsv", table.into_bytes());
    let entries = machine.names(USB);
    let (mut devices, mut interfaces) = (0, 0);
    let mut table = String::from("name\tplace\tdriver\n");
    for entry in &entries {
        let at = format!("{USB}/{entry}");
        if entry.contains(':') {
            interfaces += 1;
            archive.copied_all(machine, &at, &USB_INTERFACE_FILES);
        } else {
            devices += 1;
            archive.copied_all(machine, &at, &USB_DEVICE_FILES);
        }
        let _ = writeln!(
            table,
            "{entry}\t{}\t{}",
            linked(machine, &at),
            linked_name(machine, &format!("{at}/driver"))
        );
    }
    archive.put("capture/devices/usb.tsv", table.into_bytes());
    evidence.push(format!(
        "{} PCI functions, {devices} USB devices with {interfaces} interfaces",
        functions.len()
    ));
    evidence.push(processor(
        machine,
        &mut archive,
        "capture/devices/processor.tsv",
    ));
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// The first [`CONFIGURATION_HEADER`] bytes of the configuration space at
/// `absolute`, read alone as a prefix through the one bounded read
/// (`atomos_syscall_process::bounded`): what lies beyond is never read.
fn header(machine: &Machine, absolute: &str) -> Result<Vec<u8>, std::io::Error> {
    bounded::prefix(
        std::fs::File::open(machine.path(absolute))?,
        CONFIGURATION_HEADER as u64,
    )
}

/// The processor's features and kinds of core copied in, the features'
/// table as the member `member`, and the sentence that says them: the
/// devices' and the key derivation's alike.
pub(super) fn processor(machine: &Machine, archive: &mut Archive, member: &str) -> String {
    let flags: Vec<String> = machine
        .text("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == "flags").then(|| value.split_whitespace().map(str::to_owned).collect())
        })
        .unwrap_or_default();
    let had: Vec<&str> = FEATURES
        .into_iter()
        .filter(|feature| flags.iter().any(|flag| flag == feature))
        .collect();
    let lacked: Vec<&str> = FEATURES
        .into_iter()
        .filter(|feature| !had.contains(feature))
        .collect();
    let mut kinds = Vec::new();
    for path in CORE_KINDS {
        if archive.copied(machine, path) {
            let cores = machine.text(path).unwrap_or_default();
            kinds.push(format!(
                "{} {}",
                path.trim_start_matches("/sys/devices/")
                    .trim_end_matches("/cpus"),
                cores.trim()
            ));
        }
    }
    let mut table = String::from("feature\tpresent\n");
    for feature in FEATURES {
        let _ = writeln!(table, "{feature}\t{}", had.contains(&feature));
    }
    archive.put(member, table.into_bytes());
    format!(
        "the processor has {} and lacks {}; its cores are {}",
        said(&had),
        said(&lacked),
        if kinds.is_empty() {
            "of one kind".to_owned()
        } else {
            format!("of two kinds ({})", kinds.join(", "))
        }
    )
}

/// `words` apart by commas, or `none`.
fn said(words: &[&str]) -> String {
    if words.is_empty() {
        "none".to_owned()
    } else {
        words.join(", ")
    }
}

/// Where the link `absolute` leads, as sysfs writes it (`../../../devices/
/// pci0000:00/0000:00:14.0`): the place of a device in its tree. `-` where
/// it is no link.
fn linked(machine: &Machine, absolute: &str) -> String {
    std::fs::read_link(machine.path(absolute))
        .map_or_else(|_| "-".to_owned(), |target| target.display().to_string())
}

/// The last name of where the link `absolute` leads: a driver's name. `-`
/// where there is none.
fn linked_name(machine: &Machine, absolute: &str) -> String {
    std::fs::read_link(machine.path(absolute))
        .ok()
        .and_then(|target| {
            target
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "-".to_owned())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::{CONFIGURATION_HEADER, captured};
    use crate::machine::Machine;

    /// The member `name`'s text, where it is there.
    fn member(captured: &super::Captured, name: &str) -> Option<String> {
        captured
            .archive
            .members()
            .find(|(member, _)| *member == name)
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    }

    /// A laptop's trees under `directory`: a PCI function with its driver
    /// and a configuration space of 256 bytes, one without either; a USB
    /// camera with its serial and an interface bound to `uvcvideo`; a
    /// hybrid processor with AES and VAES.
    fn laptop(directory: &std::path::Path) -> Machine {
        let machine = Machine::under(directory);
        for path in [
            "/sys/devices/pci0000:00/0000:00:14.0/power",
            "/sys/devices/pci0000:00/0000:00:1f.5",
            "/sys/bus/pci/devices",
            "/sys/bus/pci/drivers/xhci_hcd",
            "/sys/devices/pci0000:00/0000:00:14.0/usb3/3-6",
            "/sys/devices/pci0000:00/0000:00:14.0/usb3/3-6/3-6:1.0",
            "/sys/bus/usb/devices",
            "/sys/bus/usb/drivers/uvcvideo",
            "/sys/devices/cpu_core",
            "/sys/devices/cpu_atom",
            "/proc",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        let xhci = "/sys/devices/pci0000:00/0000:00:14.0";
        let camera = "/sys/devices/pci0000:00/0000:00:14.0/usb3/3-6";
        for (path, text) in [
            (format!("{xhci}/vendor"), "0x8086\n"),
            (format!("{xhci}/class"), "0x0c0330\n"),
            (format!("{xhci}/power/control"), "auto\n"),
            (format!("{camera}/idVendor"), "30c9\n"),
            (format!("{camera}/product"), "HP 5MP Camera\n"),
            (format!("{camera}/serial"), "0001\n"),
            (format!("{camera}/3-6:1.0/bInterfaceClass"), "0e\n"),
            (
                "/proc/cpuinfo".to_owned(),
                "processor\t: 0\nflags\t\t: fpu sse2 aes avx2 vaes\n\nprocessor\t: 1\nflags\t\t: fpu\n",
            ),
            ("/sys/devices/cpu_core/cpus".to_owned(), "0-3\n"),
            ("/sys/devices/cpu_atom/cpus".to_owned(), "4-11\n"),
        ] {
            machine.write(&path, text).expect("written");
        }
        let space: Vec<u8> = (0..=255).collect();
        std::fs::write(machine.path(&format!("{xhci}/config")), space).expect("written");
        symlink(
            "../../../bus/pci/drivers/xhci_hcd",
            machine.path(&format!("{xhci}/driver")),
        )
        .expect("linked");
        symlink(
            "../../../devices/pci0000:00/0000:00:14.0",
            machine.path("/sys/bus/pci/devices/0000:00:14.0"),
        )
        .expect("linked");
        symlink(
            "../../../devices/pci0000:00/0000:00:1f.5",
            machine.path("/sys/bus/pci/devices/0000:00:1f.5"),
        )
        .expect("linked");
        symlink(
            "../../../../../../bus/usb/drivers/uvcvideo",
            machine.path(&format!("{camera}/3-6:1.0/driver")),
        )
        .expect("linked");
        symlink(
            "../../../devices/pci0000:00/0000:00:14.0/usb3/3-6",
            machine.path("/sys/bus/usb/devices/3-6"),
        )
        .expect("linked");
        symlink(
            "../../../devices/pci0000:00/0000:00:14.0/usb3/3-6/3-6:1.0",
            machine.path("/sys/bus/usb/devices/3-6:1.0"),
        )
        .expect("linked");
        machine
    }

    #[test]
    fn the_trees_are_captured_by_identity_place_and_driver_and_a_serial_never() {
        let directory = tempfile::tempdir().expect("a directory");
        let captured = captured(&laptop(directory.path()));
        assert_eq!(captured.unmet, None);
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "capture/devices/pci.tsv",
                "capture/devices/pci/0000:00:14.0.config",
                "capture/devices/processor.tsv",
                "capture/devices/usb.tsv",
                "sys/bus/pci/devices/0000:00:14.0/class",
                "sys/bus/pci/devices/0000:00:14.0/power/control",
                "sys/bus/pci/devices/0000:00:14.0/vendor",
                "sys/bus/usb/devices/3-6/idVendor",
                "sys/bus/usb/devices/3-6/product",
                "sys/bus/usb/devices/3-6:1.0/bInterfaceClass",
                "sys/devices/cpu_atom/cpus",
                "sys/devices/cpu_core/cpus",
            ]
        );
        let header = captured
            .archive
            .members()
            .find(|(name, _)| name.ends_with(".config"))
            .map(|(_, bytes)| bytes.to_vec())
            .expect("the header");
        assert_eq!(header.len(), CONFIGURATION_HEADER);
        assert_eq!(header[63], 63);
        assert_eq!(
            member(&captured, "capture/devices/pci.tsv").as_deref(),
            Some(
                "address\tplace\tdriver\n\
                 0000:00:14.0\t../../../devices/pci0000:00/0000:00:14.0\txhci_hcd\n\
                 0000:00:1f.5\t../../../devices/pci0000:00/0000:00:1f.5\t-\n"
            )
        );
        assert_eq!(
            member(&captured, "capture/devices/usb.tsv").as_deref(),
            Some(
                "name\tplace\tdriver\n\
                 3-6\t../../../devices/pci0000:00/0000:00:14.0/usb3/3-6\t-\n\
                 3-6:1.0\t../../../devices/pci0000:00/0000:00:14.0/usb3/3-6/3-6:1.0\tuvcvideo\n"
            )
        );
        assert_eq!(
            member(&captured, "capture/devices/processor.tsv").as_deref(),
            Some(
                "feature\tpresent\naes\ttrue\nvaes\ttrue\nvpclmulqdq\tfalse\navx2\ttrue\nsha_ni\tfalse\n"
            )
        );
        assert_eq!(
            captured.evidence,
            [
                "2 PCI functions, 1 USB devices with 1 interfaces",
                "the processor has aes, vaes, avx2 and lacks vpclmulqdq, sha_ni; its cores are of two kinds (cpu_core 0-3, cpu_atom 4-11)",
            ]
        );
    }

    #[test]
    fn a_machine_without_trees_or_a_processor_s_features_says_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        // A function listed as a directory, not the link sysfs makes: no
        // place in the tree to say.
        std::fs::create_dir_all(machine.path("/sys/bus/pci/devices/0000:00:1f.0"))
            .expect("laid out");
        std::fs::create_dir_all(machine.path("/proc")).expect("laid out");
        machine
            .write(
                "/proc/cpuinfo",
                "processor\t: 0\nflags\t\t: fpu sse2 aes vaes vpclmulqdq avx2 sha_ni\n",
            )
            .expect("written");
        let captured = captured(&machine);
        assert_eq!(
            captured.evidence,
            [
                "1 PCI functions, 0 USB devices with 0 interfaces",
                "the processor has aes, vaes, vpclmulqdq, avx2, sha_ni and lacks none; its cores are of one kind",
            ]
        );
        assert!(
            captured
                .archive
                .members()
                .any(|(name, bytes)| name == "capture/devices/pci.tsv"
                    && bytes == b"address\tplace\tdriver\n0000:00:1f.0\t-\t-\n")
        );
        let directory = tempfile::tempdir().expect("a directory");
        let captured = super::captured(&Machine::under(directory.path()));
        assert_eq!(
            captured.evidence[1],
            "the processor has none and lacks aes, vaes, vpclmulqdq, avx2, sha_ni; its cores are of one kind"
        );
    }
}

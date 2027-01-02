// SPDX-License-Identifier: Apache-2.0

//! The path by which this machine's firmware names a disk (decision 0102):
//! the nodes before the partition's in the boot entry `atomos install`
//! writes, read from where the kernel keeps the disk in sysfs and laid out
//! as the firmware lays out its own (UEFI 2.11, section 10.3; EDK2's bus
//! drivers, on which HP's firmware builds, as the GUID its own entries
//! carry shows):
//!
//! - the PCI root bridge the disk hangs off, `PciRoot(<_UID>)`, its `_UID`
//!   the one the firmware's ACPI tables give it (`firmware_node/uid`);
//! - every PCI device down to the disk's controller, `Pci(<device>,
//!   <function>)`, by its address;
//! - and the disk on that controller: nothing more for a virtio disk, whose
//!   firmware driver serves the PCI device itself; `NVMe(<namespace>,
//!   <EUI-64>)`; `Sata(<port>,0xFFFF,<unit>)` on an AHCI controller, the
//!   host bus adapter's port counted from nought, behind no port
//!   multiplier; or, on USB, a
//!   `USB(<port>,<interface>)` for each hub on the way and the disk's own
//!   interface last, each port counted from nought -- the root hub's by
//!   the number its host controller gives it, which the firmware's ACPI
//!   tables say (`_ADR`) and the kernel's own numbering does not: an xHCI
//!   controller counts its USB 3 and USB 2 ports in one row, the kernel in
//!   two -- and `Unit(<unit>)` after it for a disk of several logical units.
//!
//! A disk reached any other way -- behind a port multiplier, on a libata
//! controller other than AHCI's, on SCSI or SAS,
//! an MMC card, `NVMe` multipath, a root bridge or a USB root port the
//! firmware's ACPI tables do not number -- has no path named here, and why
//! is said: its entry then names the partition alone, the short form. So
//! does one the firmware does not confirm ([`confirmed`]).

use std::path::{Path, PathBuf};

use atomos_hardware::sysfs;
use atomos_image::load_option::{DIRECT, Node};

use super::boot_entry::BootEntries;

atomos_error::error! {
    /// Why the firmware's path to a disk is not named: what the kernel shows
    /// of it, or a way to it no firmware path is named for here, said as a
    /// person reads it -- the reason an entry names its partition alone.
    #[error("{0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unnamed(pub String);
}

impl From<String> for Unnamed {
    fn from(why: String) -> Self {
        Self(why)
    }
}

/// The nodes before a partition's by which the firmware names the disk the
/// kernel numbers `numbers`, as `devices` (`/sys/dev/block`) links to it --
/// or why they cannot be named.
///
/// # Errors
///
/// Why: the kernel shows no device by the numbers, or the firmware has no
/// path for what it is.
pub fn of(devices: &Path, (major, minor): (u32, u32)) -> Result<Vec<Node>, Unnamed> {
    let link = devices.join(format!("{major}:{minor}"));
    let real = std::fs::canonicalize(&link).map_err(|error| {
        format!(
            "the kernel shows no device at {} ({})",
            link.display(),
            atomos_error::said(&error)
        )
    })?;
    named(&real)
}

/// The nodes an entry names the disk the kernel numbers `numbers` by, as
/// `devices` links to it ([`of`]): its path, where the firmware confirms
/// it -- an entry it made itself for a disk it can start names the disk by
/// the very same path ([`BootEntries::named_by_the_firmware`]) -- with that
/// entry's number; none, the short form, with why, where the path cannot
/// be named or is not so confirmed. A path no firmware entry confirms is
/// never written: a wrong one starts nothing, where the short form starts
/// the disk on any firmware that keeps it (CONTRIBUTING section 7, "What
/// the installer binds, it proves").
pub fn confirmed(
    efivars: &BootEntries<'_>,
    devices: &Path,
    numbers: (u32, u32),
) -> (Vec<Node>, Result<u16, Unnamed>) {
    let disk = match of(devices, numbers) {
        Ok(disk) => disk,
        Err(why) => return (Vec::new(), Err(why)),
    };
    let said: Vec<String> = disk.iter().map(ToString::to_string).collect();
    match efivars.named_by_the_firmware(&disk) {
        Ok(Some(number)) => (disk, Ok(number)),
        Ok(None) => (
            Vec::new(),
            Err(Unnamed(format!(
                "no entry the firmware made itself names the disk {}, as the kernel shows it, so \
                 the firmware does not confirm it",
                said.join("/")
            ))),
        ),
        Err(error) => (Vec::new(), Err(Unnamed(atomos_error::said(&error)))),
    }
}

/// What an entry that names the disk by `named` is said with: its path,
/// as the firmware's own entry of that number names the disk; or the
/// short form, and why ([`confirmed`]).
#[must_use]
pub fn said(named: &Result<u16, Unnamed>) -> String {
    match named {
        Ok(number) => format!(
            "it names the disk as the firmware's own entry {} does",
            atomos_uefi_identifiers::Name::boot_entry(*number)
        ),
        Err(why) => short_form(&why.0),
    }
}

/// What an entry that names its partition alone is said with, `why` the
/// firmware's path to its disk is not named.
fn short_form(why: &str) -> String {
    format!(
        "it names the ESP's partition alone, the short form, which HP's firmware deletes at its \
         next start (decision 0102) -- the firmware's path to the disk is not named here: {why}"
    )
}

/// The PCI class of an AHCI controller of SATA: mass storage, SATA, AHCI
/// 1.0.
const AHCI: u32 = 0x01_0601;

/// The nodes that name the disk whose directory in sysfs is `real`.
fn named(real: &Path) -> Result<Vec<Node>, Unnamed> {
    let mut components = real.components();
    let mut at = PathBuf::new();
    // Up to the PCI root bridge, `pci<domain>:<bus>`.
    loop {
        let component = components
            .next()
            .ok_or_else(|| "its disk hangs off no PCI root bridge".to_owned())?;
        at.push(component);
        if component.as_os_str().to_str().is_some_and(is_a_pci_root) {
            break;
        }
    }
    let uid = value(&at.join("firmware_node/uid"), sysfs::count)
        .and_then(|uid| {
            u32::try_from(uid).map_err(|_| Unnamed(format!("the _UID {uid} is above 32 bits")))
        })
        .map_err(|why| format!("the firmware names the PCI root bridge by no number: {why}"))?;
    let mut nodes = vec![Node::pci_root(uid)];
    // A canonical path's components after the root are names, each.
    let rest: Vec<String> = components
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let mut rest = rest.as_slice();
    while let Some((device, function)) = rest.first().and_then(|name| pci_address(name)) {
        nodes.push(Node::pci(device, function));
        at.push(&rest[0]);
        rest = &rest[1..];
    }
    match rest {
        [virtio, block, _] if is_numbered(virtio, "virtio") && block == "block" => {}
        [nvme, controller, namespace] if nvme == "nvme" && is_numbered(controller, "nvme") => {
            nodes.push(nvme_namespace(
                &at.join(nvme).join(controller).join(namespace),
            )?);
        }
        [port, host, _, unit, block, _]
            if is_numbered(port, "ata") && is_numbered(host, "host") && block == "block" =>
        {
            nodes.push(sata(&at, port, unit)?);
        }
        [hub, beneath @ ..] if is_numbered(hub, "usb") => {
            nodes.extend(usb(&at.join(hub), beneath)?);
        }
        _ => {
            return Err(Unnamed(format!(
                "its disk hangs off {}, a way to a disk no firmware path is named for here",
                rest.first().map_or("the PCI device itself", String::as_str)
            )));
        }
    }
    Ok(nodes)
}

/// `NVMe(<namespace>,<EUI-64>)` of the namespace whose directory is `disk`:
/// its ID, and its EUI-64 -- noughts where the controller gives none, as
/// the kernel then shows no `eui`.
fn nvme_namespace(disk: &Path) -> Result<Node, Unnamed> {
    let namespace = value(&disk.join("nsid"), sysfs::count).and_then(|namespace| {
        u32::try_from(namespace)
            .map_err(|_| Unnamed(format!("the namespace {namespace} is above 32 bits")))
    })?;
    let eui = if disk.join("eui").exists() {
        value(&disk.join("eui"), sysfs::eui64)?
    } else {
        [0; 8]
    };
    Ok(Node::nvme(namespace, eui))
}

/// `Sata(<port>,0xFFFF,<unit>)` of the disk on the libata port `name` of
/// the AHCI controller at `controller` -- its number on that host bus
/// adapter counted from one, as the kernel's `port_no` says it -- as the
/// SCSI device `unit` (`<host>:<channel>:<target>:<unit>`) shows it;
/// refused behind a port multiplier, and on any controller but AHCI's,
/// which the firmware names otherwise: an IDE one's `Ata`, a RAID one's
/// by its own driver.
fn sata(controller: &Path, name: &str, unit: &str) -> Result<Node, Unnamed> {
    let class = value(&controller.join("class"), sysfs::pci_class)?;
    if class != AHCI {
        return Err(Unnamed(format!(
            "its disk is on {name} of a controller of class {class:#08x}, not AHCI's, a way to a \
             disk no firmware path is named for here"
        )));
    }
    let said = controller.join(name).join("ata_port").join(name);
    if value(&said.join("nr_pmp_links"), sysfs::count)? != 0 {
        return Err(Unnamed(format!(
            "its disk is behind a port multiplier on {name}, a way to a disk no firmware path is \
             named for here"
        )));
    }
    let number = value(&said.join("port_no"), sysfs::count)?;
    let port = number
        .checked_sub(1)
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(|| format!("{name} says it is port {number}, which no port is"))?;
    Ok(Node::sata(port, DIRECT, logical_unit(unit)?))
}

/// The nodes of a USB disk beneath the root hub at `hub`, by the names
/// `beneath` it: each device on the way, `<bus>-<port>[.<port>...]`, the
/// disk's interface, `<bus>-<ports>:<configuration>.<interface>`, and its
/// SCSI host, target and unit before `block/<disk>`.
fn usb(hub: &Path, beneath: &[String]) -> Result<Vec<Node>, Unnamed> {
    let devices = beneath
        .iter()
        .take_while(|name| !name.contains(':'))
        .count();
    let (on_the_way, after) = beneath.split_at(devices);
    let ([interface, host, target, unit, block, _], false) = (after, on_the_way.is_empty()) else {
        return Err(Unnamed(format!(
            "its disk is on USB beneath {}, by a way no firmware path is named for here",
            beneath.join("/")
        )));
    };
    if !(is_numbered(host, "host") && block == "block") {
        return Err(Unnamed(format!(
            "its disk is on USB at {interface}, by a way no firmware path is named for here"
        )));
    }
    let mut at = hub.to_path_buf();
    let mut nodes = Vec::new();
    for (index, device) in on_the_way.iter().enumerate() {
        at.push(device);
        let number = if index == 0 {
            root_port(&at)?
        } else {
            device
                .rsplit_once('.')
                .and_then(|(_, port)| port.parse::<u64>().ok())
                .ok_or_else(|| format!("{device} is named for no port of a hub"))?
        };
        let port = number
            .checked_sub(1)
            .and_then(|port| u8::try_from(port).ok())
            .ok_or_else(|| format!("{device} is on port {number}, which no port is"))?;
        // A hub's one interface is its nought (USB 2.0, section 11.23.1);
        // the disk's is the one it hangs off.
        let interface = if index + 1 == on_the_way.len() {
            value(&at.join(interface).join("bInterfaceNumber"), sysfs::byte)?
        } else {
            0
        };
        nodes.push(Node::usb(port, interface));
    }
    // A disk of several logical units -- a card reader's slots -- is named
    // with the unit; one of one, as the firmware names it, without.
    let units = std::fs::read_dir(at.join(interface).join(host).join(target))
        .map_err(|error| {
            format!(
                "reading the logical units of {target} ({})",
                atomos_error::said(&error)
            )
        })?
        .filter_map(Result::ok)
        .filter(|entry| logical_unit(&entry.file_name().to_string_lossy()).is_ok())
        .count();
    if units > 1 {
        let unit = logical_unit(unit)?;
        nodes.push(Node::logical_unit(u8::try_from(unit).map_err(|_| {
            format!("its disk is the logical unit {unit}, above a USB disk's")
        })?));
    }
    Ok(nodes)
}

/// The number the host controller gives the root hub's port the USB device
/// at `device` is on, counted from one: what the firmware's ACPI tables say
/// of the port its `port` links to.
fn root_port(device: &Path) -> Result<u64, Unnamed> {
    let port = std::fs::canonicalize(device.join("port")).map_err(|error| {
        format!(
            "the kernel names no port for {} ({})",
            device.display(),
            atomos_error::said(&error)
        )
    })?;
    value(&port.join("firmware_node/adr"), sysfs::acpi_address).map_err(|why| {
        Unnamed(format!(
            "the firmware's ACPI tables do not number the USB root port {}: {why}",
            port.file_name()
                .map_or(String::new(), |name| name.to_string_lossy().into_owned())
        ))
    })
}

/// The logical unit of a SCSI device's name, `<host>:<channel>:<target>:
/// <unit>`, as the one reader of the kernel's SCSI address reads it.
fn logical_unit(name: &str) -> Result<u16, Unnamed> {
    let (_, _, _, unit) = sysfs::scsi_address(name)
        .ok_or_else(|| Unnamed(format!("{name} is no SCSI device's name")))?;
    u16::try_from(unit)
        .map_err(|_| Unnamed(format!("{name} names a logical unit above sixteen bits")))
}

/// What `reader` reads in `file`, or why nothing.
fn value<T>(file: &Path, reader: fn(&str) -> Option<T>) -> Result<T, Unnamed> {
    let text = std::fs::read_to_string(file).map_err(|error| {
        format!(
            "reading {} ({})",
            file.display(),
            atomos_error::said(&error)
        )
    })?;
    reader(&text).ok_or_else(|| {
        Unnamed(format!(
            "{} says {text:?}, as the kernel says nothing",
            file.display()
        ))
    })
}

/// Whether `name` is a PCI root bridge's in sysfs, `pci<domain>:<bus>`:
/// four hexadecimal digits and two.
fn is_a_pci_root(name: &str) -> bool {
    name.strip_prefix("pci").is_some_and(|address| {
        address.split_once(':').is_some_and(|(domain, bus)| {
            domain.len() == 4 && bus.len() == 2 && is_hexadecimal(domain) && is_hexadecimal(bus)
        })
    })
}

/// The device and function of a PCI device's name in sysfs,
/// `<domain>:<bus>:<device>.<function>`; nothing for any other name.
fn pci_address(name: &str) -> Option<(u8, u8)> {
    let (domain, rest) = name.split_once(':')?;
    let (bus, rest) = rest.split_once(':')?;
    let (device, function) = rest.split_once('.')?;
    let shaped = [(domain, 4), (bus, 2), (device, 2), (function, 1)]
        .iter()
        .all(|(digits, length)| digits.len() == *length && is_hexadecimal(digits));
    let device = u8::from_str_radix(device, 16)
        .ok()
        .filter(|device| *device < 32)?;
    let function = u8::from_str_radix(function, 16)
        .ok()
        .filter(|function| *function < 8)?;
    shaped.then_some((device, function))
}

/// Whether `name` is `prefix` and a decimal number: `ata1`, `usb2`.
fn is_numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Whether every one of `digits` is hexadecimal, as the kernel writes them.
fn is_hexadecimal(digits: &str) -> bool {
    digits
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_image::load_option::{DIRECT, Node};

    /// A tree of sysfs under a directory of the test's own: its devices,
    /// and `dev/block`, whose links name them by their numbers.
    struct Sysfs {
        directory: tempfile::TempDir,
    }

    impl Sysfs {
        fn new() -> Self {
            Self {
                directory: tempfile::tempdir().expect("a directory"),
            }
        }

        /// The block devices' links, as `/sys/dev/block`.
        fn devices(&self) -> PathBuf {
            self.directory.path().join("dev/block")
        }

        /// The directory `path` beneath `devices/`, made.
        fn made(&self, path: &str) -> PathBuf {
            let at = self.directory.path().join("devices").join(path);
            std::fs::create_dir_all(&at).expect("made");
            at
        }

        /// `text` written into `file` beneath `devices/`, its directory made.
        fn written(&self, file: &str, text: &str) {
            let at = self.directory.path().join("devices").join(file);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, text).expect("written");
        }

        /// The disk at `path` beneath `devices/`, linked as `numbers`.
        fn disk(&self, path: &str, numbers: &str) {
            let at = self.made(path);
            std::fs::create_dir_all(self.devices()).expect("made");
            std::os::unix::fs::symlink(at, self.devices().join(numbers)).expect("linked");
        }

        /// A link at `link` beneath `devices/` to `target` beneath it.
        fn linked(&self, link: &str, target: &str) {
            let root = self.directory.path().join("devices");
            std::os::unix::fs::symlink(root.join(target), root.join(link)).expect("linked");
        }
    }

    /// The root bridge of these machines, `_UID` 0, as its firmware says it.
    fn root(sysfs: &Sysfs) {
        sysfs.written("pci0000:00/firmware_node/uid", "0\n");
    }

    /// [`super::of`], why a path is not named said as its text.
    fn of(devices: &Path, numbers: (u32, u32)) -> Result<Vec<Node>, String> {
        super::of(devices, numbers).map_err(|why| why.0)
    }

    /// [`super::confirmed`], why a path is not named said as its text.
    fn confirmed(
        efivars: &super::super::boot_entry::BootEntries<'_>,
        devices: &Path,
        numbers: (u32, u32),
    ) -> (Vec<Node>, Result<u16, String>) {
        let (disk, how) = super::confirmed(efivars, devices, numbers);
        (disk, how.map_err(|why| why.0))
    }

    #[test]
    fn a_usb_disk_is_named_by_its_root_port_s_acpi_number_and_its_interface() {
        // This host's own portable disk (2026-12-18): behind three PCI
        // bridges, on the USB 3 root hub's port 2 -- which the controller,
        // counting its six USB 3 ports first, numbers 2 too; its USB 2
        // peer would be 8 -- interface nought, one logical unit.
        let sysfs = Sysfs::new();
        root(&sysfs);
        let controller = "pci0000:00/0000:00:02.1/0000:02:00.0/0000:03:0c.0/0000:09:00.0";
        let disk = format!("{controller}/usb2/2-2/2-2:1.0/host6/target6:0:0/6:0:0:0/block/sda");
        sysfs.disk(&disk, "8:0");
        sysfs.written(
            &format!("{controller}/usb2/2-2/2-2:1.0/bInterfaceNumber"),
            "00\n",
        );
        sysfs.written(
            &format!("{controller}/usb2/2-0:1.0/usb2-port2/firmware_node/adr"),
            "0x00000002\n",
        );
        sysfs.linked(
            &format!("{controller}/usb2/2-2/port"),
            &format!("{controller}/usb2/2-0:1.0/usb2-port2"),
        );
        let nodes = of(&sysfs.devices(), (8, 0)).expect("named");
        assert_eq!(
            nodes,
            [
                Node::pci_root(0),
                Node::pci(2, 1),
                Node::pci(0, 0),
                Node::pci(0xc, 0),
                Node::pci(0, 0),
                Node::usb(1, 0),
            ]
        );
        assert_eq!(
            nodes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("/"),
            "PciRoot(0x0)/Pci(0x2,0x1)/Pci(0x0,0x0)/Pci(0xc,0x0)/Pci(0x0,0x0)/USB(0x1,0x0)"
        );
        // The USB 2 root hub's port 1, which the controller numbers 7: the
        // firmware's number, never the kernel's.
        sysfs.written(
            &format!("{controller}/usb2/2-0:1.0/usb2-port2/firmware_node/adr"),
            "0x00000007\n",
        );
        assert_eq!(
            of(&sysfs.devices(), (8, 0)).expect("named").last(),
            Some(&Node::usb(6, 0))
        );
    }

    #[test]
    fn a_usb_disk_behind_a_hub_is_named_port_by_port_and_by_its_unit_of_several() {
        // A card reader of two slots on port 3 of a hub on the root port the
        // firmware numbers 1, its second interface: the hub's port counted
        // from nought, the hub by its one interface, and the unit.
        let sysfs = Sysfs::new();
        sysfs.written("pci0000:00/firmware_node/uid", "1\n");
        let usb = "pci0000:00/0000:00:14.0/usb1";
        let interface = format!("{usb}/1-1/1-1.3/1-1.3:1.1");
        sysfs.disk(
            &format!("{interface}/host2/target2:0:0/2:0:0:1/block/sdc"),
            "8:32",
        );
        sysfs.made(&format!("{interface}/host2/target2:0:0/2:0:0:0"));
        sysfs.made(&format!("{interface}/host2/target2:0:0/power"));
        sysfs.written(&format!("{interface}/bInterfaceNumber"), "01\n");
        sysfs.written(
            &format!("{usb}/1-0:1.0/usb1-port1/firmware_node/adr"),
            "0x00000001\n",
        );
        sysfs.linked(
            &format!("{usb}/1-1/port"),
            &format!("{usb}/1-0:1.0/usb1-port1"),
        );
        assert_eq!(
            of(&sysfs.devices(), (8, 32)).expect("named"),
            [
                Node::pci_root(1),
                Node::pci(0x14, 0),
                Node::usb(0, 0),
                Node::usb(2, 1),
                Node::logical_unit(1),
            ]
        );
        // A unit above a USB disk's eight bits, and units that cannot be
        // listed: not named, said.
        sysfs.disk(
            &format!("{interface}/host2/target2:0:0/2:0:0:256/block/sdd"),
            "8:48",
        );
        assert_eq!(
            of(&sysfs.devices(), (8, 48)),
            Err("its disk is the logical unit 256, above a USB disk's".to_owned())
        );
        let target = sysfs.made(&format!("{interface}/host2/target2:0:0"));
        // Searchable, so the disk beneath it is found, and not listed.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made to provoke a refusal"
        )]
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o100))
            .expect("a mode");
        let unlisted = of(&sysfs.devices(), (8, 32));
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own directory again for cleanup"
        )]
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("a mode");
        assert!(
            unlisted
                .as_ref()
                .is_err_and(|why| why.starts_with("reading the logical units of target2:0:0 (")),
            "{unlisted:?}"
        );
    }

    #[test]
    fn an_nvme_namespace_is_named_by_its_id_and_its_eui_64() {
        // This host's: the namespace and the EUI-64 its kernel shows; and a
        // controller that gives none, noughts.
        let sysfs = Sysfs::new();
        root(&sysfs);
        let disk = "pci0000:00/0000:00:02.2/0000:0b:00.0/nvme/nvme0/nvme0n1";
        sysfs.disk(disk, "259:0");
        sysfs.written(&format!("{disk}/nsid"), "1\n");
        sysfs.written(&format!("{disk}/eui"), "00 25 38 ba 41 40 1e 61\n");
        sysfs.written(&format!("{disk}/nsid"), "4294967296\n");
        assert_eq!(
            of(&sysfs.devices(), (259, 0)),
            Err("the namespace 4294967296 is above 32 bits".to_owned())
        );
        sysfs.written(&format!("{disk}/nsid"), "1\n");
        let nodes = of(&sysfs.devices(), (259, 0)).expect("named");
        assert_eq!(
            nodes,
            [
                Node::pci_root(0),
                Node::pci(2, 2),
                Node::pci(0, 0),
                Node::nvme(1, [0x00, 0x25, 0x38, 0xba, 0x41, 0x40, 0x1e, 0x61]),
            ]
        );
        assert_eq!(nodes[3].to_string(), "NVMe(0x1,00-25-38-BA-41-40-1E-61)");
        std::fs::remove_file(
            sysfs
                .directory
                .path()
                .join("devices")
                .join(disk)
                .join("eui"),
        )
        .expect("removed");
        assert_eq!(
            of(&sysfs.devices(), (259, 0)).expect("named").last(),
            Some(&Node::nvme(1, [0; 8]))
        );
        // An EUI-64 the kernel would not write: refused, said.
        sysfs.written(&format!("{disk}/eui"), "00-25\n");
        let why = of(&sysfs.devices(), (259, 0)).expect_err("refused");
        assert!(
            why.ends_with("eui says \"00-25\\n\", as the kernel says nothing"),
            "{why}"
        );
    }

    #[test]
    fn a_sata_disk_is_named_by_its_port_from_nought_and_no_port_multiplier() {
        let sysfs = Sysfs::new();
        root(&sysfs);
        sysfs.written("pci0000:00/0000:00:1f.2/class", "0x010601\n");
        let port = "pci0000:00/0000:00:1f.2/ata3";
        sysfs.disk(
            &format!("{port}/host2/target2:0:0/2:0:0:0/block/sdb"),
            "8:16",
        );
        sysfs.written(&format!("{port}/ata_port/ata3/port_no"), "3\n");
        sysfs.written(&format!("{port}/ata_port/ata3/nr_pmp_links"), "0\n");
        let nodes = of(&sysfs.devices(), (8, 16)).expect("named");
        assert_eq!(
            nodes,
            [
                Node::pci_root(0),
                Node::pci(0x1f, 2),
                Node::sata(2, DIRECT, 0)
            ]
        );
        assert_eq!(nodes[2].to_string(), "Sata(0x2,0xFFFF,0x0)");
        // Behind a port multiplier, or a port numbered nought: not named.
        sysfs.written(&format!("{port}/ata_port/ata3/nr_pmp_links"), "2\n");
        assert_eq!(
            of(&sysfs.devices(), (8, 16)),
            Err(
                "its disk is behind a port multiplier on ata3, a way to a disk no firmware path \
                 is named for here"
                    .to_owned()
            )
        );
        sysfs.written(&format!("{port}/ata_port/ata3/nr_pmp_links"), "0\n");
        sysfs.written(&format!("{port}/ata_port/ata3/port_no"), "0\n");
        assert_eq!(
            of(&sysfs.devices(), (8, 16)),
            Err("ata3 says it is port 0, which no port is".to_owned())
        );
        // On a controller in IDE mode: not named, said.
        sysfs.written("pci0000:00/0000:00:1f.2/class", "0x01018f\n");
        assert_eq!(
            of(&sysfs.devices(), (8, 16)),
            Err(
                "its disk is on ata3 of a controller of class 0x01018f, not AHCI's, a way to a \
                 disk no firmware path is named for here"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_virtio_disk_is_named_by_its_pci_device_alone() {
        let sysfs = Sysfs::new();
        root(&sysfs);
        sysfs.disk("pci0000:00/0000:00:05.0/virtio2/block/vdb", "254:16");
        assert_eq!(
            of(&sysfs.devices(), (254, 16)).expect("named"),
            [Node::pci_root(0), Node::pci(5, 0)]
        );
    }

    #[test]
    fn a_disk_reached_any_other_way_is_not_named_and_why_is_said() {
        let sysfs = Sysfs::new();
        let said = |numbers| of(&sysfs.devices(), numbers).expect_err("not named");
        // No device by those numbers.
        assert!(
            said((1, 1)).starts_with("the kernel shows no device at "),
            "{}",
            said((1, 1))
        );
        // A loop device, on no PCI bus.
        sysfs.disk("virtual/block/loop0", "7:0");
        assert_eq!(said((7, 0)), "its disk hangs off no PCI root bridge");
        // A root bridge the firmware gives no number.
        sysfs.disk("pci0000:00/0000:00:05.0/virtio2/block/vda", "254:0");
        assert!(
            said((254, 0))
                .starts_with("the firmware names the PCI root bridge by no number: reading "),
            "{}",
            said((254, 0))
        );
        sysfs.written("pci0000:00/firmware_node/uid", "4294967296\n");
        assert_eq!(
            said((254, 0)),
            "the firmware names the PCI root bridge by no number: the _UID 4294967296 is above \
             32 bits"
        );
        root(&sysfs);
        // An MMC card, and a SCSI disk of a host bus adapter.
        sysfs.disk(
            "pci0000:00/0000:00:1a.0/mmc_host/mmc0/mmc0:0001/block/mmcblk0",
            "179:0",
        );
        assert_eq!(
            said((179, 0)),
            "its disk hangs off mmc_host, a way to a disk no firmware path is named for here"
        );
        sysfs.disk(
            "pci0000:00/0000:00:03.0/host0/target0:0:1/0:0:1:0/block/sdd",
            "8:48",
        );
        assert_eq!(
            said((8, 48)),
            "its disk hangs off host0, a way to a disk no firmware path is named for here"
        );
        // A PCI device that is the disk itself.
        sysfs.disk("pci0000:00/0000:00:06.0", "254:32");
        assert_eq!(
            said((254, 32)),
            "its disk hangs off the PCI device itself, a way to a disk no firmware path is named \
             for here"
        );
    }

    #[test]
    fn a_usb_disk_reached_any_other_way_is_not_named_and_why_is_said() {
        let sysfs = Sysfs::new();
        let said = |numbers| of(&sysfs.devices(), numbers).expect_err("not named");
        root(&sysfs);
        // A root port the firmware's tables do not number, a hub's
        // port no number names, a device on no port, and a way that ends
        // somewhere else.
        let usb = "pci0000:00/0000:00:14.0/usb1";
        sysfs.disk(
            &format!("{usb}/1-2/1-2:1.0/host3/target3:0:0/3:0:0:0/block/sde"),
            "8:64",
        );
        sysfs.written(&format!("{usb}/1-2/1-2:1.0/bInterfaceNumber"), "00\n");
        sysfs.made(&format!("{usb}/1-0:1.0/usb1-port2"));
        sysfs.linked(
            &format!("{usb}/1-2/port"),
            &format!("{usb}/1-0:1.0/usb1-port2"),
        );
        assert!(
            said((8, 64)).starts_with(
                "the firmware's ACPI tables do not number the USB root port usb1-port2: reading "
            ),
            "{}",
            said((8, 64))
        );
        sysfs.written(
            &format!("{usb}/1-0:1.0/usb1-port2/firmware_node/adr"),
            "0x00000000\n",
        );
        assert_eq!(said((8, 64)), "1-2 is on port 0, which no port is");
        sysfs.written(
            &format!("{usb}/1-0:1.0/usb1-port2/firmware_node/adr"),
            "0x00000002\n",
        );
        sysfs.disk(
            &format!("{usb}/1-3/1-3:1.0/host4/target4:0:0/4:0:0:0/block/sdf"),
            "8:80",
        );
        assert!(
            said((8, 80)).starts_with("the kernel names no port for "),
            "{}",
            said((8, 80))
        );
        sysfs.disk(
            &format!("{usb}/1-2/1-2.x/1-2.x:1.0/host5/target5:0:0/5:0:0:0/block/sdg"),
            "8:96",
        );
        assert_eq!(said((8, 96)), "1-2.x is named for no port of a hub");
        sysfs.disk(&format!("{usb}/1-4/1-4:1.0/ttyUSB0/block/sdh"), "8:112");
        assert_eq!(
            said((8, 112)),
            "its disk is on USB beneath 1-4/1-4:1.0/ttyUSB0/block/sdh, by a way no firmware path \
             is named for here"
        );
        sysfs.disk(&format!("{usb}/1-5:1.0/a/b/c/block/sdi"), "8:128");
        assert_eq!(
            said((8, 128)),
            "its disk is on USB beneath 1-5:1.0/a/b/c/block/sdi, by a way no firmware path is \
             named for here"
        );
        sysfs.disk(&format!("{usb}/1-6/1-6:1.0/a/b/c/block/sdj"), "8:144");
        assert_eq!(
            said((8, 144)),
            "its disk is on USB at 1-6:1.0, by a way no firmware path is named for here"
        );
    }

    /// `option` laid in `stand_in` as the boot entry numbered `number`.
    fn laid_in(
        stand_in: &atomos_uefi_variables::StandIn,
        number: u16,
        option: &atomos_image::load_option::LoadOption,
    ) {
        use atomos_uefi_identifiers::{Name, Variable, Vendor};
        use atomos_uefi_variables::{Attributes, Value};
        stand_in
            .laid(
                &Variable::new(Name::boot_entry(number), Vendor::GLOBAL),
                &Value::new(
                    Attributes::PERSISTENT_RUNTIME,
                    option.bytes().expect("small"),
                ),
            )
            .expect("laid");
    }

    #[test]
    fn a_path_is_written_only_where_the_firmware_s_own_entry_confirms_it() {
        // CONTRIBUTING section 7: the firmware's own entry for the disk --
        // EDK2's mark first in its optional data, the disk's path and no
        // more -- confirms the path; an entry of anybody else's with the
        // same path does not, nor does none; a disk not named, and
        // variables that cannot be read, give the short form too.
        use atomos_image::load_option::{ACTIVE, LoadOption, MADE_BY_THE_FIRMWARE};
        use atomos_uefi_identifiers::{Name, Variable, Vendor};
        use atomos_uefi_variables::{StandIn, Variables};

        use super::super::boot_entry::BootEntries;

        let sysfs = Sysfs::new();
        root(&sysfs);
        sysfs.disk("pci0000:00/0000:00:05.0/virtio2/block/vdb", "254:16");
        let disk = vec![Node::pci_root(0), Node::pci(5, 0)];
        let efivars = sysfs.directory.path().join("efivars");
        std::fs::create_dir(&efivars).expect("made");
        let stand_in = StandIn::at(&efivars);
        let laid = |number: u16, option: &LoadOption| laid_in(&stand_in, number, option);
        let entry = |number: u16, optional: &[u8]| {
            laid(
                number,
                &LoadOption {
                    attributes: ACTIVE,
                    description: "UEFI Misc Device 2".to_owned(),
                    path: disk.clone(),
                    beyond: Vec::new(),
                    optional: optional.to_vec(),
                },
            );
        };
        let variables = stand_in.variables();
        let read = BootEntries::of(&variables);
        let unconfirmed = Err(
            "no entry the firmware made itself names the disk PciRoot(0x0)/Pci(0x5,0x0), as the \
             kernel shows it, so the firmware does not confirm it"
                .to_owned(),
        );
        assert_eq!(
            confirmed(&read, &sysfs.devices(), (254, 16)),
            (Vec::new(), unconfirmed.clone())
        );
        entry(4, b"somebody's");
        assert_eq!(
            confirmed(&read, &sysfs.devices(), (254, 16)),
            (Vec::new(), unconfirmed.clone())
        );
        // An entry of the firmware's own whose path ends otherwise, or goes
        // on with a node more -- a disk behind this one: not this disk's.
        let firmware_s = |number: u16, after: Vec<Node>| {
            laid(
                number,
                &LoadOption {
                    attributes: ACTIVE,
                    description: "SanDisk Portable SSD".to_owned(),
                    path: [disk.clone(), after].concat(),
                    beyond: Vec::new(),
                    optional: MADE_BY_THE_FIRMWARE.to_vec(),
                },
            );
        };
        firmware_s(3, vec![Node::usb(0, 0)]);
        assert_eq!(confirmed(&read, &sysfs.devices(), (254, 16)).1, unconfirmed);
        // As firmware that names the partition and file after the disk makes
        // its own -- HP's may: the disk's path confirmed by it.
        firmware_s(
            3,
            vec![
                Node::HardDrive(atomos_image::load_option::HardDrive::of_a_gpt(
                    1,
                    atomos_image::gpt::Guid::from_bytes([1; 16]),
                    2048,
                    1024,
                )),
                Node::File(atomos_image::load_option::FALLBACK.to_owned()),
            ],
        );
        assert_eq!(
            confirmed(&read, &sysfs.devices(), (254, 16)),
            (disk.clone(), Ok(3))
        );
        // And as EDK2's boot manager makes it, the disk and no more.
        std::fs::remove_file(variables.file(&Variable::new(Name::boot_entry(3), Vendor::GLOBAL)))
            .expect("removed");
        entry(2, &MADE_BY_THE_FIRMWARE);
        assert_eq!(confirmed(&read, &sysfs.devices(), (254, 16)), (disk, Ok(2)));
        assert_eq!(
            confirmed(&read, &sysfs.devices(), (7, 0)),
            (
                Vec::new(),
                Err(format!(
                    "the kernel shows no device at {} (No such file or directory (os error 2))",
                    sysfs.devices().join("7:0").display()
                ))
            )
        );
        let missing = Variables::at(sysfs.directory.path().join("missing"));
        let (none, why) = confirmed(&BootEntries::of(&missing), &sysfs.devices(), (254, 16));
        assert!(
            none.is_empty()
                && why
                    .as_ref()
                    .is_err_and(|why| why.starts_with("listing the firmware's variables in")),
            "{why:?}"
        );
    }

    #[test]
    fn names_are_read_as_sysfs_writes_them() {
        use super::{Unnamed, is_a_pci_root, is_numbered, logical_unit, pci_address};
        assert!(is_a_pci_root("pci0000:00") && is_a_pci_root("pci0001:80"));
        for name in [
            "pci0000:0",
            "pci000:00",
            "pciABCD:00",
            "pci0000-00",
            "0000:00",
        ] {
            assert!(!is_a_pci_root(name), "{name}");
        }
        assert_eq!(pci_address("0000:00:1f.7"), Some((0x1f, 7)));
        for name in [
            "0000:00:20.0",
            "0000:00:1f.8",
            "0000:00:1F.0",
            "000:00:1f.0",
            "0000:00:1f",
        ] {
            assert_eq!(pci_address(name), None, "{name}");
        }
        assert!(is_numbered("ata12", "ata"));
        assert!(!is_numbered("ata", "ata") && !is_numbered("ata1a", "ata"));
        assert_eq!(logical_unit("6:0:0:3"), Ok(3));
        assert_eq!(
            logical_unit("6:0:0:65536"),
            Err(Unnamed(
                "6:0:0:65536 names a logical unit above sixteen bits".to_owned()
            ))
        );
        for unnamed in ["6:0:x:0", "6:0:0:+3", "6:0:0"] {
            assert_eq!(
                logical_unit(unnamed),
                Err(Unnamed(format!("{unnamed} is no SCSI device's name")))
            );
        }
        // What a path is given needs only to name its own components.
        assert_eq!(
            super::named(Path::new("relative/pci0000:00")).map_err(|why| why.0),
            Err(
                "the firmware names the PCI root bridge by no number: reading \
                 relative/pci0000:00/firmware_node/uid (No such file or directory (os error 2))"
                    .to_owned()
            )
        );
    }
}

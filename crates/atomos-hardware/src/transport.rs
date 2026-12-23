// SPDX-License-Identifier: Apache-2.0

//! What carries a disk (Q-370): fixed in the machine, or on something
//! anybody can put in or take out -- one definition, which the pools' check
//! of their members, the installer and the machine's inventory all read,
//! so that a disk the installer will not keep a pool on is no disk of the
//! machine's own to the requirements either -- and whether a disk is on
//! `NVMe`, which a machine hosting the atomos Management Plane needs (Q-513,
//! amended by Q-622).

use std::path::Path;

/// The buses a disk anybody can put in hangs off, by the subsystem sysfs
/// names: USB, an MMC or SD card's, Thunderbolt's, and IEEE 1394's under
/// either name the kernel gave it. What each makes a disk, as it is said.
const TRANSPORTS: [(&str, &str); 5] = [
    ("usb", "its disk is on USB"),
    ("mmc", "its disk is an MMC or SD card"),
    ("thunderbolt", "its disk is on Thunderbolt"),
    ("firewire", "its disk is on FireWire"),
    ("ieee1394", "its disk is on FireWire"),
];

/// What carries the disk at `disk` -- its directory in sysfs,
/// `/sys/class/block/sda` -- of the device at `here`, the disk's or one of
/// its partitions', where it is one anybody can put in or take out: a
/// device among those it hangs off, as sysfs nests them, of such a bus --
/// USB, MMC, Thunderbolt, IEEE 1394 -- or one the kernel says is behind a
/// port the firmware calls external -- a PCI device's `removable`, as a
/// disk on Thunderbolt's tunnel is -- or the disk itself removable. Nothing
/// for a disk fixed in the machine.
#[must_use]
pub fn external(here: &Path, disk: &Path) -> Option<&'static str> {
    if let Ok(real) = std::fs::canonicalize(here) {
        for above in real.ancestors() {
            let subsystem = std::fs::read_link(above.join("subsystem")).ok();
            let named = subsystem
                .as_deref()
                .and_then(Path::file_name)
                .and_then(|name| TRANSPORTS.iter().find(|(bus, _)| name == *bus));
            if let Some((_, why)) = named {
                return Some(why);
            }
            if std::fs::read_to_string(above.join("removable"))
                .is_ok_and(|said| said.trim() == "removable")
            {
                return Some("its disk is behind a port the firmware says is external");
            }
        }
    }
    std::fs::read_to_string(disk.join("removable"))
        .ok()
        .and_then(|said| crate::sysfs::switch(&said))
        .unwrap_or(false)
        .then_some("its disk is removable")
}

/// Whether the disk at `disk` -- its directory in sysfs, `/sys/block/nvme0n1`
/// -- is a namespace of a local `NVMe` disk: one whose controller is on PCI
/// Express, as every controller of its subsystem is where native multipath
/// puts the namespace above them.
///
/// The layout relied upon is the one `drivers/nvme/host/core.c` and
/// `multipath.c` make. A controller is a device of the class `nvme`,
/// `nvmeN`, beneath the device of its transport -- the PCI function,
/// `/sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0`, or a fabric's, under
/// `/sys/devices/virtual/nvme-fabrics/ctl` -- its attribute `transport`
/// naming it: `pcie`, or a fabric's `tcp`, `rdma`, `fc` or `loop`. A
/// namespace's disk, `nvme0n1`, is added beneath its controller. Under
/// native multipath the disk a person uses is added beneath the subsystem,
/// a device of the class `nvme-subsystem`,
/// `/sys/devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1`, which links
/// each controller that reaches it by the controller's name.
///
/// Only a controller on PCI Express counts: the plane's disk is a local
/// disk of its own machine (decision 0099, amended 2026-12-23), and a
/// namespace reached over a fabric is another machine's disk lent over the
/// network, its speed and its being there the network's. A disk's name is
/// the driver's to choose and says nothing here: what it hangs off does.
#[must_use]
pub fn nvme(disk: &Path) -> bool {
    std::fs::canonicalize(disk).is_ok_and(|real| {
        real.ancestors()
            .find_map(|above| match class(above)?.to_str()? {
                "nvme" => Some(on_pcie(above)),
                "nvme-subsystem" => Some(every_path_on_pcie(above)),
                _ => None,
            })
            .unwrap_or(false)
    })
}

/// The class or bus of the device at `device`, by the name of what its
/// `subsystem` links to: none where it has no such link.
fn class(device: &Path) -> Option<std::ffi::OsString> {
    std::fs::read_link(device.join("subsystem"))
        .ok()?
        .file_name()
        .map(std::ffi::OsStr::to_owned)
}

/// Whether the `NVMe` controller at `controller` is on PCI Express: its
/// `transport` reads `pcie`.
fn on_pcie(controller: &Path) -> bool {
    std::fs::read_to_string(controller.join("transport"))
        .is_ok_and(|transport| transport.trim_end() == "pcie")
}

/// Whether the `NVMe` subsystem at `subsystem` is reached by controllers on
/// PCI Express alone: one at least among the devices it links, each of
/// those of the class `nvme` on it.
fn every_path_on_pcie(subsystem: &Path) -> bool {
    let controllers: Vec<std::path::PathBuf> = std::fs::read_dir(subsystem)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_symlink()))
        .filter_map(|entry| std::fs::canonicalize(entry.path()).ok())
        .filter(|device| class(device).is_some_and(|name| name == "nvme"))
        .collect();
    !controllers.is_empty() && controllers.iter().all(|controller| on_pcie(controller))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{external, nvme};

    /// A device under `root` at `path`, hanging off the bus `bus` where one
    /// is named, its disk's `removable` saying `removable`.
    fn device(root: &Path, path: &str, bus: Option<&str>, removable: &str) -> std::path::PathBuf {
        let at = root.join(path);
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("removable"), removable).expect("written");
        if let Some(bus) = bus {
            let parent = at.parent().expect("a parent");
            let named = root.join("bus").join(bus);
            std::fs::create_dir_all(&named).expect("made");
            std::os::unix::fs::symlink(&named, parent.join("subsystem")).expect("linked");
        }
        at
    }

    #[test]
    fn a_disk_is_external_by_its_bus_its_port_or_itself() {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        let fixed = device(at, "pci/nvme/nvme0n1", None, "0\n");
        assert_eq!(external(&fixed, &fixed), None);
        let stick = device(at, "pci/usb1/1-1/sda", Some("usb"), "0\n");
        assert_eq!(external(&stick, &stick), Some("its disk is on USB"));
        let card = device(at, "pci/mmc0/mmcblk0", Some("mmc"), "0\n");
        assert_eq!(
            external(&card, &card),
            Some("its disk is an MMC or SD card")
        );
        let removable = device(at, "pci/sr/sdb", None, "1\n");
        assert_eq!(
            external(&removable, &removable),
            Some("its disk is removable")
        );
        let tunnelled = device(at, "pci/tb/0000:05:00.0/nvme1n1", None, "0\n");
        std::fs::write(at.join("pci/tb/0000:05:00.0/removable"), "removable\n").expect("written");
        assert_eq!(
            external(&tunnelled, &tunnelled),
            Some("its disk is behind a port the firmware says is external")
        );
        // A partition is carried as its disk is.
        let partition = stick.join("sda1");
        std::fs::create_dir_all(&partition).expect("made");
        assert_eq!(external(&partition, &stick), Some("its disk is on USB"));
        // A path that is not there is carried by nothing it can be told by.
        assert_eq!(external(&at.join("gone"), &at.join("gone")), None);
    }

    /// A disk's directory under `root` at `device`, linked from
    /// `sys/block/<name>` as the kernel links it, the device at `class`
    /// above it -- a path under `device` -- of the class or bus `subsystem`,
    /// unless it is of one already.
    fn linked(root: &Path, device: &str, class: (&str, &str)) -> std::path::PathBuf {
        let at = root.join(device);
        std::fs::create_dir_all(&at).expect("made");
        let (above, subsystem) = class;
        let named = root.join("class").join(subsystem);
        std::fs::create_dir_all(&named).expect("made");
        let link = root.join(above).join("subsystem");
        if std::fs::symlink_metadata(&link).is_err() {
            std::os::unix::fs::symlink(&named, link).expect("linked");
        }
        let block = root.join("block");
        std::fs::create_dir_all(&block).expect("made");
        let name = at.file_name().expect("a name");
        std::os::unix::fs::symlink(&at, block.join(name)).expect("linked");
        block.join(name)
    }

    /// The `NVMe` controller at `controller` under `root`, of the class
    /// `nvme`, on the transport `transport`.
    fn controller(root: &Path, controller: &str, transport: &str) -> std::path::PathBuf {
        let at = root.join(controller);
        std::fs::create_dir_all(&at).expect("made");
        let named = root.join("class/nvme");
        std::fs::create_dir_all(&named).expect("made");
        std::os::unix::fs::symlink(&named, at.join("subsystem")).expect("linked");
        std::fs::write(at.join("transport"), format!("{transport}\n")).expect("written");
        at
    }

    /// A namespace `name` of the subsystem at `subsystem` under `root`, as
    /// native multipath adds it, the controllers `paths` linked from the
    /// subsystem by their names.
    fn multipath(
        root: &Path,
        subsystem: &str,
        name: &str,
        paths: &[std::path::PathBuf],
    ) -> std::path::PathBuf {
        let disk = linked(
            root,
            &format!("{subsystem}/{name}"),
            (subsystem, "nvme-subsystem"),
        );
        for path in paths {
            std::os::unix::fs::symlink(
                path,
                root.join(subsystem).join(path.file_name().expect("a name")),
            )
            .expect("linked");
        }
        disk
    }

    // Q-513, amended by Q-622: a machine hosting the plane has a local NVMe
    // disk; a disk is on one by what it hangs off in sysfs, not by its
    // name, and only a controller on PCI Express is local (decision 0099,
    // amended 2026-12-23). Technique: partition (a PCI NVMe namespace, a
    // namespace under native multipath on PCI controllers, on a PCI and a
    // fabric's controller, and on none, a namespace over each fabric, a
    // controller that names no transport, a SATA disk, a virtio disk, a
    // disk on USB, a disk named as NVMe's are and on none, a path not
    // there). Oracle: specification -- the layout of drivers/nvme/host.
    /// Verifies: REQ-PLANE-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_disk_is_on_local_nvme_by_the_pcie_controller_it_hangs_off() {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        let pci0 = controller(at, "devices/pci0000:00/0000:00:04.0/nvme/nvme0", "pcie");
        let pci = linked(
            at,
            "devices/pci0000:00/0000:00:04.0/nvme/nvme0/nvme0n1",
            ("devices/pci0000:00/0000:00:04.0/nvme/nvme0", "nvme"),
        );
        assert!(nvme(&pci));
        let pci1 = controller(at, "devices/pci0000:00/0000:00:05.0/nvme/nvme1", "pcie");
        let both = multipath(
            at,
            "devices/virtual/nvme-subsystem/nvme-subsys1",
            "nvme1n1",
            &[pci0.clone(), pci1],
        );
        assert!(nvme(&both));
        // A namespace reached over a fabric is another machine's disk.
        for (number, fabric) in ["tcp", "rdma", "fc", "loop"].iter().enumerate() {
            let at_ctl = format!("devices/virtual/nvme-fabrics/ctl/nvme{}", number + 2);
            controller(at, &at_ctl, fabric);
            let lent = linked(
                at,
                &format!("{at_ctl}/nvme{}n1", number + 2),
                (&at_ctl, "nvme"),
            );
            assert!(!nvme(&lent), "{fabric}");
        }
        let tcp = controller(at, "devices/virtual/nvme-fabrics/ctl/nvme8", "tcp");
        let mixed = multipath(
            at,
            "devices/virtual/nvme-subsystem/nvme-subsys2",
            "nvme10n1",
            &[pci0, tcp],
        );
        assert!(!nvme(&mixed), "one path over a fabric");
        let none = multipath(
            at,
            "devices/virtual/nvme-subsystem/nvme-subsys3",
            "nvme11n1",
            &[],
        );
        assert!(!nvme(&none), "no controller reaches it");
        let unnamed = linked(
            at,
            "devices/pci0000:00/0000:00:06.0/nvme/nvme9/nvme9n1",
            ("devices/pci0000:00/0000:00:06.0/nvme/nvme9", "nvme"),
        );
        assert!(!nvme(&unnamed), "a controller that names no transport");
        let sata = linked(
            at,
            "devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda",
            (
                "devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0",
                "scsi",
            ),
        );
        assert!(!nvme(&sata));
        let virtio = linked(
            at,
            "devices/pci0000:00/0000:00:07.0/virtio1/block/vda",
            ("devices/pci0000:00/0000:00:07.0/virtio1", "virtio"),
        );
        assert!(!nvme(&virtio));
        let usb = linked(
            at,
            "devices/pci0000:00/0000:00:14.0/usb2/2-2/2-2:1.0/host7/target7:0:0/7:0:0:0/block/sdb",
            ("devices/pci0000:00/0000:00:14.0/usb2/2-2", "usb"),
        );
        assert!(!nvme(&usb));
        // A name as NVMe's namespaces have, on no NVMe controller.
        let named = linked(
            at,
            "devices/virtual/block/nvme7n1",
            ("devices/virtual/block/nvme7n1", "block"),
        );
        assert!(!nvme(&named));
        assert!(!nvme(&at.join("block/gone")));
    }
}

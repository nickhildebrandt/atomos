// SPDX-License-Identifier: Apache-2.0

//! What carries a disk (Q-370): fixed in the machine, or on something
//! anybody can put in or take out -- one definition, which the pools' check
//! of their members, the installer and the machine's inventory all read,
//! so that a disk the installer will not keep a pool on is no disk of the
//! machine's own to the requirements either.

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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::external;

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
}

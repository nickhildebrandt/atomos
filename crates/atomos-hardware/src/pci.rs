// SPDX-License-Identifier: Apache-2.0

//! The machine's PCI functions, as the kernel lists them under
//! `/sys/bus/pci/devices/<address>` and writes each identifier of theirs
//! (`drivers/pci/pci-sysfs.c`): the one reader of them, which the parts
//! (decision 0308, [`crate::parts`]), the graphics cards
//! ([`crate::graphics`]) and the platform security processor's word on
//! memory encryption ([`crate::memory_encryption`]) all read through.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::inventory::{Unread, entries, parsed};
use crate::sysfs;

/// Where the kernel lists the PCI functions, under the root.
pub const FUNCTIONS: &str = "sys/bus/pci/devices";

/// One PCI function the kernel lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Function {
    /// The kernel's name for it, its address: `0000:05:00.0`.
    pub(crate) address: OsString,
    /// Its directory.
    pub(crate) at: PathBuf,
}

/// The PCI functions of the machine whose root is `root`, in their
/// addresses' order; none where it has no PCI bus.
pub(crate) fn listed(root: &Path) -> Result<Vec<Function>, Unread> {
    let at = root.join(FUNCTIONS);
    Ok(entries(&at, true)?
        .into_iter()
        .map(|address| Function {
            at: at.join(&address),
            address,
        })
        .collect())
}

impl Function {
    /// Its vendor's identifier; none where its file is gone -- the
    /// function removed while it was read.
    pub(crate) fn vendor(&self) -> Result<Option<u16>, Unread> {
        self.word("vendor")
    }

    /// Its device's identifier; none where its file is gone.
    pub(crate) fn device(&self) -> Result<Option<u16>, Unread> {
        self.word("device")
    }

    /// Its subsystem's vendor; none where its file is gone.
    pub(crate) fn subsystem_vendor(&self) -> Result<Option<u16>, Unread> {
        self.word("subsystem_vendor")
    }

    /// Its subsystem's device; none where its file is gone.
    pub(crate) fn subsystem_device(&self) -> Result<Option<u16>, Unread> {
        self.word("subsystem_device")
    }

    /// Its class, the base class in its highest byte of three; none where
    /// its file is gone.
    pub(crate) fn class(&self) -> Result<Option<u32>, Unread> {
        parsed(&self.at.join("class"), sysfs::pci_class)
    }

    /// Its revision; none where its file is gone.
    pub(crate) fn revision(&self) -> Result<Option<u8>, Unread> {
        parsed(&self.at.join("revision"), sysfs::pci_byte)
    }

    /// The identifier its `file` holds, as `0x%04x` writes it.
    fn word(&self, file: &str) -> Result<Option<u16>, Unread> {
        parsed(&self.at.join(file), sysfs::pci_word)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::listed;

    /// `contents` at `path` under `root`, its directories made.
    fn put(root: &Path, path: &str, contents: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
        std::fs::write(at, contents).expect("written");
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// The one reader of the PCI functions reads each identifier as the
    /// kernel writes it, says none of a file gone, and refuses one that says
    /// what the kernel never writes, naming it. Inputs: a bus of none, a
    /// function whole, one whose files are gone, one whose class is no
    /// class. Decided by: `drivers/pci/pci-sysfs.c`'s formats.
    #[test]
    fn each_function_is_listed_and_read_as_the_kernel_writes_it() {
        let machine = tempfile::tempdir().expect("a directory");
        let root = machine.path();
        assert_eq!(listed(root).expect("no bus"), []);
        let at = "sys/bus/pci/devices/0000:05:00.0";
        for (file, said) in [
            ("vendor", "0x1002\n"),
            ("device", "0x15dd\n"),
            ("subsystem_vendor", "0x103c\n"),
            ("subsystem_device", "0x8615\n"),
            ("class", "0x030000\n"),
            ("revision", "0xc4\n"),
        ] {
            put(root, &format!("{at}/{file}"), said);
        }
        std::fs::create_dir_all(root.join("sys/bus/pci/devices/0000:06:00.0")).expect("made");
        let functions = listed(root).expect("listed");
        assert_eq!(
            functions
                .iter()
                .map(|function| function.address.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            ["0000:05:00.0", "0000:06:00.0"]
        );
        let (whole, gone) = (&functions[0], &functions[1]);
        assert_eq!(whole.vendor().expect("read"), Some(0x1002));
        assert_eq!(whole.device().expect("read"), Some(0x15dd));
        assert_eq!(whole.subsystem_vendor().expect("read"), Some(0x103c));
        assert_eq!(whole.subsystem_device().expect("read"), Some(0x8615));
        assert_eq!(whole.class().expect("read"), Some(0x03_0000));
        assert_eq!(whole.revision().expect("read"), Some(0xc4));
        assert_eq!(gone.vendor().expect("none"), None);
        assert_eq!(gone.class().expect("none"), None);
        assert_eq!(gone.revision().expect("none"), None);
        put(root, &format!("{at}/class"), "display\n");
        let refused = whole.class().expect_err("refused").to_string();
        assert!(refused.contains("0000:05:00.0/class"), "{refused}");
    }
}

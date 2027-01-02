// SPDX-License-Identifier: Apache-2.0

//! The memory a machine has installed: what its modules hold together, the
//! figure on the box -- "32 GiB" -- which the kernel's own count, `MemTotal`
//! of `/proc/meminfo`, never reaches, since the firmware, the integrated
//! graphics and the kernel itself keep part of it from the start
//! (proc(5): "Total usable RAM (i.e., physical RAM minus a few reserved
//! bits and the kernel binary code)").
//!
//! | Reader | Read from | Why there |
//! | --- | --- | --- |
//! | root's program | the firmware's Memory Devices, SMBIOS type 17, each whole in `/sys/firmware/dmi/entries/17-<n>/raw` (`smbios::devices`, the one reading the parts' record makes of them) | The firmware's own word on each module; the files are root's alone (mode 0400) |
//! | a person's program, or any where the kernel has the firmware's tables and not their entries (dmi-sysfs a module not loaded) | udev's copy of the same structures: `MEMORY_DEVICE_<n>_SIZE` in `/run/udev/data/+dmi:id`, written at each start by systemd's `dmi_memory_id`, which reads the firmware's table as root (`rules.d/70-memory.rules`) | The firmware's word again, in a file every user reads, as GNOME Settings reads it |
//!
//! Both are the Memory Devices' sizes, summed over the slots that hold a
//! module, and a test holds the two to one figure on one fixture
//! (`the_copy_and_the_structures_say_one_figure`). Neither is the memory
//! blocks' sum (`/sys/devices/system/memory`, what `lsmem` sums): a block
//! only partly populated at the end of the memory counts whole, so it reads
//! a whole block above the machine's memory -- 258 GiB on a machine of 256
//! (measured on atomos-build14, 2026-12-27) -- and stays the figure a
//! machine is judged by against an image's minimum alone
//! ([`crate::inventory::judged_memory`]).
//!
//! Where neither says a size of every module -- a virtual machine whose
//! firmware describes no Memory Device, a module whose size the firmware
//! does not know, a copy not written -- there is no installed figure, and
//! the memory is said as what the kernel can use alone, never a guess.

use std::collections::BTreeSet;
use std::path::Path;

use crate::inventory::{Unread, bytes};
use crate::smbios::Size;

/// udev's record of the firmware's identity device, under the root: the
/// properties its rules gave it.
pub const UDEV_COPY: &str = "run/udev/data/+dmi:id";

/// The memory the machine whose root is `root` has installed, in bytes:
/// the firmware's Memory Devices' sizes summed, read from the structures
/// where the reader may read them and from udev's copy where it is a
/// person's program; none where neither says a size of every module.
///
/// # Errors
///
/// [`Unread`] where the structures or the copy are there and cannot be read
/// -- but for the structures' being root's, which sends a person's program
/// to the copy; and where the kernel has the firmware's tables without the
/// structures one by one and the copy says no size either.
pub fn read(root: &Path) -> Result<Option<u64>, Unread> {
    let entries = match crate::smbios::devices(root) {
        Ok(entries) => entries,
        // The tables without their entries: dmi-sysfs not loaded, which
        // udev's copy, read from the tables, stands in for.
        Err(error) if not_there(&error) => {
            return copied(root)?.map(Some).ok_or(error);
        }
        Err(error) => return Err(error),
    };
    let mut modules: u64 = 0;
    let mut devices = 0_usize;
    for entry in entries {
        match entry.device {
            Ok(device) => {
                devices += 1;
                match device.size {
                    Size::Empty => {}
                    Size::Unknown => return Ok(None),
                    Size::Bytes(size) => modules = modules.saturating_add(size),
                }
            }
            Err(Unread::File { source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                return copied(root);
            }
            Err(error) => return Err(error),
        }
    }
    if devices == 0 {
        return copied(root);
    }
    Ok((modules > 0).then_some(modules))
}

/// Whether `error` is a file not there: the structures' entries, where the
/// kernel has the tables.
fn not_there(error: &Unread) -> bool {
    matches!(error, Unread::File { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}

/// The memory a person reads as the machine's: installed, or -- where that
/// is not known -- what the system can use, said with its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Said {
    /// Installed: the modules' sizes summed.
    Installed(u64),
    /// What the system can use, `MemTotal`: the installed memory not known.
    Usable(u64),
}

impl Said {
    /// The memory in binary units, rounded to the nearest as the System
    /// Monitor's legend writes it -- one machine reads one figure on every
    /// page -- and "usable" after what the system can use: "32 GiB",
    /// "31.0 GiB usable" -- the command line's form, in English.
    #[must_use]
    pub fn written(self, notation: &atomos_quantity_notation::Notation<'_>) -> String {
        use atomos_quantity_notation::Memory;
        match self {
            Self::Installed(bytes) => Memory(bytes).written(notation),
            Self::Usable(bytes) => format!("{} usable", Memory(bytes).written(notation)),
        }
    }
}

/// The memory a person reads as the machine's, and why the installed
/// memory is not known where the firmware's word on it did not read.
#[derive(Debug)]
pub struct Reading {
    /// Installed ([`read`]), else what the kernel manages (`MemTotal`),
    /// none where neither is there to read -- a program that
    /// `ProcSubset=pid` shows no account of the memory to, on a machine
    /// whose modules say no size.
    pub said: Option<Said>,
    /// The structures or the copy that are there and did not read: the
    /// memory is then said as what the system can use, never not at all.
    pub unread: Option<Unread>,
}

/// The memory a person reads as the machine's whose root is `root`
/// ([`Reading`]).
///
/// # Errors
///
/// [`Unread`] where the kernel's account is there and does not read or
/// says no `MemTotal`.
pub fn said(root: &Path) -> Result<Reading, Unread> {
    let (installed, unread) = match read(root) {
        Ok(installed) => (installed, None),
        Err(error) => (None, Some(error)),
    };
    if let Some(installed) = installed {
        return Ok(Reading {
            said: Some(Said::Installed(installed)),
            unread,
        });
    }
    let path = root.join(crate::usage::MEMINFO);
    let Some(account) = bytes(&path)? else {
        return Ok(Reading { said: None, unread });
    };
    let total = atomos_syscall_process::meminfo::read(&account)
        .ok()
        .and_then(|account| account.total())
        .ok_or_else(|| crate::inventory::malformed(&path, &String::from_utf8_lossy(&account)))?;
    Ok(Reading {
        said: Some(Said::Usable(total)),
        unread,
    })
}

/// The installed memory udev's copy under `root` says: none where there is
/// no copy, or it says no module's size.
fn copied(root: &Path) -> Result<Option<u64>, Unread> {
    let path = root.join(UDEV_COPY);
    let Some(said) = bytes(&path)? else {
        return Ok(None);
    };
    let said = String::from_utf8_lossy(&said);
    udev_sizes(&said).map_err(|Unsized| crate::inventory::malformed(&path, &said))
}

/// Why udev's copy says no installed memory: a module's size in it is no
/// whole number of bytes, which `dmi_memory_id` never writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a module's size is no whole number of bytes")]
pub struct Unsized;

/// The modules' sizes a udev record `record` says, summed, in bytes: its
/// properties `E:MEMORY_DEVICE_<n>_SIZE=<bytes>`, one a slot with a module
/// in it. `dmi_memory_id` writes every slot's locator, `PRESENT=0` for an
/// empty one, and no size for a module whose size the firmware does not
/// know. None where no slot says a size, or where a slot with a module in
/// it says none: the sum would read short.
///
/// # Errors
///
/// [`Unsized`] where a size is no whole number of bytes.
pub fn udev_sizes(record: &str) -> Result<Option<u64>, Unsized> {
    // A slot's property, `<slot>_<property>=<value>`: a key of no slot's
    // property is passed over.
    let properties = record.lines().filter_map(|line| {
        let (key, value) = line.strip_prefix("E:MEMORY_DEVICE_")?.split_once('=')?;
        let (slot, property) = key.split_once('_')?;
        Some((slot, property, value))
    });
    let mut sized = BTreeSet::new();
    let mut empty = BTreeSet::new();
    let mut located = BTreeSet::new();
    let mut sum: u64 = 0;
    for (slot, property, value) in properties {
        if slot.is_empty() || !slot.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let slot = slot.to_owned();
        match property {
            "SIZE" => {
                let size: u64 = value.parse().map_err(|_| Unsized)?;
                sum = sum.saturating_add(size);
                sized.insert(slot);
            }
            "PRESENT" if value == "0" => {
                empty.insert(slot);
            }
            "LOCATOR" => {
                located.insert(slot);
            }
            _ => {}
        }
    }
    let unknown = located
        .iter()
        .any(|slot| !sized.contains(slot) && !empty.contains(slot));
    Ok((!sized.is_empty() && !unknown).then_some(sum))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{Said, UDEV_COPY, Unsized, read, said, udev_sizes};
    use crate::disk::tests::put;
    use crate::inventory::Unread;
    use crate::smbios::ENTRIES;
    use crate::smbios::tests::{module, structure};

    /// udev's record of a laptop's identity device, as systemd 257's
    /// `dmi_memory_id` writes it for two slots with a 16 GiB module each
    /// -- the laptop's firmware of [`module`] -- and an empty third, beside
    /// the properties of the other rules.
    const RECORD: &str = "I:4114181\n\
                          E:ID_VENDOR=LENOVO\n\
                          E:MEMORY_ARRAY_LOCATION=System Board Or Motherboard\n\
                          E:MEMORY_ARRAY_MAX_CAPACITY=68719476736\n\
                          E:MEMORY_ARRAY_NUM_DEVICES=2\n\
                          E:MEMORY_DEVICE_0_TOTAL_WIDTH=64\n\
                          E:MEMORY_DEVICE_0_SIZE=17179869184\n\
                          E:MEMORY_DEVICE_0_LOCATOR=Controller0-ChannelA-DIMM0\n\
                          E:MEMORY_DEVICE_1_SIZE=17179869184\n\
                          E:MEMORY_DEVICE_1_LOCATOR=Controller1-ChannelA-DIMM0\n\
                          E:MEMORY_DEVICE_2_PRESENT=0\n\
                          E:MEMORY_DEVICE_2_LOCATOR=Controller1-ChannelB-DIMM0\n\
                          G:systemd\n";

    /// Verifies: M22.828. Technique: metamorphic. Oracle: specification.
    /// The copy a person reads and the structures root reads say one
    /// installed figure of one machine. Its expected values: the modules'
    /// sizes, 2 x 16 GiB.
    #[test]
    fn the_copy_and_the_structures_say_one_figure() {
        let root = tempfile::tempdir().expect("a directory");
        put(root.path(), &format!("{ENTRIES}/17-0/raw"), module());
        put(root.path(), &format!("{ENTRIES}/17-1/raw"), module());
        // An empty slot, which holds nothing and is no unknown size.
        let empty = structure(0x5c, &[(0x0c, &0u16.to_le_bytes())], &[]);
        put(root.path(), &format!("{ENTRIES}/17-2/raw"), &empty);
        put(root.path(), &format!("{ENTRIES}/16-0/raw"), b"another type");
        let structures = read(root.path()).expect("read");
        assert_eq!(structures, Some(32 << 30));
        assert_eq!(udev_sizes(RECORD), Ok(structures));
        // Without the structures, the copy.
        let person = tempfile::tempdir().expect("a directory");
        put(person.path(), UDEV_COPY, RECORD.as_bytes());
        assert_eq!(read(person.path()).expect("read"), structures);
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// Where no module's size is known, nothing is guessed. Its classes: no
    /// structures and no copy, a module of unknown size, a copy naming a
    /// module without its size, a copy of no modules.
    #[test]
    fn no_size_of_every_module_is_no_installed_figure() {
        let root = tempfile::tempdir().expect("a directory");
        assert_eq!(read(root.path()).expect("nothing to read"), None);
        let unknown = structure(0x5c, &[(0x0c, &0xffffu16.to_le_bytes())], &[]);
        put(root.path(), &format!("{ENTRIES}/17-0/raw"), module());
        put(root.path(), &format!("{ENTRIES}/17-1/raw"), unknown);
        assert_eq!(read(root.path()).expect("read"), None);
        assert_eq!(udev_sizes("E:ID_VENDOR=QEMU\n"), Ok(None));
        // A module whose size the firmware does not know: its locator,
        // and neither a size nor an empty slot's mark.
        assert_eq!(
            udev_sizes(&RECORD.replace("E:MEMORY_DEVICE_1_SIZE=17179869184\n", "")),
            Ok(None)
        );
        // A record of empty slots alone says nothing either.
        assert_eq!(
            udev_sizes("E:MEMORY_DEVICE_0_PRESENT=0\nE:MEMORY_DEVICE_1_PRESENT=0\n"),
            Ok(None)
        );
        // A machine with every slot empty has no figure.
        let none = tempfile::tempdir().expect("a directory");
        let empty = structure(0x5c, &[(0x0c, &0u16.to_le_bytes())], &[]);
        put(none.path(), &format!("{ENTRIES}/17-0/raw"), &empty);
        assert_eq!(read(none.path()).expect("read"), None);
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// The memory a person reads is installed where known, else usable with
    /// its word, else not known.
    #[test]
    fn a_person_reads_the_installed_memory_else_the_usable_with_its_word() {
        let english = atomos_quantity_notation::Notation::ENGLISH;
        let root = tempfile::tempdir().expect("a directory");
        let nothing = said(root.path()).expect("nothing to read");
        assert!(nothing.said.is_none() && nothing.unread.is_none());
        put(
            root.path(),
            crate::usage::MEMINFO,
            b"MemTotal:       32494712 kB\nMemFree:        1 kB\n",
        );
        let usable = said(root.path()).expect("read").said;
        assert_eq!(usable, Some(Said::Usable(32_494_712 << 10)));
        assert_eq!(
            usable.map(|said| said.written(&english)),
            Some("31.0\u{a0}GiB usable".to_owned())
        );
        put(root.path(), UDEV_COPY, RECORD.as_bytes());
        let installed = said(root.path()).expect("read").said;
        assert_eq!(installed, Some(Said::Installed(32 << 30)));
        assert_eq!(
            installed.map(|said| said.written(&english)),
            Some("32\u{a0}GiB".to_owned())
        );
        let bare = tempfile::tempdir().expect("a directory");
        put(
            bare.path(),
            crate::usage::MEMINFO,
            b"MemFree:        1 kB\n",
        );
        assert!(matches!(said(bare.path()), Err(Unread::Malformed { .. })));
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// A firmware's word on the memory installed that does not read leaves
    /// the memory said as what the system can use, and says why; only an
    /// account that does not read is refused.
    #[test]
    fn a_word_on_the_installed_memory_that_does_not_read_leaves_the_usable() {
        let root = tempfile::tempdir().expect("a directory");
        put(
            root.path(),
            UDEV_COPY,
            b"E:MEMORY_DEVICE_0_SIZE=16G
",
        );
        let unread = said(root.path()).expect("no account to read");
        assert!(unread.said.is_none());
        assert!(matches!(unread.unread, Some(Unread::Malformed { .. })));
        put(
            root.path(),
            crate::usage::MEMINFO,
            b"MemTotal:       32494712 kB\n",
        );
        let usable = said(root.path()).expect("an account");
        assert_eq!(usable.said, Some(Said::Usable(32_494_712 << 10)));
        assert!(matches!(usable.unread, Some(Unread::Malformed { .. })));
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// Where the kernel has the firmware's tables and not their entries --
    /// dmi-sysfs a module not loaded, as on Debian 13 -- udev's copy says
    /// the installed memory; the entries' absence is said only where the
    /// copy says none. Its classes: the copy laid, no copy, a copy of no
    /// sizes.
    #[test]
    fn the_tables_without_their_entries_leave_the_copy_to_say_it() {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("sys/firmware/dmi/tables")).expect("made");
        let missing = read(root.path()).expect_err("the entries not there");
        assert!(
            matches!(&missing, Unread::File { path, .. } if path.ends_with(ENTRIES)),
            "{}",
            atomos_error::said(&missing)
        );
        put(root.path(), UDEV_COPY, b"E:ID_VENDOR=QEMU\n");
        assert!(matches!(read(root.path()), Err(Unread::File { .. })));
        put(root.path(), UDEV_COPY, RECORD.as_bytes());
        assert_eq!(read(root.path()).expect("the copy"), Some(32 << 30));
        put(
            root.path(),
            crate::usage::MEMINFO,
            b"MemTotal:       32494712 kB\n",
        );
        let reading = said(root.path()).expect("an account");
        assert_eq!(reading.said, Some(Said::Installed(32 << 30)));
        assert!(reading.unread.is_none());
        // Entries there that cannot be listed are refused, beside the
        // tables and the copy: only their absence sends the reader to the
        // copy.
        let unlisted = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(unlisted.path().join("sys/firmware/dmi/tables")).expect("made");
        put(unlisted.path(), ENTRIES, b"no directory");
        put(unlisted.path(), UDEV_COPY, RECORD.as_bytes());
        let error = read(unlisted.path()).expect_err("not listed");
        assert!(
            matches!(&error, Unread::File { source, .. } if source.kind() != std::io::ErrorKind::NotFound),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// A copy that says a size no number is refused with its file; a
    /// structure that is no Memory Device is said, never skipped.
    #[test]
    fn a_copy_or_a_structure_that_does_not_read_is_said() {
        let root = tempfile::tempdir().expect("a directory");
        put(
            root.path(),
            UDEV_COPY,
            b"E:MEMORY_DEVICE_0_SIZE=16G\nE:MEMORY_DEVICE_0_LOCATOR=A\n",
        );
        assert_eq!(udev_sizes("E:MEMORY_DEVICE_0_SIZE=-1\n"), Err(Unsized));
        let error = read(root.path()).expect_err("no number");
        assert!(
            matches!(error, Unread::Malformed { .. }),
            "{}",
            atomos_error::said(&error)
        );
        put(root.path(), &format!("{ENTRIES}/17-0/raw"), b"\x11");
        let error = read(root.path()).expect_err("no memory device");
        assert!(
            matches!(error, Unread::MemoryDevice { .. }),
            "{}",
            atomos_error::said(&error)
        );
        // The properties of other slots' kinds and other devices are passed
        // over.
        assert_eq!(
            udev_sizes("E:MEMORY_DEVICE_X_SIZE=1\nE:MEMORY_DEVICE__SIZE=1\nE:MEMORY_DEVICE_0\n"),
            Ok(None)
        );
        // A key of no slot's property beside a slot's size.
        assert_eq!(
            udev_sizes("E:MEMORY_DEVICE_COUNT=2\nE:MEMORY_DEVICE_0_SIZE=1\n"),
            Ok(Some(1))
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.828. Technique: property. Oracle: invariant.
        /// Any record is read or refused, never a panic; and the sizes of
        /// any modules read back as their sum.
        #[test]
        fn any_record_reads_or_is_refused(
            text in "\\PC{0,200}",
            sizes in proptest::collection::vec(1u64..(1 << 44), 1..8),
        ) {
            let _ = udev_sizes(&text);
            let record = sizes.iter().enumerate().fold(String::new(), |mut record, (slot, size)| {
                writeln!(
                    record,
                    "E:MEMORY_DEVICE_{slot}_SIZE={size}\nE:MEMORY_DEVICE_{slot}_LOCATOR=S{slot}"
                )
                .expect("written to a string");
                record
            });
            prop_assert_eq!(udev_sizes(&record), Ok(Some(sizes.iter().sum())));
        }
    }
}

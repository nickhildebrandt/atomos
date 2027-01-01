// SPDX-License-Identifier: Apache-2.0

//! A disk as itself, byte for byte: the one image every hypervisor imports
//! -- QEMU and libvirt and Proxmox as it is, VMware through a descriptor
//! beside it ([`crate::vmdk`]) -- and what a machine boots once it is written
//! onto a stick or a disk (Q-427, decision 0141 as amended).
//!
//! Written **sparse**: each piece that holds anything where it goes, and the
//! file given the disk's length, so that the rest is a hole the filesystem does
//! not store and reads as zeroes. A disk of five gibibytes is then a file of a
//! few hundred megabytes on the disk it was built on, and five gibibytes to
//! anybody who reads it.
//!
//! Its file is named for what it is: `.img` or `.raw`, as hypervisors name a
//! raw disk either way ([`ENDINGS`]). A name another format's ending gives
//! ([`OTHER_FORMATS`]) is never a raw disk's: a hypervisor or `qemu-img` told the
//! format by it would read the file as no such disk.

use std::io::SeekFrom;
use std::path::Path;

use crate::sparse::{Disk, Sink};

atomos_error::error! {
    /// Why a disk could not be written.
    #[derive(Debug)]
    pub enum Error {
        /// A disk that could not be described.
        #[error(transparent)]
        Disk(#[from] crate::sparse::Error),

        /// The output could not be written.
        #[error("writing the disk image")]
        Io(#[from] std::io::Error),
    }
}

/// The endings of a raw disk's file, the first the one it is known by.
pub const ENDINGS: [&str; 2] = ["img", "raw"];

/// The endings of the disk image formats that are not a raw disk, each with
/// the format it names: what a raw disk's file is never named.
pub const OTHER_FORMATS: [(&str, &str); 5] = [
    ("qcow2", "qcow2"),
    ("vmdk", "VMDK"),
    ("vhd", "VHD"),
    ("vhdx", "VHDX"),
    ("vdi", "VDI"),
];

/// The ending of the file at `path`, in lower case -- as a file system that
/// ignores case may hand the name -- where it has one.
fn ending(path: &Path) -> Option<String> {
    Some(path.extension()?.to_str()?.to_ascii_lowercase())
}

/// Whether the file at `path` is named as a raw disk's: it ends in one of
/// [`ENDINGS`], in any case.
#[must_use]
pub fn named(path: &Path) -> bool {
    ending(path).is_some_and(|ending| ENDINGS.contains(&ending.as_str()))
}

/// The format another disk image's ending names, where the file at `path`
/// ends in one of [`OTHER_FORMATS`], in any case: a name no raw disk is written
/// under.
#[must_use]
pub fn named_for_another(path: &Path) -> Option<&'static str> {
    let ending = ending(path)?;
    OTHER_FORMATS
        .iter()
        .find(|(other, _)| *other == ending)
        .map(|(_, format)| *format)
}

/// Write the disk into an empty file; answers how large it is.
///
/// The file is made the disk's length first, and each extent written into
/// it after: no write extends the file, so a file system that reserves
/// space past a file's end for the writes it expects there -- XFS's
/// speculative preallocation -- reserves none, which a later lengthening
/// would leave inside the file, allocated and holding nothing. The file
/// takes what its extents hold.
///
/// # Errors
///
/// [`Error`] for a disk that could not be described, or what the file said.
pub fn write(disk: &Disk<'_>, out: &mut (impl Sink + ?Sized)) -> Result<u64, Error> {
    let bytes = disk.checked()?;
    out.set_len(bytes)?;
    for extent in disk.extents {
        out.seek(SeekFrom::Start(extent.at))?;
        out.write_all(extent.bytes)?;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn a_raw_disk_s_file_is_told_by_its_ending_in_any_case() {
        for path in ["runner.img", "runner.IMG", "/srv/vms/runner.raw", "a.b.Raw"] {
            assert!(super::named(Path::new(path)), "{path}");
            assert_eq!(super::named_for_another(Path::new(path)), None, "{path}");
        }
        for (path, format) in [
            ("runner.qcow2", Some("qcow2")),
            ("runner.QCOW2", Some("qcow2")),
            ("runner.vmdk", Some("VMDK")),
            ("runner.vhd", Some("VHD")),
            ("runner.vhdx", Some("VHDX")),
            ("runner.vdi", Some("VDI")),
            ("runner", None),
            ("runner.efi", None),
            ("/dev/sdb", None),
            (".img", None),
        ] {
            assert!(!super::named(Path::new(path)), "{path}");
            assert_eq!(super::named_for_another(Path::new(path)), format, "{path}");
        }
        // A name that is no text has no ending to tell it by.
        let unreadable = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"x.\xff");
        assert!(!super::named(Path::new(unreadable)));
    }
}

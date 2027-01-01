// SPDX-License-Identifier: Apache-2.0

//! A flat VMDK descriptor: how VMware reads the one raw disk every
//! hypervisor imports, through a few lines of text beside it (Q-427,
//! decision 0141 as amended).
//!
//! A VMDK need not hold its disk. The format VMware calls `monolithicFlat`
//! (*Virtual Disk Format 1.1*, "The Descriptor File") is a descriptor -- a
//! text file of keys and an extent description -- whose one extent of type
//! `FLAT` names another file that holds the disk byte for byte: a raw disk.
//! So the raw image the installer writes is VMware's disk as it is, and the
//! descriptor beside it is all VMware is given besides: no second copy of
//! the disk, no format of VMware's own to write it in, and no conversion.
//!
//! The extent is named relative to the descriptor -- the raw disk's own name,
//! in the same directory -- and counted in sectors of 512 bytes, whatever
//! logical sector the disk is laid out in ([`crate::sparse::SECTOR`]): the
//! hypervisor is told that apart from the file. Nothing in the descriptor
//! changes from one write to the next: its content identifier is derived by
//! the caller, as the disk's own identifiers are (§13).

use crate::sparse::Disk;

atomos_error::error! {
    /// Why a descriptor could not be written.
    #[derive(Debug)]
    pub enum Error {
        /// A disk that could not be described.
        #[error(transparent)]
        Disk(#[from] crate::sparse::Error),

        /// A name the descriptor cannot call the raw disk by ([`names`]).
        #[error("{name:?} is no name a VMDK descriptor holds: it has a quote or a control character")]
        Unnamable {
            /// The name.
            name: String,
        },
    }
}

/// What a descriptor begins with, as VMware and `qemu-img` write one: what
/// tells a descriptor from a disk.
pub const FIRST_LINE: &str = "# Disk DescriptorFile";

/// The heads of the geometry the descriptor gives a disk on a SCSI adapter,
/// and the sectors of each track: what VMware and `qemu-img` write for one,
/// the cylinders following from the disk's size. A firmware that starts the
/// disk by its GUID partition table reads none of the three; they are in the
/// descriptor because the format has them there.
const HEADS: u64 = 255;
const TRACK: u64 = 63;

/// Whether a VMDK descriptor can call a file `name`: a quoted string on a
/// line of its own, which holds no quote and no control character.
#[must_use]
pub fn names(name: &str) -> bool {
    !name
        .chars()
        .any(|character| character == '"' || character.is_control())
}

/// The accesses an extent line of a descriptor begins with (*Virtual Disk
/// Format 1.1*, "Extent Descriptions").
const ACCESSES: [&str; 3] = ["RW", "RDONLY", "NOACCESS"];

/// The files the extents of the descriptor `text` name, in its order: the
/// disk it describes. An extent line is its access, its size in sectors, its
/// type and -- but for an extent of zeroes, which has no file -- the file's
/// name, quoted; whatever else a line is, it names no extent's file.
#[must_use]
pub fn extent_files(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|line| {
            let (access, rest) = line.trim_start().split_once(' ')?;
            let (_, quoted) = rest
                .split_once('"')
                .filter(|_| ACCESSES.contains(&access))?;
            quoted.split_once('"').map(|(name, _)| name)
        })
        .collect()
}

/// The descriptor of `disk`, written as a raw disk into the file named `raw`
/// in the same directory, with the content identifier `id`.
///
/// # Errors
///
/// [`Error`] for a disk that could not be described, or a name the
/// descriptor cannot hold.
pub fn descriptor(disk: &Disk<'_>, raw: &str, id: u32) -> Result<String, Error> {
    if !names(raw) {
        return Err(Error::Unnamable {
            name: raw.to_owned(),
        });
    }
    disk.checked()?;
    let sectors = disk.sectors;
    let cylinders = sectors / (HEADS * TRACK);
    Ok(format!(
        "{FIRST_LINE}\n\
         version=1\n\
         encoding=\"UTF-8\"\n\
         CID={id:08x}\n\
         parentCID=ffffffff\n\
         createType=\"monolithicFlat\"\n\
         \n\
         # Extent description\n\
         RW {sectors} FLAT \"{raw}\" 0\n\
         \n\
         # The Disk Data Base\n\
         #DDB\n\
         \n\
         ddb.virtualHWVersion = \"4\"\n\
         ddb.geometry.cylinders = \"{cylinders}\"\n\
         ddb.geometry.heads = \"{HEADS}\"\n\
         ddb.geometry.sectors = \"{TRACK}\"\n\
         ddb.adapterType = \"lsilogic\"\n"
    ))
}

#[cfg(test)]
mod tests {
    use crate::sparse::Disk;

    #[test]
    fn a_name_the_descriptor_cannot_quote_is_refused() {
        let disk = Disk {
            sectors: 8,
            extents: &[],
        };
        for name in ["runner.img", "vm disk.raw", "caf\u{e9}.img"] {
            assert!(super::names(name), "{name}");
            let written = super::descriptor(&disk, name, 1).expect("a descriptor");
            assert!(
                written.contains(&format!("RW 8 FLAT \"{name}\" 0\n")),
                "{written}"
            );
        }
        for name in ["run\"ner.img", "run\nner.img", "run\u{7f}.img"] {
            assert!(!super::names(name), "{name:?}");
            let refused = super::descriptor(&disk, name, 1).expect_err("refused");
            let said = atomos_error::said(&refused);
            assert!(said.contains("no name a VMDK descriptor holds"), "{said}");
        }
    }

    #[test]
    fn a_descriptor_s_extents_name_the_files_it_describes_and_no_other_line_does() {
        let disk = Disk {
            sectors: 8,
            extents: &[],
        };
        // Its own, read as it was written: the one raw file.
        let written = super::descriptor(&disk, "runner.img", 1).expect("a descriptor");
        assert_eq!(super::extent_files(&written), ["runner.img"]);
        // VMware's, of every access, indented or not: each file in order;
        // an extent of zeroes names none, and a line of anything else --
        // a key, a comment, a word alone, a quote left open -- none either.
        let theirs = "# Disk DescriptorFile\n\
                      createType=\"twoGbMaxExtentFlat\"\n\
                      RW 4192256 FLAT \"runner-f001.vmdk\" 0\n\
                      \tRDONLY 4192256 FLAT \"runner-f002.vmdk\" 0\n\
                      NOACCESS 2048 SPARSE \"runner-s003.vmdk\"\n\
                      RW 2048 ZERO\n\
                      RW 8 FLAT \"unclosed.img 0\n\
                      ddb.adapterType = \"lsilogic\"\n\
                      RW\n";
        assert_eq!(
            super::extent_files(theirs),
            ["runner-f001.vmdk", "runner-f002.vmdk", "runner-s003.vmdk"]
        );
        assert_eq!(super::extent_files(""), Vec::<&str>::new());
    }

    #[test]
    fn a_disk_that_cannot_be_described_has_no_descriptor() {
        let empty = Disk {
            sectors: 0,
            extents: &[],
        };
        let refused = super::descriptor(&empty, "runner.img", 1).expect_err("refused");
        assert!(matches!(
            refused,
            super::Error::Disk(crate::sparse::Error::Empty)
        ));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A UEFI boot entry: the `EFI_LOAD_OPTION` a `Boot####` variable holds
//! (UEFI 2.10, section 3.1.3), read and written -- the entry `atomos install
//! --beside` writes into the firmware of the machine it installs on, where
//! the fallback path of the ESP it shares is another system's (decision
//! 0061), and the one `atomos test` gives the firmware a disk so installed
//! starts in. The boot order that names it first is [`crate::boot_order`].
//!
//! ## The layout
//!
//! `Attributes`, a `u32` -- [`ACTIVE`] for an entry the boot manager tries;
//! `FilePathListLength`, a `u16`, how many bytes the device paths take; the
//! description, UCS-2 ending in a nought; the device paths, the first of
//! which names the program the entry starts; and the optional data, which
//! is every byte after them. A device path is a run of nodes, each a type,
//! a sub-type and a length that counts the four bytes they take, ended by
//! the node that ends the whole path (`0x7f`, `0xff`, four bytes).
//!
//! atomos's entry names its systemd-boot as `efibootmgr` writes an entry: a
//! hard drive's node (`HD`, a media node of 42 bytes: the partition's
//! number, its first sector and its size in sectors, its unique GUID as the
//! signature, of a GPT) and a file path's (`\EFI\atomos\atomos.efi`, UCS-2
//! with its nought) -- the short form, which the firmware expands to
//! whatever disk holds that partition (UEFI 2.10, section 3.1.2).
//!
//! Every field is kept as it was read, so that an entry read is written
//! back as the very bytes it was read from.

use std::fmt;

use crate::gpt::Guid;

/// `LOAD_OPTION_ACTIVE`: the boot manager tries the entry.
pub const ACTIVE: u32 = 0x0000_0001;

/// `EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS |
/// EFI_VARIABLE_RUNTIME_ACCESS`: what a boot entry and the boot order are
/// kept under -- across a power cut, for the boot manager, and for the
/// operating system to read.
pub const ATTRIBUTES: u32 = 0x0000_0007;

/// What atomos's entry is called in the firmware's boot menu.
pub const DESCRIPTION: &str = "atomos";

/// The program atomos's entry starts: systemd-boot under atomos's own
/// directory on the ESP ([`crate::disk::BESIDE_LOADER`]), as a file path
/// node names it. The firmware's FAT driver finds it whatever its case.
pub const LOADER: &str = r"\EFI\atomos\atomos.efi";

/// A media device path's type, and its sub-types for a hard drive's
/// partition and a file's path.
const MEDIA: u8 = 0x04;
const HARD_DRIVE: u8 = 0x01;
const FILE_PATH: u8 = 0x04;

/// The type of the node that ends a device path, and the sub-type of the
/// one that ends the whole path rather than one instance of it.
const END: u8 = 0x7f;
const END_ENTIRE: u8 = 0xff;

/// How many bytes a node's header takes: its type, sub-type and length.
const NODE_HEADER: usize = 4;

/// How many bytes a hard drive's node takes, its header with it.
const HARD_DRIVE_LENGTH: usize = 42;

/// `PartitionFormat` of a hard drive's node for a GUID partition table.
pub const GPT: u8 = 0x02;

/// `SignatureType` of a hard drive's node whose signature is the
/// partition's unique GUID.
pub const GUID_SIGNATURE: u8 = 0x02;

/// How many bytes the fields before the description take: the attributes
/// and the length of the device paths.
const HEADER: usize = 6;

/// Why bytes are no load option, or one cannot be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes are not a load option as UEFI lays one out.
    #[error("not a UEFI load option: at byte {at}, {what}")]
    Malformed {
        /// Where, from its start.
        at: usize,
        /// What is wrong there.
        what: &'static str,
    },

    /// A node, or the device paths together, longer than the sixteen bits
    /// their length is written in.
    #[error("a load option's {what} takes {length} bytes, more than its length can say")]
    Oversized {
        /// Which: a node, or the device paths.
        what: &'static str,
        /// How many bytes it takes.
        length: usize,
    },
}

/// A hard drive's partition, as a device path names it (`HD`): what the
/// firmware finds the partition by on whatever disk holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardDrive {
    /// Its number in its table, counted from one.
    pub number: u32,
    /// Its first sector.
    pub first: u64,
    /// How many sectors it holds.
    pub sectors: u64,
    /// Its signature: the partition's unique GUID, for a GPT's.
    pub signature: Guid,
    /// The kind of table it is in: [`GPT`], or `0x01` for an MBR.
    pub format: u8,
    /// What the signature is: [`GUID_SIGNATURE`], or `0x01` for an MBR's
    /// four bytes, or `0x00` for none.
    pub signature_type: u8,
}

impl HardDrive {
    /// The partition numbered `number` of a GPT, whose unique GUID is
    /// `guid`, from `first` for `sectors`.
    #[must_use]
    pub const fn of_a_gpt(number: u32, guid: Guid, first: u64, sectors: u64) -> Self {
        Self {
            number,
            first,
            sectors,
            signature: guid,
            format: GPT,
            signature_type: GUID_SIGNATURE,
        }
    }
}

/// One node of a device path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// A hard drive's partition.
    HardDrive(HardDrive),
    /// A file's path on the partition before it, without its nought.
    File(String),
    /// Any other node, kept as it was read: its type, its sub-type and the
    /// bytes after its header.
    Other {
        /// Its type.
        kind: u8,
        /// Its sub-type.
        subtype: u8,
        /// What follows its four bytes of header.
        data: Vec<u8>,
    },
}

/// A boot entry's value: what a `Boot####` variable holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOption {
    /// `LOAD_OPTION_*`, or-ed: [`ACTIVE`] for one the boot manager tries.
    pub attributes: u32,
    /// What the boot menu calls it.
    pub description: String,
    /// The first device path, its end not among its nodes: what the entry
    /// starts.
    pub path: Vec<Node>,
    /// The device paths after the first, as they were read.
    pub beyond: Vec<u8>,
    /// The optional data handed to what it starts.
    pub optional: Vec<u8>,
}

impl LoadOption {
    /// The entry that starts atomos's systemd-boot, [`LOADER`], from the
    /// ESP `partition`: active, called [`DESCRIPTION`], no optional data.
    #[must_use]
    pub fn atomos(partition: HardDrive) -> Self {
        Self {
            attributes: ACTIVE,
            description: DESCRIPTION.to_owned(),
            path: vec![Node::HardDrive(partition), Node::File(LOADER.to_owned())],
            beyond: Vec::new(),
            optional: Vec::new(),
        }
    }

    /// Whether it starts `file` from the partition of a GPT whose unique
    /// GUID is `signature`: a hard drive's node of that signature and the
    /// file's path right after it, compared as the firmware's FAT driver
    /// compares names, whatever their ASCII case. Where the node stands in
    /// the path does not matter: the firmware's own entries name the disk
    /// before it, `efibootmgr`'s nothing.
    #[must_use]
    pub fn names(&self, signature: Guid, file: &str) -> bool {
        self.path.windows(2).any(|pair| {
            matches!(
                pair,
                [Node::HardDrive(drive), Node::File(path)]
                    if drive.signature == signature
                        && drive.signature_type == GUID_SIGNATURE
                        && path.eq_ignore_ascii_case(file)
            )
        })
    }

    /// Whether what it starts is on the partition of a GPT whose unique
    /// GUID is `signature`, whatever the file: a hard drive's node of that
    /// signature in its first device path -- an entry by which the firmware
    /// starts from that partition's disk.
    #[must_use]
    pub fn on(&self, signature: Guid) -> bool {
        self.path.iter().any(|node| {
            matches!(
                node,
                Node::HardDrive(drive)
                    if drive.signature == signature && drive.signature_type == GUID_SIGNATURE
            )
        })
    }

    /// Its bytes, as a `Boot####` variable holds them.
    ///
    /// # Errors
    ///
    /// [`Error::Oversized`] where a node, or the device paths together, is
    /// longer than its length can say.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        let mut paths = Vec::new();
        for node in &self.path {
            node.written(&mut paths)?;
        }
        paths.extend([END, END_ENTIRE, 4, 0]);
        paths.extend(&self.beyond);
        let length = u16::try_from(paths.len()).map_err(|_| Error::Oversized {
            what: "device paths",
            length: paths.len(),
        })?;
        let mut bytes = self.attributes.to_le_bytes().to_vec();
        bytes.extend(length.to_le_bytes());
        bytes.extend(ucs2(&self.description));
        bytes.extend(paths);
        bytes.extend(&self.optional);
        Ok(bytes)
    }
}

impl Node {
    /// The node at the end of `bytes`.
    fn written(&self, bytes: &mut Vec<u8>) -> Result<(), Error> {
        let (kind, subtype, data) = match self {
            Self::HardDrive(drive) => {
                let mut data = drive.number.to_le_bytes().to_vec();
                data.extend(drive.first.to_le_bytes());
                data.extend(drive.sectors.to_le_bytes());
                data.extend(drive.signature.bytes());
                data.extend([drive.format, drive.signature_type]);
                (MEDIA, HARD_DRIVE, data)
            }
            Self::File(path) => (MEDIA, FILE_PATH, ucs2(path)),
            Self::Other {
                kind,
                subtype,
                data,
            } => (*kind, *subtype, data.clone()),
        };
        let length = u16::try_from(NODE_HEADER + data.len()).map_err(|_| Error::Oversized {
            what: "node",
            length: NODE_HEADER + data.len(),
        })?;
        bytes.extend([kind, subtype]);
        bytes.extend(length.to_le_bytes());
        bytes.extend(data);
        Ok(())
    }
}

impl fmt::Display for HardDrive {
    /// As `efibootmgr` says it: `HD(1,GPT,<guid>,0x800,0x200000)` for a
    /// GPT's partition; the format and the signature as numbers otherwise.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if (self.format, self.signature_type) == (GPT, GUID_SIGNATURE) {
            write!(
                formatter,
                "HD({},GPT,{},{:#x},{:#x})",
                self.number,
                self.signature.written(),
                self.first,
                self.sectors
            )
        } else {
            write!(
                formatter,
                "HD({},{},{},{},{:#x},{:#x})",
                self.number,
                self.format,
                self.signature_type,
                hex::encode(self.signature.bytes()),
                self.first,
                self.sectors
            )
        }
    }
}

impl fmt::Display for Node {
    /// As `efibootmgr` says it: `HD(...)`, `File(...)`, and any other as
    /// UEFI's text form of a node it has no name for, `Path(type,sub-type,
    /// data)`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HardDrive(drive) => write!(formatter, "{drive}"),
            Self::File(path) => write!(formatter, "File({path})"),
            Self::Other {
                kind,
                subtype,
                data,
            } => write!(formatter, "Path({kind},{subtype},{})", hex::encode(data)),
        }
    }
}

impl fmt::Display for LoadOption {
    /// Its description, quoted, and the path it starts:
    /// `"atomos" HD(...)/File(\EFI\atomos\atomos.efi)`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "\"{}\" ", self.description)?;
        for (index, node) in self.path.iter().enumerate() {
            if index > 0 {
                formatter.write_str("/")?;
            }
            write!(formatter, "{node}")?;
        }
        Ok(())
    }
}

/// `text` in UCS-2, little-endian, with its nought.
fn ucs2(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The load option `input` is.
///
/// # Errors
///
/// [`Error::Malformed`], naming where and what, for anything that is not
/// one as UEFI lays it out -- or that this could not write back as it was
/// read: a node that ends the whole path longer than four bytes, a file's
/// path that is not UTF-16 ending in its one nought.
pub fn read(input: &[u8]) -> Result<LoadOption, Error> {
    let header = input.get(..HEADER).ok_or(Error::Malformed {
        at: 0,
        what: "it ends inside its header",
    })?;
    let attributes = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let length = usize::from(u16::from_le_bytes([header[4], header[5]]));
    let (description, after) = text(input, HEADER).ok_or(Error::Malformed {
        at: HEADER,
        what: "its description is not UCS-2 ending in a nought",
    })?;
    let end = after + length;
    if end > input.len() {
        return Err(Error::Malformed {
            at: HEADER - 2,
            what: "its device paths run past it",
        });
    }
    let (path, ended) = nodes(input, after, end)?;
    Ok(LoadOption {
        attributes,
        description,
        path,
        beyond: input[ended..end].to_vec(),
        optional: input[end..].to_vec(),
    })
}

/// The text of UCS-2 from `at` to its first nought, and where the bytes
/// after the nought start: nothing where `input` ends before a nought, or
/// what is there is no UTF-16.
fn text(input: &[u8], at: usize) -> Option<(String, usize)> {
    let units: Vec<u16> = input
        .get(at..)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .take_while(|unit| *unit != 0)
        .collect();
    let after = at + (units.len() + 1) * 2;
    if after > input.len() {
        return None;
    }
    Some((String::from_utf16(&units).ok()?, after))
}

/// The nodes of the device path from `at`, which has to end before `end`,
/// and where the bytes after its end start.
fn nodes(input: &[u8], mut at: usize, end: usize) -> Result<(Vec<Node>, usize), Error> {
    let mut nodes = Vec::new();
    loop {
        let malformed = |what| Error::Malformed { at, what };
        if at + NODE_HEADER > end {
            return Err(malformed("its first device path has no end"));
        }
        let (kind, subtype) = (input[at], input[at + 1]);
        let length = usize::from(u16::from_le_bytes([input[at + 2], input[at + 3]]));
        if length < NODE_HEADER {
            return Err(malformed("a node is shorter than its own header"));
        }
        if at + length > end {
            return Err(malformed("a node runs past the device paths"));
        }
        let data = &input[at + NODE_HEADER..at + length];
        let node = match (kind, subtype) {
            (END, END_ENTIRE) if length == NODE_HEADER => return Ok((nodes, at + length)),
            (END, END_ENTIRE) => return Err(malformed("the node that ends the path has data")),
            (MEDIA, HARD_DRIVE) => Node::HardDrive(hard_drive(data).ok_or(malformed(
                "a hard drive's node is not the 42 bytes UEFI gives it",
            ))?),
            (MEDIA, FILE_PATH) => Node::File(
                text(data, 0)
                    .filter(|(_, after)| *after == data.len())
                    .map(|(path, _)| path)
                    .ok_or(malformed(
                        "a file's path is not UTF-16 ending in its one nought",
                    ))?,
            ),
            _ => Node::Other {
                kind,
                subtype,
                data: data.to_vec(),
            },
        };
        nodes.push(node);
        at += length;
    }
}

/// The hard drive's node whose bytes after its header are `data`: nothing
/// where they are not the 38 UEFI gives it.
fn hard_drive(data: &[u8]) -> Option<HardDrive> {
    let data: &[u8; HARD_DRIVE_LENGTH - NODE_HEADER] = data.try_into().ok()?;
    let (number, rest) = data.split_first_chunk::<4>()?;
    let (first, rest) = rest.split_first_chunk::<8>()?;
    let (sectors, rest) = rest.split_first_chunk::<8>()?;
    let (signature, rest) = rest.split_first_chunk::<16>()?;
    Some(HardDrive {
        number: u32::from_le_bytes(*number),
        first: u64::from_le_bytes(*first),
        sectors: u64::from_le_bytes(*sectors),
        signature: Guid::stored(*signature),
        format: rest[0],
        signature_type: rest[1],
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ACTIVE, Error, HardDrive, LOADER, LoadOption, Node, read};
    use crate::gpt::Guid;

    /// The partition GUID of the entries below:
    /// `736c0f49-8adb-480f-b014-2b56550c5219`, as a table stores it.
    const SIGNATURE: [u8; 16] = [
        0x49, 0x0f, 0x6c, 0x73, 0xdb, 0x8a, 0x0f, 0x48, 0xb0, 0x14, 0x2b, 0x56, 0x55, 0x0c, 0x52,
        0x19,
    ];

    /// `Boot0001` as `grub-install` had `efibootmgr` write it on a Debian
    /// 13 machine -- "debian", `HD(1,GPT,736c0f49-...,0x800,0xfa000)/
    /// File(\EFI\debian\grubx64.efi)` -- with the optional data GRUB gives
    /// it, as efivarfs says it but for its first four bytes, the
    /// variable's attributes.
    fn debian_s() -> Vec<u8> {
        let mut bytes = vec![0x01, 0, 0, 0, 0x62, 0];
        bytes.extend(ucs2("debian"));
        bytes.extend([0x04, 0x01, 0x2a, 0x00, 0x01, 0, 0, 0]);
        bytes.extend([0x00, 0x08, 0, 0, 0, 0, 0, 0]);
        bytes.extend([0x00, 0xa0, 0x0f, 0, 0, 0, 0, 0]);
        bytes.extend(SIGNATURE);
        bytes.extend([0x02, 0x02, 0x04, 0x04, 0x34, 0x00]);
        bytes.extend(ucs2(r"\EFI\debian\grubx64.efi"));
        bytes.extend([0x7f, 0xff, 0x04, 0x00]);
        bytes.extend(*b"\0\0BO");
        bytes
    }

    /// `text` in UCS-2 with its nought, written out unit by unit.
    fn ucs2(text: &str) -> Vec<u8> {
        text.bytes().chain([0]).flat_map(|byte| [byte, 0]).collect()
    }

    #[test]
    fn an_entry_efibootmgr_wrote_reads_and_writes_back_byte_for_byte() {
        let bytes = debian_s();
        let option = read(&bytes).expect("a load option");
        assert_eq!(option.attributes, ACTIVE);
        assert_eq!(option.description, "debian");
        let drive = HardDrive::of_a_gpt(1, Guid::stored(SIGNATURE), 0x800, 0xfa000);
        assert_eq!(
            option.path,
            [
                Node::HardDrive(drive),
                Node::File(r"\EFI\debian\grubx64.efi".to_owned())
            ]
        );
        assert_eq!(option.optional, b"\0\0BO");
        assert_eq!(option.beyond, Vec::<u8>::new());
        assert_eq!(option.bytes().expect("written"), bytes);
        assert_eq!(
            option.to_string(),
            r#""debian" HD(1,GPT,736c0f49-8adb-480f-b014-2b56550c5219,0x800,0xfa000)/File(\EFI\debian\grubx64.efi)"#
        );
        assert!(option.names(Guid::stored(SIGNATURE), r"\efi\DEBIAN\grubx64.EFI"));
        assert!(!option.names(Guid::stored(SIGNATURE), LOADER));
        assert!(!option.names(Guid::stored([0; 16]), r"\EFI\debian\grubx64.efi"));
        // On its partition, whatever the file; on no other.
        assert!(option.on(Guid::stored(SIGNATURE)));
        assert!(!option.on(Guid::stored([0; 16])));
    }

    #[test]
    fn atomos_s_entry_is_laid_out_as_efibootmgr_lays_out_its_own() {
        // The same layout as the entry above, field for field: attributes
        // active, the paths' 96 bytes -- 42 of the partition, 50 of the
        // file's path, 4 of the end -- "atomos", and no optional data.
        let drive = HardDrive::of_a_gpt(1, Guid::stored(SIGNATURE), 0x800, 0x20_0000);
        let option = LoadOption::atomos(drive);
        let mut expected = vec![0x01, 0, 0, 0, 0x60, 0];
        expected.extend(ucs2("atomos"));
        expected.extend([0x04, 0x01, 0x2a, 0x00, 0x01, 0, 0, 0]);
        expected.extend([0x00, 0x08, 0, 0, 0, 0, 0, 0]);
        expected.extend([0x00, 0x00, 0x20, 0, 0, 0, 0, 0]);
        expected.extend(SIGNATURE);
        expected.extend([0x02, 0x02, 0x04, 0x04, 0x32, 0x00]);
        expected.extend(ucs2(r"\EFI\atomos\atomos.efi"));
        expected.extend([0x7f, 0xff, 0x04, 0x00]);
        assert_eq!(option.bytes().expect("written"), expected);
        assert_eq!(read(&expected).expect("read"), option);
        assert!(option.names(Guid::stored(SIGNATURE), LOADER));
        assert_eq!(
            option.to_string(),
            r#""atomos" HD(1,GPT,736c0f49-8adb-480f-b014-2b56550c5219,0x800,0x200000)/File(\EFI\atomos\atomos.efi)"#
        );
    }

    #[test]
    fn a_firmware_s_own_entry_with_nodes_of_every_kind_reads_back_whole() {
        // OVMF's: the disk's path before the partition, an MBR's partition,
        // a second device path after the first, and optional data.
        let mut drive = HardDrive::of_a_gpt(2, Guid::stored([7; 16]), 34, 100);
        (drive.format, drive.signature_type) = (0x01, 0x01);
        let option = LoadOption {
            attributes: 0x0000_0009,
            description: "UEFI QEMU HARDDISK".to_owned(),
            path: vec![
                Node::Other {
                    kind: 0x02,
                    subtype: 0x01,
                    data: vec![0xd0, 0x41, 0x03, 0x0a, 0, 0, 0, 0],
                },
                Node::HardDrive(drive),
                Node::File(r"\EFI\BOOT\BOOTX64.EFI".to_owned()),
            ],
            beyond: vec![0x7f, 0x01, 0x04, 0x00, 0x7f, 0xff, 0x04, 0x00],
            optional: b"N\xacX\x08".to_vec(),
        };
        let bytes = option.bytes().expect("written");
        assert_eq!(read(&bytes).expect("read"), option);
        assert_eq!(
            option.to_string(),
            r#""UEFI QEMU HARDDISK" Path(2,1,d041030a00000000)/HD(2,1,1,07070707070707070707070707070707,0x22,0x64)/File(\EFI\BOOT\BOOTX64.EFI)"#
        );
        // Of an MBR's partition, its signature is none a GPT's GUID is.
        assert!(!option.names(Guid::stored([7; 16]), r"\EFI\BOOT\BOOTX64.EFI"));
        assert!(!option.on(Guid::stored([7; 16])));
    }

    #[test]
    fn an_entry_longer_than_its_lengths_can_say_is_refused() {
        let node = LoadOption {
            path: vec![Node::Other {
                kind: 1,
                subtype: 1,
                data: vec![0; 65_532],
            }],
            ..LoadOption::atomos(HardDrive::of_a_gpt(1, Guid::stored([1; 16]), 1, 1))
        };
        assert_eq!(
            node.bytes(),
            Err(Error::Oversized {
                what: "node",
                length: 65_536
            })
        );
        let paths = LoadOption {
            beyond: vec![0; 65_532],
            ..LoadOption::atomos(HardDrive::of_a_gpt(1, Guid::stored([1; 16]), 1, 1))
        };
        assert_eq!(
            paths.bytes().expect_err("too long").to_string(),
            "a load option's device paths takes 65628 bytes, more than its length can say"
        );
    }

    #[test]
    fn what_is_no_load_option_is_refused_saying_where_and_what() {
        let good = debian_s();
        let refused = |bytes: &[u8]| match read(bytes) {
            Err(Error::Malformed { at, what }) => (at, what),
            other => panic!("not refused as malformed: {other:?}"),
        };
        assert_eq!(refused(&good[..5]), (0, "it ends inside its header"));
        assert_eq!(
            refused(&good[..10]),
            (6, "its description is not UCS-2 ending in a nought")
        );
        // An unpaired surrogate in the description.
        let mut surrogate = good.clone();
        surrogate[6..8].copy_from_slice(&0xd800_u16.to_le_bytes());
        assert_eq!(
            refused(&surrogate),
            (6, "its description is not UCS-2 ending in a nought")
        );
        // A description that ends on half a unit before its nought.
        assert_eq!(
            refused(&good[..19]),
            (6, "its description is not UCS-2 ending in a nought")
        );
        assert_eq!(refused(&good[..30]), (4, "its device paths run past it"));
        let paths_at = 20;
        let changed = |at: usize, bytes: &[u8]| {
            let mut changed = good.clone();
            changed[paths_at + at..paths_at + at + bytes.len()].copy_from_slice(bytes);
            changed
        };
        assert_eq!(
            refused(&changed(2, &[3, 0])),
            (20, "a node is shorter than its own header")
        );
        assert_eq!(
            refused(&changed(2, &[0x63, 0])),
            (20, "a node runs past the device paths")
        );
        // A hard drive's node a byte longer than UEFI's.
        assert_eq!(
            refused(&changed(0, &[0x04, 0x01, 0x2b, 0x00])),
            (20, "a hard drive's node is not the 42 bytes UEFI gives it")
        );
        assert_eq!(
            refused(&changed(44, &[0x0e, 0x00])),
            (62, "a file's path is not UTF-16 ending in its one nought")
        );
        // A path that is never ended: its end made an instance's.
        assert_eq!(
            refused(&changed(94, &[0x7f, 0x01])),
            (118, "its first device path has no end")
        );
        // The end of the path given data that the paths' length covers.
        let mut ended = good.clone();
        ended[4] = 0x64;
        ended[paths_at + 96] = 6;
        ended.splice(paths_at + 98..paths_at + 98, [0, 0]);
        assert_eq!(
            refused(&ended),
            (114, "the node that ends the path has data")
        );
    }

    #[test]
    #[ignore = "an oracle: needs efibootdump, and the mechanism stage runs it"]
    fn efibootdump_reads_atomos_s_entry_as_it_was_meant() {
        // efibootmgr's own reader of a load option, handed the bytes alone.
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("Boot0000");
        let drive = HardDrive::of_a_gpt(1, Guid::stored(SIGNATURE), 0x800, 0x20_0000);
        std::fs::write(&file, LoadOption::atomos(drive).bytes().expect("written"))
            .expect("written");
        let produced = std::process::Command::new("/usr/bin/efibootdump")
            .arg("-f")
            .arg(&file)
            .output()
            .unwrap_or_else(|error| panic!("efibootdump: {}", atomos_journal::said(&error)));
        let said = String::from_utf8_lossy(&produced.stdout);
        assert!(produced.status.success(), "{said}");
        assert_eq!(
            said.trim_end(),
            format!(
                "{}: * atomos HD(1,GPT,736c0f49-8adb-480f-b014-2b56550c5219,0x800,0x200000)/File(\\EFI\\atomos\\atomos.efi)",
                file.display()
            )
        );
    }

    /// Any node of a device path but the one that ends it.
    fn any_node() -> impl Strategy<Value = Node> {
        prop_oneof![
            (
                any::<u32>(),
                any::<u64>(),
                any::<u64>(),
                any::<[u8; 16]>(),
                any::<u8>(),
                any::<u8>()
            )
                .prop_map(
                    |(number, first, sectors, signature, format, signature_type)| {
                        Node::HardDrive(HardDrive {
                            number,
                            first,
                            sectors,
                            signature: Guid::stored(signature),
                            format,
                            signature_type,
                        })
                    }
                ),
            "[^\\x00]{0,24}".prop_map(Node::File),
            (
                0u8..0x7f,
                any::<u8>(),
                proptest::collection::vec(any::<u8>(), 0..32)
            )
                .prop_filter("a node of a kind read as its own", |(kind, subtype, _)| {
                    *kind != 0x04 || ![0x01, 0x04].contains(subtype)
                })
                .prop_map(|(kind, subtype, data)| Node::Other {
                    kind,
                    subtype,
                    data
                }),
        ]
    }

    proptest! {
        /// Any entry written reads back as it was.
        #[test]
        fn any_entry_written_reads_back_as_it_was(
            attributes in any::<u32>(),
            description in "[^\\x00]{0,24}",
            path in proptest::collection::vec(any_node(), 0..5),
            beyond in proptest::collection::vec(any::<u8>(), 0..16),
            optional in proptest::collection::vec(any::<u8>(), 0..16),
        ) {
            let option = LoadOption { attributes, description, path, beyond, optional };
            let bytes = option.bytes().expect("small enough");
            prop_assert_eq!(read(&bytes).expect("read"), option);
        }

        /// Whatever is changed in an entry, it is refused or written back
        /// as the very bytes it was read from.
        #[test]
        fn any_entry_changed_is_refused_or_written_back_as_it_was(
            changes in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..8),
            cut in proptest::option::of(any::<usize>()),
        ) {
            let mut bytes = debian_s();
            for (at, byte) in changes {
                let at = at % bytes.len();
                bytes[at] = byte;
            }
            if let Some(cut) = cut {
                bytes.truncate(cut % (bytes.len() + 1));
            }
            if let Ok(option) = read(&bytes) {
                prop_assert_eq!(option.bytes().expect("as small as it was"), bytes);
            }
        }
    }
}

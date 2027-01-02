// SPDX-License-Identifier: Apache-2.0

//! A memory module as the firmware describes it: an SMBIOS structure of
//! type 17, the Memory Device (DMTF DSP0134 3.7.0, 7.18), as the kernel
//! hands it over whole in `/sys/firmware/dmi/entries/17-<n>/raw` -- the
//! formatted area, then the strings it names by number, each ended by a
//! nought, the set ended by a second one (6.1.3).
//!
//! Only the firmware writes these bytes and only root reads them (mode
//! 0400), but a reader that trusted them would be one no test could break:
//! [`read`] takes any bytes, and the fuzz target `read_hardware_parts`
//! holds it to that.

/// The structure's type: a Memory Device.
pub const MEMORY_DEVICE: u8 = 17;

/// The shortest formatted area of a Memory Device, SMBIOS 2.1's: up to its
/// type detail.
const SHORTEST: usize = 0x15;

/// A mebibyte, the unit of a Size and an Extended Size (7.18.5).
const MEBIBYTE: u64 = 1 << 20;

/// One memory device, as far as its structure's version says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryDevice {
    /// Where it sits, as the board is printed: `DIMM_A1`, `ChannelA-DIMM0`.
    pub locator: Vec<u8>,
    /// The bank it is in, where the firmware names one.
    pub bank: Vec<u8>,
    /// How many bytes it holds: none where the slot is empty, and unknown
    /// ([`Size::Unknown`]) where the firmware does not say.
    pub size: Size,
    /// Its type, the code of Table 76: `0x1a` DDR4, `0x22` DDR5.
    pub kind: u8,
    /// Its speed in megatransfers a second, where the firmware says it.
    pub speed: Option<u32>,
    /// Who made it, its serial number and its part number, empty where the
    /// structure names none.
    pub manufacturer: Vec<u8>,
    /// Its serial number.
    pub serial: Vec<u8>,
    /// Its part number.
    pub part: Vec<u8>,
}

/// How much a memory device holds, as its Size field says (7.18.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    /// No module is in the slot: Size nought.
    Empty,
    /// The firmware does not know: Size `0xffff`.
    Unknown,
    /// This many bytes.
    Bytes(u64),
}

/// Why a structure does not read as a Memory Device.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Shorter than its header, of another type, or with a formatted area
    /// shorter than SMBIOS 2.1's or longer than the bytes there are.
    #[error("the structure is no Memory Device of type 17 within its bytes")]
    Header,
    /// The strings after the formatted area are not ended by a second
    /// nought, or there are bytes after it.
    #[error("the structure's strings are not ended by two noughts")]
    Strings,
    /// A field names a string the structure does not have.
    #[error("the structure names its string {index}, and it has {count}")]
    Index {
        /// The string named.
        index: u8,
        /// How many it has.
        count: usize,
    },
}

/// The memory device `raw` describes.
///
/// # Errors
///
/// [`Error`], for bytes that are no Memory Device's whole structure.
pub fn read(raw: &[u8]) -> Result<MemoryDevice, Error> {
    let [kind, length, ..] = raw else {
        return Err(Error::Header);
    };
    let length = usize::from(*length);
    if *kind != MEMORY_DEVICE || length < SHORTEST || length > raw.len() {
        return Err(Error::Header);
    }
    let (formatted, strings) = raw.split_at(length);
    let strings = set(strings)?;
    let byte = |at: usize| formatted.get(at).copied();
    let word = |at: usize| {
        formatted
            .get(at..at + 2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
    };
    let double = |at: usize| {
        formatted
            .get(at..at + 4)
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    let string = |at: usize| -> Result<Vec<u8>, Error> {
        match byte(at) {
            None | Some(0) => Ok(Vec::new()),
            Some(index) => strings
                .get(usize::from(index) - 1)
                .map(|text| text.to_vec())
                .ok_or(Error::Index {
                    index,
                    count: strings.len(),
                }),
        }
    };
    let size = match word(0x0c) {
        Some(0) => Size::Empty,
        Some(0xffff) | None => Size::Unknown,
        // The extended size, in mebibytes, its top bit reserved -- where
        // the structure is of 2.7 or later; unknown where it is older and
        // says to look there.
        Some(0x7fff) => double(0x1c).map_or(Size::Unknown, |extended| {
            Size::Bytes(u64::from(extended & 0x7fff_ffff) * MEBIBYTE)
        }),
        Some(size) if size & 0x8000 != 0 => Size::Bytes(u64::from(size & 0x7fff) << 10),
        Some(size) => Size::Bytes(u64::from(size) * MEBIBYTE),
    };
    let speed = match word(0x15) {
        None | Some(0) => None,
        // The extended speed of 3.3, its top bit reserved.
        Some(0xffff) => double(0x54)
            .map(|extended| extended & 0x7fff_ffff)
            .filter(|speed| *speed != 0),
        Some(speed) => Some(u32::from(speed)),
    };
    Ok(MemoryDevice {
        locator: string(0x10)?,
        bank: string(0x11)?,
        size,
        kind: byte(0x12).unwrap_or_default(),
        speed,
        manufacturer: string(0x17)?,
        serial: string(0x18)?,
        part: string(0x1a)?,
    })
}

/// The strings of a structure's string set, `rest` its bytes after the
/// formatted area: none where it is two noughts.
fn set(rest: &[u8]) -> Result<Vec<&[u8]>, Error> {
    if rest == b"\0\0" {
        return Ok(Vec::new());
    }
    let ended = rest.strip_suffix(b"\0\0").ok_or(Error::Strings)?;
    let strings: Vec<&[u8]> = ended.split(|byte| *byte == 0).collect();
    // A string is never empty: an empty one would end the set (6.1.3).
    if strings.iter().any(|text| text.is_empty()) {
        return Err(Error::Strings);
    }
    Ok(strings)
}

/// The memory types of Table 76 by their codes, each named as the table
/// names it -- a hyphen where the table writes a space, so that a name is
/// one word; the codes it reserves (0x15 to 0x17) absent.
const TYPES: [(u8, &str); 33] = [
    (0x01, "Other"),
    (0x02, "Unknown"),
    (0x03, "DRAM"),
    (0x04, "EDRAM"),
    (0x05, "VRAM"),
    (0x06, "SRAM"),
    (0x07, "RAM"),
    (0x08, "ROM"),
    (0x09, "FLASH"),
    (0x0a, "EEPROM"),
    (0x0b, "FEPROM"),
    (0x0c, "EPROM"),
    (0x0d, "CDRAM"),
    (0x0e, "3DRAM"),
    (0x0f, "SDRAM"),
    (0x10, "SGRAM"),
    (0x11, "RDRAM"),
    (0x12, "DDR"),
    (0x13, "DDR2"),
    (0x14, "DDR2-FB-DIMM"),
    (0x18, "DDR3"),
    (0x19, "FBD2"),
    (0x1a, "DDR4"),
    (0x1b, "LPDDR"),
    (0x1c, "LPDDR2"),
    (0x1d, "LPDDR3"),
    (0x1e, "LPDDR4"),
    (0x1f, "Logical-non-volatile-device"),
    (0x20, "HBM"),
    (0x21, "HBM2"),
    (0x22, "DDR5"),
    (0x23, "LPDDR5"),
    (0x24, "HBM3"),
];

/// The name Table 76 gives the memory type `kind`, none for a code it
/// reserves or does not have.
#[must_use]
pub fn type_word(kind: u8) -> Option<&'static str> {
    TYPES
        .iter()
        .find(|(code, _)| *code == kind)
        .map(|(_, word)| *word)
}

/// Where the kernel hands the firmware's structures over, each whole, under
/// the root: the module dmi-sysfs's.
pub(crate) const ENTRIES: &str = "sys/firmware/dmi/entries";

/// One Memory Device's entry, as [`devices`] read it.
pub(crate) struct Entry {
    /// Its entry's name, `17-<n>`.
    pub name: std::ffi::OsString,
    /// Its `raw` file.
    pub raw: std::path::PathBuf,
    /// The device its bytes describe, or why they were not read.
    pub device: Result<MemoryDevice, crate::inventory::Unread>,
}

/// Each Memory Device the firmware hands over under `root`, in its entries'
/// order, read by [`read`] -- the one reading of them that the parts' record
/// and the installed memory ([`crate::installed`]) share. An entry that left
/// while it was read is none.
///
/// # Errors
///
/// [`crate::inventory::Unread::File`] where the entries cannot be listed, or
/// are not there while the firmware's tables are: the kernel has the
/// structures, and the module that hands them over one by one is not
/// loaded -- not read, never none.
pub(crate) fn devices(root: &std::path::Path) -> Result<Vec<Entry>, crate::inventory::Unread> {
    use crate::inventory::{Unread, bytes, entries};
    let at = root.join(ENTRIES);
    // Not there at all: entries there as anything but a directory are
    // refused by their listing, never taken for the module's absence.
    if !at.exists() && root.join("sys/firmware/dmi/tables").is_dir() {
        return Err(Unread::File {
            path: at,
            source: std::io::ErrorKind::NotFound.into(),
        });
    }
    let mut devices = Vec::new();
    for name in entries(&at, true)? {
        if !name.to_str().is_some_and(|name| name.starts_with("17-")) {
            continue;
        }
        let raw = at.join(&name).join("raw");
        let device = match bytes(&raw) {
            Ok(None) => continue,
            Ok(Some(bytes)) => read(&bytes).map_err(|source| Unread::MemoryDevice {
                path: raw.clone(),
                source,
            }),
            Err(error) => Err(error),
        };
        devices.push(Entry { name, raw, device });
    }
    Ok(devices)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Error, MemoryDevice, Size, read, type_word};

    /// A Memory Device of `length` formatted bytes -- SMBIOS 3.3's 0x5c at
    /// most -- each field as given, then `strings`.
    pub(crate) fn structure(length: u8, fields: &[(usize, &[u8])], strings: &[&[u8]]) -> Vec<u8> {
        let mut raw = vec![0u8; 0x5c];
        raw[0] = 17;
        raw[1] = length;
        for (at, bytes) in fields {
            raw[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
        raw.truncate(usize::from(length));
        for text in strings {
            raw.extend_from_slice(text);
            raw.push(0);
        }
        if strings.is_empty() {
            raw.push(0);
        }
        raw.push(0);
        raw
    }

    /// A 16 GiB DDR5 module at 5600 MT/s with every string, as a laptop's
    /// firmware of SMBIOS 3.4 lays one out.
    pub(crate) fn module() -> Vec<u8> {
        structure(
            0x5c,
            &[
                (0x0c, &16384u16.to_le_bytes()),
                (0x10, &[1]),
                (0x11, &[2]),
                (0x12, &[0x22]),
                (0x15, &5600u16.to_le_bytes()),
                (0x17, &[3]),
                (0x18, &[4]),
                (0x1a, &[5]),
            ],
            &[
                b"Controller0-ChannelA-DIMM0",
                b"BANK 0",
                b"Samsung",
                b"4A2B9C01",
                b"M425R2GA3BB0-CWMOD",
            ],
        )
    }

    /// Requirement: M17.3 -- every memory module is recorded with its
    /// place, size, type, speed, maker, serial and part number. Technique:
    /// equivalence partitioning over the structure's versions (2.1's
    /// shortest area, 2.3's strings and speed, 2.7's extended size, 3.3's
    /// extended speed). Oracle: DSP0134 3.7.0, 7.18, and its examples.
    #[test]
    fn a_memory_device_is_read_field_by_field_as_its_version_has_them() {
        assert_eq!(
            read(&module()),
            Ok(MemoryDevice {
                locator: b"Controller0-ChannelA-DIMM0".to_vec(),
                bank: b"BANK 0".to_vec(),
                size: Size::Bytes(16 << 30),
                kind: 0x22,
                speed: Some(5600),
                manufacturer: b"Samsung".to_vec(),
                serial: b"4A2B9C01".to_vec(),
                part: b"M425R2GA3BB0-CWMOD".to_vec(),
            })
        );
        // SMBIOS 2.1: no speed, no maker, no serial; the size in KiB.
        let old = structure(
            0x15,
            &[(0x0c, &(0x8000u16 | 512).to_le_bytes()), (0x10, &[1])],
            &[b"DIMM 0"],
        );
        let old = read(&old).expect("2.1");
        assert_eq!(old.size, Size::Bytes(512 << 10));
        assert_eq!((old.speed, old.serial.as_slice()), (None, &b""[..]));
        // 2.7's extended size, for 32 GiB and more; 3.3's extended speed.
        let large = structure(
            0x5c,
            &[
                (0x0c, &0x7fffu16.to_le_bytes()),
                (0x1c, &(0x8000_0000u32 | 65536).to_le_bytes()),
                (0x15, &0xffffu16.to_le_bytes()),
                (0x54, &(0x8000_0000u32 | 0x0001_1170).to_le_bytes()),
            ],
            &[],
        );
        let large = read(&large).expect("3.3");
        assert_eq!(
            (large.size, large.speed),
            (Size::Bytes(64 << 30), Some(70_000))
        );
        // An extended size a 2.6 structure has no room for is unknown, and
        // so is an extended speed of nought.
        let short = structure(
            0x1c,
            &[
                (0x0c, &0x7fffu16.to_le_bytes()),
                (0x15, &0xffffu16.to_le_bytes()),
            ],
            &[],
        );
        let short = read(&short).expect("2.6");
        assert_eq!((short.size, short.speed), (Size::Unknown, None));
        // An empty slot, and one the firmware cannot say.
        for (said, size) in [(0u16, Size::Empty), (0xffff, Size::Unknown)] {
            let slot = structure(0x28, &[(0x0c, &said.to_le_bytes())], &[]);
            assert_eq!(read(&slot).map(|device| device.size), Ok(size));
        }
    }

    /// Requirement: §7 -- the reader takes any bytes and refuses what is no
    /// structure. Technique: boundary values of the header and the string
    /// set. Oracle: DSP0134 6.1.2 and 6.1.3.
    #[test]
    fn what_is_no_whole_memory_device_is_refused() {
        let good = module();
        assert_eq!(read(&[]), Err(Error::Header));
        assert_eq!(read(&[17]), Err(Error::Header));
        let mut other = good.clone();
        other[0] = 16;
        assert_eq!(read(&other), Err(Error::Header));
        let mut short = good.clone();
        short[1] = 0x14;
        assert_eq!(read(&short), Err(Error::Header));
        assert_eq!(read(&good[..0x20]), Err(Error::Header));
        assert_eq!(read(&good[..good.len() - 1]), Err(Error::Strings));
        let mut trailing = good.clone();
        trailing.push(b'x');
        assert_eq!(read(&trailing), Err(Error::Strings));
        let mut empty = structure(0x15, &[], &[b"a"]);
        empty.splice(0x15..0x15, [0u8]);
        assert_eq!(read(&empty), Err(Error::Strings));
        let past = structure(0x1b, &[(0x18, &[2])], &[b"a"]);
        assert_eq!(read(&past), Err(Error::Index { index: 2, count: 1 }));
        assert_eq!(
            Error::Index { index: 2, count: 1 }.to_string(),
            "the structure names its string 2, and it has 1"
        );
    }

    /// Requirement: M17.3 -- a module's type is recorded by the name the
    /// standard gives it. Technique: boundary values of Table 76's ranges.
    /// Oracle: DSP0134 3.7.0, Table 76.
    #[test]
    fn a_memory_type_is_named_as_table_76_names_it() {
        assert_eq!(type_word(0x1a), Some("DDR4"));
        assert_eq!(type_word(0x22), Some("DDR5"));
        assert_eq!(type_word(0x24), Some("HBM3"));
        assert_eq!(type_word(0x01), Some("Other"));
        for reserved in [0x00, 0x15, 0x16, 0x17, 0x25, 0xff] {
            assert_eq!(type_word(reserved), None, "{reserved:#x}");
        }
        // Every code once, ascending, every name one word.
        assert!(super::TYPES.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(
            super::TYPES
                .iter()
                .all(|(_, word)| !word.is_empty() && !word.contains(' '))
        );
    }
}

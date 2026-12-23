// SPDX-License-Identifier: Apache-2.0

//! `.modinfo` -- what a kernel module says of itself: the section of its ELF
//! object that Kbuild's `modpost` fills with `key=value` strings, each ended
//! by a zero byte, as `modinfo(8)` prints them. Among them `depends`, the
//! modules whose symbols this one uses, worked out when the kernel was built
//! -- which is how a module tree is held to carrying everything a module in
//! it needs, without asking `depmod`, whose `modules.dep` lists only what is
//! there --; its `alias`es, which `depmod` lists in `modules.alias`; its
//! `softdep` and `weakdep`, read as `modules.softdep` and
//! `modules.weakdep` are ([`crate::soft`]); and its `firmware`, each file it
//! may ask the kernel to load (`MODULE_FIRMWARE`), by its name beneath the
//! firmware directory -- which `depmod` lists nowhere.
//!
//! Read from the object itself, never from a list made of it: an ELF64
//! little-endian relocatable object, as every x86-64 module is, and its
//! section headers, the extended numbering for more than 65,279 sections
//! included (the ELF specification's `SHN_XINDEX`).

use crate::soft::Placement;

/// What a module says of itself, as far as the build needs it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Modinfo {
    /// Its name, as `modpost` wrote it, where it did.
    pub name: Option<String>,
    /// The modules whose symbols it uses, by their names, in the order
    /// written.
    pub depends: Vec<String>,
    /// The names and devices it answers to, as patterns, in the order
    /// written: what `depmod` lists in `modules.alias`.
    pub alias: Vec<String>,
    /// Its soft dependencies, one an entry, in the order written.
    pub softdep: Vec<Placement>,
    /// What it may ask the kernel for while it binds a device, in the
    /// order written.
    pub weakdep: Vec<String>,
    /// The firmware files it may ask the kernel to load, by their names
    /// beneath the firmware directory, in the order written.
    pub firmware: Vec<String>,
}

/// Why an object is not a module whose `.modinfo` can be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It does not begin as an ELF64 little-endian object.
    #[error("it is not an ELF64 little-endian object")]
    NotElf,
    /// A header or a section it names lies beyond its end.
    #[error("its {what} lies beyond its end of {length} bytes")]
    Truncated {
        /// What was looked for.
        what: &'static str,
        /// How long the object is.
        length: usize,
    },
    /// No section of it is named `.modinfo`.
    #[error("it has no .modinfo section")]
    NoModinfo,
    /// An entry of its `.modinfo` is not text.
    #[error("an entry of its .modinfo is not UTF-8")]
    NotText,
}

/// The size of a section header in an ELF64 object.
const SECTION_HEADER: usize = 64;

/// A section that occupies no bytes in the file (`SHT_NOBITS`).
const NO_BITS: u32 = 8;

/// The section index that says "the real one is elsewhere" (`SHN_XINDEX`).
const EXTENDED_INDEX: u16 = 0xffff;

/// The section whose strings this reads.
const SECTION: &[u8] = b".modinfo";

/// Read the `.modinfo` of `input`, a kernel module's ELF object,
/// decompressed.
///
/// # Errors
///
/// [`Error`] where `input` is no ELF64 little-endian object, is cut short,
/// has no `.modinfo`, or holds an entry there that is not text.
pub fn read(input: &[u8]) -> Result<Modinfo, Error> {
    if input.len() < 64 || &input[..4] != b"\x7fELF" || input[4] != 2 || input[5] != 1 {
        return Err(Error::NotElf);
    }
    let truncated = |what| Error::Truncated {
        what,
        length: input.len(),
    };
    let headers = usize::try_from(u64_at(input, 0x28)).map_err(|_| truncated("section headers"))?;
    let size = usize::from(u16_at(input, 0x3a));
    if headers == 0 || size < SECTION_HEADER {
        return Err(Error::NoModinfo);
    }
    let header = |index: usize| -> Result<&[u8], Error> {
        index
            .checked_mul(size)
            .and_then(|at| at.checked_add(headers))
            .and_then(|at| input.get(at..at.checked_add(SECTION_HEADER)?))
            .ok_or_else(|| truncated("section headers"))
    };
    let first = header(0)?;
    let count = match u16_at(input, 0x3c) {
        0 => usize::try_from(u64_at(first, 0x20)).map_err(|_| truncated("section headers"))?,
        count => usize::from(count),
    };
    let names = match u16_at(input, 0x3e) {
        EXTENDED_INDEX => {
            usize::try_from(u32_at(first, 0x28)).map_err(|_| truncated("section names"))?
        }
        names => usize::from(names),
    };
    let contents = |header: &[u8], what| -> Result<&[u8], Error> {
        let at = usize::try_from(u64_at(header, 0x18)).map_err(|_| truncated(what))?;
        let length = usize::try_from(u64_at(header, 0x20)).map_err(|_| truncated(what))?;
        at.checked_add(length)
            .and_then(|end| input.get(at..end))
            .ok_or_else(|| truncated(what))
    };
    // Every header the object counts is within it, before any is read: an
    // object cut short is refused as one, wherever its `.modinfo` is.
    match count.checked_sub(1) {
        None => return Err(Error::NoModinfo),
        Some(last) => header(last)?,
    };
    if names >= count {
        return Err(truncated("section names"));
    }
    let strings = contents(header(names)?, "section names")?;
    for index in 0..count {
        let section = header(index)?;
        let name = usize::try_from(u32_at(section, 0)).map_err(|_| truncated("section names"))?;
        let called = strings
            .get(name..)
            .and_then(|rest| rest.split(|byte| *byte == 0).next());
        if called == Some(SECTION) && u32_at(section, 4) != NO_BITS {
            return entries(contents(section, "section .modinfo")?);
        }
    }
    Err(Error::NoModinfo)
}

/// The entries of a `.modinfo` section's bytes.
fn entries(section: &[u8]) -> Result<Modinfo, Error> {
    let mut modinfo = Modinfo::default();
    for entry in section.split(|byte| *byte == 0) {
        let entry = std::str::from_utf8(entry).map_err(|_| Error::NotText)?;
        match entry.split_once('=') {
            Some(("name", name)) => modinfo.name = Some(name.to_owned()),
            Some(("depends", depends)) => modinfo.depends.extend(
                depends
                    .split(',')
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            ),
            Some(("alias", pattern)) if !pattern.is_empty() => {
                modinfo.alias.push(pattern.to_owned());
            }
            Some(("softdep", words)) => modinfo.softdep.push(Placement::of(words)),
            Some(("weakdep", name)) if !name.is_empty() => modinfo.weakdep.push(name.to_owned()),
            Some(("firmware", file)) if !file.is_empty() => modinfo.firmware.push(file.to_owned()),
            _ => {}
        }
    }
    Ok(modinfo)
}

/// The little-endian `u16` at `at` of `bytes`, which is long enough.
fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

/// The little-endian `u32` at `at` of `bytes`, which is long enough.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(word)
}

/// The little-endian `u64` at `at` of `bytes`, which is long enough.
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(word)
}

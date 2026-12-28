// SPDX-License-Identifier: Apache-2.0

//! What the loader reads of an ELF file before anything else: its program
//! headers, its dynamic section, and the bytes an address of a loaded
//! segment names (the System V gABI, "Program Header" and "Dynamic
//! Section"). Every other question of [`super`] is asked through these, so
//! that each reads the file as the loader does -- by its segments, never by
//! a section header, which a program stripped of them lacks.

use super::Error;

/// Program header types: a segment the loader maps.
pub(super) const PT_LOAD: u32 = 1;
/// The segment of the dynamic section, where every question of the loader begins.
pub(super) const PT_DYNAMIC: u32 = 2;
/// The segment naming the program's loader.
pub(super) const PT_INTERP: u32 = 3;
/// A segment of notes, the dlopen notes among them.
pub(super) const PT_NOTE: u32 = 4;
/// The segment whose flags say whether the stack may be run.
pub(super) const PT_GNU_STACK: u32 = 0x6474_e551;
/// The segment the loader makes read-only once it has relocated it.
pub(super) const PT_GNU_RELRO: u32 = 0x6474_e552;
/// The segment of the program's properties, its CET features among them.
pub(super) const PT_GNU_PROPERTY: u32 = 0x6474_e553;

/// Dynamic section tags: the end of the section.
const DT_NULL: u64 = 0;
/// A library the object needs, by its soname.
pub(super) const DT_NEEDED: u64 = 1;
/// The System V hash table, whose chain count is the symbols' count.
pub(super) const DT_HASH: u64 = 4;
/// The address of the dynamic string table every name is read from.
pub(super) const DT_STRTAB: u64 = 5;
/// The address of the dynamic symbol table.
pub(super) const DT_SYMTAB: u64 = 6;
/// The size of the dynamic string table.
pub(super) const DT_STRSZ: u64 = 10;
/// The size of one dynamic symbol.
pub(super) const DT_SYMENT: u64 = 11;
/// The name a library says it is loaded by.
pub(super) const DT_SONAME: u64 = 14;
/// The directories an object and every object below it search, but where it has a `DT_RUNPATH`.
pub(super) const DT_RPATH: u64 = 15;
/// That every symbol is bound before the program starts.
pub(super) const DT_BIND_NOW: u64 = 24;
/// The directories an object searches for the libraries it needs itself.
pub(super) const DT_RUNPATH: u64 = 29;
/// The object's flags, `DF_BIND_NOW` among them.
pub(super) const DT_FLAGS: u64 = 30;
/// The GNU hash table, whose last chain ends the symbols' count.
pub(super) const DT_GNU_HASH: u64 = 0x6fff_fef5;
/// The address of the version of each dynamic symbol.
pub(super) const DT_VERSYM: u64 = 0x6fff_fff0;
/// The object's further flags, `DF_1_NOW` among them.
pub(super) const DT_FLAGS_1: u64 = 0x6fff_fffb;
/// The address of the versions the object defines.
pub(super) const DT_VERDEF: u64 = 0x6fff_fffc;
/// How many versions the object defines.
pub(super) const DT_VERDEFNUM: u64 = 0x6fff_fffd;
/// The address of the versions the object requires of each library.
pub(super) const DT_VERNEED: u64 = 0x6fff_fffe;
/// How many libraries the object requires versions of.
pub(super) const DT_VERNEEDNUM: u64 = 0x6fff_ffff;

/// A program header: what it is, its flags, where in the file, where in
/// memory, how much of it the file holds, and the alignment it asks for.
pub(super) struct Header {
    pub(super) kind: u32,
    pub(super) flags: u32,
    pub(super) offset: u64,
    pub(super) address: u64,
    pub(super) size: u64,
    pub(super) align: u64,
}

/// Every program header of `binary`, whose file header [`super::judged`]
/// has judged ELF64 for x86-64.
///
/// # Errors
///
/// [`Error::HeaderCut`] for a file header cut short,
/// [`Error::HeaderSize`] for program headers of another size than 56
/// bytes, and [`Error::HeadersOutside`] for a program header past the
/// file.
pub(super) fn program_headers(binary: &[u8]) -> Result<Vec<Header>, Error> {
    let stops = Error::HeaderCut;
    let offset = u64_at(binary, 0x20).ok_or(stops)?;
    let size = u64::from(u16_at(binary, 0x36).ok_or(stops)?);
    let count = u64::from(u16_at(binary, 0x38).ok_or(stops)?);
    if size != 56 {
        return Err(Error::HeaderSize);
    }
    let outside = Error::HeadersOutside;
    (0..count)
        .map(|index| {
            let at = index
                .checked_mul(size)
                .and_then(|from| offset.checked_add(from))
                .and_then(|at| usize::try_from(at).ok())
                .ok_or(outside)?;
            let header = binary
                .get(at..at.checked_add(56).ok_or(outside)?)
                .ok_or(outside)?;
            Ok(Header {
                kind: u32_at(header, 0).ok_or(outside)?,
                flags: u32_at(header, 4).ok_or(outside)?,
                offset: u64_at(header, 8).ok_or(outside)?,
                address: u64_at(header, 16).ok_or(outside)?,
                size: u64_at(header, 32).ok_or(outside)?,
                align: u64_at(header, 48).ok_or(outside)?,
            })
        })
        .collect()
}

/// An entry of the dynamic section: its tag and its value.
pub(super) type Entry = (u64, u64);

/// The entries of `binary`'s dynamic section, as the loader reads them: its
/// tags and values up to `DT_NULL`; `None` for a static program, which has
/// none.
///
/// # Errors
///
/// [`Error::DynamicOutside`] for a section past the file.
pub(super) fn entries(binary: &[u8], headers: &[Header]) -> Result<Option<Vec<Entry>>, Error> {
    let Some(dynamic) = headers.iter().find(|header| header.kind == PT_DYNAMIC) else {
        return Ok(None);
    };
    let section = slice(binary, dynamic.offset, dynamic.size).ok_or(Error::DynamicOutside)?;
    let mut entries = Vec::new();
    for entry in section.as_chunks::<16>().0 {
        let (tag, value) = (le64(&entry[..8]), le64(&entry[8..]));
        if tag == DT_NULL {
            break;
        }
        entries.push((tag, value));
    }
    Ok(Some(entries))
}

/// A binary's dynamic section as the loader reads it: its entries
/// ([`entries`]), with the program headers that say where an address lies
/// in the file.
pub(super) struct Dynamic<'a> {
    binary: &'a [u8],
    headers: &'a [Header],
    entries: &'a [Entry],
}

impl<'a> Dynamic<'a> {
    /// The dynamic section of `binary` whose `entries` were read from it,
    /// and whose program headers are `headers`.
    pub(super) fn new(binary: &'a [u8], headers: &'a [Header], entries: &'a [Entry]) -> Self {
        Self {
            binary,
            headers,
            entries,
        }
    }

    /// Every value of the tag `tag`, in the section's order.
    pub(super) fn all(&self, tag: u64) -> impl Iterator<Item = u64> + '_ {
        self.entries
            .iter()
            .filter(move |(each, _)| *each == tag)
            .map(|(_, value)| *value)
    }

    /// The value of the tag `tag` the loader takes: the last, as glibc's
    /// table of the section (`get-dynamic-info.h`) keeps it.
    pub(super) fn value(&self, tag: u64) -> Option<u64> {
        self.all(tag).last()
    }

    /// Whether any of `tags` is in the section.
    pub(super) fn has_any(&self, tags: &[u64]) -> bool {
        self.entries.iter().any(|(tag, _)| tags.contains(tag))
    }

    /// The `length` bytes at the address `address` once loaded, as the
    /// segment that loads them says: `None` where no segment loads them
    /// whole from the file.
    pub(super) fn loaded(&self, address: u64, length: u64) -> Option<&'a [u8]> {
        let end = address.checked_add(length)?;
        self.headers
            .iter()
            .filter(|header| header.kind == PT_LOAD)
            .find(|header| {
                address >= header.address && end <= header.address.saturating_add(header.size)
            })
            .and_then(|header| header.offset.checked_add(address - header.address))
            .and_then(|at| slice(self.binary, at, length))
    }

    /// The bytes from the address `address` to the end of the segment that
    /// loads it: a table whose length only its own contents say.
    pub(super) fn from(&self, address: u64) -> Option<&'a [u8]> {
        let header = self
            .headers
            .iter()
            .filter(|header| header.kind == PT_LOAD)
            .find(|header| {
                address >= header.address && address < header.address.saturating_add(header.size)
            })?;
        let skipped = address - header.address;
        slice(
            self.binary,
            header.offset.checked_add(skipped)?,
            header.size - skipped,
        )
    }

    /// The table of names (`DT_STRTAB`, `DT_STRSZ`).
    ///
    /// # Errors
    ///
    /// [`Error::NamesMissing`] where either tag is not there,
    /// [`Error::NamesUnloaded`] where no segment loads the table, and
    /// [`Error::NamesOutside`] where its segment says it is past the file.
    pub(super) fn strings(&self) -> Result<Strings<'a>, Error> {
        let (Some(table), Some(size)) = (self.value(DT_STRTAB), self.value(DT_STRSZ)) else {
            return Err(Error::NamesMissing);
        };
        let end = table.checked_add(size).ok_or(Error::NamesUnloaded)?;
        let segment = self
            .headers
            .iter()
            .filter(|header| header.kind == PT_LOAD)
            .find(|header| {
                table >= header.address && end <= header.address.saturating_add(header.size)
            })
            .ok_or(Error::NamesUnloaded)?;
        let at = segment
            .offset
            .checked_add(table - segment.address)
            .ok_or(Error::NamesOutside)?;
        slice(self.binary, at, size)
            .map(Strings)
            .ok_or(Error::NamesOutside)
    }
}

/// A table of names: each a run of bytes up to a NUL, named by where it
/// begins.
#[derive(Clone, Copy)]
pub(super) struct Strings<'a>(&'a [u8]);

impl<'a> Strings<'a> {
    /// The name at `offset`, as text: `None` where it begins past the table,
    /// runs past its end without a NUL, or is no UTF-8.
    pub(super) fn at(self, offset: u64) -> Option<&'a str> {
        let start = usize::try_from(offset).ok()?;
        let rest = self.0.get(start..)?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        std::str::from_utf8(&rest[..end]).ok()
    }
}

/// The `size` bytes of `bytes` from `offset`, `None` where they run past.
pub(super) fn slice(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    bytes.get(start..end)
}

/// The little-endian `u16` at `at` of `bytes`, which the file header
/// and each symbol's version are read by; none past their end.
pub(super) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

/// The little-endian `u32` at `at` of `bytes`, which program headers,
/// notes, hash tables and versions are read by; none past their end.
pub(super) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The little-endian `u64` at `at` of `bytes`, which program headers
/// and symbols are read by; none past their end.
pub(super) fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Eight bytes, little-endian, where the caller holds exactly eight.
fn le64(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

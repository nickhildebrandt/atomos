// SPDX-License-Identifier: Apache-2.0

//! A relocatable object (`ET_REL`) -- an object file, an archive's member
//! -- laid out as a linker lays one, and its debugging information
//! relocated to that layout: what [`crate::variadic`] reads of an object
//! as it reads a program. In an object every address and every offset
//! into another section the debugging information holds is a relocation
//! still (x86-64 psABI, section 4.4): the bytes in place are 0, the value
//! is the symbol's plus the addend.
//!
//! The sections that take memory (`SHF_ALLOC`) are laid one after another
//! from [`FIRST`], each from a multiple of 16: distinct places, which is
//! all the reading asks of them -- a function's entry found in the
//! section of code laid there. The others, the debugging information's
//! own, are at 0, as a linker leaves them: an offset into one is the
//! offset itself. A relocation against no section -- an undefined symbol
//! -- is at 0 too, in no section of code.

use super::Error;
use super::dynamic::{u16_at, u64_at};
use super::section::Section;

/// Where the first section that takes memory is laid: past 0, which
/// names no code.
const FIRST: u64 = 0x1000;

/// A section's flag: it takes memory when the object is loaded
/// (`SHF_ALLOC`).
const SHF_ALLOC: u64 = 0x2;

/// The section types of a symbol table and of relocations with and
/// without addends (gABI, "Sections").
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;

/// The length of a symbol and of a relocation with its addend (ELF64).
const SYMBOL: usize = 24;
const RELOCATION: usize = 24;

/// A symbol's section index: none (`SHN_UNDEF`), the first of the
/// reserved ones (`SHN_LORESERVE`) and an absolute value (`SHN_ABS`).
const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;

/// The relocations debugging information holds (x86-64 psABI, table
/// 4.10): none, a 64-bit and a 32-bit value, a sign-extended 32-bit one,
/// and a thread-local variable's offset of 64 and 32 bits, in a location
/// this reads over.
const R_X86_64_NONE: u32 = 0;
const R_X86_64_64: u32 = 1;
const R_X86_64_32: u32 = 10;
const R_X86_64_32S: u32 = 11;
const R_X86_64_DTPOFF64: u32 = 17;
const R_X86_64_DTPOFF32: u32 = 21;

/// The address each of `sections`, in their order, is laid at.
pub(super) fn laid(sections: &[Section<'_>]) -> Vec<u64> {
    let mut next = FIRST;
    sections
        .iter()
        .map(|each| {
            if each.flags & SHF_ALLOC == 0 {
                return 0;
            }
            let at = next;
            let size = each.bytes.map_or(0, |bytes| bytes.len() as u64);
            next = at.saturating_add(size).saturating_add(15) & !15;
            at
        })
        .collect()
}

/// The bytes of the section at `index` of `sections`, laid at `addresses`,
/// with every relocation the object holds for it applied; none where it
/// holds none, so that its bytes are read as they are.
///
/// # Errors
///
/// [`Error::DebugRelocation`]: a relocation without its addend (`SHT_REL`,
/// which x86-64 does not write), of a type debugging information does not
/// hold, outside its section, against a symbol its table has not, or
/// whose value does not fit its place; [`Error::SectionOutside`] for a
/// table past the file.
pub(super) fn relocated(
    sections: &[Section<'_>],
    addresses: &[u64],
    index: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let target = sections
        .get(index)
        .and_then(|each| each.bytes)
        .ok_or(Error::SectionOutside)?;
    let mut relocated: Option<Vec<u8>> = None;
    for table in sections
        .iter()
        .filter(|each| usize::try_from(each.info).ok() == Some(index))
    {
        match table.kind {
            SHT_RELA => {}
            SHT_REL => return Err(Error::DebugRelocation),
            _ => continue,
        }
        let bytes = relocated.get_or_insert_with(|| target.to_vec());
        let symbols = usize::try_from(table.link)
            .ok()
            .and_then(|link| sections.get(link))
            .filter(|each| each.kind == SHT_SYMTAB)
            .ok_or(Error::DebugRelocation)?
            .bytes
            .ok_or(Error::SectionOutside)?;
        let entries = table.bytes.ok_or(Error::SectionOutside)?;
        for entry in entries.chunks(RELOCATION) {
            apply(bytes, entry, symbols, addresses)?;
        }
    }
    Ok(relocated)
}

/// Applies the relocation `entry` to `bytes`, its symbol in `symbols`,
/// each section laid at `addresses`.
///
/// # Errors
///
/// [`Error::DebugRelocation`], as [`relocated`].
fn apply(bytes: &mut [u8], entry: &[u8], symbols: &[u8], addresses: &[u64]) -> Result<(), Error> {
    let unread = Error::DebugRelocation;
    let offset = u64_at(entry, 0).ok_or(unread)?;
    let information = u64_at(entry, 8).ok_or(unread)?;
    let addend = u64_at(entry, 16).ok_or(unread)?;
    let symbol = information >> 32;
    let kind = u32::try_from(information & 0xffff_ffff).map_err(|_| unread)?;
    if kind == R_X86_64_NONE {
        return Ok(());
    }
    let at = usize::try_from(symbol)
        .ok()
        .and_then(|symbol| symbol.checked_mul(SYMBOL))
        .ok_or(unread)?;
    let symbol = symbols
        .get(at..)
        .filter(|rest| rest.len() >= SYMBOL)
        .ok_or(unread)?;
    let section = u16_at(symbol, 6).ok_or(unread)?;
    let value = u64_at(symbol, 8).ok_or(unread)?;
    let base = match section {
        SHN_UNDEF | SHN_ABS => 0,
        index if index < SHN_LORESERVE => *addresses.get(usize::from(index)).ok_or(unread)?,
        _ => return Err(unread),
    };
    let result = base.wrapping_add(value).wrapping_add(addend);
    let written: Vec<u8> = match kind {
        R_X86_64_64 | R_X86_64_DTPOFF64 => result.to_le_bytes().to_vec(),
        R_X86_64_32 | R_X86_64_DTPOFF32 => u32::try_from(result)
            .map_err(|_| unread)?
            .to_le_bytes()
            .to_vec(),
        R_X86_64_32S => i32::try_from(result.cast_signed())
            .map_err(|_| unread)?
            .to_le_bytes()
            .to_vec(),
        _ => return Err(unread),
    };
    let start = usize::try_from(offset).map_err(|_| unread)?;
    let end = start.checked_add(written.len()).ok_or(unread)?;
    bytes
        .get_mut(start..end)
        .ok_or(unread)?
        .copy_from_slice(&written);
    Ok(())
}

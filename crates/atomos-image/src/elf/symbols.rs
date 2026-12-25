// SPDX-License-Identifier: Apache-2.0

//! A binary's interface to the loader: every symbol of its dynamic symbol
//! table -- what it defines for others and what it takes from them --, each
//! with its version, and the versions it defines and requires (the System
//! V gABI, "Symbol Table"; the LSB's "Symbol Versioning"; GNU's hash
//! table). Read as the loader reads them, through the dynamic section and
//! the segments it loads, never through a section header: a library cut
//! down to what the loader reads says the same as the whole one.
//!
//! The dynamic section does not say how many symbols there are: the hash
//! table does, GNU's (`DT_GNU_HASH`) by its last chain, the System V one
//! (`DT_HASH`) by its count of chains, as the loader and binutils each
//! take it.

use std::collections::BTreeMap;

use super::Error;
use super::dynamic::{
    DT_GNU_HASH, DT_HASH, DT_SYMENT, DT_SYMTAB, DT_VERDEF, DT_VERDEFNUM, DT_VERNEED, DT_VERNEEDNUM,
    DT_VERSYM, Dynamic, Strings, u16_at, u32_at, u64_at,
};

/// A binary's dynamic symbols and versions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Symbols {
    /// What it defines that another object may bind to, in the table's
    /// order: global, weak or unique, of default or protected visibility.
    pub defined: Vec<Symbol>,
    /// What it takes from another object, in the table's order.
    pub undefined: Vec<Symbol>,
    /// The versions it defines (`DT_VERDEF`), in their order.
    pub definitions: Vec<Definition>,
    /// The versions it requires, by the library it requires each of
    /// (`DT_VERNEED`), in their order.
    pub requirements: Vec<Requirement>,
}

/// One symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    /// Its name.
    pub name: String,
    /// The version it is defined at or required of, where it has one.
    pub version: Option<Version>,
    /// Of a symbol at a version the object requires rather than defines:
    /// the library it requires the version of, as its `DT_VERNEED` names
    /// it.
    pub library: Option<String>,
    /// What it is.
    pub kind: Kind,
    /// How it binds.
    pub binding: Binding,
    /// Who may see it.
    pub visibility: Visibility,
    /// Its size in bytes: what a copy of a data object takes.
    pub size: u64,
    /// Its value (`st_value`): of a definition, its address in the object.
    /// Whether two definitions share one, and the alignment its lowest set
    /// bit gives, are what a linker reads of it to copy a data object into
    /// a program -- the copy's alignment and every alias it redirects with
    /// it (lld's `SharedFile::parse` and `getSymbolsAt`).
    pub value: u64,
    /// The index of the section it is defined in (`st_shndx`), whose
    /// alignment bounds that of a copy (`sh_addralign`); 0 for a
    /// symbol it takes from another object.
    pub section: u16,
}

/// A symbol's version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The version's name: `GLIBC_2.34`, `ZLIB_1.2.0`.
    pub name: String,
    /// Of a definition: not its default, so that only a reference that
    /// names this version binds to it (`foo@VER` rather than `foo@@VER`).
    pub hidden: bool,
    /// Of a requirement: weak, so that the object loads where the library
    /// lacks the version (`VER_FLG_WEAK`).
    pub weak: bool,
}

/// What a symbol is (`STT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// No type said (`STT_NOTYPE`).
    Untyped,
    /// A data object (`STT_OBJECT`).
    Object,
    /// A function (`STT_FUNC`).
    Function,
    /// A section (`STT_SECTION`).
    Section,
    /// A source file (`STT_FILE`).
    File,
    /// A common block (`STT_COMMON`).
    Common,
    /// A thread-local object (`STT_TLS`).
    ThreadLocal,
    /// A function chosen when it is bound (`STT_GNU_IFUNC`).
    Indirect,
    /// A type of another number.
    Other(u8),
}

/// How a symbol binds (`STB_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// Seen only in its own object (`STB_LOCAL`).
    Local,
    /// Seen by every object (`STB_GLOBAL`).
    Global,
    /// Seen by every object, below a global of the same name; a reference
    /// that finds none is null (`STB_WEAK`).
    Weak,
    /// One for the whole process (`STB_GNU_UNIQUE`).
    Unique,
    /// A binding of another number.
    Other(u8),
}

/// Who may see a symbol (`STV_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// As its binding says (`STV_DEFAULT`).
    Default,
    /// Its own object alone, and unreachable from another (`STV_INTERNAL`).
    Internal,
    /// Its own object alone (`STV_HIDDEN`).
    Hidden,
    /// Every object, and its own always binds to its own (`STV_PROTECTED`).
    Protected,
}

/// A version an object defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Definition {
    /// Its name.
    pub name: String,
    /// The object's own name rather than a version (`VER_FLG_BASE`).
    pub base: bool,
    /// Weak (`VER_FLG_WEAK`).
    pub weak: bool,
    /// The versions it follows, by their names.
    pub parents: Vec<String>,
}

/// The versions an object requires of one library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// The library, by the name its `DT_NEEDED` gives it.
    pub library: String,
    /// The versions, each by its name and whether it is weak.
    pub versions: Vec<Version>,
}

impl Symbols {
    /// Whether the object loads libraries itself at run time: it takes
    /// `dlopen` or `dlmopen` from another object -- a site its
    /// `.note.dlopen` may or may not declare.
    #[must_use]
    pub fn opens_libraries(&self) -> bool {
        self.undefined
            .iter()
            .any(|symbol| symbol.name == "dlopen" || symbol.name == "dlmopen")
    }
}

/// The size of an ELF64 symbol.
pub(super) const SYMBOL_SIZE: u64 = 24;

/// `VER_FLG_BASE` and `VER_FLG_WEAK`.
const BASE: u16 = 0x1;
const WEAK: u16 = 0x2;

/// The bit of a symbol's version index that hides it.
const HIDDEN: u16 = 0x8000;

/// The symbols and versions of the dynamic section `dynamic`.
pub(super) fn read(dynamic: &Dynamic<'_>) -> Result<Symbols, Error> {
    let Some(table) = dynamic.value(DT_SYMTAB) else {
        return Ok(Symbols::default());
    };
    if dynamic
        .value(DT_SYMENT)
        .is_some_and(|size| size != SYMBOL_SIZE)
    {
        return Err(Error::SymbolSize);
    }
    let strings = dynamic.strings()?;
    let count = count(dynamic)?;
    let bytes = count
        .checked_mul(SYMBOL_SIZE)
        .and_then(|length| dynamic.loaded(table, length))
        .ok_or(Error::SymbolsOutside)?;
    let indices = match dynamic.value(DT_VERSYM) {
        None => None,
        Some(at) => Some(
            count
                .checked_mul(2)
                .and_then(|length| dynamic.loaded(at, length))
                .ok_or(Error::VersionsOutside)?,
        ),
    };
    let definitions = definitions(dynamic, strings)?;
    let requirements = requirements(dynamic, strings)?;
    let mut out = Symbols {
        definitions: definitions.iter().map(|(_, it)| it.clone()).collect(),
        requirements: requirements
            .iter()
            .map(|(library, versions)| Requirement {
                library: library.clone(),
                versions: versions.iter().map(|(_, it)| it.clone()).collect(),
            })
            .collect(),
        ..Symbols::default()
    };
    // Each version by its index, an own one before a required one of the
    // same index, and the library a required one is required of: none for
    // the object's own.
    let mut by_index = BTreeMap::new();
    for (library, versions) in &requirements {
        for (number, version) in versions {
            by_index
                .entry(*number)
                .or_insert_with(|| (version.clone(), Some(library.clone())));
        }
    }
    for (number, found) in &definitions {
        let version = Version {
            name: found.name.clone(),
            hidden: false,
            weak: false,
        };
        by_index.insert(*number, (version, None));
    }
    // The first symbol is the null one, which stands for none.
    for (index, entry) in bytes.as_chunks::<24>().0.iter().enumerate().skip(1) {
        let symbol = |at| u32_at(entry, at);
        let name = symbol(0)
            .and_then(|offset| strings.at(u64::from(offset)))
            .ok_or(Error::SymbolUnnamed)?;
        let (info, other) = (entry[4], entry[5]);
        let section = u16_at(entry, 6).unwrap_or_default();
        let defined = section != 0;
        let index_version = indices.and_then(|indices| u16_at(indices, index * 2));
        // A symbol at a version its object defines, or requires: an object
        // a program copies out of a library (a copy relocation) is defined
        // in the program at the version it requires of the library.
        let (version, library) = match index_version.map(|raw| (raw & !HIDDEN, raw & HIDDEN != 0)) {
            None | Some((0 | 1, _)) => (None, None),
            Some((wanted, hidden)) => {
                let (version, library) = by_index.get(&wanted).ok_or(Error::VersionUnknown)?;
                let version = Version {
                    hidden: hidden && library.is_none(),
                    ..version.clone()
                };
                (Some(version), library.clone())
            }
        };
        let one = Symbol {
            name: name.to_owned(),
            version,
            library,
            kind: kind(info & 0xf),
            binding: binding(info >> 4),
            visibility: visibility(other),
            size: u64_at(entry, 16).unwrap_or_default(),
            value: u64_at(entry, 8).unwrap_or_default(),
            section,
        };
        if !defined {
            out.undefined.push(one);
        } else if matches!(
            one.binding,
            Binding::Global | Binding::Weak | Binding::Unique
        ) && matches!(one.visibility, Visibility::Default | Visibility::Protected)
        {
            out.defined.push(one);
        }
    }
    Ok(out)
}

/// How many symbols the dynamic symbol table holds, the null one
/// included, as its hash table says.
pub(super) fn count(dynamic: &Dynamic<'_>) -> Result<u64, Error> {
    if let Some(at) = dynamic.value(DT_GNU_HASH) {
        return gnu_count(dynamic, at);
    }
    let at = dynamic.value(DT_HASH).ok_or(Error::SymbolsUncounted)?;
    let header = dynamic.loaded(at, 8).ok_or(Error::HashOutside)?;
    Ok(u64::from(u32_at(header, 4).ok_or(Error::HashOutside)?))
}

/// The count GNU's hash table says: past the last symbol its buckets name,
/// the end of that symbol's chain, whose last entry has its lowest bit set.
fn gnu_count(dynamic: &Dynamic<'_>, at: u64) -> Result<u64, Error> {
    let outside = Error::HashOutside;
    let header = dynamic.loaded(at, 16).ok_or(outside)?;
    let field = |at| u32_at(header, at).map(u64::from).ok_or(outside);
    let (buckets, first, blooms) = (field(0)?, field(4)?, field(8)?);
    let buckets_at = blooms
        .checked_mul(8)
        .and_then(|length| (at + 16).checked_add(length))
        .ok_or(outside)?;
    let table = buckets
        .checked_mul(4)
        .and_then(|length| dynamic.loaded(buckets_at, length))
        .ok_or(outside)?;
    let last = table
        .as_chunks::<4>()
        .0
        .iter()
        .map(|bucket| u32::from_le_bytes(*bucket))
        .max()
        .unwrap_or(0);
    let last = u64::from(last);
    if last < first {
        // No bucket names a symbol: those before the first hashed are all.
        return Ok(first);
    }
    let chains_at = buckets_at.checked_add(buckets * 4).ok_or(outside)?;
    let chains = dynamic.from(chains_at).ok_or(outside)?;
    let mut index = last;
    loop {
        let at = usize::try_from((index - first) * 4).map_err(|_| outside)?;
        let hash = u32_at(chains, at).ok_or(outside)?;
        if hash & 1 == 1 {
            return Ok(index + 1);
        }
        index += 1;
    }
}

/// Each version `DT_VERDEF` defines, with the index its symbols name it by.
fn definitions(
    dynamic: &Dynamic<'_>,
    strings: Strings<'_>,
) -> Result<Vec<(u16, Definition)>, Error> {
    let (Some(start), Some(count)) = (dynamic.value(DT_VERDEF), dynamic.value(DT_VERDEFNUM)) else {
        return Ok(Vec::new());
    };
    let outside = Error::VersionsOutside;
    let bytes = dynamic.from(start).ok_or(outside)?;
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut budget = Budget::of(bytes);
    for _ in 0..count {
        let flags = u16_at(bytes, at + 2).ok_or(outside)?;
        let number = u16_at(bytes, at + 4).ok_or(outside)?;
        let names = u16_at(bytes, at + 6).ok_or(outside)?;
        let auxiliary = u32_at(bytes, at + 12).ok_or(outside)?;
        let next = u32_at(bytes, at + 16).ok_or(outside)?;
        let mut name_at = at.checked_add(offset(auxiliary)).ok_or(outside)?;
        let mut names_read = Vec::new();
        for _ in 0..names {
            budget.spend()?;
            let name = u32_at(bytes, name_at)
                .and_then(|offset| strings.at(u64::from(offset)))
                .ok_or(Error::SymbolUnnamed)?;
            names_read.push(name.to_owned());
            let following = u32_at(bytes, name_at + 4).ok_or(outside)?;
            if following == 0 {
                break;
            }
            name_at = name_at.checked_add(offset(following)).ok_or(outside)?;
        }
        let mut names_read = names_read.into_iter();
        let name = names_read.next().ok_or(outside)?;
        out.push((
            number,
            Definition {
                name,
                base: flags & BASE != 0,
                weak: flags & WEAK != 0,
                parents: names_read.collect(),
            },
        ));
        if next == 0 {
            break;
        }
        at = at.checked_add(offset(next)).ok_or(outside)?;
    }
    Ok(out)
}

/// A library an object requires versions of, by its name, with each
/// version and the index its symbols name it by.
type Required = (String, Vec<(u16, Version)>);

/// Each library `DT_VERNEED` requires versions of, with each version and
/// the index its symbols name it by.
fn requirements(dynamic: &Dynamic<'_>, strings: Strings<'_>) -> Result<Vec<Required>, Error> {
    let (Some(start), Some(count)) = (dynamic.value(DT_VERNEED), dynamic.value(DT_VERNEEDNUM))
    else {
        return Ok(Vec::new());
    };
    let outside = Error::VersionsOutside;
    let bytes = dynamic.from(start).ok_or(outside)?;
    let named = |at| {
        u32_at(bytes, at)
            .and_then(|offset| strings.at(u64::from(offset)))
            .map(str::to_owned)
            .ok_or(Error::SymbolUnnamed)
    };
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut budget = Budget::of(bytes);
    for _ in 0..count {
        let versions = u16_at(bytes, at + 2).ok_or(outside)?;
        let library = named(at + 4)?;
        let auxiliary = u32_at(bytes, at + 8).ok_or(outside)?;
        let next = u32_at(bytes, at + 12).ok_or(outside)?;
        let mut version_at = at.checked_add(offset(auxiliary)).ok_or(outside)?;
        let mut read = Vec::new();
        for _ in 0..versions {
            budget.spend()?;
            let flags = u16_at(bytes, version_at + 4).ok_or(outside)?;
            let number = u16_at(bytes, version_at + 6).ok_or(outside)?;
            read.push((
                number,
                Version {
                    name: named(version_at + 8)?,
                    hidden: false,
                    weak: flags & WEAK != 0,
                },
            ));
            let following = u32_at(bytes, version_at + 12).ok_or(outside)?;
            if following == 0 {
                break;
            }
            version_at = version_at.checked_add(offset(following)).ok_or(outside)?;
        }
        out.push((library, read));
        if next == 0 {
            break;
        }
        at = at.checked_add(offset(next)).ok_or(outside)?;
    }
    Ok(out)
}

/// How many version entries a table's bytes can hold, each of at least
/// eight bytes: the loader ends a chain at its last entry's zero, never at
/// a count, so a chain that comes back on itself, or tables whose chains
/// share their entries, would otherwise be read without end.
struct Budget(usize);

impl Budget {
    fn of(bytes: &[u8]) -> Self {
        Self(bytes.len() / 8)
    }

    /// One entry more read, or [`Error::VersionsOutside`] past what the
    /// bytes hold.
    fn spend(&mut self) -> Result<(), Error> {
        self.0 = self.0.checked_sub(1).ok_or(Error::VersionsOutside)?;
        Ok(())
    }
}

/// A field of 32 bits as an offset: one no file reaches where it does not
/// fit, which the next bound refuses.
fn offset(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

impl Kind {
    /// Its number in a symbol's `st_info`, as the gABI numbers it.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Untyped => 0,
            Self::Object => 1,
            Self::Function => 2,
            Self::Section => 3,
            Self::File => 4,
            Self::Common => 5,
            Self::ThreadLocal => 6,
            Self::Indirect => 10,
            Self::Other(number) => number,
        }
    }
}

impl Binding {
    /// Its number in a symbol's `st_info`, as the gABI numbers it.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Local => 0,
            Self::Global => 1,
            Self::Weak => 2,
            Self::Unique => 10,
            Self::Other(number) => number,
        }
    }
}

impl Visibility {
    /// Its number in a symbol's `st_other`, as the gABI numbers it.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Internal => 1,
            Self::Hidden => 2,
            Self::Protected => 3,
        }
    }
}

fn kind(value: u8) -> Kind {
    match value {
        0 => Kind::Untyped,
        1 => Kind::Object,
        2 => Kind::Function,
        3 => Kind::Section,
        4 => Kind::File,
        5 => Kind::Common,
        6 => Kind::ThreadLocal,
        10 => Kind::Indirect,
        other => Kind::Other(other),
    }
}

fn binding(value: u8) -> Binding {
    match value {
        0 => Binding::Local,
        1 => Binding::Global,
        2 => Binding::Weak,
        10 => Binding::Unique,
        other => Binding::Other(other),
    }
}

fn visibility(other: u8) -> Visibility {
    match other & 0x3 {
        0 => Visibility::Default,
        1 => Visibility::Internal,
        2 => Visibility::Hidden,
        _ => Visibility::Protected,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use atomos_testkit::elf::Builder;

    use super::{Binding, Definition, Kind, Requirement, Symbol, Symbols, Version, Visibility};
    use crate::elf::{Error, symbols};

    /// One symbol of a test: its name, its `st_info`, its `st_other`,
    /// whether it is defined, its size, its version index, and its value.
    type Row = (&'static str, u8, u8, bool, u64, u16, u64);

    /// `rows` as a dynamic symbol table after the null symbol, its
    /// versions, and GNU's hash table counting them, in `fixture`, with
    /// the versions `definitions` and `requirements` say -- each a run of
    /// entries already laid out as the LSB lays them.
    fn table(fixture: &mut Builder, rows: &[Row]) -> (u64, u64) {
        let mut symbols = vec![0u8; 24];
        let mut indices = vec![0u8; 2];
        for (name, info, other, defined, size, version, value) in rows {
            let name = fixture.string(name);
            symbols.extend_from_slice(&u32::try_from(name).unwrap_or(0).to_le_bytes());
            symbols.push(*info);
            symbols.push(*other);
            symbols.extend_from_slice(&u16::from(*defined).to_le_bytes());
            symbols.extend_from_slice(&value.to_le_bytes());
            symbols.extend_from_slice(&size.to_le_bytes());
            indices.extend_from_slice(&version.to_le_bytes());
        }
        let symbols_at = fixture.blob(&symbols);
        let indices_at = fixture.blob(&indices);
        (symbols_at, indices_at)
    }

    /// GNU's hash table over `count` symbols, the null one included, all
    /// hashed from the first: one bucket naming the first, one word of
    /// bloom, the last chain entry's lowest bit set.
    fn gnu_hash(count: u32) -> Vec<u8> {
        let mut out = Vec::new();
        for field in [1u32, 1, 1, 6] {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out.extend_from_slice(&u64::MAX.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        for index in 1..count {
            let last = u32::from(index + 1 == count);
            out.extend_from_slice(&(index * 2 + last).to_le_bytes());
        }
        out
    }

    /// The version definitions of a zlib: its own name, `ZLIB_1.0`, and
    /// `ZLIB_1.2.0` after it, at the indices 1, 2 and 3.
    fn definitions(fixture: &mut Builder) -> u64 {
        let names = [
            fixture.string("libz.so.1"),
            fixture.string("ZLIB_1.0"),
            fixture.string("ZLIB_1.2.0"),
        ];
        let mut out = Vec::new();
        // (flags, index, names): the last names its parent after itself.
        let entries: [(u16, u16, &[u64]); 3] = [
            (1, 1, &[names[0]]),
            (0, 2, &[names[1]]),
            (2, 3, &[names[2], names[1]]),
        ];
        for (number, (flags, index, named)) in entries.iter().enumerate() {
            let count = u16::try_from(named.len()).unwrap_or(0);
            let next: u32 = if number + 1 == entries.len() {
                0
            } else {
                20 + 8 * u32::from(count)
            };
            for value in [1u16, *flags, *index, count] {
                out.extend_from_slice(&value.to_le_bytes());
            }
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&20u32.to_le_bytes());
            out.extend_from_slice(&next.to_le_bytes());
            for (at, name) in named.iter().enumerate() {
                out.extend_from_slice(&u32::try_from(*name).unwrap_or(0).to_le_bytes());
                let following: u32 = if at + 1 == named.len() { 0 } else { 8 };
                out.extend_from_slice(&following.to_le_bytes());
            }
        }
        fixture.blob(&out)
    }

    /// The version requirements of a program linked against glibc:
    /// `GLIBC_2.2.5` at index 4 and, weak, `GLIBC_2.34` at index 5.
    fn requirements(fixture: &mut Builder) -> u64 {
        let library = fixture.string("libc.so.6");
        let versions = [
            (0u16, 4u16, fixture.string("GLIBC_2.2.5")),
            (2, 5, fixture.string("GLIBC_2.34")),
        ];
        let mut out = Vec::new();
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&u32::try_from(library).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for (at, (flags, index, name)) in versions.iter().enumerate() {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&index.to_le_bytes());
            out.extend_from_slice(&u32::try_from(*name).unwrap_or(0).to_le_bytes());
            let following: u32 = if at + 1 == versions.len() { 0 } else { 16 };
            out.extend_from_slice(&following.to_le_bytes());
        }
        fixture.blob(&out)
    }

    /// `info` of a binding and a type.
    const fn info(binding: u8, kind: u8) -> u8 {
        (binding << 4) | kind
    }

    /// A zlib that defines three symbols at their versions, one hidden,
    /// keeps a local and a hidden one to itself, and takes `malloc`,
    /// `dlopen` at a weak version, and an unversioned weak symbol; and
    /// `stdout`, copied from glibc at the version it requires.
    const ROWS: [Row; 11] = [
        ("deflate", info(1, 2), 0, true, 100, 3, 0x1000),
        ("deflate_old", info(1, 2), 0, true, 90, 0x8002, 0x1000),
        ("z_errmsg", info(1, 1), 3, true, 80, 2, 0x2008),
        ("z_slot", info(2, 6), 0, true, 8, 1, 0x10),
        ("z_one", info(10, 10), 0, true, 0, 1, 0x1100),
        ("local_one", info(0, 2), 0, true, 4, 1, 0x1200),
        ("hidden_one", info(1, 2), 2, true, 4, 1, 0x1300),
        ("malloc", info(1, 2), 0, false, 0, 4, 0),
        ("dlopen", info(1, 2), 0, false, 0, 5, 0),
        ("__gmon_start__", info(2, 0), 0, false, 0, 0, 0),
        ("stdout", info(1, 1), 0, true, 8, 4, 0x3000),
    ];

    /// The zlib of [`ROWS`], its tables as `edit` leaves them.
    pub(in crate::elf) fn zlib(
        edit: impl FnOnce(&mut Builder, (u64, u64, u64, u64, u64)),
    ) -> Vec<u8> {
        let mut fixture = Builder::new();
        let (symbols_at, indices_at) = table(&mut fixture, &ROWS);
        let hash = fixture.blob(&gnu_hash(12));
        let defined = definitions(&mut fixture);
        let required = requirements(&mut fixture);
        fixture
            .tag(6, symbols_at)
            .tag(11, 24)
            .tag(0x6fff_fef5, hash)
            .tag(0x6fff_fff0, indices_at)
            .tag(0x6fff_fffc, defined)
            .tag(0x6fff_fffd, 3)
            .tag(0x6fff_fffe, required)
            .tag(0x6fff_ffff, 1);
        edit(
            &mut fixture,
            (symbols_at, indices_at, hash, defined, required),
        );
        fixture.bytes()
    }

    fn symbol(name: &str, version: Option<(&str, bool, bool)>, kind: Kind) -> Symbol {
        Symbol {
            name: name.to_owned(),
            version: version.map(|(name, hidden, weak)| Version {
                name: name.to_owned(),
                hidden,
                weak,
            }),
            library: None,
            kind,
            binding: Binding::Global,
            visibility: Visibility::Default,
            size: 0,
            value: 0,
            section: 0,
        }
    }

    /// `symbol` at a version required of `library`.
    fn of(library: &str, symbol: Symbol) -> Symbol {
        Symbol {
            library: Some(library.to_owned()),
            ..symbol
        }
    }

    /// The versions [`definitions`] lays out, as the reader is to say them.
    pub(in crate::elf) fn zlib_definitions() -> Vec<Definition> {
        vec![
            Definition {
                name: "libz.so.1".to_owned(),
                base: true,
                weak: false,
                parents: Vec::new(),
            },
            Definition {
                name: "ZLIB_1.0".to_owned(),
                base: false,
                weak: false,
                parents: Vec::new(),
            },
            Definition {
                name: "ZLIB_1.2.0".to_owned(),
                base: false,
                weak: true,
                parents: vec!["ZLIB_1.0".to_owned()],
            },
        ]
    }

    /// The versions [`requirements`] lays out, as the reader is to say them.
    pub(in crate::elf) fn glibc_requirements() -> Vec<Requirement> {
        vec![Requirement {
            library: "libc.so.6".to_owned(),
            versions: vec![
                Version {
                    name: "GLIBC_2.2.5".to_owned(),
                    hidden: false,
                    weak: false,
                },
                Version {
                    name: "GLIBC_2.34".to_owned(),
                    hidden: false,
                    weak: true,
                },
            ],
        }]
    }

    /// Verifies: REQ-IMAGE-3. Technique: partition. Oracle: specification.
    /// A library's interface is every symbol another object may bind to, each
    /// at its version -- its default or a hidden one --, with what it is, how
    /// it binds, who sees it and its size; what it takes, at the version it
    /// requires; and the versions it defines and requires (02-recipekeys'
    /// interface digest, 05-hostfloor's floor, 04-linkagerules). Held to: the
    /// gABI's symbol table and the LSB's symbol versioning.
    #[test]
    fn a_library_s_interface_is_each_symbol_at_its_version_and_the_versions_it_holds() {
        let read = symbols(&zlib(|_, _| {})).expect("read");
        let sized = |mut symbol: Symbol, size, binding, visibility| {
            symbol.size = size;
            symbol.binding = binding;
            symbol.visibility = visibility;
            symbol
        };
        // A definition at its address in its section, the first.
        let at = |mut symbol: Symbol, value| {
            symbol.value = value;
            symbol.section = 1;
            symbol
        };
        let global = (Binding::Global, Visibility::Default);
        assert_eq!(
            read,
            Symbols {
                defined: vec![
                    at(
                        sized(
                            symbol(
                                "deflate",
                                Some(("ZLIB_1.2.0", false, false)),
                                Kind::Function
                            ),
                            100,
                            global.0,
                            global.1
                        ),
                        0x1000
                    ),
                    at(
                        sized(
                            symbol(
                                "deflate_old",
                                Some(("ZLIB_1.0", true, false)),
                                Kind::Function
                            ),
                            90,
                            global.0,
                            global.1
                        ),
                        0x1000
                    ),
                    at(
                        sized(
                            symbol("z_errmsg", Some(("ZLIB_1.0", false, false)), Kind::Object),
                            80,
                            Binding::Global,
                            Visibility::Protected
                        ),
                        0x2008
                    ),
                    at(
                        sized(
                            symbol("z_slot", None, Kind::ThreadLocal),
                            8,
                            Binding::Weak,
                            Visibility::Default
                        ),
                        0x10
                    ),
                    at(
                        sized(
                            symbol("z_one", None, Kind::Indirect),
                            0,
                            Binding::Unique,
                            Visibility::Default
                        ),
                        0x1100
                    ),
                    at(
                        sized(
                            of(
                                "libc.so.6",
                                symbol("stdout", Some(("GLIBC_2.2.5", false, false)), Kind::Object)
                            ),
                            8,
                            global.0,
                            global.1
                        ),
                        0x3000
                    ),
                ],
                undefined: vec![
                    of(
                        "libc.so.6",
                        symbol(
                            "malloc",
                            Some(("GLIBC_2.2.5", false, false)),
                            Kind::Function
                        )
                    ),
                    of(
                        "libc.so.6",
                        symbol("dlopen", Some(("GLIBC_2.34", false, true)), Kind::Function)
                    ),
                    sized(
                        symbol("__gmon_start__", None, Kind::Untyped),
                        0,
                        Binding::Weak,
                        Visibility::Default
                    ),
                ],
                definitions: zlib_definitions(),
                requirements: glibc_requirements(),
            }
        );
        assert!(read.opens_libraries());
    }

    /// Verifies: REQ-IMAGE-3. Technique: partition. Oracle: specification.
    /// Every type, binding and visibility the gABI defines is told apart, and a
    /// number it does not define is kept as it is. Held to: the gABI's tables
    /// of `STT_*`, `STB_*` and `STV_*`.
    #[test]
    fn every_type_binding_and_visibility_is_told_apart() {
        use super::{binding, kind, visibility};
        assert_eq!(
            (0u8..=11).map(kind).collect::<Vec<_>>(),
            [
                Kind::Untyped,
                Kind::Object,
                Kind::Function,
                Kind::Section,
                Kind::File,
                Kind::Common,
                Kind::ThreadLocal,
                Kind::Other(7),
                Kind::Other(8),
                Kind::Other(9),
                Kind::Indirect,
                Kind::Other(11),
            ]
        );
        assert_eq!(
            [0, 1, 2, 3, 10].map(binding),
            [
                Binding::Local,
                Binding::Global,
                Binding::Weak,
                Binding::Other(3),
                Binding::Unique
            ]
        );
        assert_eq!(
            [0, 1, 2, 3, 0xf8].map(visibility),
            [
                Visibility::Default,
                Visibility::Internal,
                Visibility::Hidden,
                Visibility::Protected,
                Visibility::Default
            ]
        );
    }

    /// Verifies: REQ-IMAGE-324. Technique: exhaustive over the field's
    /// values. Oracle: invariant -- a type, a binding and a visibility each
    /// say the number they were read from, as the gABI numbers them, so
    /// that what is told apart is written apart.
    #[test]
    fn each_type_binding_and_visibility_says_the_number_it_was_read_from() {
        use super::{binding, kind, visibility};
        for number in 0u8..=15 {
            assert_eq!(kind(number).number(), number);
            assert_eq!(binding(number).number(), number);
        }
        for number in 0u8..=3 {
            assert_eq!(visibility(number).number(), number);
        }
    }

    /// Verifies: REQ-IMAGE-3. Technique: partition, boundary. Oracle: specification.
    /// The count of symbols is the hash table's, GNU's or the System V one, and
    /// a table without either, of another size, or past what is loaded is
    /// refused (CONTRIBUTING section 7). Held to: the gABI's and GNU's hash
    /// tables, and the error each names.
    #[test]
    fn the_symbols_are_counted_by_either_hash_table_and_refused_without_one() {
        let names = |bytes: &[u8]| {
            symbols(bytes).map(|read| {
                read.defined
                    .iter()
                    .chain(&read.undefined)
                    .map(|symbol| symbol.name.clone())
                    .collect::<Vec<_>>()
            })
        };
        // The System V table, its count of chains eleven, in place of GNU's;
        // and one past what is loaded.
        let system_v = |outside: bool| {
            let mut fixture = Builder::new();
            let (symbols_at, indices_at) = table(&mut fixture, &ROWS);
            let mut hash = fixture.blob(&[1, 0, 0, 0, 12, 0, 0, 0]);
            if outside {
                hash = 0x10_0000;
            }
            let defined = definitions(&mut fixture);
            let required = requirements(&mut fixture);
            fixture
                .tag(6, symbols_at)
                .tag(4, hash)
                .tag(0x6fff_fff0, indices_at)
                .tag(0x6fff_fffc, defined)
                .tag(0x6fff_fffd, 3)
                .tag(0x6fff_fffe, required)
                .tag(0x6fff_ffff, 1);
            fixture.bytes()
        };
        assert_eq!(symbols(&system_v(false)), symbols(&zlib(|_, _| {})));
        assert_eq!(symbols(&system_v(true)), Err(Error::HashOutside));
        // GNU's table whose buckets name no symbol: those before its first.
        let empty = zlib(|fixture, _| {
            let mut table = Vec::new();
            for field in [1u32, 3, 1, 6, 0, 0, 0] {
                table.extend_from_slice(&field.to_le_bytes());
            }
            let hash = fixture.blob(&table);
            fixture.tag(0x6fff_fef5, hash);
        });
        assert_eq!(
            names(&empty),
            Ok(vec!["deflate".to_owned(), "deflate_old".to_owned()])
        );
        // No hash table at all; symbols of another size.
        let uncounted = {
            let mut fixture = Builder::new();
            let (symbols_at, _) = table(&mut fixture, &ROWS);
            fixture.tag(6, symbols_at);
            fixture.bytes()
        };
        assert_eq!(symbols(&uncounted), Err(Error::SymbolsUncounted));
        // No version tables at all: every symbol without a version.
        let unversioned = {
            let mut fixture = Builder::new();
            let (symbols_at, _) = table(&mut fixture, &ROWS);
            let hash = fixture.blob(&gnu_hash(12));
            fixture.tag(6, symbols_at).tag(0x6fff_fef5, hash);
            fixture.bytes()
        };
        let read = symbols(&unversioned).expect("read");
        assert!(read.definitions.is_empty() && read.requirements.is_empty());
        assert!(
            read.defined
                .iter()
                .chain(&read.undefined)
                .all(|symbol| symbol.version.is_none())
        );
        assert_eq!(names(&unversioned), names(&zlib(|_, _| {})));
        assert_eq!(
            symbols(&zlib(|fixture, _| {
                fixture.tag(11, 16);
            })),
            Err(Error::SymbolSize)
        );
        // A table and its versions past what is loaded.
        assert_eq!(
            symbols(&zlib(|fixture, _| {
                fixture.tag(6, 0x10_0000);
            })),
            Err(Error::SymbolsOutside)
        );
        assert_eq!(
            symbols(&zlib(|fixture, _| {
                fixture.tag(0x6fff_fff0, 0x10_0000);
            })),
            Err(Error::VersionsOutside)
        );
        // A hash table past what is loaded, its buckets, its chain.
        for bad in [[1u32, 1, 0x1000_0000, 6], [0x1000_0000, 1, 1, 6]] {
            let bytes = zlib(|fixture, _| {
                let table: Vec<u8> = bad.iter().flat_map(|field| field.to_le_bytes()).collect();
                let hash = fixture.blob(&table);
                fixture.tag(0x6fff_fef5, hash);
            });
            assert_eq!(symbols(&bytes), Err(Error::HashOutside));
        }
        assert_eq!(
            symbols(&zlib(|fixture, _| {
                fixture.tag(0x6fff_fef5, 0x10_0000);
            })),
            Err(Error::HashOutside)
        );
    }

    /// Verifies: REQ-IMAGE-3. Technique: boundary. Oracle: specification.
    /// A version or a name the tables do not hold is refused, never read as
    /// none (detect, never repair). Held to: the error each names.
    #[test]
    fn a_version_or_a_name_the_tables_do_not_hold_is_refused() {
        // A defined symbol and an undefined one at an index no version has.
        for (row, index) in [(0usize, 9u16), (7, 9)] {
            let mut rows = ROWS;
            rows[row].5 = index;
            let bytes = {
                let mut fixture = Builder::new();
                let (symbols_at, indices_at) = table(&mut fixture, &rows);
                let hash = fixture.blob(&gnu_hash(12));
                let defined = definitions(&mut fixture);
                let required = requirements(&mut fixture);
                fixture
                    .tag(6, symbols_at)
                    .tag(0x6fff_fef5, hash)
                    .tag(0x6fff_fff0, indices_at)
                    .tag(0x6fff_fffc, defined)
                    .tag(0x6fff_fffd, 3)
                    .tag(0x6fff_fffe, required)
                    .tag(0x6fff_ffff, 1);
                fixture.bytes()
            };
            assert_eq!(symbols(&bytes), Err(Error::VersionUnknown), "{row}");
        }
        // Tables of versions past what is loaded, and more of them said
        // than there are.
        for (tag, value) in [(0x6fff_fffc, 0x10_0000), (0x6fff_fffe, 0x10_0000)] {
            let bytes = zlib(|fixture, _| {
                fixture.tag(tag, value);
            });
            assert_eq!(symbols(&bytes), Err(Error::VersionsOutside), "{tag:x}");
        }
        // A symbol whose name begins past the table of names.
        let unnamed = zlib(|fixture, _| {
            let mut entries = vec![0u8; 24];
            entries.extend_from_slice(&0xffffu32.to_le_bytes());
            entries.extend_from_slice(&[0x12, 0, 1, 0]);
            entries.extend_from_slice(&[0; 16]);
            let moved = fixture.blob(&entries);
            let hash = fixture.blob(&gnu_hash(2));
            fixture.tag(6, moved).tag(0x6fff_fef5, hash);
        });
        assert_eq!(symbols(&unnamed), Err(Error::SymbolUnnamed));
        // Every truncation is an answer, never a panic.
        let whole = zlib(|_, _| {});
        for length in 0..whole.len() {
            let _ = symbols(&whole[..length]);
        }
        // And what is no program is said as read says it.
        assert_eq!(symbols(b"MZ\0\0"), Err(Error::NotElf));
    }

    /// Verifies: REQ-IMAGE-3. Technique: boundary. Oracle: specification.
    /// A chain of versions ends at its entry whose next is zero, as glibc's
    /// loader ends it, whatever count the entry says, and no chain is read for
    /// more entries than its bytes hold. Held to: glibc's `dl-version.c`, which
    /// follows `vna_next` and `vd_next` to zero.
    #[test]
    fn a_chain_of_versions_ends_at_its_zero_and_never_reads_past_its_bytes() {
        // One definition saying 65535 names, its first name's next zero.
        let ended = zlib(|fixture, _| {
            let name = fixture.string("libz.so.1");
            let mut entry = Vec::new();
            for value in [1u16, 1, 1, 0xffff] {
                entry.extend_from_slice(&value.to_le_bytes());
            }
            for value in [0u32, 20, 0, u32::try_from(name).unwrap_or(0), 0] {
                entry.extend_from_slice(&value.to_le_bytes());
            }
            let defined = fixture.blob(&entry);
            let unversioned = fixture.blob(&[0; 24]);
            fixture
                .tag(0x6fff_fffc, defined)
                .tag(0x6fff_fffd, 1)
                .tag(0x6fff_fff0, unversioned);
        });
        let read = symbols(&ended).expect("read");
        assert_eq!(
            read.definitions,
            [Definition {
                name: "libz.so.1".to_owned(),
                base: true,
                weak: false,
                parents: Vec::new(),
            }]
        );
        // Ten libraries whose versions are one chain of ten: a hundred
        // entries read from bytes that hold forty.
        let shared = zlib(|fixture, _| {
            let library = u32::try_from(fixture.string("libc.so.6")).unwrap_or(0);
            let version = u32::try_from(fixture.string("GLIBC_2.2.5")).unwrap_or(0);
            let mut table = Vec::new();
            for entry in 0u32..10 {
                for value in [1u16, 10] {
                    table.extend_from_slice(&value.to_le_bytes());
                }
                let next = if entry == 9 { 0 } else { 16 };
                for value in [library, 16 * (10 - entry), next] {
                    table.extend_from_slice(&value.to_le_bytes());
                }
            }
            for entry in 0u16..10 {
                table.extend_from_slice(&0u32.to_le_bytes());
                for value in [0u16, 4 + entry] {
                    table.extend_from_slice(&value.to_le_bytes());
                }
                let next: u32 = if entry == 9 { 0 } else { 16 };
                for value in [version, next] {
                    table.extend_from_slice(&value.to_le_bytes());
                }
            }
            let required = fixture.blob(&table);
            fixture.tag(0x6fff_fffe, required).tag(0x6fff_ffff, 10);
        });
        assert_eq!(symbols(&shared), Err(Error::VersionsOutside));
    }

    /// Verifies: REQ-IMAGE-3. Technique: partition. Oracle: specification.
    /// A program that takes neither `dlopen` nor `dlmopen` loads no library
    /// itself, and a static one has no symbols the loader binds. Held to:
    /// glibc's interface, where only those two load a library.
    #[test]
    fn only_dlopen_or_dlmopen_taken_says_a_program_opens_libraries() {
        let taking = |name: &str| Symbols {
            undefined: vec![symbol(name, None, Kind::Function)],
            ..Symbols::default()
        };
        assert!(taking("dlmopen").opens_libraries());
        assert!(taking("dlopen").opens_libraries());
        assert!(!taking("dlsym").opens_libraries());
        assert_eq!(symbols(&Builder::new().bytes()), Ok(Symbols::default()));
    }

    /// Verifies: REQ-IMAGE-3. Technique: partition -- symbols at one
    /// version's name required of two libraries, one of them copied out of
    /// its library, and one at a version of the object's own. Oracle: the
    /// LSB's symbol versioning: a symbol's version index names one
    /// `Vernaux`, which lies under the `Verneed` of its library.
    #[test]
    fn a_symbol_at_a_required_version_names_the_library_it_is_required_of() {
        use atomos_testkit::elf::{Taken, interface};
        let take = |symbol, library, version, copied| Taken {
            symbol,
            library,
            version: Some(version),
            weak: false,
            copied,
        };
        let bytes = interface(
            Some("libx.so.1"),
            None,
            &["libc.so.6", "libm.so.6"],
            &[("own", "X_1")],
            &[
                take("malloc", "libc.so.6", "GLIBC_2.2.5", false),
                take("exp", "libm.so.6", "GLIBC_2.29", false),
                take("cos", "libm.so.6", "GLIBC_2.2.5", false),
                take("environ", "libc.so.6", "GLIBC_2.2.5", true),
            ],
        )
        .bytes();
        let read = symbols(&bytes).expect("read");
        let libraries: Vec<(&str, &str, Option<&str>)> = read
            .undefined
            .iter()
            .chain(&read.defined)
            .map(|symbol| {
                let version = symbol
                    .version
                    .as_ref()
                    .map_or("", |version| version.name.as_str());
                (symbol.name.as_str(), version, symbol.library.as_deref())
            })
            .collect();
        assert_eq!(
            libraries,
            [
                ("malloc", "GLIBC_2.2.5", Some("libc.so.6")),
                ("exp", "GLIBC_2.29", Some("libm.so.6")),
                ("cos", "GLIBC_2.2.5", Some("libm.so.6")),
                ("own", "X_1", None),
                ("environ", "GLIBC_2.2.5", Some("libc.so.6")),
            ]
        );
    }
}

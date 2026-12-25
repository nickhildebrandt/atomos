// SPDX-License-Identifier: Apache-2.0

//! What a program needs to be started: its loader and its libraries, as its
//! ELF headers say them (the System V ABI, and its x86-64 supplement).
//!
//! Every program atomos puts into an image is linked dynamically against
//! Debian's libraries ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)).
//! What it needs comes from the image itself, and `atomos-init`, which runs
//! before the image is mounted, carries it in the initramfs. Both are worked
//! out from this: the program's interpreter (`PT_INTERP`), and the names in
//! its dynamic section's `DT_NEEDED` entries.
//!
//! And, asked of one program apart ([`measured`]), whether it keeps LLVM's
//! coverage counters, which its section headers say: a program built for
//! measuring does, and an image whose `atomos-init` does is a measured image,
//! which keeps every count its programs make where the machine's measurement
//! reads it (roadmap M0.101). One built to ship never does. [`read`] reads
//! no section header: the loader uses none, and a library out of a package
//! is read as the loader reads it.
//!
//! And, asked of a program or a library the base line builds
//! ([`hardening`]), how it was linked to be hard to exploit: its writable
//! relocations read-only once loaded (RELRO), every symbol bound before it
//! runs (`BIND_NOW`), position independence, a stack that is not
//! executable, and the x86 control-flow protection it was built for (CET's
//! indirect branch tracking and shadow stack), as its program headers,
//! dynamic section and property note say them to the loader. What the
//! recipe's build profile asks of the compiler and the linker (decision
//! 0300), read back from what they made.
//!
//! A parser of somebody's bytes -- a library out of a package -- and so a pure
//! function that refuses every way of running out of them.

/// What a program asks for to be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// The loader it names, by its absolute path; `None` for a program that
    /// needs none.
    pub interpreter: Option<String>,
    /// The libraries it needs, by the names its dynamic section gives them, in
    /// its order.
    pub needed: Vec<String>,
}

/// The section LLVM keeps a program's coverage counters in, on ELF.
pub const COUNTERS: &str = "__llvm_prf_cnts";

/// Why bytes are not a program for this machine that [`read`] can read: each
/// a sentence about "it", for a message that names the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer bytes than ELF's identification.
    #[error("it is too short to be a binary")]
    Short,
    /// No ELF magic.
    #[error("it is not an ELF binary")]
    NotElf,
    /// A 32-bit binary.
    #[error("it is not a 64-bit binary")]
    Not64Bit,
    /// A big-endian binary.
    #[error("it is not a little-endian binary")]
    BigEndian,
    /// An object file or a core dump.
    #[error("it is not a program: an object file, or a core dump")]
    NotProgram,
    /// The file header is cut short.
    #[error("its header stops in the middle")]
    HeaderCut,
    /// A binary for another machine.
    #[error("it is not a binary for x86-64")]
    NotX86_64,
    /// The program headers point past the file.
    #[error("its program headers are outside the file")]
    HeadersOutside,
    /// The interpreter's name points past the file.
    #[error("its interpreter's name is outside the file")]
    InterpreterOutside,
    /// The interpreter is named by a relative path, or not in UTF-8.
    #[error("its interpreter is not named by an absolute path")]
    InterpreterRelative,
    /// The dynamic section points past the file.
    #[error("its dynamic section is outside the file")]
    DynamicOutside,
    /// The dynamic section is cut short.
    #[error("its dynamic section stops in the middle")]
    DynamicCut,
    /// Libraries are needed, and no table names them.
    #[error("it needs libraries and has no table of their names")]
    NamesMissing,
    /// The table of names is in no segment that is loaded.
    #[error("its table of names is in no segment it loads")]
    NamesUnloaded,
    /// The table of names points past the file.
    #[error("its table of names is outside the file")]
    NamesOutside,
    /// A library is named by something that is not a file's name: one it
    /// needs, or its own ([`soname`]).
    #[error("a library it needs, or its own name, is not a file's name")]
    LibraryUnnamed,
    /// No dynamic section: no library a loader loads ([`soname`]).
    #[error("it has no dynamic section, so no loader loads it as a library")]
    Static,
    /// The section headers point past the file ([`measured`]).
    #[error("its section headers are outside the file")]
    SectionsOutside,
    /// The names of its sections point past the file ([`measured`]).
    #[error("the names of its sections are outside the file")]
    SectionNamesOutside,
    /// Section headers of another size than ELF64's ([`measured`]).
    #[error("its section headers are not 64 bytes each")]
    SectionHeaderSize,
    /// The property note points past the file ([`hardening`]).
    #[error("its property note is outside the file")]
    PropertiesOutside,
    /// The property note says a length past its own end ([`hardening`]).
    #[error("its property note stops in the middle")]
    PropertiesCut,
}

/// How a program or a library was linked to be hard to exploit, as the
/// loader reads it ([`hardening`]); each field true where the protection is
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "six protections, each there or not: a set of flags is what readelf shows too"
)]
pub struct Hardening {
    /// Position-independent (`ET_DYN`): loaded at an address chosen at
    /// random. A shared library always is; a program is where it was linked
    /// with `-pie`.
    pub position_independent: bool,
    /// A `PT_GNU_RELRO` segment: what the loader relocates is made read-only
    /// before the program runs (`-z relro`).
    pub relro: bool,
    /// Every symbol bound before the program runs, so that the RELRO
    /// segment covers the global offset table whole (`-z now`): the tag
    /// `DT_BIND_NOW`, `DF_BIND_NOW` in `DT_FLAGS`, or `DF_1_NOW` in
    /// `DT_FLAGS_1`.
    pub bind_now: bool,
    /// A `PT_GNU_STACK` segment that is not executable (`-z noexecstack`),
    /// the last where there are more; without one, the loader makes the
    /// stack executable.
    pub stack_not_executable: bool,
    /// Built for indirect branch tracking (`-fcf-protection=branch`): the
    /// `GNU_PROPERTY_X86_FEATURE_1_IBT` bit of the property note, which the
    /// linker sets only where every object linked in has it.
    pub indirect_branch_tracking: bool,
    /// Built for the shadow stack (`-fcf-protection=return`): the
    /// `GNU_PROPERTY_X86_FEATURE_1_SHSTK` bit, set the same way.
    pub shadow_stack: bool,
}

/// Program header types.
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PT_GNU_PROPERTY: u32 = 0x6474_e553;

/// The program header flag of an executable segment.
const PF_X: u32 = 1;

/// The ELF machine of 32-bit x86, at the same place in either class's
/// header.
const EM_386: u16 = 3;

/// Dynamic section tags.
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_BIND_NOW: u64 = 24;
const DT_FLAGS: u64 = 30;
const DT_FLAGS_1: u64 = 0x6fff_fffb;

/// `DT_FLAGS`' and `DT_FLAGS_1`'s bits of binding every symbol at once.
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

/// The note type of GNU's program properties, the property of x86's
/// control-flow features, and its two bits (the x86-64 psABI, "Program
/// Property").
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const GNU_PROPERTY_X86_FEATURE_1_IBT: u32 = 0x1;
const GNU_PROPERTY_X86_FEATURE_1_SHSTK: u32 = 0x2;

/// Whether `binary`'s ELF header is one of a program or library for this
/// machine: 64-bit, little-endian, position-independent or a library, for
/// x86-64.
///
/// # Errors
///
/// [`Error`]: the first of these it is not.
fn header(binary: &[u8]) -> Result<(), Error> {
    let magic = binary.get(..4).ok_or(Error::Short)?;
    if magic != b"\x7fELF" {
        return Err(Error::NotElf);
    }
    if binary.get(4) != Some(&2) {
        return Err(Error::Not64Bit);
    }
    if binary.get(5) != Some(&1) {
        return Err(Error::BigEndian);
    }
    match u16_at(binary, 0x10) {
        // A position-independent program and a shared library are both of
        // the second kind; an object file or a core is neither.
        Some(2 | 3) => {}
        Some(_) => return Err(Error::NotProgram),
        None => return Err(Error::HeaderCut),
    }
    if u16_at(binary, 0x12) != Some(62) {
        return Err(Error::NotX86_64);
    }
    Ok(())
}

/// What a program needs, or why `binary` is not a program for this machine
/// that this can read.
///
/// # Errors
///
/// [`Error`]: what is wrong with it, for a message that names the file.
pub fn read(binary: &[u8]) -> Result<Program, Error> {
    header(binary)?;

    let headers = program_headers(binary)?;
    let interpreter = headers
        .iter()
        .find(|header| header.kind == PT_INTERP)
        .map(|header| {
            let bytes =
                slice(binary, header.offset, header.size).ok_or(Error::InterpreterOutside)?;
            let name = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
            std::str::from_utf8(name)
                .ok()
                .filter(|name| name.starts_with('/'))
                .map(str::to_owned)
                .ok_or(Error::InterpreterRelative)
        })
        .transpose()?;

    let Some(dynamic) = headers.iter().find(|header| header.kind == PT_DYNAMIC) else {
        // A static program: nothing to load.
        return Ok(Program {
            interpreter,
            needed: Vec::new(),
        });
    };
    let mut needed = Vec::new();
    let (mut table, mut table_size) = (None, None);
    for (tag, value) in dynamic_entries(binary, dynamic)? {
        match tag {
            DT_NEEDED => needed.push(value),
            DT_STRTAB => table = Some(value),
            DT_STRSZ => table_size = Some(value),
            _ => {}
        }
    }
    if needed.is_empty() {
        return Ok(Program {
            interpreter,
            needed: Vec::new(),
        });
    }
    let strings = names(binary, &headers, table, table_size)?;
    let names = needed
        .into_iter()
        .map(|offset| file_name(strings, offset))
        .collect::<Option<Vec<String>>>()
        .ok_or(Error::LibraryUnnamed)?;
    Ok(Program {
        interpreter,
        needed: names,
    })
}

/// The name a shared library is asked for by, its `DT_SONAME`, as the
/// loader's cache names it (roadmap M15.102): `None` where its dynamic
/// section names none.
///
/// # Errors
///
/// As [`read`] for what is no program or library for this machine -- of a
/// 32-bit object, [`Error::Not64Bit`] for x86's alone, and
/// [`Error::NotX86_64`] for another machine's --;
/// [`Error::Static`] for one with no dynamic section, which no loader loads
/// as a library; and [`Error::NamesMissing`], [`Error::NamesUnloaded`],
/// [`Error::NamesOutside`] or [`Error::LibraryUnnamed`] for a name that
/// cannot be read.
pub fn soname(binary: &[u8]) -> Result<Option<String>, Error> {
    // Its header alone: what it needs is not asked, as the loader's cache
    // does not ask it. A 32-bit object of another machine than x86's is
    // no library of this machine at all.
    match header(binary) {
        Err(Error::Not64Bit) if u16_at(binary, 0x12) != Some(EM_386) => {
            return Err(Error::NotX86_64);
        }
        checked => checked?,
    }
    let headers = program_headers(binary)?;
    let dynamic = headers
        .iter()
        .find(|header| header.kind == PT_DYNAMIC)
        .ok_or(Error::Static)?;
    let (mut name, mut table, mut table_size) = (None, None, None);
    for (tag, value) in dynamic_entries(binary, dynamic)? {
        match tag {
            DT_SONAME => name = Some(value),
            DT_STRTAB => table = Some(value),
            DT_STRSZ => table_size = Some(value),
            _ => {}
        }
    }
    let Some(name) = name else {
        return Ok(None);
    };
    let strings = names(binary, &headers, table, table_size)?;
    file_name(strings, name)
        .map(Some)
        .ok_or(Error::LibraryUnnamed)
}

/// The dynamic section's table of names, which it says at the address
/// `table` when loaded, `table_size` long: where that is in the file, the
/// segment that loads it says.
///
/// # Errors
///
/// [`Error::NamesMissing`] where either is not said,
/// [`Error::NamesUnloaded`] for a table no segment loads, and
/// [`Error::NamesOutside`] for one past the file.
fn names<'a>(
    binary: &'a [u8],
    headers: &[Header],
    table: Option<u64>,
    table_size: Option<u64>,
) -> Result<&'a [u8], Error> {
    let (Some(table), Some(table_size)) = (table, table_size) else {
        return Err(Error::NamesMissing);
    };
    let at = headers
        .iter()
        .filter(|header| header.kind == PT_LOAD)
        .find(|header| {
            table >= header.address
                && table
                    .checked_add(table_size)
                    .is_some_and(|end| end <= header.address.saturating_add(header.size))
        })
        .and_then(|header| header.offset.checked_add(table - header.address))
        .ok_or(Error::NamesUnloaded)?;
    slice(binary, at, table_size).ok_or(Error::NamesOutside)
}

/// The name at `offset` of the table `strings`, where it is a file's name:
/// not empty, no `/` in it, UTF-8.
fn file_name(strings: &[u8], offset: u64) -> Option<String> {
    let start = usize::try_from(offset)
        .ok()
        .filter(|start| *start < strings.len())?;
    let name = strings[start..].split(|byte| *byte == 0).next()?;
    std::str::from_utf8(name)
        .ok()
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .map(str::to_owned)
}

/// Whether `binary`, a program [`read`] reads, keeps LLVM's coverage
/// counters: a section named [`COUNTERS`], which a program built with
/// `-C instrument-coverage` carries and no other.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and
/// [`Error::SectionsOutside`], [`Error::SectionHeaderSize`] or
/// [`Error::SectionNamesOutside`] for section headers that cannot be read.
pub fn measured(binary: &[u8]) -> Result<bool, Error> {
    read(binary)?;
    Ok(sections(binary)?
        .iter()
        .any(|name| name.as_slice() == COUNTERS.as_bytes()))
}

/// How `binary`, a program or a library [`read`] reads, was linked to be
/// hard to exploit: what its program headers, its dynamic section and its
/// property note (`PT_GNU_PROPERTY`, which the loader reads) say.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and
/// [`Error::PropertiesOutside`] or [`Error::PropertiesCut`] for a property
/// note that cannot be read.
pub fn hardening(binary: &[u8]) -> Result<Hardening, Error> {
    read(binary)?;
    let headers = program_headers(binary)?;
    let mut flags = 0;
    let mut flags_1 = 0;
    let mut bind_now = false;
    if let Some(dynamic) = headers.iter().find(|header| header.kind == PT_DYNAMIC) {
        for (tag, value) in dynamic_entries(binary, dynamic)? {
            match tag {
                DT_BIND_NOW => bind_now = true,
                DT_FLAGS => flags |= value,
                DT_FLAGS_1 => flags_1 |= value,
                _ => {}
            }
        }
    }
    let features = headers
        .iter()
        .find(|header| header.kind == PT_GNU_PROPERTY)
        .map(|header| x86_features(binary, header))
        .transpose()?
        .unwrap_or(0);
    Ok(Hardening {
        position_independent: u16_at(binary, 0x10) == Some(3),
        relro: headers.iter().any(|header| header.kind == PT_GNU_RELRO),
        bind_now: bind_now || flags & DF_BIND_NOW != 0 || flags_1 & DF_1_NOW != 0,
        // The last stack header, as the kernel's loader and glibc's each
        // take it.
        stack_not_executable: headers
            .iter()
            .rfind(|header| header.kind == PT_GNU_STACK)
            .is_some_and(|header| header.flags & PF_X == 0),
        indirect_branch_tracking: features & GNU_PROPERTY_X86_FEATURE_1_IBT != 0,
        shadow_stack: features & GNU_PROPERTY_X86_FEATURE_1_SHSTK != 0,
    })
}

/// The tags and values of the dynamic section `dynamic` says, up to its
/// `DT_NULL`.
///
/// # Errors
///
/// [`Error::DynamicOutside`] for a section past the file.
fn dynamic_entries(binary: &[u8], dynamic: &Header) -> Result<Vec<(u64, u64)>, Error> {
    let section = slice(binary, dynamic.offset, dynamic.size).ok_or(Error::DynamicOutside)?;
    let mut entries = Vec::new();
    for entry in section.as_chunks::<16>().0 {
        let tag = u64_at(entry, 0).ok_or(Error::DynamicCut)?;
        let value = u64_at(entry, 8).ok_or(Error::DynamicCut)?;
        if tag == DT_NULL {
            break;
        }
        entries.push((tag, value));
    }
    Ok(entries)
}

/// The x86 control-flow features the property note `segment` says: the
/// value of its `GNU_PROPERTY_X86_FEATURE_1_AND`, none where it names none.
/// Each note is its header -- the lengths of its name and its description,
/// and its type -- the name, and the description, each padded to eight
/// bytes; a description of program properties is a run of properties, each
/// its type, the length of its value, and the value, padded the same way
/// (the x86-64 psABI and the Linux gABI extension).
///
/// # Errors
///
/// [`Error::PropertiesOutside`] for a segment past the file, and
/// [`Error::PropertiesCut`] for a length past the end of the segment.
fn x86_features(binary: &[u8], segment: &Header) -> Result<u32, Error> {
    let notes = slice(binary, segment.offset, segment.size).ok_or(Error::PropertiesOutside)?;
    let cut = Error::PropertiesCut;
    let mut features = 0;
    let mut at = 0usize;
    while at < notes.len() {
        let name_size = u32_at(notes, at).ok_or(cut)?;
        let description_size = u32_at(notes, at + 4).ok_or(cut)?;
        let kind = u32_at(notes, at + 8).ok_or(cut)?;
        let start = padded(at + 12, name_size).ok_or(cut)?;
        let end = usize::try_from(description_size)
            .ok()
            .and_then(|size| start.checked_add(size))
            .filter(|end| *end <= notes.len())
            .ok_or(cut)?;
        let name = notes.get(at + 12..start).ok_or(cut)?;
        if kind == NT_GNU_PROPERTY_TYPE_0 && name_size == 4 && name.starts_with(b"GNU\0") {
            let mut property = start;
            while property < end {
                let property_kind = u32_at(notes, property).ok_or(cut)?;
                let value_size = u32_at(notes, property + 4).ok_or(cut)?;
                let from = property + 8;
                let next = padded(from, value_size)
                    .filter(|next| *next <= end)
                    .ok_or(cut)?;
                let value = usize::try_from(value_size)
                    .ok()
                    .and_then(|size| notes.get(from..from + size))
                    .ok_or(cut)?;
                if property_kind == GNU_PROPERTY_X86_FEATURE_1_AND {
                    features |= u32_at(value, 0).ok_or(cut)?;
                }
                property = next;
            }
        }
        at = padded(end, 0).ok_or(cut)?;
    }
    Ok(features)
}

/// Where what begins at `at` and is `size` bytes long ends, rounded up to
/// eight bytes: the next note's or property's start.
fn padded(at: usize, size: u32) -> Option<usize> {
    at.checked_add(usize::try_from(size).ok()?)?
        .checked_next_multiple_of(8)
}

/// The name of every section, as the table of section names says it: none
/// for a binary that has no section headers, as a stripped-down one may not.
/// Where the file header cannot hold their count or the table's index --
/// 0xff00 sections and more -- the first section's header holds each, as
/// the System V ABI has it.
///
/// # Errors
///
/// [`Error::SectionsOutside`] for headers past the file,
/// [`Error::SectionHeaderSize`] for headers of another size than ELF64's,
/// and [`Error::SectionNamesOutside`] for a table of names, or a name, past
/// its section.
fn sections(binary: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let offset = u64_at(binary, 0x28).ok_or(Error::HeaderCut)?;
    let size = u64::from(u16_at(binary, 0x3a).ok_or(Error::HeaderCut)?);
    let mut count = u64::from(u16_at(binary, 0x3c).ok_or(Error::HeaderCut)?);
    let mut names_index = u32::from(u16_at(binary, 0x3e).ok_or(Error::HeaderCut)?);
    if offset == 0 {
        return Ok(Vec::new());
    }
    // Every header ELF64's size: of none, a count from the first one's
    // would be read again and again at one place.
    if size != 64 {
        return Err(Error::SectionHeaderSize);
    }
    let first = section_header(binary, offset, size, 0)?;
    if count == 0 {
        count = first.size;
    }
    if names_index == SHN_XINDEX {
        names_index = first.link;
    }
    // Sections without a table of their names (SHN_UNDEF): none is named
    // anything, LLVM's counters' section neither.
    if names_index == 0 {
        return Ok(Vec::new());
    }
    let headers = (0..count)
        .map(|index| section_header(binary, offset, size, index))
        .collect::<Result<Vec<SectionHeader>, Error>>()?;
    let names = usize::try_from(names_index)
        .ok()
        .and_then(|index| headers.get(index))
        .and_then(|header| slice(binary, header.offset, header.size))
        .ok_or(Error::SectionNamesOutside)?;
    headers
        .iter()
        .map(|header| {
            let start = usize::try_from(header.name)
                .ok()
                .filter(|start| *start < names.len())
                .ok_or(Error::SectionNamesOutside)?;
            Ok(names[start..]
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default()
                .to_vec())
        })
        .collect()
}

/// The file header's index of the table of section names that says the
/// first section's header holds it instead.
const SHN_XINDEX: u32 = 0xffff;

/// A section header: its name, as an offset into the table of names, where
/// in the file the section lies and how long it is, and the field another
/// section is named by.
struct SectionHeader {
    name: u32,
    offset: u64,
    size: u64,
    link: u32,
}

/// The section header at `index` of the table at `offset`, each `size`
/// bytes.
///
/// # Errors
///
/// [`Error::SectionsOutside`]: it lies past the file.
fn section_header(
    binary: &[u8],
    offset: u64,
    size: u64,
    index: u64,
) -> Result<SectionHeader, Error> {
    let outside = Error::SectionsOutside;
    let at = index
        .checked_mul(size)
        .and_then(|from| offset.checked_add(from))
        .and_then(|at| usize::try_from(at).ok())
        .ok_or(outside)?;
    let header = binary
        .get(at..at.checked_add(64).ok_or(outside)?)
        .ok_or(outside)?;
    Ok(SectionHeader {
        name: u32_at(header, 0).ok_or(outside)?,
        offset: u64_at(header, 24).ok_or(outside)?,
        size: u64_at(header, 32).ok_or(outside)?,
        link: u32_at(header, 40).ok_or(outside)?,
    })
}

/// A program header: what it is, where in the file, where in memory, and how
/// much of it the file holds.
struct Header {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    size: u64,
}

fn program_headers(binary: &[u8]) -> Result<Vec<Header>, Error> {
    let stops = Error::HeaderCut;
    let offset = u64_at(binary, 0x20).ok_or(stops)?;
    let size = u64::from(u16_at(binary, 0x36).ok_or(stops)?);
    let count = u64::from(u16_at(binary, 0x38).ok_or(stops)?);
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
            })
        })
        .collect()
}

fn slice(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    bytes.get(start..end)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::{COUNTERS, Error, Hardening, Program, hardening, measured, read, soname};

    /// A minimal ELF program: the header, the program headers given, and
    /// then `tail` at offset 0x200.
    fn elf(headers: &[(u32, u64, u64, u64)], tail: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 0x200];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out[0x38..0x3a].copy_from_slice(&u16::try_from(headers.len()).unwrap_or(0).to_le_bytes());
        for (index, (kind, offset, address, size)) in headers.iter().enumerate() {
            let at = 0x40 + index * 56;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            out[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
            out[at + 16..at + 24].copy_from_slice(&address.to_le_bytes());
            out[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        }
        out.extend_from_slice(tail);
        out
    }

    fn dynamic(entries: &[(u64, u64)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|(tag, value)| [tag.to_le_bytes(), value.to_le_bytes()].concat())
            .collect()
    }

    #[test]
    fn a_dynamic_program_says_its_loader_and_its_libraries() {
        // At 0x200: the interpreter's name; at 0x240 the names; at 0x280 the
        // dynamic section. One segment loads all of it at 0x10000.
        let mut tail = vec![0u8; 0x100];
        let interpreter = b"/lib64/ld-linux-x86-64.so.2\0";
        tail[..interpreter.len()].copy_from_slice(interpreter);
        let names = b"\0libgcc_s.so.1\0libc.so.6\0";
        tail[0x40..0x40 + names.len()].copy_from_slice(names);
        let section = dynamic(&[
            (1, 1),
            (1, 15),
            (5, 0x10240),
            (10, names.len() as u64),
            (0, 0),
        ]);
        tail[0x80..0x80 + section.len()].copy_from_slice(&section);
        let binary = elf(
            &[
                (3, 0x200, 0x10200, interpreter.len() as u64),
                (1, 0x200, 0x10200, 0x100),
                (2, 0x280, 0x10280, section.len() as u64),
            ],
            &tail,
        );
        assert_eq!(
            read(&binary),
            Ok(Program {
                interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_owned()),
                needed: vec!["libgcc_s.so.1".to_owned(), "libc.so.6".to_owned()],
            })
        );
    }

    /// A library whose dynamic section says `entries`, its names at 0x240
    /// being `names`, one segment loading all of it at 0x10000.
    fn named(entries: &[(u64, u64)], names: &[u8]) -> Vec<u8> {
        let mut tail = vec![0u8; 0x100];
        tail[0x40..0x40 + names.len()].copy_from_slice(names);
        let section = dynamic(entries);
        tail[0x80..0x80 + section.len()].copy_from_slice(&section);
        elf(
            &[
                (1, 0x200, 0x10200, 0x100),
                (2, 0x280, 0x10280, section.len() as u64),
            ],
            &tail,
        )
    }

    /// Verifies: REQ-BUILD-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_library_says_the_name_it_is_asked_for_by() {
        let names = b"\0libc.so.6\0libz.so.1\0lib/z\0";
        let table = |more: &[(u64, u64)]| {
            let mut entries = vec![(5, 0x10240), (10, names.len() as u64)];
            entries.extend(more);
            entries.push((0, 0));
            named(&entries, names)
        };
        assert_eq!(
            soname(&table(&[(1, 1), (14, 11)])),
            Ok(Some("libz.so.1".to_owned()))
        );
        assert_eq!(soname(&table(&[(1, 1)])), Ok(None));
        assert_eq!(soname(&table(&[(14, 21)])), Err(Error::LibraryUnnamed));
        assert_eq!(soname(&table(&[(14, 99)])), Err(Error::LibraryUnnamed));
        assert_eq!(
            soname(&named(&[(14, 1), (0, 0)], names)),
            Err(Error::NamesMissing)
        );
        // No dynamic section: nothing a loader loads as a library.
        assert_eq!(soname(&elf(&[(1, 0, 0, 0x200)], &[])), Err(Error::Static));
        assert_eq!(soname(b"!<arch>\n"), Err(Error::NotElf));
        // A 32-bit object: x86's is one the cache would name, another
        // machine's none of this machine's. What a library needs is not
        // asked: one whose interpreter is relative still says its name.
        let narrow = |machine: u8| {
            let mut header = vec![0_u8; 0x34];
            header[..6].copy_from_slice(b"\x7fELF\x01\x01");
            header[0x10] = 3;
            header[0x12] = machine;
            header
        };
        assert_eq!(soname(&narrow(3)), Err(Error::Not64Bit));
        assert_eq!(soname(&narrow(40)), Err(Error::NotX86_64));
        let mut tail = vec![0u8; 0x100];
        tail[0x40..0x40 + names.len()].copy_from_slice(names);
        let section = dynamic(&[(5, 0x10240), (10, names.len() as u64), (14, 11), (0, 0)]);
        tail[0x80..0x80 + section.len()].copy_from_slice(&section);
        let relative = elf(
            &[
                (1, 0x200, 0x10200, 0x100),
                (2, 0x280, 0x10280, section.len() as u64),
                // "lib/z", a relative interpreter.
                (3, 0x255, 0x10255, 6),
            ],
            &tail,
        );
        assert_eq!(read(&relative).map(|_| ()), Err(Error::InterpreterRelative));
        assert_eq!(soname(&relative), Ok(Some("libz.so.1".to_owned())));
    }

    #[test]
    fn a_static_program_needs_nothing() {
        assert_eq!(
            read(&elf(&[(1, 0, 0, 0x200)], &[])),
            Ok(Program {
                interpreter: None,
                needed: Vec::new(),
            })
        );
    }

    /// `binary` given section headers at its end, one each of `names`, and
    /// the table of their names as the section `names_at` of them; `count`
    /// and `index` are what the file header says of them, the first
    /// header's size and link field set to `first`'s.
    fn sectioned(
        mut binary: Vec<u8>,
        names: &[&str],
        (count, index, names_at): (u16, u16, usize),
        first: (u64, u32),
    ) -> Vec<u8> {
        let table: Vec<u8> = names
            .iter()
            .flat_map(|name| [name.as_bytes(), b"\0"].concat())
            .collect();
        let table_at = binary.len() as u64;
        binary.extend_from_slice(&table);
        let headers_at = binary.len() as u64;
        let mut offset = 0u32;
        for (at, name) in names.iter().enumerate() {
            let mut header = [0u8; 64];
            header[..4].copy_from_slice(&offset.to_le_bytes());
            if at == names_at {
                header[24..32].copy_from_slice(&table_at.to_le_bytes());
                header[32..40].copy_from_slice(&(table.len() as u64).to_le_bytes());
            }
            if at == 0 {
                header[32..40].copy_from_slice(&first.0.to_le_bytes());
                header[40..44].copy_from_slice(&first.1.to_le_bytes());
            }
            binary.extend_from_slice(&header);
            offset += u32::try_from(name.len() + 1).unwrap_or(u32::MAX);
        }
        binary[0x28..0x30].copy_from_slice(&headers_at.to_le_bytes());
        binary[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        binary[0x3c..0x3e].copy_from_slice(&count.to_le_bytes());
        binary[0x3e..0x40].copy_from_slice(&index.to_le_bytes());
        binary
    }

    #[test]
    fn a_program_that_keeps_llvm_s_counters_is_measured_and_one_that_does_not_is_not() {
        let program = || elf(&[(1, 0, 0, 0x200)], &[]);
        let asked = |names: &[&str]| measured(&sectioned(program(), names, (3, 1, 1), (0, 0)));
        assert_eq!(asked(&["", ".shstrtab", COUNTERS]), Ok(true));
        assert_eq!(asked(&["", ".shstrtab", ".text"]), Ok(false));
        // A name that only begins as the counters' does is another section.
        assert_eq!(asked(&["", ".shstrtab", "__llvm_prf_cntsx"]), Ok(false));
        // Without section headers, as a program stripped of them is.
        assert_eq!(measured(&program()), Ok(false));
        // And what is no program is said as read says it.
        assert_eq!(measured(b"MZ"), read(b"MZ").map(|_| false));
    }

    #[test]
    fn more_sections_than_the_file_header_holds_are_counted_by_the_first_header() {
        // A count of none and the index SHN_XINDEX in the file header: the
        // first header holds three, and the table's index, 2.
        let binary = sectioned(
            elf(&[(1, 0, 0, 0x200)], &[]),
            &["", COUNTERS, ".shstrtab"],
            (0, 0xffff, 2),
            (3, 2),
        );
        assert_eq!(measured(&binary), Ok(true));
    }

    #[test]
    fn sections_without_a_table_of_names_name_nothing_and_are_read() {
        // SHN_UNDEF in the file header: the sections are there, their names
        // are not, and the program is read as one without LLVM's counters.
        let binary = sectioned(
            elf(&[(1, 0, 0, 0x200)], &[]),
            &["", COUNTERS, ".shstrtab"],
            (3, 0, 2),
            (0, 0),
        );
        assert_eq!(measured(&binary), Ok(false));
    }

    #[test]
    fn section_headers_and_names_outside_the_file_are_refused() {
        let program = || elf(&[(1, 0, 0, 0x200)], &[]);
        let names = ["", ".shstrtab", COUNTERS];
        // The headers' start moved past the end of the file.
        let mut past = sectioned(program(), &names, (3, 1, 1), (0, 0));
        past[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(measured(&past), Err(Error::SectionsOutside));
        // One header more than the file holds.
        let more = sectioned(program(), &names, (4, 1, 1), (0, 0));
        assert_eq!(measured(&more), Err(Error::SectionsOutside));
        // The table of names said to be a section there is not.
        let unnamed = sectioned(program(), &names, (3, 7, 1), (0, 0));
        assert_eq!(measured(&unnamed), Err(Error::SectionNamesOutside));
        // A name past the end of its table.
        let mut long = sectioned(program(), &names, (3, 1, 1), (0, 0));
        let at = long.len() - 64;
        long[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(measured(&long), Err(Error::SectionNamesOutside));
        // Headers that say they are of no size, which would be read at one
        // place for as many as the first header counts.
        let mut sizeless = sectioned(program(), &names, (0, 1, 1), (u64::MAX, 0));
        sizeless[0x3a..0x3c].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(measured(&sizeless), Err(Error::SectionHeaderSize));
        // Every truncation is an answer, never a panic.
        let whole = sectioned(program(), &names, (3, 1, 1), (0, 0));
        for length in 0..whole.len() {
            let _ = measured(&whole[..length]);
        }
        // And none of it is read's to refuse: the loader reads no section
        // header, and neither does read, of a library out of a package or
        // of a program (the review of M0.101).
        for broken in [&past, &more, &unnamed, &long, &sizeless] {
            assert_eq!(read(broken), read(&program()));
        }
    }

    /// A property note of GNU's, its properties each a type and a value.
    fn note(properties: &[(u32, &[u8])]) -> Vec<u8> {
        let mut description = Vec::new();
        for (kind, value) in properties {
            description.extend_from_slice(&kind.to_le_bytes());
            description.extend_from_slice(&u32::try_from(value.len()).unwrap_or(0).to_le_bytes());
            description.extend_from_slice(value);
            description.resize(description.len().next_multiple_of(8), 0);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(description.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(b"GNU\0");
        out.extend_from_slice(&description);
        out
    }

    /// The program headers' types this builds a hardened library of.
    const RELRO: u32 = 0x6474_e552;
    const STACK: u32 = 0x6474_e551;
    const PROPERTY: u32 = 0x6474_e553;

    /// A library as the base line's profile links one: its dynamic section
    /// (`flags`, `flags_1`) at 0x200, its property note (`features`) at
    /// 0x240, and every program header given in `kinds`.
    fn library(
        kinds: &[u32],
        (flags, flags_1): (u64, u64),
        properties: &[(u32, &[u8])],
    ) -> Vec<u8> {
        let mut tail = vec![0u8; 0x40];
        let section = dynamic(&[(30, flags), (0x6fff_fffb, flags_1), (0, 0)]);
        tail[..section.len()].copy_from_slice(&section);
        let notes = note(properties);
        tail.extend_from_slice(&notes);
        let headers: Vec<(u32, u64, u64, u64)> = kinds
            .iter()
            .map(|kind| match *kind {
                2 => (2, 0x200, 0x200, section.len() as u64),
                PROPERTY => (PROPERTY, 0x240, 0x240, notes.len() as u64),
                other => (other, 0, 0, 0),
            })
            .collect();
        elf(&headers, &tail)
    }

    const ALL: [u32; 4] = [2, RELRO, STACK, PROPERTY];
    const BOTH: &[u8] = &3u32.to_le_bytes();

    /// Requirement: what the build profile asks of the linker -- RELRO,
    /// `BIND_NOW`, position independence, a stack that is not executable, and
    /// CET's two features -- is read back from what it made (decision 0300,
    /// M24.2). Technique: equivalence partitioning, one protection taken
    /// away at a time. Oracle: the System V gABI's and the x86-64 psABI's
    /// definitions of each.
    #[test]
    fn a_hardened_library_says_every_protection_and_each_taken_away_is_missed() {
        let x86 = 0xc000_0002;
        let whole = hardening(&library(&ALL, (0x8, 0), &[(x86, BOTH)]));
        assert_eq!(
            whole,
            Ok(Hardening {
                position_independent: true,
                relro: true,
                bind_now: true,
                stack_not_executable: true,
                indirect_branch_tracking: true,
                shadow_stack: true,
            })
        );
        let without = |kinds: &[u32], flags, properties: &[(u32, &[u8])]| {
            hardening(&library(kinds, flags, properties)).expect("read")
        };
        // No RELRO segment.
        assert!(!without(&[2, STACK, PROPERTY], (0x8, 0), &[(x86, BOTH)]).relro);
        // Binding: either flag says it, and neither leaves it lazy.
        assert!(without(&ALL, (0, 0x1), &[(x86, BOTH)]).bind_now);
        assert!(!without(&ALL, (0x2, 0x8), &[(x86, BOTH)]).bind_now);
        // The tag of its own says it as well.
        let mut tagged = library(&ALL, (0, 0), &[(x86, BOTH)]);
        tagged[0x200..0x208].copy_from_slice(&24u64.to_le_bytes());
        assert!(hardening(&tagged).expect("read").bind_now);
        // No dynamic section: nothing bound at all, nothing said.
        assert!(!without(&[RELRO, STACK, PROPERTY], (0x8, 0), &[(x86, BOTH)]).bind_now);
        // No stack header: the loader makes the stack executable.
        assert!(!without(&[2, RELRO, PROPERTY], (0x8, 0), &[(x86, BOTH)]).stack_not_executable);
        // A stack header that says executable.
        let mut executable = library(&ALL, (0x8, 0), &[(x86, BOTH)]);
        executable[0x40 + 2 * 56 + 4] = 7;
        assert!(!hardening(&executable).expect("read").stack_not_executable);
        // Two stack headers: the last one says it.
        let mut twice = library(
            &[2, RELRO, STACK, PROPERTY, STACK],
            (0x8, 0),
            &[(x86, BOTH)],
        );
        twice[0x40 + 4 * 56 + 4] = 7;
        assert!(!hardening(&twice).expect("read").stack_not_executable);
        twice[0x40 + 4 * 56 + 4] = 6;
        twice[0x40 + 2 * 56 + 4] = 7;
        assert!(hardening(&twice).expect("read").stack_not_executable);
        // A program linked without -pie.
        let mut fixed = library(&ALL, (0x8, 0), &[(x86, BOTH)]);
        fixed[0x10] = 2;
        assert!(!hardening(&fixed).expect("read").position_independent);
        // Each CET feature apart, another property before it, and a note
        // with none of them.
        let ibt = without(
            &ALL,
            (0x8, 0),
            &[(0xc000_8002, &[1, 0, 0, 0]), (x86, &[1, 0, 0, 0])],
        );
        assert!(ibt.indirect_branch_tracking && !ibt.shadow_stack);
        let shstk = without(&ALL, (0x8, 0), &[(x86, &[2, 0, 0, 0])]);
        assert!(!shstk.indirect_branch_tracking && shstk.shadow_stack);
        let none = without(&ALL, (0x8, 0), &[(0xc000_8002, &[1, 0, 0, 0])]);
        assert!(!none.indirect_branch_tracking && !none.shadow_stack);
        let unnoted = without(&[2, RELRO, STACK], (0x8, 0), &[]);
        assert!(!unnoted.indirect_branch_tracking && !unnoted.shadow_stack);
    }

    /// Requirement: a note of another owner or type says nothing of x86's
    /// features (the gABI: a note is its owner's and its type's). Technique:
    /// equivalence partitioning. Oracle: the gABI's note format.
    #[test]
    fn only_gnu_s_property_note_says_the_control_flow_features() {
        let mut library = library(&ALL, (0x8, 0), &[(0xc000_0002, BOTH)]);
        // The owner's name: "GNU" becomes "GNV".
        let name = 0x200 + 0x40 + 14;
        library[name] = b'V';
        let read = hardening(&library).expect("read");
        assert!(!read.indirect_branch_tracking && !read.shadow_stack);
        library[name] = b'U';
        // The note's type: 5 becomes 1, a version note.
        library[0x200 + 0x40 + 8] = 1;
        let read = hardening(&library).expect("read");
        assert!(!read.indirect_branch_tracking && !read.shadow_stack);
    }

    /// Requirement: a note that points or says a length past its end is
    /// refused, and no input ends in a panic (CONTRIBUTING section 7: every
    /// parser boundary). Technique: boundary values and every truncation.
    /// Oracle: the error each names.
    #[test]
    fn a_property_note_past_its_end_is_refused_never_read() {
        let whole = library(&ALL, (0x8, 0), &[(0xc000_0002, BOTH)]);
        let at = 0x200 + 0x40;
        // The segment moved past the end of the file.
        let mut outside = whole.clone();
        let header = 0x40 + 3 * 56;
        outside[header + 8..header + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(hardening(&outside), Err(Error::PropertiesOutside));
        // A description longer than the segment.
        let mut long = whole.clone();
        long[at + 4..at + 8].copy_from_slice(&0x100u32.to_le_bytes());
        assert_eq!(hardening(&long), Err(Error::PropertiesCut));
        // A property's value longer than its description.
        let mut value = whole.clone();
        value[at + 20..at + 24].copy_from_slice(&0x40u32.to_le_bytes());
        assert_eq!(hardening(&value), Err(Error::PropertiesCut));
        // The x86 property with a value too short to hold its bits.
        let short = library(&ALL, (0x8, 0), &[(0xc000_0002, &[3, 0])]);
        assert_eq!(hardening(&short), Err(Error::PropertiesCut));
        // A note header cut short by the segment's end.
        let mut cut = whole.clone();
        cut[header + 32..header + 40].copy_from_slice(&6u64.to_le_bytes());
        assert_eq!(hardening(&cut), Err(Error::PropertiesCut));
        // And what is no program is said as read says it.
        assert_eq!(hardening(b"MZ").map(|_| ()), read(b"MZ").map(|_| ()));
        // Every truncation is an answer, never a panic.
        for length in 0..whole.len() {
            let _ = hardening(&whole[..length]);
        }
    }

    #[test]
    fn what_is_not_a_program_for_this_machine_says_so() {
        let said = |binary: &[u8]| read(binary).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said(b"#!/bin/sh\n"),
            Err("it is not an ELF binary".to_owned())
        );
        assert_eq!(
            said(b"\x7fE"),
            Err("it is too short to be a binary".to_owned())
        );
        let mut arm = elf(&[], &[]);
        arm[0x12] = 183;
        assert_eq!(said(&arm), Err("it is not a binary for x86-64".to_owned()));
        let mut object = elf(&[], &[]);
        object[0x10] = 1;
        assert!(said(&object).is_err_and(|why| why.contains("object file")));
    }

    #[test]
    fn nothing_outside_the_file_is_read() {
        // An interpreter, a dynamic section and a table of names each pointing
        // past the end: refused, never read.
        assert!(read(&elf(&[(3, 0x1_0000, 0, 8)], &[])).is_err());
        assert!(read(&elf(&[(2, 0x1_0000, 0, 32)], &[])).is_err());
        let section = dynamic(&[(1, 0), (5, 0x9_0000), (10, 8), (0, 0)]);
        assert!(read(&elf(&[(2, 0x200, 0, section.len() as u64)], &section)).is_err());
        // Every truncation of a good program is an answer, never a panic.
        let mut tail = vec![0u8; 0x80];
        let section = dynamic(&[(0, 0)]);
        tail[..section.len()].copy_from_slice(&section);
        let whole = elf(&[(2, 0x200, 0, section.len() as u64)], &tail);
        for length in 0..whole.len() {
            let _ = read(&whole[..length]);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The one reader of ELF files atomos has: what a program or a library
//! asks of the dynamic loader, as its headers say it (the System V gABI,
//! its x86-64 supplement, and the extensions glibc's loader reads).
//!
//! Every program atomos puts into an image is linked dynamically (decision
//! 0039), and what it needs comes from the image itself; `atomos-init`,
//! which runs before the image is mounted, carries its own in the
//! initramfs. Both are worked out from this, and so is every edge the
//! composition draws from a binary (decision 0264, roadmap M15.62):
//!
//! - [`read`]: what the loader reads to start it -- its interpreter
//!   (`PT_INTERP`), its own name (`DT_SONAME`), the libraries it needs
//!   (`DT_NEEDED`) and where it says to look for them (`DT_RUNPATH`, or
//!   `DT_RPATH` where it has no `DT_RUNPATH`);
//! - [`closure`]: everything the loader loads to start a program out of a
//!   tree, searched as the loader searches ([`Loader`]), `$ORIGIN` said;
//! - [`dlopen()`]: the libraries it loads itself, as its `.note.dlopen` says
//!   them (UAPI.12), whose description [`dlopen::read`] reads;
//! - [`symbols()`]: its interface -- every dynamic symbol it defines and
//!   takes, each with its version, and the versions it defines and
//!   requires -- and whether it takes `dlopen` at all
//!   ([`Symbols::opens_libraries`]);
//! - [`measured`]: asked of one program apart, whether it keeps LLVM's
//!   coverage counters, which its section headers say: a program built for
//!   measuring does, and an image whose `atomos-init` does is a measured
//!   image (roadmap M0.101). One built to ship never does;
//! - [`comments`]: what the compilers and linkers that made it say of
//!   themselves in its `.comment` section, by which a build in an
//!   environment of its own is told from one that took the environment's
//!   compiler (roadmap M24.5). Besides [`measured`], and [`interface()`],
//!   which takes each section's alignment and holds the section headers'
//!   view of the dynamic tables to the program headers', nothing here reads
//!   a section header: the loader uses none, and a library out of a package
//!   is read as the loader reads it;
//! - [`hardening`]: how it was linked to be hard to exploit -- RELRO,
//!   `BIND_NOW`, position independence, a stack that is not executable,
//!   and CET's indirect branch tracking and shadow stack --, as its program
//!   headers, dynamic section and property note say them to the loader:
//!   what the recipe's build profile asks of the compiler and the linker
//!   (decision 0300), read back from what they made.
//!
//! No other reader of ELF is written, and no `readelf` is asked
//! (CONTRIBUTING §3): a question about a binary is a function here.
//!
//! A parser of somebody's bytes -- a library out of a recipe or a
//! package -- and so pure functions that refuse every way of running out of
//! them.

pub mod dlopen;
mod dynamic;
mod interface;
mod note;
mod search;
mod symbols;

use dlopen::{Dlopen, Malformed};
use dynamic::{
    DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_SONAME, DT_STRSZ,
    DT_STRTAB, DT_SYMTAB, DT_VERDEF, DT_VERNEED, DT_VERSYM, Dynamic, Header, PT_DYNAMIC,
    PT_GNU_PROPERTY, PT_GNU_RELRO, PT_GNU_STACK, PT_INTERP, PT_NOTE, program_headers, slice,
    u16_at, u32_at, u64_at,
};

pub use interface::{Copied, Exported, Imported, Interface, interface};
pub use search::{Closure, Loaded, Loader, Unmet, closure};
pub use symbols::{Binding, Definition, Kind, Requirement, Symbol, Symbols, Version, Visibility};

/// What a program or a library asks of the loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The loader it names, by its absolute path; `None` for a library,
    /// and for a program that needs none.
    pub interpreter: Option<String>,
    /// Its own name (`DT_SONAME`), by which another object needs it.
    pub soname: Option<String>,
    /// The libraries it needs, by the names its dynamic section gives them,
    /// in its order.
    pub needed: Vec<String>,
    /// Where it says to look for what it needs itself (`DT_RUNPATH`), each
    /// directory as written; `None` where it says nothing.
    pub runpath: Option<Vec<String>>,
    /// Where it says to look for what it and every object it loads need
    /// (`DT_RPATH`), each directory as written; `None` where it says
    /// nothing, and where it has a `DT_RUNPATH`, beside which the loader
    /// reads none.
    pub rpath: Option<Vec<String>>,
}

/// The section LLVM keeps a program's coverage counters in, on ELF.
pub const COUNTERS: &str = "__llvm_prf_cnts";

/// Why bytes are not a program or a library for this machine that this
/// can read: each a sentence about "it", for a message that names the
/// file.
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
    /// Program headers of another size than ELF64's, which neither the
    /// kernel nor the loader reads.
    #[error("its program headers are not 56 bytes each")]
    HeaderSize,
    /// The interpreter's name points past the file.
    #[error("its interpreter's name is outside the file")]
    InterpreterOutside,
    /// The interpreter is named by a relative path, or not in UTF-8.
    #[error("its interpreter is not named by an absolute path")]
    InterpreterRelative,
    /// The dynamic section points past the file.
    #[error("its dynamic section is outside the file")]
    DynamicOutside,
    /// Names are asked for, and no table holds them.
    #[error("it names libraries, versions or symbols and has no table of their names")]
    NamesMissing,
    /// The table of names is in no segment that is loaded.
    #[error("its table of names is in no segment it loads")]
    NamesUnloaded,
    /// The table of names points past the file.
    #[error("its table of names is outside the file")]
    NamesOutside,
    /// A library, its own name or a directory it searches is not named by
    /// a name its table holds, or a library or its own name by something
    /// that is not a file's name.
    #[error("a library it needs, its own name or a directory it searches is not named properly")]
    LibraryUnnamed,
    /// The section headers point past the file ([`measured`], [`comments`]).
    #[error("its section headers are outside the file")]
    SectionsOutside,
    /// The names of its sections point past the file ([`measured`],
    /// [`comments`]).
    #[error("the names of its sections are outside the file")]
    SectionNamesOutside,
    /// Section headers of another size than ELF64's ([`measured`],
    /// [`comments`]).
    #[error("its section headers are not 64 bytes each")]
    SectionHeaderSize,
    /// Section headers that place a dynamic table elsewhere than its
    /// program headers do ([`interface()`]): a linker, which reads the
    /// first, and this reader, which reads the second, would read two
    /// interfaces of it.
    #[error(
        "its section headers place its dynamic section, symbols, names or versions elsewhere than \
         its program headers do"
    )]
    ViewsApart,
    /// The property note points past the file ([`hardening`]).
    #[error("its property note is outside the file")]
    PropertiesOutside,
    /// The property note says a length past its own end ([`hardening`]).
    #[error("its property note stops in the middle")]
    PropertiesCut,
    /// A segment of notes points past the file ([`dlopen()`]).
    #[error("its notes are outside the file")]
    NotesOutside,
    /// A note says a length past its segment's end ([`dlopen()`]).
    #[error("a note of it stops in the middle")]
    NotesCut,
    /// A dlopen note's description is no list of libraries ([`dlopen()`]).
    #[error("its dlopen note is no list of libraries")]
    DlopenMalformed(#[source] Malformed),
    /// Symbols of another size than ELF64's ([`symbols()`]).
    #[error("its symbols are not 24 bytes each")]
    SymbolSize,
    /// A symbol table without a hash table, which alone says how many
    /// symbols it holds ([`symbols()`]).
    #[error("it has symbols and no hash table that counts them")]
    SymbolsUncounted,
    /// The hash table is outside what it loads ([`symbols()`]).
    #[error("its hash table is outside what it loads")]
    HashOutside,
    /// The symbol table is outside what it loads ([`symbols()`]).
    #[error("its symbol table is outside what it loads")]
    SymbolsOutside,
    /// A symbol or a version without a name its table holds
    /// ([`symbols()`]).
    #[error("a symbol or a version of it has no name its table holds")]
    SymbolUnnamed,
    /// The tables of versions are outside what it loads ([`symbols()`]).
    #[error("its tables of versions are outside what it loads")]
    VersionsOutside,
    /// A symbol names a version its tables do not hold ([`symbols()`]).
    #[error("a symbol of it names a version its tables do not hold")]
    VersionUnknown,
    /// Its `.comment` section points past the file ([`comments`]).
    #[error("its comment section is outside the file")]
    CommentOutside,
    /// A string of its `.comment` section is not UTF-8 ([`comments`]).
    #[error("its comment section holds a string that is not UTF-8")]
    CommentNotText,
}

impl Error {
    /// Whether it is a binary for another machine, which the loader passes
    /// by as it searches for a library and looks on (`open_verify`):
    /// another class or another machine. Every other fault stops it.
    #[must_use]
    pub fn foreign(self) -> bool {
        matches!(self, Self::Not64Bit | Self::NotX86_64)
    }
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

/// The program header flag of an executable segment.
const PF_X: u32 = 1;

/// `DT_FLAGS`' and `DT_FLAGS_1`'s bits of binding every symbol at once.
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;

/// `DT_FLAGS_1`'s mark of a position-independent program.
const DF_1_PIE: u64 = 0x0800_0000;

/// The note type of GNU's program properties, the property of x86's
/// control-flow features, and its two bits (the x86-64 psABI, "Program
/// Property").
const NT_GNU_PROPERTY_TYPE_0: u32 = 5;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;
const GNU_PROPERTY_X86_FEATURE_1_IBT: u32 = 0x1;
const GNU_PROPERTY_X86_FEATURE_1_SHSTK: u32 = 0x2;

/// Whether `binary` is ELF64, little-endian, for x86-64, and a program or
/// a shared library -- what the loader loads.
///
/// # Errors
///
/// [`Error`]: what it is instead.
fn identified(binary: &[u8]) -> Result<(), Error> {
    // A position-independent program and a shared library are both of the
    // second kind; an object file or a core is neither.
    of_kinds(binary, &[ET_EXEC, ET_DYN])
}

/// The object file's kind (`ET_REL`): what a compiler or an assembler
/// writes and a linker reads, a static library's members among them.
const ET_REL: u16 = 1;
/// A program linked at fixed addresses (`ET_EXEC`).
const ET_EXEC: u16 = 2;
/// A shared library, or a position-independent program (`ET_DYN`).
const ET_DYN: u16 = 3;

/// Whether `binary` is ELF64, little-endian, for x86-64, and of one of
/// `kinds` (`e_type`).
///
/// # Errors
///
/// [`Error`]: what it is instead -- [`Error::NotProgram`] for another kind.
fn of_kinds(binary: &[u8], kinds: &[u16]) -> Result<(), Error> {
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
        Some(kind) if kinds.contains(&kind) => {}
        Some(_) => return Err(Error::NotProgram),
        None => return Err(Error::HeaderCut),
    }
    if u16_at(binary, 0x12) != Some(62) {
        return Err(Error::NotX86_64);
    }
    Ok(())
}

/// Whether a name is a file's: not empty, and no `/` in it.
fn a_file_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/')
}

/// What a program or a library asks of the loader, or why `binary` is not
/// one for this machine that this can read.
///
/// # Errors
///
/// [`Error`]: what is wrong with it, for a message that names the file.
pub fn read(binary: &[u8]) -> Result<Object, Error> {
    identified(binary)?;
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
    let mut object = Object {
        interpreter,
        soname: None,
        needed: Vec::new(),
        runpath: None,
        rpath: None,
    };
    let Some(dynamic) = Dynamic::of(binary, &headers)? else {
        // A static program: nothing to load.
        return Ok(object);
    };
    if !dynamic.has_any(&[DT_NEEDED, DT_SONAME, DT_RUNPATH, DT_RPATH]) {
        return Ok(object);
    }
    let strings = dynamic.strings()?;
    let name = |offset: u64| strings.at(offset).ok_or(Error::LibraryUnnamed);
    let file = |offset: u64| {
        name(offset)
            .ok()
            .filter(|name| a_file_name(name))
            .map(str::to_owned)
            .ok_or(Error::LibraryUnnamed)
    };
    // A search path's directories; one that is empty names none, as the
    // loader ignores it (`decompose_rpath`), though it is there.
    let directories = |offset: u64| -> Result<Vec<String>, Error> {
        let path = name(offset)?;
        Ok(if path.is_empty() {
            Vec::new()
        } else {
            path.split(':').map(str::to_owned).collect()
        })
    };
    object.needed = dynamic.all(DT_NEEDED).map(file).collect::<Result<_, _>>()?;
    object.soname = dynamic.value(DT_SONAME).map(file).transpose()?;
    object.runpath = dynamic.value(DT_RUNPATH).map(directories).transpose()?;
    // Beside a DT_RUNPATH the loader reads no DT_RPATH (glibc's
    // get-dynamic-info.h).
    if object.runpath.is_none() {
        object.rpath = dynamic.value(DT_RPATH).map(directories).transpose()?;
    }
    Ok(object)
}

/// The libraries `binary`, a program or a library [`read`] reads, loads
/// itself by `dlopen`, as its dlopen notes say them in their order: none
/// where it has none.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and
/// [`Error::NotesOutside`], [`Error::NotesCut`] or
/// [`Error::DlopenMalformed`] for notes that cannot be read.
pub fn dlopen(binary: &[u8]) -> Result<Vec<Dlopen>, Error> {
    read(binary)?;
    let mut out = Vec::new();
    for segment in program_headers(binary)?
        .iter()
        .filter(|header| header.kind == PT_NOTE)
    {
        for each in note::notes(binary, segment, (Error::NotesOutside, Error::NotesCut))? {
            if dlopen::is_dlopen(each.owner, each.kind) {
                out.extend(dlopen::read(each.description)?);
            }
        }
    }
    Ok(out)
}

/// The dynamic symbols and versions of `binary`, a program or a library
/// [`read`] reads: what it defines for others and takes from them.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and the errors of
/// [`symbols()`]' own variants for tables that cannot be read.
pub fn symbols(binary: &[u8]) -> Result<Symbols, Error> {
    read(binary)?;
    let headers = program_headers(binary)?;
    match Dynamic::of(binary, &headers)? {
        Some(dynamic) => symbols::read(&dynamic),
        None => Ok(Symbols::default()),
    }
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
        .any(|(name, _)| name.as_slice() == COUNTERS.as_bytes()))
}

/// The section compilers and linkers name themselves in.
const COMMENT: &[u8] = b".comment";

/// What the compilers and linkers that made `binary` -- a program, a
/// library or an object file (`ET_REL`, a static library's member among
/// them), each for this machine -- say of themselves: each string of its
/// sections named `.comment`, in their order, as GCC (`.ident`), Clang, LLD
/// and rustc write them -- none where it has no such section, as a binary
/// stripped of it, or an object assembled from a file that says nothing,
/// has not. A program or a library is held to [`read`] first; an object
/// file has no program headers to read.
///
/// # Errors
///
/// As [`read`] for what is neither an object file nor a program for this
/// machine; as [`measured`] for section headers that cannot be read; and
/// [`Error::CommentOutside`] or [`Error::CommentNotText`] for a `.comment`
/// section that cannot.
pub fn comments(binary: &[u8]) -> Result<Vec<String>, Error> {
    of_kinds(binary, &[ET_REL, ET_EXEC, ET_DYN])?;
    if u16_at(binary, 0x10) != Some(ET_REL) {
        read(binary)?;
    }
    let mut out = Vec::new();
    for (_, header) in sections(binary)?
        .iter()
        .filter(|(name, _)| name.as_slice() == COMMENT)
    {
        let bytes = slice(binary, header.offset, header.size).ok_or(Error::CommentOutside)?;
        for each in bytes
            .split(|byte| *byte == 0)
            .filter(|each| !each.is_empty())
        {
            out.push(
                std::str::from_utf8(each)
                    .map_err(|_| Error::CommentNotText)?
                    .to_owned(),
            );
        }
    }
    Ok(out)
}

/// Whether `binary`, a program or a library [`read`] reads, is a shared
/// library -- what a linker links a program against, reading its dynamic
/// symbols and nothing of its code -- rather than a program: of the second
/// kind (`ET_DYN`), with a dynamic section its program headers find
/// (`PT_DYNAMIC`), and neither marked a position-independent program
/// (`DF_1_PIE` in `DT_FLAGS_1`, which lld and BFD set for every `-pie` and
/// `-static-pie` link and glibc's loader refuses to open as a library) nor
/// naming a loader without a name of its own, as a program linked before
/// that mark does. glibc's `libc.so.6`, which names a loader and runs, is
/// a library by its own name. An object of the second kind with no dynamic
/// section -- an interface stub `llvm-ifs` writes -- is none: a linker
/// reads its symbols through its section headers, which this reader does
/// not, so what it read of it would be less than the linker reads.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine.
pub fn library(binary: &[u8]) -> Result<bool, Error> {
    Ok(as_library(binary, |_, _| Ok(()))?.is_some())
}

/// What `then` says of `binary`'s program headers and dynamic section
/// where it is a shared library ([`library`]), and none where it is not:
/// a library's tables handed on as [`library`] found them, so that what is
/// asked of them is never asked of an object without them.
///
/// # Errors
///
/// As [`library`], and `then`'s own.
fn as_library<T>(
    binary: &[u8],
    then: impl FnOnce(&[Header], &Dynamic<'_>) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    let object = read(binary)?;
    if u16_at(binary, 0x10) != Some(3) {
        return Ok(None);
    }
    let headers = program_headers(binary)?;
    let Some(dynamic) = Dynamic::of(binary, &headers)? else {
        return Ok(None);
    };
    let flags_1 = dynamic.all(DT_FLAGS_1).fold(0, |all, each| all | each);
    let unnamed_program = object.interpreter.is_some() && object.soname.is_none();
    if flags_1 & DF_1_PIE != 0 || unnamed_program {
        return Ok(None);
    }
    then(&headers, &dynamic).map(Some)
}

/// Whether `binary` is a shared library ([`library`]) that a linker and
/// this reader read the same ([`views_agree`]): none where it is no
/// library.
///
/// # Errors
///
/// As [`library`], and [`views_agree`]'s for section headers that cannot
/// be read.
fn library_read_alike(binary: &[u8]) -> Result<Option<bool>, Error> {
    as_library(binary, |headers, dynamic| {
        views_agree(binary, headers, dynamic)
    })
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
    if let Some(dynamic) = Dynamic::of(binary, &headers)? {
        bind_now = dynamic.value(DT_BIND_NOW).is_some();
        flags = dynamic.all(DT_FLAGS).fold(0, |all, each| all | each);
        flags_1 = dynamic.all(DT_FLAGS_1).fold(0, |all, each| all | each);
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

/// The x86 control-flow features the property note `segment` says: the
/// value of its `GNU_PROPERTY_X86_FEATURE_1_AND`, none where it names none.
/// A description of program properties is a run of properties, each its
/// type, the length of its value, and the value, padded to eight bytes
/// (the x86-64 psABI and the Linux gABI extension). glibc's loader reads
/// the segment only where it is aligned to eight bytes, as ELF64's
/// properties are, and so does this.
///
/// # Errors
///
/// [`Error::PropertiesOutside`] for a segment past the file, and
/// [`Error::PropertiesCut`] for a length past the end of the segment.
fn x86_features(binary: &[u8], segment: &Header) -> Result<u32, Error> {
    if segment.align != 8 {
        return Ok(0);
    }
    let cut = Error::PropertiesCut;
    let mut features = 0;
    for each in note::notes(binary, segment, (Error::PropertiesOutside, cut))? {
        if each.kind != NT_GNU_PROPERTY_TYPE_0 || each.owner != b"GNU" {
            continue;
        }
        let properties = each.description;
        let mut property = 0;
        while property < properties.len() {
            let property_kind = u32_at(properties, property).ok_or(cut)?;
            let value_size = u32_at(properties, property + 4).ok_or(cut)?;
            let from = property + 8;
            let to = usize::try_from(value_size)
                .ok()
                .and_then(|size| from.checked_add(size))
                .ok_or(cut)?;
            let value = properties.get(from..to).ok_or(cut)?;
            if property_kind == GNU_PROPERTY_X86_FEATURE_1_AND {
                features |= u32_at(value, 0).ok_or(cut)?;
            }
            property = note::padded(to, 8).ok_or(cut)?;
        }
    }
    Ok(features)
}

/// Every section's header with its name, as the table of section names
/// says it: none for a binary that has no section headers, as a
/// stripped-down one may not.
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
fn sections(binary: &[u8]) -> Result<Vec<(Vec<u8>, SectionHeader)>, Error> {
    let Some(table) = SectionTable::of(binary)? else {
        return Ok(Vec::new());
    };
    // Sections without a table of their names (SHN_UNDEF): none is named
    // anything, LLVM's counters' section neither.
    if table.names == 0 {
        return Ok(Vec::new());
    }
    let headers = table.headers(binary)?;
    let names = usize::try_from(table.names)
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
            let name = names[start..]
                .split(|byte| *byte == 0)
                .next()
                .unwrap_or_default()
                .to_vec();
            Ok((name, *header))
        })
        .collect()
}

/// The alignment of every section of `binary`, a program or a library
/// [`read`] reads, by its index (`sh_addralign`, 0 and 1 both none): what
/// bounds the alignment of a data object a program copies out of it, as
/// lld and BFD take it beside the lowest set bit of the object's address
/// (lld's `getAlignment`, `SharedFile::parse`). None for a binary without
/// section headers, as a stripped-down one may be, where the address alone
/// says it.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and
/// [`Error::SectionsOutside`] or [`Error::SectionHeaderSize`] for section
/// headers that cannot be read.
fn alignments(binary: &[u8]) -> Result<Vec<u64>, Error> {
    read(binary)?;
    let Some(table) = SectionTable::of(binary)? else {
        return Ok(Vec::new());
    };
    Ok(table
        .headers(binary)?
        .iter()
        .map(|header| header.alignment)
        .collect())
}

/// Where a binary's section headers are, as its file header -- or, where
/// that cannot hold their count or the table of names' index (0xff00
/// sections and more), the first section's header -- says, as the System
/// V ABI has it.
struct SectionTable {
    /// Where the headers begin in the file.
    offset: u64,
    /// The size of each.
    size: u64,
    /// How many there are.
    count: u64,
    /// The index of the section that holds their names; 0 for none.
    names: u32,
}

impl SectionTable {
    /// The table of `binary`; none where it has no section headers.
    ///
    /// # Errors
    ///
    /// [`Error::HeaderCut`] for a file header cut short,
    /// [`Error::SectionHeaderSize`] for headers of another size than
    /// ELF64's, and [`Error::SectionsOutside`] for a first header past the
    /// file.
    fn of(binary: &[u8]) -> Result<Option<Self>, Error> {
        let offset = u64_at(binary, 0x28).ok_or(Error::HeaderCut)?;
        let size = u64::from(u16_at(binary, 0x3a).ok_or(Error::HeaderCut)?);
        let mut count = u64::from(u16_at(binary, 0x3c).ok_or(Error::HeaderCut)?);
        let mut names = u32::from(u16_at(binary, 0x3e).ok_or(Error::HeaderCut)?);
        if offset == 0 {
            return Ok(None);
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
        if names == SHN_XINDEX {
            names = first.link;
        }
        Ok(Some(Self {
            offset,
            size,
            count,
            names,
        }))
    }

    /// Every header of the table.
    ///
    /// # Errors
    ///
    /// [`Error::SectionsOutside`] for a header past the file.
    fn headers(&self, binary: &[u8]) -> Result<Vec<SectionHeader>, Error> {
        (0..self.count)
            .map(|index| section_header(binary, self.offset, self.size, index))
            .collect()
    }
}

/// The file header's index of the table of section names that says the
/// first section's header holds it instead.
const SHN_XINDEX: u32 = 0xffff;

/// The section types of the dynamic tables a linker reads of a shared
/// library (the System V gABI; GNU's versions): its dynamic section, its
/// symbols, and the versions of each symbol, defined and required.
const SHT_DYNAMIC: u32 = 6;
const SHT_DYNSYM: u32 = 11;
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;

/// Whether `binary`'s section headers, by which lld (`SharedFile::parse`)
/// and BFD read a shared library's dynamic tables, place each where its
/// program headers and dynamic section do, by which this reader reads
/// them: the dynamic section at the dynamic segment's bytes, the symbol
/// table at `DT_SYMTAB` with as many entries as its hash table counts, its
/// names at `DT_STRTAB` of `DT_STRSZ` bytes, and the versions at
/// `DT_VERSYM`, `DT_VERDEF` and `DT_VERNEED`. A binary with no section
/// headers has one view alone, and a table either view lacks is the
/// other's alone: what a linker cannot read of it, it reads nothing of.
///
/// # Errors
///
/// [`Error::SectionsOutside`] or [`Error::SectionHeaderSize`] for section
/// headers that cannot be read.
fn views_agree(binary: &[u8], headers: &[Header], dynamic: &Dynamic<'_>) -> Result<bool, Error> {
    let Some(table) = SectionTable::of(binary)? else {
        return Ok(true);
    };
    let sections = table.headers(binary)?;
    let segment = headers.iter().find(|header| header.kind == PT_DYNAMIC);
    let at =
        |tag, section: &SectionHeader| dynamic.value(tag).is_none_or(|at| at == section.address);
    for section in &sections {
        let agrees = match section.kind {
            SHT_DYNAMIC => segment.is_none_or(|segment| {
                (segment.offset, segment.size) == (section.offset, section.size)
            }),
            SHT_DYNSYM => {
                let names = usize::try_from(section.link)
                    .ok()
                    .and_then(|index| sections.get(index));
                let entries = symbols::count(dynamic)
                    .ok()
                    .and_then(|count| count.checked_mul(symbols::SYMBOL_SIZE));
                at(DT_SYMTAB, section)
                    && entries.is_none_or(|length| length == section.size)
                    && names.is_some_and(|names| {
                        at(DT_STRTAB, names)
                            && dynamic
                                .value(DT_STRSZ)
                                .is_none_or(|length| length == names.size)
                    })
            }
            SHT_GNU_VERSYM => at(DT_VERSYM, section),
            SHT_GNU_VERDEF => at(DT_VERDEF, section),
            SHT_GNU_VERNEED => at(DT_VERNEED, section),
            _ => true,
        };
        if !agrees {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A section header: its name, as an offset into the table of names, its
/// type, its address, where in the file the section lies and how long it
/// is, the field another section is named by, and its alignment.
#[derive(Clone, Copy)]
struct SectionHeader {
    name: u32,
    kind: u32,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    alignment: u64,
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
        kind: u32_at(header, 4).ok_or(outside)?,
        address: u64_at(header, 16).ok_or(outside)?,
        offset: u64_at(header, 24).ok_or(outside)?,
        size: u64_at(header, 32).ok_or(outside)?,
        link: u32_at(header, 40).ok_or(outside)?,
        alignment: u64_at(header, 48).ok_or(outside)?,
    })
}

#[cfg(test)]
mod tests {
    use atomos_testkit::elf::Builder;

    use super::dlopen::{Dlopen, Malformed, Priority};
    use super::{
        COUNTERS, ET_REL, Error, Hardening, Object, Symbols, alignments, comments, dlopen,
        hardening, measured, read, symbols,
    };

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
            // ELF64's property notes are aligned to eight bytes.
            if *kind == PROPERTY {
                out[at + 48..at + 56].copy_from_slice(&8u64.to_le_bytes());
            }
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

    /// Verifies: REQ-BOOT-23. Technique: partition. Oracle: specification (the System V gABI's
    /// `PT_INTERP` and `DT_NEEDED`).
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
            Ok(Object {
                interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_owned()),
                soname: None,
                needed: vec!["libgcc_s.so.1".to_owned(), "libc.so.6".to_owned()],
                runpath: None,
                rpath: None,
            })
        );
    }

    /// Verifies: REQ-BOOT-23. Technique: partition. Oracle: specification.
    #[test]
    fn a_static_program_needs_nothing() {
        assert_eq!(
            read(&elf(&[(1, 0, 0, 0x200)], &[])),
            Ok(Object {
                interpreter: None,
                soname: None,
                needed: Vec::new(),
                runpath: None,
                rpath: None,
            })
        );
        // Without a dynamic segment it neither defines nor takes a symbol.
        assert_eq!(
            symbols(&elf(&[(1, 0, 0, 0x200)], &[])),
            Ok(Symbols::default())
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

    /// Requirement: what made a binary is read as its `.comment` section
    /// says it, each string in order (roadmap M24.5). Technique: examples
    /// and the forms without one. Oracle: the section as GCC and LLD write
    /// it, NUL-separated.
    #[test]
    fn the_comments_are_each_string_of_the_comment_section_in_order() {
        let mut built = Builder::new();
        built
            .comment("GCC: (GNU) 16.2.0")
            .comment("Linker: LLD 23.1.8");
        assert_eq!(
            comments(&built.bytes()),
            Ok(vec![
                "GCC: (GNU) 16.2.0".to_owned(),
                "Linker: LLD 23.1.8".to_owned()
            ])
        );
        // None without the section, and none without section headers.
        let program = elf(&[(1, 0, 0, 0x200)], &[]);
        let unnamed = sectioned(
            program.clone(),
            &["", ".shstrtab", ".text"],
            (3, 1, 1),
            (0, 0),
        );
        assert_eq!(comments(&unnamed), Ok(Vec::new()));
        assert_eq!(comments(&program), Ok(Vec::new()));
        // A section named so with nothing in it says nothing.
        let empty = sectioned(program, &["", ".shstrtab", ".comment"], (3, 1, 1), (0, 0));
        assert_eq!(comments(&empty), Ok(Vec::new()));
        // What is no program is said as read says it.
        assert_eq!(comments(b"MZ"), read(b"MZ").map(|_| Vec::new()));
    }

    /// Requirement: an object file's `.comment` is read as a program's --
    /// a start file and every member of a static library is linked into
    /// later programs, so what made it is held as well (the review of
    /// block gnupart, finding 4) -- and a core, which no compiler made, is
    /// not. Technique: equivalence partitioning by the file's type, with
    /// the breaker of a start file a foreign GCC made. Oracle: the
    /// section's strings.
    #[test]
    fn an_object_file_says_what_made_it_and_a_core_is_no_object() {
        let mut object = Builder::new();
        object
            .file_type(ET_REL)
            .comment("GCC: (Debian 14.2.0-19) 14.2.0");
        let object = object.bytes();
        assert_eq!(read(&object), Err(Error::NotProgram), "no program to load");
        assert_eq!(
            comments(&object),
            Ok(vec!["GCC: (Debian 14.2.0-19) 14.2.0".to_owned()])
        );
        let mut core = Builder::new();
        core.file_type(4).comment("GCC: (GNU) 16.2.0");
        assert_eq!(comments(&core.bytes()), Err(Error::NotProgram));
    }

    /// Requirement: a `.comment` section that cannot be read is refused,
    /// never a panic (CONTRIBUTING.md 7). Technique: breakers and every
    /// truncation. Oracle: the error each names.
    #[test]
    fn a_comment_section_outside_the_file_or_not_text_is_refused() {
        let mut built = Builder::new();
        built.comment("GCC: (GNU) 16.2.0");
        let whole = built.bytes();
        // The comment section's header is the second of three at the end.
        let header = whole.len() - 2 * 64;
        let mut past = whole.clone();
        past[header + 24..header + 32].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(comments(&past), Err(Error::CommentOutside));
        let mut garbled = whole.clone();
        let text = garbled
            .windows(3)
            .position(|window| window == b"GCC")
            .unwrap_or_default();
        garbled[text] = 0xff;
        assert_eq!(comments(&garbled), Err(Error::CommentNotText));
        // Section headers that cannot be read are refused as measured
        // refuses them.
        let mut sizeless = whole.clone();
        sizeless[0x3a..0x3c].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(comments(&sizeless), Err(Error::SectionHeaderSize));
        // Every truncation is an answer, never a panic.
        for length in 0..whole.len() {
            let _ = comments(&whole[..length]);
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

    /// What the build profile asks of the linker -- RELRO,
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

    /// A note of another owner or type says nothing of x86's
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

    /// A note that points or says a length past its end is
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

    /// The ELF specification's dynamic section (gABI, "Dynamic Section") as
    /// the oracle, partitioned by which of `DT_STRTAB` and `DT_STRSZ` a
    /// program that needs a library leaves out: a `DT_NEEDED` value is an
    /// offset into that table, so without either one no library can be
    /// named, and the program is refused rather than read as needing none.
    #[test]
    fn libraries_needed_without_a_table_of_their_names_are_refused() {
        for entries in [
            [(1, 1), (10, 16), (0, 0)],
            [(1, 1), (5, 0x10240), (0, 0)],
            [(1, 1), (0, 0), (0, 0)],
        ] {
            let section = dynamic(&entries);
            let binary = elf(&[(2, 0x200, 0x10200, section.len() as u64)], &section);
            assert_eq!(read(&binary), Err(Error::NamesMissing), "{entries:?}");
        }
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
        // Program headers of another size, which neither the kernel nor the
        // loader reads, are not read either.
        for size in [0u16, 32, 64] {
            let mut other = whole.clone();
            other[0x36..0x38].copy_from_slice(&size.to_le_bytes());
            assert_eq!(read(&other), Err(Error::HeaderSize), "{size}");
        }
    }

    /// Verifies: REQ-IMAGE-1. Technique: partition. Oracle: specification.
    /// `read` says of a library what the loader reads to find it and what it
    /// needs: its own name, its `DT_RUNPATH` by its directories, and its
    /// `DT_RPATH` only where it has no `DT_RUNPATH` (glibc's
    /// get-dynamic-info.h); of a tag given twice, the last. Held to: the gABI's
    /// dynamic section and glibc's reading of it.
    #[test]
    fn a_library_says_its_own_name_and_where_it_looks_and_rpath_yields_to_runpath() {
        let mut both = Builder::new();
        both.named(1, "libc.so.6")
            .named(14, "libz.so.1")
            .named(29, "$ORIGIN/../lib:/opt/z")
            .named(15, "/never");
        assert_eq!(
            read(&both.bytes()),
            Ok(Object {
                interpreter: None,
                soname: Some("libz.so.1".to_owned()),
                needed: vec!["libc.so.6".to_owned()],
                runpath: Some(vec!["$ORIGIN/../lib".to_owned(), "/opt/z".to_owned()]),
                rpath: None,
            })
        );
        let mut rpath = Builder::new();
        rpath.named(15, "/opt/a:").named(1, "libc.so.6");
        let read_rpath = read(&rpath.bytes()).expect("read");
        assert_eq!(
            (read_rpath.runpath, read_rpath.rpath),
            (None, Some(vec!["/opt/a".to_owned(), String::new()]))
        );
        // A search path that is empty is there, and names no directory: an
        // empty `DT_RUNPATH` keeps the `DT_RPATH` beside it unread.
        let mut empty = Builder::new();
        empty.named(29, "").named(15, "/opt/a");
        let read_empty = read(&empty.bytes()).expect("read");
        assert_eq!(
            (read_empty.runpath, read_empty.rpath),
            (Some(Vec::new()), None)
        );
        let mut twice = Builder::new();
        twice.named(14, "liba.so.1").named(14, "libb.so.1");
        assert_eq!(
            read(&twice.bytes()).map(|object| object.soname),
            Ok(Some("libb.so.1".to_owned()))
        );
        // A program with an interpreter and nothing else needed.
        let mut program = Builder::new();
        program.interpreter("/lib64/ld-linux-x86-64.so.2");
        assert_eq!(
            read(&program.bytes()).map(|object| object.interpreter),
            Ok(Some("/lib64/ld-linux-x86-64.so.2".to_owned()))
        );
    }

    /// Verifies: REQ-IMAGE-1. Technique: boundary. Oracle: specification.
    /// A name that is no file's name, or that its table does not hold whole, is
    /// refused rather than read short (CONTRIBUTING section 7: every parser
    /// boundary). Held to: the error each names.
    #[test]
    fn a_name_its_table_does_not_hold_or_no_file_s_name_is_refused() {
        let refused = |fixture: &Builder| read(&fixture.bytes());
        let mut path = Builder::new();
        path.named(14, "/usr/lib/libz.so.1");
        assert_eq!(refused(&path), Err(Error::LibraryUnnamed));
        let mut past = Builder::new();
        past.tag(1, 0x9999);
        assert_eq!(refused(&past), Err(Error::LibraryUnnamed));
        // The table said three bytes long: its name runs past its end.
        let mut cut = Builder::new();
        cut.named(1, "libc.so.6").tag(10, 3);
        assert_eq!(refused(&cut), Err(Error::LibraryUnnamed));
        let mut foreign = Builder::new();
        let at = foreign.blob(b"\xff\xfe\0");
        foreign.tag(1, 0).tag(5, at).tag(10, 3);
        assert_eq!(refused(&foreign), Err(Error::LibraryUnnamed));
        // A directory that is no text is refused as well.
        let mut runpath = Builder::new();
        runpath.tag(29, 0x9999);
        assert_eq!(refused(&runpath), Err(Error::LibraryUnnamed));
        // No table at all, and one a segment says is past the file.
        let section = dynamic(&[(1, 0), (0, 0)]);
        assert_eq!(
            read(&elf(&[(2, 0x200, 0, section.len() as u64)], &section)),
            Err(Error::NamesMissing)
        );
        let section = dynamic(&[(1, 0), (5, 0x1_0000), (10, 8), (0, 0)]);
        assert_eq!(
            read(&elf(
                &[
                    (2, 0x200, 0, section.len() as u64),
                    (1, 0x9000_0000, 0x1_0000, 0x100)
                ],
                &section
            )),
            Err(Error::NamesOutside)
        );
        // An address so high that the table's end wraps around.
        let section = dynamic(&[(1, 0), (5, u64::MAX), (10, 8), (0, 0)]);
        assert_eq!(
            read(&elf(&[(2, 0x200, 0, section.len() as u64)], &section)),
            Err(Error::NamesUnloaded)
        );
    }

    /// A note of `owner`'s, of the type `kind`, as a segment aligned to
    /// four bytes lays it.
    fn note4(owner: &[u8], kind: u32, description: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(owner.len() + 1).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&u32::try_from(description.len()).unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(owner);
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(description);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// The type of a dlopen note.
    const DLOPEN: u32 = 0x407c_0c0a;

    /// Verifies: REQ-IMAGE-2. Technique: partition. Oracle: specification.
    /// Every dlopen note of every segment of notes is read, in the file's
    /// order, and every other note passed by (UAPI.12); one feature in several
    /// notes stays several entries. Held to: UAPI.12 and the gABI's note
    /// format.
    #[test]
    fn every_dlopen_note_of_every_segment_is_read_in_order_and_others_passed_by() {
        let tpm = |library: &str| {
            format!(
                "[{{\"feature\":\"tpm\",\"description\":\"Support for TPM\",\
                 \"priority\":\"suggested\",\"soname\":[\"{library}\"]}}]\0"
            )
        };
        let mut first = note4(b"GNU", 3, &[0xab; 20]);
        first.extend(note4(b"FDO", DLOPEN, tpm("libtss2-esys.so.0").as_bytes()));
        first.extend(note4(b"FDO", 0xcafe_1a7e, b"{\"type\":\"deb\"}\0"));
        first.extend(note4(b"XYZ", DLOPEN, b"not read"));
        let second = note4(b"FDO", DLOPEN, tpm("libtss2-rc.so.0").as_bytes());
        let mut fixture = Builder::new();
        let (at, at_second) = (fixture.blob(&first), fixture.blob(&second));
        fixture
            .segment(4, at, first.len() as u64, 4)
            .segment(4, at_second, second.len() as u64, 4);
        let one = |library: &str| Dlopen {
            feature: Some("tpm".to_owned()),
            description: Some("Support for TPM".to_owned()),
            priority: Priority::Suggested,
            sonames: vec![library.to_owned()],
        };
        assert_eq!(
            dlopen(&fixture.bytes()),
            Ok(vec![one("libtss2-esys.so.0"), one("libtss2-rc.so.0")])
        );
        // None at all.
        assert_eq!(dlopen(&Builder::new().bytes()), Ok(Vec::new()));
    }

    /// Verifies: REQ-IMAGE-2. Technique: boundary. Oracle: specification.
    /// Notes that cannot be read are refused, never read as fewer libraries
    /// (the owner's 2026-12-23: detect, never repair). Held to: the error each
    /// names.
    #[test]
    fn dlopen_notes_that_cannot_be_read_are_refused() {
        let with = |notes: &[u8], size: u64| {
            let mut fixture = Builder::new();
            let at = fixture.blob(notes);
            fixture.segment(4, at, size, 4);
            dlopen(&fixture.bytes())
        };
        let good = note4(b"FDO", DLOPEN, b"[{\"soname\":[\"libz.so.1\"]}]\0");
        assert_eq!(with(&good, 0x10_0000), Err(Error::NotesOutside));
        assert_eq!(with(&good, 10), Err(Error::NotesCut));
        assert_eq!(with(&good, 14), Err(Error::NotesCut));
        let object = note4(b"FDO", DLOPEN, b"{}\0");
        assert_eq!(
            with(&object, object.len() as u64),
            Err(Error::DlopenMalformed(Malformed::NotArray))
        );
        // A description longer than its segment.
        let mut long = good.clone();
        long[4..8].copy_from_slice(&0x1000u32.to_le_bytes());
        assert_eq!(with(&long, long.len() as u64), Err(Error::NotesCut));
        // An owner's name longer than its segment.
        let mut named = good.clone();
        named[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(with(&named, named.len() as u64), Err(Error::NotesCut));
        assert_eq!(dlopen(b"MZ\0\0"), Err(Error::NotElf));
        // Every truncation is an answer, never a panic.
        let mut fixture = Builder::new();
        let at = fixture.blob(&good);
        fixture.segment(4, at, good.len() as u64, 4);
        let whole = fixture.bytes();
        for length in 0..whole.len() {
            let _ = dlopen(&whole[..length]);
        }
    }

    /// Verifies: REQ-IMAGE-4. Technique: partition. Oracle: specification.
    /// Only a binary of another class or another machine is one the loader
    /// passes by as it searches (glibc's `open_verify`); every other fault
    /// stops it. Held to: glibc's dl-load.c.
    #[test]
    fn only_another_class_or_another_machine_is_foreign() {
        let foreign = [Error::Not64Bit, Error::NotX86_64];
        for error in [
            Error::Short,
            Error::NotElf,
            Error::Not64Bit,
            Error::BigEndian,
            Error::NotProgram,
            Error::HeaderCut,
            Error::NotX86_64,
            Error::HeadersOutside,
            Error::NamesMissing,
            Error::DlopenMalformed(Malformed::NotJson),
        ] {
            assert_eq!(
                error.foreign(),
                foreign.contains(&error),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// Requirement: a property segment glibc's loader does not read -- one
    /// not aligned to eight bytes -- says no control-flow feature.
    /// Technique: boundary value of the alignment. Oracle: glibc's
    /// `_dl_process_pt_gnu_property`, which reads only one aligned so.
    #[test]
    fn a_property_segment_not_aligned_to_eight_bytes_says_no_feature() {
        let mut library = library(&ALL, (0x8, 0), &[(0xc000_0002, BOTH)]);
        let align = 0x40 + 3 * 56 + 48;
        library[align..align + 8].copy_from_slice(&4u64.to_le_bytes());
        let read = hardening(&library).expect("read");
        assert!(!read.indirect_branch_tracking && !read.shadow_stack);
    }

    /// Verifies: REQ-IMAGE-324. Technique: partition, one object of each
    /// kind. Oracle: specification -- the gABI's `e_type`, `DF_1_PIE` as
    /// lld and BFD set it and glibc's loader reads it. A shared library is
    /// what a linker reads only the interface of (02-recipekeys' interface
    /// digest); a program, whatever its kind, is not one.
    #[test]
    fn a_library_is_told_apart_from_a_program_of_either_kind() {
        let asked = |edit: &dyn Fn(&mut Builder)| {
            let mut object = Builder::new();
            edit(&mut object);
            super::library(&object.bytes())
        };
        // A library by its own name, and glibc's, which names a loader too.
        assert_eq!(
            asked(&|object| {
                object.named(14, "libz.so.1");
            }),
            Ok(true)
        );
        assert_eq!(
            asked(&|object| {
                object
                    .interpreter("/lib64/ld-linux-x86-64.so.2")
                    .named(14, "libc.so.6");
            }),
            Ok(true)
        );
        // A module a program opens, which names neither.
        assert_eq!(asked(&|_| {}), Ok(true));
        // An object of the second kind without a dynamic section, as an
        // interface stub of `llvm-ifs` is: what a linker reads of it is in
        // its section headers, so it is held whole, never as a library.
        assert_eq!(super::library(&elf(&[(1, 0, 0, 0x200)], &[])), Ok(false));
        // A position-independent program, marked, static or not.
        assert_eq!(
            asked(&|object| {
                object.tag(0x6fff_fffb, 0x0800_0001);
            }),
            Ok(false)
        );
        // One linked before the mark: a loader and no name of its own.
        assert_eq!(
            asked(&|object| {
                object.interpreter("/lib64/ld-linux-x86-64.so.2");
            }),
            Ok(false)
        );
        // A program of the first kind (`ET_EXEC`).
        assert_eq!(
            asked(&|object| {
                object.file_type(2);
            }),
            Ok(false)
        );
        // And what is no program is said as read says it.
        assert_eq!(super::library(b"MZ"), read(b"MZ").map(|_| false));
    }

    /// Verifies: REQ-IMAGE-324. Technique: partition. Oracle: specification
    /// -- the gABI's `sh_addralign`, by the section's index, as lld's
    /// `getAlignment` reads it for a copy relocation.
    #[test]
    fn each_section_s_alignment_is_read_by_its_index() {
        let mut binary = sectioned(
            elf(&[(1, 0, 0, 0x200)], &[]),
            &["", ".shstrtab", ".data"],
            (3, 1, 1),
            (0, 0),
        );
        let headers = usize::try_from(u64::from_le_bytes(
            binary[0x28..0x30].try_into().expect("eight bytes"),
        ))
        .expect("an offset");
        for (index, alignment) in [(1usize, 1u64), (2, 32)] {
            let at = headers + index * 64 + 48;
            binary[at..at + 8].copy_from_slice(&alignment.to_le_bytes());
        }
        assert_eq!(alignments(&binary), Ok(vec![0, 1, 32]));
        // Without section headers, the address alone says it.
        assert_eq!(alignments(&elf(&[(1, 0, 0, 0x200)], &[])), Ok(Vec::new()));
        // Headers past the file are refused, and what is no program is said
        // as read says it.
        let mut past = binary.clone();
        past[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(alignments(&past), Err(Error::SectionsOutside));
        assert_eq!(alignments(b"MZ"), read(b"MZ").map(|_| Vec::new()));
    }
}

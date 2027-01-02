// SPDX-License-Identifier: Apache-2.0

//! The one reader of ELF files atomos has: what a program or a library
//! asks of the dynamic loader, as its headers say it (the System V gABI,
//! its draft of 10 June 2013, ELF64 of ELF's version 1; its x86-64
//! supplement; and the extensions glibc's loader reads), and
//! what an object's sections hold. A leaf every crate may reach, the
//! build, the kernel's modules and the CI's driver alike (CONTRIBUTING
//! §5), so that no second reader of ELF is ever written.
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
//! - [`build_id`]: the build ID its linker gave it, its GNU note of the
//!   type `NT_GNU_BUILD_ID`, by which LLVM's profiling runtime names the
//!   program in each profile it writes, and the coverage stage tells which
//!   program a profile is of;
//! - [`symbols()`]: its interface -- every dynamic symbol it defines and
//!   takes, each with its version, and the versions it defines and
//!   requires -- and whether it takes `dlopen` at all
//!   ([`Symbols::opens_libraries`]);
//! - [`baseline`]: a program and the libraries it carries held to the
//!   oldest glibc the `atomos` command line runs on, as glibc's own lists
//!   say what that release defines;
//! - [`hardening`]: how it was linked to be hard to exploit -- RELRO,
//!   `BIND_NOW`, position independence, a stack that is not executable,
//!   and CET's indirect branch tracking and shadow stack --, as its program
//!   headers, dynamic section and property note say them to the loader:
//!   what the recipe's build profile asks of the compiler and the linker
//!   (decision 0300), read back from what they made.
//!
//! Each of those reads the file as the loader does, through its segments,
//! and never through a section header: the loader uses none, and a library
//! out of a package is read as the loader reads it. Five questions only a
//! section answers, through the section headers:
//!
//! - [`section()`]: the bytes of a section by its name, of a relocatable
//!   object as much as of a program or a library -- a kernel module's
//!   `.modinfo`, which says what the module needs (roadmap M15.71);
//! - [`measured`]: asked of one program apart, whether it keeps LLVM's
//!   coverage counters: a program built for measuring does, and an image
//!   whose `atomos-init` does is a measured image (roadmap M0.101). One
//!   built to ship never does;
//! - [`comments`]: what the compilers and linkers that made it say of
//!   themselves in its `.comment` sections, by which a build in an
//!   environment of its own is told from one that took the environment's
//!   compiler (roadmap M24.5);
//! - [`relocatable`]: every section of a relocatable object for the machine
//!   asked for, with its fields and bytes, which a loader of its own reads
//!   whole -- the XDP ingress program's BPF object (decision 0086);
//! - [`go_build`]: a Go program's build information, as Go's linker embeds
//!   it in its section `.go.buildinfo` and [`go::read`] reads it -- the Go
//!   release that built it and the Go modules it holds, which the image's
//!   bill of materials lists of a Go program the image build downloads
//!   (roadmap M15.69);
//! - [`variadic()`]: every variadic function of a program or a library its
//!   debugging information describes, with the compiler that made it and
//!   whether its prologue probes its stack in a loop -- where LLVM's code
//!   reads the function's floating-point arguments as zero (measurement
//!   0584), which the line refuses to ship (`atomos-recipe-runner`).
//!
//! And [`is_elf`]: whether bytes begin as an ELF file, by [`MAGIC`] --
//! what a reader that sorts files by their first bytes asks.
//!
//! Every one of them begins with one judgement of the file: its file
//! header, and, of a program or a library, what [`read`] reads of it. What
//! `read` refuses, each refuses for the same reason, and none reads a
//! header for itself (roadmap M15.146).
//!
//! No other reader of ELF is written, and no `readelf` is asked
//! (CONTRIBUTING §3): a question about a binary is a function here.
//!
//! A parser of somebody's bytes -- a library out of a recipe or a
//! package, a module out of a kernel's build -- and so functions of those
//! bytes alone that refuse every way of running out of them. Each reads
//! the bytes a place at a time, so that the same question is asked of a
//! file on its disk
//! where it lies ([`OnDisk`]: [`OnDisk::build_id`], [`OnDisk::section`]),
//! reading only those places of it, through the same code: a program of
//! hundreds of megabytes is asked for its build ID and its coverage
//! mapping without its code and its debugging information read.
//!
//! ```
//! # fn main() -> Result<(), atomos_elf::Error> {
//! // A program for x86-64 that names its loader and needs the C library,
//! // as a test makes one.
//! let mut program = atomos_testkit::elf::Builder::new();
//! program
//!     .file_type(2)
//!     .interpreter("/lib64/ld-linux-x86-64.so.2")
//!     .named(1, "libc.so.6");
//! let object = atomos_elf::read(&program.bytes())?;
//! assert_eq!(object.interpreter.as_deref(), Some("/lib64/ld-linux-x86-64.so.2"));
//! assert_eq!(object.needed, ["libc.so.6"]);
//!
//! // A kernel module's object, read for its `.modinfo`.
//! let mut module = atomos_testkit::elf::Builder::relocatable();
//! module.section(
//!     ".modinfo",
//!     atomos_testkit::elf::SHT_PROGBITS,
//!     b"name=bridge\0depends=stp,llc\0",
//! );
//! let module = module.bytes();
//! let modinfo = atomos_elf::section(&module, b".modinfo")?;
//! assert_eq!(modinfo, Some(&b"name=bridge\0depends=stp,llc\0"[..]));
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod baseline;
pub mod dlopen;
mod dwarf;
mod dynamic;
pub mod go;
mod image;
mod interface;
mod note;
mod prologue;
mod relocated;
mod search;
mod section;
mod symbols;

use dlopen::{Dlopen, Malformed};
use dynamic::{
    DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_SONAME, DT_STRSZ,
    DT_STRTAB, DT_SYMTAB, DT_VERDEF, DT_VERNEED, DT_VERSYM, Dynamic, Entry, Header, PT_DYNAMIC,
    PT_GNU_PROPERTY, PT_GNU_RELRO, PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_NOTE, program_headers,
    u16_at, u32_at,
};
use image::Image;

pub use dwarf::Unread;
pub use image::{OnDisk, Unanswered};
pub use interface::{Copied, Exported, Imported, Interface, interface};
pub use search::{Closure, Loaded, Loader, Unmet, closure};
pub use section::Section;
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

atomos_error::error! {
    /// Why bytes are not a program or a library for this machine that this
    /// can read: each a sentence about "it", for a message that names the
    /// file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        /// A relocatable object file, which the loader loads not ([`read`] and
        /// every reader of a program or a library).
        #[error("it is not a program: an object file")]
        NotProgram,
        /// A core dump, or a file of another type, which no reader of this
        /// crate reads.
        #[error("it is not an object file, a program or a library: a core dump, or of another type")]
        NotObject,
        /// The file is shorter than its file header's 64 bytes, whatever the
        /// class or machine of what it holds of one.
        #[error("its header stops in the middle")]
        HeaderCut,
        /// A binary for another machine.
        #[error("it is not a binary for x86-64")]
        NotX86_64,
        /// Of another type than a relocatable object file ([`relocatable`]).
        #[error("it is not a relocatable object file")]
        NotRelocatable,
        /// Of another version of ELF than its one, `EV_CURRENT` (1), in its
        /// identification or its header ([`relocatable`]).
        #[error("it is not of ELF's version 1")]
        NotCurrentVersion,
        /// For another machine than the one asked for ([`relocatable`]).
        #[error("it is not for the machine asked for")]
        OtherMachine,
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
        /// The section headers point past the file ([`section()`],
        /// [`measured`], [`comments`]).
        #[error("its section headers are outside the file")]
        SectionsOutside,
        /// The names of its sections point past the file ([`section()`],
        /// [`measured`], [`comments`]).
        #[error("the names of its sections are outside the file")]
        SectionNamesOutside,
        /// Section headers of another size than ELF64's ([`section()`],
        /// [`measured`], [`comments`]).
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
        /// The section asked for, or of an object read whole a section,
        /// says its bytes lie past the file ([`section()`], [`relocatable`]).
        #[error("the bytes of a section of it are outside the file")]
        SectionOutside,
        /// The section asked for is compressed (`SHF_COMPRESSED`): its bytes
        /// are a header of their compression and a stream to inflate, not what
        /// it holds ([`section()`]).
        #[error("the section asked for is compressed")]
        SectionCompressed,
        /// The property note points past the file ([`hardening`]).
        #[error("its property note is outside the file")]
        PropertiesOutside,
        /// The property note says a length past its own end ([`hardening`]).
        #[error("its property note stops in the middle")]
        PropertiesCut,
        /// A segment of notes points past the file ([`dlopen()`],
        /// [`build_id`]).
        #[error("its notes are outside the file")]
        NotesOutside,
        /// A note says a length past its segment's end ([`dlopen()`],
        /// [`build_id`]).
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
        /// Its debugging information cannot be read whole ([`variadic()`]).
        #[error("its debugging information cannot be read")]
        Debug(#[source] Unread),
        /// A section of its debugging information is compressed
        /// (`SHF_COMPRESSED`), which [`variadic()`] does not read.
        #[error("its debugging information is compressed")]
        DebugCompressed,
        /// A relocation of an object's debugging information cannot be
        /// applied ([`variadic()`]).
        #[error("a relocation of its debugging information cannot be applied")]
        DebugRelocation,
        /// Two sections of one name of the debugging information
        /// [`variadic()`] reads, one of which would stand for the other.
        #[error("its debugging information has two sections of one name")]
        DebugTwice,
        /// Code that no debugging information describes, whose variadic
        /// functions [`variadic()`] cannot tell.
        #[error("it has code that no debugging information describes")]
        Undescribed,
        /// Its section `.go.buildinfo` does not begin with Go's magic
        /// ([`go_build`]).
        #[error("its Go build information does not begin with Go's magic")]
        GoMagic,
        /// Its Go build information ends before its header of 32 bytes does
        /// ([`go_build`]).
        #[error("its Go build information's header stops in the middle")]
        GoHeaderCut,
        /// Its Go build information is of the form Go wrote before 1.18, two
        /// pointers into the program's data, which this reader does not follow
        /// ([`go_build`]).
        #[error(
            "its Go build information is of a Go before 1.18, whose build information lies behind \
         pointers, which this reader does not follow"
        )]
        GoPointers,
        /// A length in its Go build information says more bytes than the
        /// section holds after it, or its own bytes end before it does
        /// ([`go_build`]).
        #[error("a length in its Go build information runs past the section")]
        GoLengthOutside,
        /// A length in its Go build information is past 64 bits ([`go_build`]).
        #[error("a length in its Go build information is past 64 bits")]
        GoLengthOverflow,
        /// Its Go build information names no Go release ([`go_build`]).
        #[error("its Go build information names no Go release")]
        GoVersionMissing,
        /// The Go release its build information names is not UTF-8
        /// ([`go_build`]).
        #[error("the Go release its build information names is not UTF-8")]
        GoVersionNotText,
        /// The module lines of its Go build information are not UTF-8
        /// ([`go_build`]).
        #[error("the module lines of its Go build information are not UTF-8")]
        GoModulesNotText,
        /// A module line of its Go build information is none Go writes
        /// ([`go_build`]).
        #[error("line {line} of its Go build information is none Go writes")]
        GoLineUnknown {
            /// The line's number, the first 1.
            line: usize,
        },
        /// A replacement in its Go build information follows no line of a
        /// module, `mod` or `dep`, it could replace ([`go_build`]).
        #[error(
            "line {line} of its Go build information replaces no module: no mod or dep line is just \
         before it"
        )]
        GoReplacementAlone {
            /// The line's number, the first 1.
            line: usize,
        },
        /// A setting of its Go build information is no `key=value` Go writes,
        /// a key or a value quoted as Go quotes a string ([`go_build`],
        /// [`go::read_listed`]).
        #[error(
            "line {line} of its Go build information holds a setting that is no KEY=VALUE Go \
         writes, a key or value quoted as Go quotes a string"
        )]
        GoSettingUnread {
            /// The line's number, the first 1.
            line: usize,
        },
        /// A line of what `go version -m` lists, without a tab before it, is
        /// no program's own line, `<file>: <its Go>` ([`go::read_listed`]).
        #[error("line {line} of the Go programs listed is no program's line, <file>: <its Go>")]
        GoListedProgram {
            /// The line's number, the first 1.
            line: usize,
        },
        /// A module line of what `go version -m` lists comes before any
        /// program's own line ([`go::read_listed`]).
        #[error("line {line} of the Go programs listed is a module line before its program's line")]
        GoListedBefore {
            /// The line's number, the first 1.
            line: usize,
        },
        /// The segment a program without the section `.go.buildinfo` is
        /// searched for Go's build information in lies past the file
        /// ([`go_build`]).
        #[error("its segment of data, where Go's build information lies, is outside the file")]
        GoSegmentOutside,
    }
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

/// The program header flag of a segment written to.
const PF_W: u32 = 2;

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

/// The file types (`e_type`): a relocatable object, as a compiler or the
/// kernel's build leaves one -- a kernel module among them --, a program
/// linked at a fixed address, and a shared object, which a program linked
/// `-pie` is too.
const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

/// The size of ELF64's file header (`sizeof (Elf64_Ehdr)`): what a reader
/// that sorts files by their first bytes reads of each, which holds every
/// field [`is_relocatable`] reads.
pub const HEADER: usize = 64;

/// What [`judged`] finds a file this reads to be: a relocatable object
/// (`ET_REL`), which has no program headers to read, or a program or a
/// library, read as the loader reads it.
enum Judged<'a> {
    /// A relocatable object (`ET_REL`).
    Relocatable,
    /// A program or a library (`ET_EXEC`, `ET_DYN`).
    Loadable(Loadable<'a>),
}

/// A program or a library as the loader reads it, judged once
/// ([`judged`]): its program headers, its dynamic section, and what it
/// asks of the loader ([`Object`]). Every reader of a program or a library
/// asks what it asks of this and never reads its program headers or its
/// dynamic section again, so that what one refuses, every one refuses, for
/// the one reason.
struct Loadable<'a> {
    binary: Image<'a>,
    /// Of the second file type (`ET_DYN`): a shared object, which a
    /// position-independent program is too; else a program linked at a
    /// fixed address (`ET_EXEC`).
    shared: bool,
    headers: Vec<Header>,
    /// The dynamic section's entries; `None` for a static program.
    entries: Option<Vec<Entry>>,
    object: Object,
}

/// The machine x86-64 (`EM_X86_64`), which every program and library of
/// an image is for.
const EM_X86_64: u16 = 62;

/// ELF's one version (`EV_CURRENT`), in the identification's
/// `EI_VERSION` and the header's `e_version`.
const EV_CURRENT: u8 = 1;

/// The four bytes every ELF file begins with (`ELFMAG`, the System V
/// gABI's `e_ident[EI_MAG0..EI_MAG3]`): `0x7f`, then `ELF`.
pub const MAGIC: [u8; 4] = *b"\x7fELF";

/// Whether `bytes` begin as an ELF file does, with [`MAGIC`]: what a
/// reader that sorts files by their first bytes asks before it hands an
/// ELF file to the functions here, which say then what it is.
#[must_use]
pub fn is_elf(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC)
}

/// Whether `header`, a file's first bytes ([`HEADER`] of them suffice), is
/// a relocatable object (`ET_REL`) of either class and either byte order,
/// whatever its machine: an object, a static library's member, or a module
/// a loader links by its symbols (GRUB's ELF32 `*.mod`, a kernel's
/// modules), each of which keeps its symbol table. `e_type` stands at the
/// same place in ELF32's file header and ELF64's, after the 16 bytes of
/// `e_ident`, in the byte order `e_ident[EI_DATA]` names (the System V
/// ABI, "ELF Header"); a file that names neither class, or neither byte
/// order, is none.
#[must_use]
pub fn is_relocatable(header: &[u8]) -> bool {
    // ELF32 or ELF64 (`e_ident[EI_CLASS]`), and nothing else.
    if !is_elf(header) || !matches!(header.get(4), Some(1 | 2)) {
        return false;
    }
    let Some(&[first, second]) = header.get(16..18) else {
        return false;
    };
    let kind = match header.get(5) {
        Some(1) => u16::from_le_bytes([first, second]),
        Some(2) => u16::from_be_bytes([first, second]),
        _ => return false,
    };
    kind == ET_REL
}

/// The one judgement of `binary`'s file header and of the tables the
/// loader reads -- what every reader of this crate begins with, so that no
/// two of them can judge one file apart: ELF64, little-endian, for x86-64
/// (the machine judged before the file type, as glibc's `open_verify`
/// judges them), of a file type this reads, and, for a program or a
/// library, its program headers, its interpreter and its dynamic section as
/// [`read`] reads them.
///
/// # Errors
///
/// [`Error`]: what it is instead -- [`Error::NotObject`] for a core dump
/// or a file of another type -- and what is wrong with a program or a
/// library, as [`read`] says it.
fn judged(binary: Image<'_>) -> Result<Judged<'_>, Error> {
    let header = identification(binary)?;
    // The machine before the file type, as glibc's `open_verify` judges
    // them: a file of another machine is one the loader's search passes by
    // ([`Error::foreign`]), whatever its type.
    if u16_at(header, 0x12) != Some(EM_X86_64) {
        return Err(Error::NotX86_64);
    }
    let shared = match u16_at(header, 0x10) {
        Some(ET_REL) => return Ok(Judged::Relocatable),
        Some(ET_EXEC) => false,
        Some(ET_DYN) => true,
        _ => return Err(Error::NotObject),
    };
    let headers = program_headers(binary, header)?;
    let interpreter = headers
        .iter()
        .find(|header| header.kind == PT_INTERP)
        .map(|header| {
            let bytes =
                (binary.slice(header.offset, header.size)).ok_or(Error::InterpreterOutside)?;
            let name = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
            std::str::from_utf8(name)
                .ok()
                .filter(|name| name.starts_with('/'))
                .map(str::to_owned)
                .ok_or(Error::InterpreterRelative)
        })
        .transpose()?;
    let entries = dynamic::entries(binary, &headers)?;
    let object = asked(
        interpreter,
        (entries.as_deref()).map(|entries| Dynamic::new(binary, &headers, entries)),
    )?;
    Ok(Judged::Loadable(Loadable {
        binary,
        shared,
        headers,
        entries,
        object,
    }))
}

/// The file header of `binary` where it is ELF64 and little-endian,
/// whatever its machine and file type: what [`judged`] and [`classified`]
/// begin with.
///
/// # Errors
///
/// [`Error`]: no ELF file, a header cut short, or not ELF64 little-endian.
fn identification(binary: Image<'_>) -> Result<&[u8], Error> {
    let magic = binary.slice(0, 4).ok_or(Error::Short)?;
    if !is_elf(magic) {
        return Err(Error::NotElf);
    }
    // A file shorter than the header is a header cut short, whatever its
    // class or machine says, never one the loader's search would pass by
    // ([`Error::foreign`]): glibc's `open_verify` refuses a file shorter
    // than its `Ehdr` before it reads a field of it, and the load fails.
    let header = binary.slice(0, HEADER as u64).ok_or(Error::HeaderCut)?;
    if header.get(4) != Some(&2) {
        return Err(Error::Not64Bit);
    }
    if header.get(5) != Some(&1) {
        return Err(Error::BigEndian);
    }
    Ok(header)
}

/// The file header of `binary` where it is ELF64, little-endian and of
/// one of the file types `kinds`, whatever its machine.
///
/// # Errors
///
/// [`Error`]: what it is instead; `other` where it is of another type.
fn classified<'binary>(
    binary: Image<'binary>,
    kinds: &[u16],
    other: Error,
) -> Result<&'binary [u8], Error> {
    let header = identification(binary)?;
    if u16_at(header, 0x10).is_some_and(|kind| kinds.contains(&kind)) {
        Ok(header)
    } else {
        Err(other)
    }
}

impl<'a> Loadable<'a> {
    /// `binary` judged ([`judged`]) a program or a library.
    ///
    /// # Errors
    ///
    /// As [`judged`], and [`Error::NotProgram`] for an object file.
    fn read(binary: Image<'a>) -> Result<Self, Error> {
        match judged(binary)? {
            Judged::Loadable(loadable) => Ok(loadable),
            Judged::Relocatable => Err(Error::NotProgram),
        }
    }

    /// Every note of its segments of notes (`PT_NOTE`), in the file's
    /// order: what [`dlopen()`] and [`build_id`] each read, walked alike,
    /// so that a note one refuses, the other refuses.
    ///
    /// # Errors
    ///
    /// [`Error::NotesOutside`] for a segment past the file, and
    /// [`Error::NotesCut`] for a note that says a length past its
    /// segment's end.
    fn notes(&self) -> Result<Vec<note::Note<'a>>, Error> {
        let mut out = Vec::new();
        for segment in (self.headers.iter()).filter(|header| header.kind == PT_NOTE) {
            out.extend(note::notes(
                self.binary,
                segment,
                (Error::NotesOutside, Error::NotesCut),
            )?);
        }
        Ok(out)
    }

    /// Its dynamic section; `None` for a static program.
    fn dynamic(&self) -> Option<Dynamic<'_>> {
        (self.entries.as_deref()).map(|entries| Dynamic::new(self.binary, &self.headers, entries))
    }

    /// Its dynamic section where it is a shared library ([`library`]), and
    /// none where it is not: a library's tables handed on as [`library`]
    /// found them, so that what is asked of them is never asked of an
    /// object without them.
    fn library(&self) -> Option<Dynamic<'_>> {
        if !self.shared {
            return None;
        }
        let dynamic = self.dynamic()?;
        let flags_1 = dynamic.all(DT_FLAGS_1).fold(0, |all, each| all | each);
        let unnamed_program = self.object.interpreter.is_some() && self.object.soname.is_none();
        (flags_1 & DF_1_PIE == 0 && !unnamed_program).then_some(dynamic)
    }

    /// The alignment of every section, by its index (`sh_addralign`, 0 and
    /// 1 both none): what bounds the alignment of a data object a program
    /// copies out of it, as lld and BFD take it beside the lowest set bit
    /// of the object's address (lld's `getAlignment`, `SharedFile::parse`).
    /// None for a binary without section headers, as a stripped-down one
    /// may be, where the address alone says it.
    ///
    /// # Errors
    ///
    /// [`Error::SectionsOutside`] or [`Error::SectionHeaderSize`] for
    /// section headers that cannot be read.
    fn alignments(&self) -> Result<Vec<u64>, Error> {
        let Some((headers, _)) = section::headers(self.binary)? else {
            return Ok(Vec::new());
        };
        Ok(headers.iter().map(|header| header.alignment).collect())
    }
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
/// [`Error`]: what is wrong with it, for a message that names the file:
/// [`Error::NotProgram`] for an object file, which the loader loads not,
/// and [`Error::NotObject`] for a core dump or a file of another type.
pub fn read(binary: &[u8]) -> Result<Object, Error> {
    Loadable::read(Image::Whole(binary)).map(|loadable| loadable.object)
}

/// What a program or a library that names `interpreter` and has the
/// dynamic section `dynamic` (none for a static program) asks of the
/// loader.
///
/// # Errors
///
/// [`Error::NamesMissing`], [`Error::NamesUnloaded`] or
/// [`Error::NamesOutside`] for a table of names that cannot be read, and
/// [`Error::LibraryUnnamed`] for a name that is not one.
fn asked(interpreter: Option<String>, dynamic: Option<Dynamic<'_>>) -> Result<Object, Error> {
    let mut object = Object {
        interpreter,
        soname: None,
        needed: Vec::new(),
        runpath: None,
        rpath: None,
    };
    let Some(dynamic) = dynamic else {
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
/// where it has none. Every note of every segment is walked before a
/// description is read, as [`build_id`] walks them, so that a note cut
/// short anywhere is refused before a description that is no list.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and
/// [`Error::NotesOutside`], [`Error::NotesCut`] or
/// [`Error::DlopenMalformed`] for notes that cannot be read.
pub fn dlopen(binary: &[u8]) -> Result<Vec<Dlopen>, Error> {
    let mut out = Vec::new();
    for each in Loadable::read(Image::Whole(binary))?.notes()? {
        if dlopen::is_dlopen(each.owner, each.kind) {
            out.extend(dlopen::read(each.description)?);
        }
    }
    Ok(out)
}

/// The type of GNU's note that holds a build ID (`NT_GNU_BUILD_ID`).
const NT_GNU_BUILD_ID: u32 = 3;

/// The build ID of `binary`, a program or a library [`read`] reads: the
/// description of its first note of GNU's of the type `NT_GNU_BUILD_ID`,
/// as a linker writes it (`--build-id`), found in its segments of notes as
/// LLVM's profiling runtime finds it in the program it runs in, to write
/// it into each profile as the program's binary ID; none where it has
/// none. Every note of every segment is read as [`dlopen()`] reads them,
/// so that notes one refuses, the other refuses.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and
/// [`Error::NotesOutside`] or [`Error::NotesCut`] for notes that cannot be
/// read.
pub fn build_id(binary: &[u8]) -> Result<Option<&[u8]>, Error> {
    build_id_of(Image::Whole(binary))
}

/// [`build_id`] of `binary`, in memory or on disk.
///
/// # Errors
///
/// As [`build_id`].
fn build_id_of(binary: Image<'_>) -> Result<Option<&[u8]>, Error> {
    Ok(Loadable::read(binary)?
        .notes()?
        .into_iter()
        .find(|each| each.owner == b"GNU" && each.kind == NT_GNU_BUILD_ID)
        .map(|each| each.description))
}

/// The dynamic symbols and versions of `binary`, a program or a library
/// [`read`] reads: what it defines for others and takes from them.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine; and the errors of
/// [`symbols()`]' own variants for tables that cannot be read.
pub fn symbols(binary: &[u8]) -> Result<Symbols, Error> {
    let loadable = Loadable::read(Image::Whole(binary))?;
    match loadable.dynamic() {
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
    let binary = Image::Whole(binary);
    Loadable::read(binary)?;
    Ok(section::sections(binary)?
        .iter()
        .any(|each| each.name == COUNTERS.as_bytes()))
}

/// The section compilers and linkers name themselves in.
const COMMENT: &[u8] = b".comment";

/// What the compilers and linkers that made `binary` -- a program, a
/// library or an object file (`ET_REL`, a static library's member among
/// them), each for this machine -- say of themselves: each string of its
/// sections named `.comment`, in their order, as GCC (`.ident`), Clang, LLD
/// and rustc write them -- none where it has no such section, as a binary
/// stripped of it, or an object assembled from a file that says nothing,
/// has not. A program or a library is held to [`read`] first, as
/// [`section()`] holds it; an object file has no program headers to read.
///
/// # Errors
///
/// As [`section()`] for what is no object, program or library for this
/// machine, for a program or a library [`read`] cannot read and for section
/// headers that cannot be read; and [`Error::CommentOutside`] or
/// [`Error::CommentNotText`] for a `.comment` section that cannot.
pub fn comments(binary: &[u8]) -> Result<Vec<String>, Error> {
    let binary = Image::Whole(binary);
    judged(binary)?;
    let mut out = Vec::new();
    for each in section::sections(binary)?
        .iter()
        .filter(|each| each.name == COMMENT)
    {
        let bytes = (binary.slice(each.offset, each.size)).ok_or(Error::CommentOutside)?;
        for string in bytes
            .split(|byte| *byte == 0)
            .filter(|string| !string.is_empty())
        {
            out.push(
                std::str::from_utf8(string)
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
    Ok(Loadable::read(Image::Whole(binary))?.library().is_some())
}

/// A variadic function of a program or a library, as its debugging
/// information describes it ([`variadic()`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variadic {
    /// The name it is linked by, else the name it is declared by; empty
    /// where neither is given.
    pub name: String,
    /// The address of its first instruction; in an object file, where its
    /// section is laid as a linker would lay the object's sections one
    /// after another from 0x1000.
    pub entry: u64,
    /// The compiler that made it, as its compile unit names it
    /// (`DW_AT_producer`); empty where the unit names none.
    pub producer: String,
    /// Whether its prologue probes its stack in a loop, as LLVM's x86-64
    /// backend writes one under `-fstack-clash-protection` for a frame of
    /// more than eight probes or one aligned to the probe size.
    pub probed_in_a_loop: bool,
}

impl Variadic {
    /// Whether LLVM compiled it: its producer names Clang, as Clang
    /// (`clang version 23.1.8 (...)`) and rustc (`clang LLVM (rustc
    /// version ...)`) write it.
    #[must_use]
    pub fn by_llvm(&self) -> bool {
        by_llvm(&self.producer)
    }

    /// Whether it reads its floating-point arguments as zero: LLVM
    /// compiled it, and its prologue probes its stack in a loop, which
    /// moves the saving of the vector registers the arguments came in out
    /// of the function's first block, where LLVM's x86-64 backend alone
    /// looks for it, so that it is never written (`X86ExpandPseudo.cpp`,
    /// `expandPseudosWhichAffectControlFlow`; measurement 0584; Clang
    /// 19.1.7 and 23.1.8 alike).
    #[must_use]
    pub fn exposed(&self) -> bool {
        self.by_llvm() && self.probed_in_a_loop
    }
}

/// Whether `producer`, a compile unit's `DW_AT_producer`, names Clang, as
/// Clang and rustc write it ([`Variadic::by_llvm`]).
pub(crate) fn by_llvm(producer: &str) -> bool {
    producer.contains("clang")
}

/// The names of the sections of debugging information [`variadic()`]
/// reads.
const DEBUG_INFO: &[u8] = b".debug_info";
const DEBUG_ABBREV: &[u8] = b".debug_abbrev";
const DEBUG_STR: &[u8] = b".debug_str";
const DEBUG_LINE_STR: &[u8] = b".debug_line_str";
const DEBUG_STR_OFFSETS: &[u8] = b".debug_str_offsets";
const DEBUG_ADDR: &[u8] = b".debug_addr";
const DEBUG_SECTIONS: [&[u8]; 6] = [
    DEBUG_INFO,
    DEBUG_ABBREV,
    DEBUG_STR,
    DEBUG_LINE_STR,
    DEBUG_STR_OFFSETS,
    DEBUG_ADDR,
];

/// A section's flag that says its bytes are instructions
/// (`SHF_EXECINSTR`), as the gABI numbers it; that they are compressed is
/// `section::SHF_COMPRESSED`.
const SHF_EXECINSTR: u64 = 0x4;

/// Every variadic function of `binary` -- a program or a library [`read`]
/// reads, or an object file (`ET_REL`) for this machine, an archive's
/// member -- that its debugging information (DWARF 2 to 5) describes with
/// code in the file, in the order of their entries: what compiled it and
/// whether its prologue probes its stack in a loop, read from its first
/// instructions. An object's sections are laid out as a linker lays them,
/// and its debugging information relocated to them, first. A function
/// whose code the link discarded, whose entry the debugging information
/// keeps as no address of a section of code, is none. A file with code and
/// no debugging information -- one stripped of it, or of code compiled
/// without `-g` -- is refused: which of its functions are variadic, it
/// does not say.
///
/// # Errors
///
/// As [`read`] for what is no program for this machine and no object
/// file, and as [`section()`] for section headers that cannot be read;
/// [`Error::SectionOutside`] for a section of code or of debugging
/// information whose bytes lie past the file, [`Error::DebugCompressed`]
/// for compressed debugging information, [`Error::DebugRelocation`] for
/// an object's relocation of it that cannot be applied,
/// [`Error::DebugTwice`] for two sections of one name of it,
/// [`Error::Undescribed`] for code and no `.debug_info`, and
/// [`Error::Debug`] for debugging information that cannot be read whole.
pub fn variadic(binary: &[u8]) -> Result<Vec<Variadic>, Error> {
    let binary = Image::Whole(binary);
    let object = matches!(judged(binary)?, Judged::Relocatable);
    if !object {
        Loadable::read(binary)?;
    }
    let sections: Vec<Section<'_>> = (section::sections(binary)?.iter())
        .map(|each| each.read(binary))
        .collect();
    let addresses: Vec<u64> = if object {
        relocated::laid(&sections)
    } else {
        sections.iter().map(|each| each.address).collect()
    };
    // An object's debugging information relocated, by each section's
    // index; a program's is read as it is.
    let mut moved: Vec<Option<Vec<u8>>> = Vec::new();
    for (index, each) in sections.iter().enumerate() {
        let debugging = DEBUG_SECTIONS.contains(&each.name);
        if debugging && each.flags & section::SHF_COMPRESSED != 0 {
            return Err(Error::DebugCompressed);
        }
        moved.push(if debugging && object {
            relocated::relocated(&sections, &addresses, index)?
        } else {
            None
        });
    }
    let mut debug = dwarf::Sections::default();
    let mut code = Vec::new();
    for ((each, address), moved) in sections.iter().zip(&addresses).zip(&moved) {
        let slot = match each.name {
            DEBUG_INFO => &mut debug.info,
            DEBUG_ABBREV => &mut debug.abbrev,
            DEBUG_STR => &mut debug.str,
            DEBUG_LINE_STR => &mut debug.line_str,
            DEBUG_STR_OFFSETS => &mut debug.str_offsets,
            DEBUG_ADDR => &mut debug.addr,
            _ => {
                if each.flags & SHF_EXECINSTR != 0 && each.kind != section::SHT_NOBITS {
                    code.push((*address, each.bytes.ok_or(Error::SectionOutside)?));
                }
                continue;
            }
        };
        if slot.is_some() {
            return Err(Error::DebugTwice);
        }
        *slot = Some(match moved {
            Some(bytes) => bytes.as_slice(),
            None => each.bytes.ok_or(Error::SectionOutside)?,
        });
    }
    if debug.info.is_none() && code.iter().any(|(_, bytes)| !bytes.is_empty()) {
        return Err(Error::Undescribed);
    }
    let described = dwarf::variadic(&debug).map_err(Error::Debug)?;
    Ok(described
        .into_iter()
        .filter_map(|function| {
            let first = code.iter().find_map(|(address, bytes)| {
                let from = usize::try_from(function.entry.checked_sub(*address)?).ok()?;
                bytes.get(from..).filter(|rest| !rest.is_empty())
            })?;
            Some(Variadic {
                probed_in_a_loop: prologue::probes_in_a_loop(first),
                name: function.name,
                entry: function.entry,
                producer: function.producer,
            })
        })
        .collect())
}

/// The bytes of the section named `name` of `binary` -- a relocatable
/// object, a program or a library for this machine --, as its section
/// headers say them: the first section of that name that holds bytes in
/// the file, one of `SHT_NOBITS` passed by; `None` where it has none, and
/// where it has no section headers or no table of their names. A program
/// or a library is held to [`read`] first, so that what is no program or
/// library to one reader of this crate is none to any; an object file has
/// no program headers to read.
///
/// # Errors
///
/// As [`read`] for what is no ELF64 file for x86-64, for a core dump or a
/// file of no type ([`Error::NotObject`]) and for a program or a library
/// it cannot read; [`Error::SectionsOutside`],
/// [`Error::SectionHeaderSize`] or [`Error::SectionNamesOutside`] for
/// section headers that cannot be read, [`Error::SectionOutside`] for the
/// section's bytes past the file, and [`Error::SectionCompressed`] for a
/// section whose bytes are compressed, which are not what it holds.
pub fn section<'a>(binary: &'a [u8], name: &[u8]) -> Result<Option<&'a [u8]>, Error> {
    section_of(Image::Whole(binary), name)
}

/// [`section()`] of `binary`, in memory or on disk.
///
/// # Errors
///
/// As [`section()`].
fn section_of<'a>(binary: Image<'a>, name: &[u8]) -> Result<Option<&'a [u8]>, Error> {
    judged(binary)?;
    section::sections(binary)?
        .into_iter()
        .find(|each| each.name == name && each.kind != section::SHT_NOBITS)
        .map(|found| {
            if found.flags & section::SHF_COMPRESSED != 0 {
                return Err(Error::SectionCompressed);
            }
            (binary.slice(found.offset, found.size)).ok_or(Error::SectionOutside)
        })
        .transpose()
}

/// Every section of `binary`, a relocatable object file (`ET_REL`) for
/// the machine `machine` (`e_machine`, as the gABI numbers it: `EM_BPF`
/// is 247) -- ELF64, little-endian, of ELF's one version --, in the order
/// of their headers, each with its bytes: what a loader of such objects
/// reads whole, the XDP ingress program's of its BPF object (decision
/// 0086). Empty for an object without section headers or without a table
/// of their names.
///
/// # Errors
///
/// As [`section()`] for what is no ELF64 file and for section headers that
/// cannot be read; [`Error::NotRelocatable`] for another file type,
/// [`Error::NotCurrentVersion`] for another version,
/// [`Error::OtherMachine`] for another machine, and
/// [`Error::SectionOutside`] for a section whose bytes lie past the file.
pub fn relocatable(binary: &[u8], machine: u16) -> Result<Vec<Section<'_>>, Error> {
    let binary = Image::Whole(binary);
    let header = classified(binary, &[ET_REL], Error::NotRelocatable)?;
    if header.get(6) != Some(&EV_CURRENT) || u32_at(header, 0x14) != Some(u32::from(EV_CURRENT)) {
        return Err(Error::NotCurrentVersion);
    }
    if u16_at(header, 0x12) != Some(machine) {
        return Err(Error::OtherMachine);
    }
    section::sections(binary)?
        .into_iter()
        .map(|each| {
            let read = each.read(binary);
            read.bytes.map(|_| read).ok_or(Error::SectionOutside)
        })
        .collect()
}

/// The build information of `binary`, a Go program, as Go's linker embeds
/// it in its section `.go.buildinfo` and [`go::read`] reads it: the Go
/// release that built it, its main package and module, and every module it
/// was built from, at the version it holds. The section is found as
/// [`section()`] finds it, so that what is no program to every other reader
/// of this crate is none here. A program without it -- stripped of its
/// section headers -- is searched as Go's own reader (`debug/buildinfo`)
/// searches it: its first segment loaded to be written and not run, at
/// each address a multiple of 16, for Go's magic. None
/// where neither holds it: a program of another language.
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // A Go 1.26 program's build information as Go's linker lays it out: a
/// // header of 32 bytes -- Go's magic, the size of a pointer, the flag of
/// // the inline form --, then the release and the module lines, each after
/// // its length, the lines between two frames of 16 bytes Go writes.
/// let lines = "path\texample.com/hello\n\
///              mod\texample.com/hello\tv1.2.3\t\n\
///              dep\tgolang.org/x/text\tv0.28.0\n";
/// let mut section = b"\xff Go buildinf:\x08\x02".to_vec();
/// section.resize(32, 0);
/// section.push(9);
/// section.extend_from_slice(b"go1.26.12");
/// section.push(u8::try_from(32 + lines.len())?);
/// section.extend_from_slice(&[0; 16]);
/// section.extend_from_slice(lines.as_bytes());
/// section.extend_from_slice(&[0; 16]);
///
/// // A program linked statically, as Go links one, holding it.
/// let mut program = atomos_testkit::elf::Builder::new();
/// program.file_type(2).statically_linked().section(
///     ".go.buildinfo",
///     atomos_testkit::elf::SHT_PROGBITS,
///     &section,
/// );
/// let build = atomos_elf::go_build(&program.bytes())?.ok_or("no Go program")?;
/// assert_eq!(build.go, "go1.26.12");
/// assert_eq!(build.path.as_deref(), Some("example.com/hello"));
/// assert_eq!(build.main.map(|main| main.version).as_deref(), Some("v1.2.3"));
/// assert_eq!(build.modules[0].linked(), ("golang.org/x/text", Some("v0.28.0")));
///
/// // A program of another language has none.
/// let mut other = atomos_testkit::elf::Builder::new();
/// other.file_type(2).statically_linked();
/// assert_eq!(atomos_elf::go_build(&other.bytes())?, None);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// As [`section()`] for what is no program or library for this machine,
/// for section headers that cannot be read and for the section's bytes past
/// the file; [`Error::GoSegmentOutside`] for the segment searched instead
/// past the file; and as [`go::read`] for build information that cannot be
/// read.
pub fn go_build(binary: &[u8]) -> Result<Option<go::Build>, Error> {
    if let Some(section) = section(binary, go::SECTION)? {
        return go::read(section).map(Some);
    }
    let binary = Image::Whole(binary);
    let Judged::Loadable(loadable) = judged(binary)? else {
        return Ok(None);
    };
    let Some(data) = loadable
        .headers
        .iter()
        .find(|header| header.kind == PT_LOAD && header.flags & (PF_X | PF_W) == PF_W)
    else {
        return Ok(None);
    };
    let bytes = (binary.slice(data.offset, data.size)).ok_or(Error::GoSegmentOutside)?;
    go::found(bytes, data.address).map(go::read).transpose()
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
    let binary = Image::Whole(binary);
    let loadable = Loadable::read(binary)?;
    let headers = &loadable.headers;
    let mut flags = 0;
    let mut flags_1 = 0;
    let mut bind_now = false;
    if let Some(dynamic) = loadable.dynamic() {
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
        position_independent: loadable.shared,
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
fn x86_features(binary: Image<'_>, segment: &Header) -> Result<u32, Error> {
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
fn views_agree(
    binary: Image<'_>,
    headers: &[Header],
    dynamic: &Dynamic<'_>,
) -> Result<bool, Error> {
    let Some((sections, _)) = section::headers(binary)? else {
        return Ok(true);
    };
    let segment = headers.iter().find(|header| header.kind == PT_DYNAMIC);
    let at =
        |tag, section: &section::Header| dynamic.value(tag).is_none_or(|at| at == section.address);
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

#[cfg(test)]
mod tests {
    use atomos_testkit::elf::{Builder, described};

    use super::dlopen::{Dlopen, Malformed, Priority};
    use super::{
        COUNTERS, ET_DYN, ET_EXEC, ET_REL, Error, HEADER, Hardening, Image, Loadable, Object,
        Symbols, Unread, Variadic, build_id, comments, dlopen, hardening, is_relocatable, measured,
        read, symbols, variadic,
    };

    /// Where the `nth` program header of the type `kind` begins in
    /// `binary`, as the one writer of a test's ELF files laid them: from
    /// 0x40, 56 bytes each.
    fn program_header(binary: &[u8], kind: u32, nth: usize) -> usize {
        (0..usize::from(u16::from_le_bytes([binary[0x38], binary[0x39]])))
            .map(|index| 0x40 + index * 56)
            .filter(|at| binary[*at..*at + 4] == kind.to_le_bytes())
            .nth(nth)
            .expect("a program header of the type asked for")
    }

    /// Where in the file the segment of the first program header of the
    /// type `kind` begins (`p_offset`).
    fn segment_offset(binary: &[u8], kind: u32) -> usize {
        let at = program_header(binary, kind, 0) + 8;
        usize::try_from(u64::from_le_bytes(
            binary[at..at + 8].try_into().expect("eight bytes"),
        ))
        .expect("an offset")
    }

    /// The type of a program header of a dynamic section (`PT_DYNAMIC`).
    const DYNAMIC: u32 = 2;

    /// `binary` with `bytes` written over it at `at`, as a fault is
    /// injected into what the one writer wrote.
    fn patched(mut binary: Vec<u8>, at: usize, bytes: &[u8]) -> Vec<u8> {
        binary[at..at + bytes.len()].copy_from_slice(bytes);
        binary
    }

    /// Verifies: REQ-IMAGE-1. Technique: partition. Oracle: specification.
    /// A program loaded at an address its file offsets are not -- as every
    /// program linked without `-pie` is, at 0x400000 -- says its loader and
    /// its libraries, each address translated to its place in the file
    /// through the segment that loads it (the gABI's `p_offset` and
    /// `p_vaddr`). Held to: the System V gABI.
    #[test]
    fn a_dynamic_program_says_its_loader_and_its_libraries() {
        for base in [0x1_0000, 0x40_0000] {
            let mut program = Builder::new();
            program
                .file_type(2)
                .load_at(base)
                .interpreter("/lib64/ld-linux-x86-64.so.2")
                .named(1, "libgcc_s.so.1")
                .named(1, "libc.so.6");
            assert_eq!(
                read(&program.bytes()),
                Ok(Object {
                    interpreter: Some("/lib64/ld-linux-x86-64.so.2".to_owned()),
                    soname: None,
                    needed: vec!["libgcc_s.so.1".to_owned(), "libc.so.6".to_owned()],
                    runpath: None,
                    rpath: None,
                }),
                "loaded at {base:#x}"
            );
        }
    }

    /// Verifies: REQ-IMAGE-1. Technique: partition. Oracle: specification.
    /// A program linked statically, with no dynamic segment, needs nothing
    /// and neither defines nor takes a symbol. Held to: the gABI, where the
    /// dynamic section is what a program asks of the loader.
    #[test]
    fn a_static_program_needs_nothing() {
        let mut program = Builder::new();
        program.file_type(2).statically_linked();
        let program = program.bytes();
        assert_eq!(
            read(&program),
            Ok(Object {
                interpreter: None,
                soname: None,
                needed: Vec::new(),
                runpath: None,
                rpath: None,
            })
        );
        assert_eq!(symbols(&program), Ok(Symbols::default()));
    }

    /// A program linked statically, with a section of each of `names` and
    /// the table of their names, as the one writer of a test's ELF files
    /// lays them -- numbered as extended where `extended` says so.
    fn sectioned(names: &[&str], extended: bool) -> Vec<u8> {
        let mut program = Builder::new();
        program.statically_linked();
        for name in names {
            program.section(name, atomos_testkit::elf::SHT_PROGBITS, b"");
        }
        if extended {
            program.extended_numbering();
        }
        program.bytes()
    }

    /// Where the section headers begin, as the file header says it.
    fn headers(binary: &[u8]) -> usize {
        usize::try_from(u64::from_le_bytes(
            binary[0x28..0x30].try_into().expect("eight bytes"),
        ))
        .expect("an offset")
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
        assert_eq!(comments(&sectioned(&[".text"], false)), Ok(Vec::new()));
        assert_eq!(comments(&sectioned(&[], false)), Ok(Vec::new()));
        // A section named so with nothing in it says nothing.
        assert_eq!(comments(&sectioned(&[".comment"], false)), Ok(Vec::new()));
        // What is no program is said as read says it.
        assert_eq!(comments(b"MZ"), read(b"MZ").map(|_| Vec::new()));
    }

    /// Requirement: an object file's `.comment` is read as a program's --
    /// a start file and every member of a static library is linked into
    /// later programs, so what made it is held as well (the review of
    /// block gnupart, finding 4) -- and a core, which no compiler made, is
    /// no object. Technique: equivalence partitioning by the file's type,
    /// with the breaker of a start file a foreign GCC made. Oracle: the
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
        assert_eq!(comments(&core.bytes()), Err(Error::NotObject));
    }

    /// Requirement: a relocatable object is told by its file header alone,
    /// of either class and either byte order (the debug step keeps its
    /// symbol table). Technique: equivalence partitioning by file type,
    /// class, byte order and length. Oracle: the file header's `e_type`, in
    /// the byte order `e_ident[EI_DATA]` names.
    #[test]
    fn a_relocatable_object_is_told_by_its_header() {
        let mut object = Builder::new();
        object.file_type(ET_REL);
        let object = object.bytes();
        assert!(is_relocatable(&object[..HEADER]));
        assert!(is_relocatable(&object));
        assert!(is_relocatable(&object[..18]));
        assert!(!is_relocatable(&object[..17]));
        for kind in [ET_EXEC, ET_DYN, 4] {
            let mut other = Builder::new();
            other.file_type(kind);
            assert!(!is_relocatable(&other.bytes()), "{kind}");
        }
        // ELF32 (GRUB's i386-pc modules): the same place, the same order.
        let mut narrow = object.clone();
        narrow[4] = 1;
        assert!(is_relocatable(&narrow));
        // Big-endian: the same field, its bytes the other way round.
        let mut big = object.clone();
        big[5] = 2;
        assert!(!is_relocatable(&big), "0x0100 is no ET_REL");
        big[16..18].copy_from_slice(&ET_REL.to_be_bytes());
        assert!(is_relocatable(&big));
        big[16..18].copy_from_slice(&ET_DYN.to_be_bytes());
        assert!(!is_relocatable(&big));
        // A byte order that is neither, and a class that is neither.
        for order in [0, 3] {
            let mut unnamed = object.clone();
            unnamed[5] = order;
            assert!(!is_relocatable(&unnamed), "{order}");
        }
        for class in [0, 3, 7] {
            let mut unknown = object.clone();
            unknown[4] = class;
            assert!(!is_relocatable(&unknown), "class {class}");
        }
        assert!(!is_relocatable(b"!<arch>\n"));
    }

    /// What every reader of the crate answers of `binary`, but [`read`],
    /// reduced to whether it refused it, and why.
    fn every_reader(binary: &[u8]) -> [Result<(), Error>; 10] {
        [
            measured(binary).map(drop),
            hardening(binary).map(drop),
            dlopen(binary).map(drop),
            build_id(binary).map(drop),
            symbols(binary).map(drop),
            super::library(binary).map(drop),
            super::interface(binary).map(drop),
            comments(binary).map(drop),
            super::section(binary, b".comment").map(drop),
            super::go_build(binary).map(drop),
        ]
    }

    /// Verifies: REQ-IMAGE-1, REQ-IMAGE-4, REQ-IMAGE-325, REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// A file of another machine is one to every reader, whatever its file
    /// type says -- the machine judged first, as glibc's `open_verify`
    /// judges it, so that the loader's search passes it by: the first input
    /// of the fuzz find roadmap M15.146 mends, a whole program of type
    /// 0x4102 for the machine 0x4141, the header AFL's `afl-tmin` minimised
    /// both its inputs to (corpus entry `unread-file-type`), and an object
    /// file and a core for ARM.
    #[test]
    fn a_file_of_another_machine_is_foreign_to_every_reader_whatever_its_type() {
        let mut minimised = b"\x7fELF\x02\x01".to_vec();
        minimised.resize(64, b'0');
        let mut program = Builder::new();
        program
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            .named(1, "libc.so.6")
            .section(COUNTERS, atomos_testkit::elf::SHT_PROGBITS, b"");
        let whole = patched(program.bytes(), 0x10, &[0x02, 0x41, 0x41, 0x41]);
        let arm = |kind: u16| {
            let mut file = Builder::new();
            file.file_type(kind);
            patched(file.bytes(), 0x12, &183u16.to_le_bytes())
        };
        for binary in [minimised, whole, arm(ET_REL), arm(4)] {
            assert_eq!(read(&binary), Err(Error::NotX86_64));
            assert!(Error::NotX86_64.foreign());
            assert_eq!(every_reader(&binary), [Err(Error::NotX86_64); 10]);
        }
    }

    /// Verifies: REQ-IMAGE-1, REQ-IMAGE-325, REQ-IMAGE-383. Technique: partition. Oracle: specification.
    /// Every reader judges a file's header as one, in one order -- its
    /// machine, then its file type, then the program headers it points to
    /// -- walked along the second input of the fuzz find roadmap M15.146
    /// mends: a header whose type, machine, program headers' place and size
    /// are all 0x41 bytes, cut at 319 bytes. For another machine it is
    /// foreign to each; for x86-64, of a type no reader reads, no object to
    /// each, never headers outside the file to one and no object to
    /// another; as a library, program headers of another size to each.
    #[test]
    fn every_reader_judges_the_machine_then_the_type_then_the_program_headers() {
        let mut found = Builder::new().bytes();
        for (at, bytes) in [
            (0x10, &[0x41; 4][..]),
            (0x20, &[0x41; 8][..]),
            (0x36, &[0x41; 2][..]),
        ] {
            found = patched(found, at, bytes);
        }
        found.truncate(319);
        let x86_64 = patched(found.clone(), 0x12, &62u16.to_le_bytes());
        let library = patched(x86_64.clone(), 0x10, &ET_DYN.to_le_bytes());
        for (binary, why) in [
            (found, Error::NotX86_64),
            (x86_64, Error::NotObject),
            (library, Error::HeaderSize),
        ] {
            assert_eq!(read(&binary), Err(why));
            assert_eq!(every_reader(&binary), [Err(why); 10]);
        }
    }

    /// Requirement: a `.comment` section that cannot be read is refused,
    /// never a panic (CONTRIBUTING.md 7). Technique: breakers and every
    /// truncation. Oracle: the error each names.
    #[test]
    fn a_comment_section_outside_the_file_or_not_text_is_refused() {
        let mut built = Builder::new();
        built.comment("GCC: (GNU) 16.2.0");
        let whole = built.bytes();
        // The comment section's header: the one whose offset is where its
        // strings begin, a NUL before the first.
        let text = whole
            .windows(3)
            .position(|window| window == b"GCC")
            .expect("the comment's text");
        let start = u64::try_from(text - 1).expect("an offset");
        let header = (headers(&whole)..whole.len())
            .step_by(64)
            .find(|at| whole.get(at + 24..at + 32) == Some(&start.to_le_bytes()[..]))
            .expect("the comment section's header");
        let mut past = whole.clone();
        past[header + 24..header + 32].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(comments(&past), Err(Error::CommentOutside));
        let mut garbled = whole.clone();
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

    #[test]
    fn a_program_that_keeps_llvm_s_counters_is_measured_and_one_that_does_not_is_not() {
        assert_eq!(measured(&sectioned(&[COUNTERS], false)), Ok(true));
        assert_eq!(measured(&sectioned(&[".text"], false)), Ok(false));
        // A name that only begins as the counters' does is another section.
        assert_eq!(
            measured(&sectioned(&["__llvm_prf_cntsx"], false)),
            Ok(false)
        );
        // Without section headers, as a program stripped of them is.
        assert_eq!(measured(&sectioned(&[], false)), Ok(false));
        // And what is no program is said as read says it.
        assert_eq!(measured(b"MZ"), read(b"MZ").map(|_| false));
    }

    #[test]
    fn more_sections_than_the_file_header_holds_are_counted_by_the_first_header() {
        // A count of none and the index SHN_XINDEX in the file header: the
        // first header holds the count, and the table's index.
        let binary = sectioned(&[COUNTERS], true);
        assert_eq!(binary[0x3c..0x40], [0, 0, 0xff, 0xff]);
        assert_eq!(measured(&binary), Ok(true));
    }

    #[test]
    fn sections_without_a_table_of_names_name_nothing_and_are_read() {
        // SHN_UNDEF in the file header: the sections are there, their names
        // are not, and the program is read as one without LLVM's counters.
        let mut binary = sectioned(&[COUNTERS], false);
        binary[0x3e..0x40].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(measured(&binary), Ok(false));
    }

    #[test]
    fn section_headers_and_names_outside_the_file_are_refused() {
        let program = || sectioned(&[COUNTERS], false);
        let with = |at: usize, bytes: &[u8]| {
            let mut changed = program();
            changed[at..at + bytes.len()].copy_from_slice(bytes);
            changed
        };
        // The headers' start moved past the end of the file.
        let past = with(0x28, &u64::MAX.to_le_bytes());
        assert_eq!(measured(&past), Err(Error::SectionsOutside));
        // One header more than the file holds.
        let more = with(0x3c, &4u16.to_le_bytes());
        assert_eq!(measured(&more), Err(Error::SectionsOutside));
        // The table of names said to be a section there is not.
        let unnamed = with(0x3e, &7u16.to_le_bytes());
        assert_eq!(measured(&unnamed), Err(Error::SectionNamesOutside));
        // A name past the end of its table.
        let long = with(headers(&program()) + 64, &u32::MAX.to_le_bytes());
        assert_eq!(measured(&long), Err(Error::SectionNamesOutside));
        // Headers that say they are of no size, which would be read at one
        // place for as many as the first header counts.
        let sizeless = with(0x3a, &0u16.to_le_bytes());
        assert_eq!(measured(&sizeless), Err(Error::SectionHeaderSize));
        // Every truncation is an answer, never a panic.
        let whole = program();
        for length in 0..whole.len() {
            let _ = measured(&whole[..length]);
        }
        // And none of it is read's to refuse: the loader reads no section
        // header, and neither does read, of a library out of a package or
        // of a program (the review of M0.101).
        for broken in [&past, &more, &unnamed, &long, &sizeless] {
            assert_eq!(read(broken), read(&sectioned(&[], false)));
        }
    }

    /// A property note of GNU's (`NT_GNU_PROPERTY_TYPE_0`), its properties
    /// each a type and a value, as ELF64 aligns it, to eight bytes.
    fn note(properties: &[(u32, &[u8])]) -> Vec<u8> {
        let mut description = Vec::new();
        for (kind, value) in properties {
            description.extend_from_slice(&kind.to_le_bytes());
            description.extend_from_slice(&u32::try_from(value.len()).unwrap_or(0).to_le_bytes());
            description.extend_from_slice(value);
            description.resize(description.len().next_multiple_of(8), 0);
        }
        atomos_testkit::elf::note(b"GNU", 5, &description, 8)
    }

    /// The program headers' types this builds a hardened library of.
    const RELRO: u32 = 0x6474_e552;
    const STACK: u32 = 0x6474_e551;
    const PROPERTY: u32 = 0x6474_e553;

    /// A library as the base line's profile links one, with `flags` and
    /// `flags_1` in its dynamic section.
    fn library(
        kinds: &[u32],
        (flags, flags_1): (u64, u64),
        properties: &[(u32, &[u8])],
    ) -> Vec<u8> {
        library_tagged(kinds, &[(30, flags), (0x6fff_fffb, flags_1)], properties)
    }

    /// A library as the one writer of a test's ELF files lays it: its
    /// dynamic section holding `tags` where `kinds` has one (else linked
    /// statically), its property note of `properties`, and a program
    /// header of each of the other `kinds`, in their order.
    fn library_tagged(kinds: &[u32], tags: &[(u64, u64)], properties: &[(u32, &[u8])]) -> Vec<u8> {
        let mut fixture = Builder::new();
        if kinds.contains(&DYNAMIC) {
            for (tag, value) in tags {
                fixture.tag(*tag, *value);
            }
        } else {
            fixture.statically_linked();
        }
        for kind in kinds {
            match *kind {
                DYNAMIC => {}
                PROPERTY => {
                    let notes = note(properties);
                    let at = fixture.blob(&notes);
                    fixture.segment(PROPERTY, at, notes.len() as u64, 8);
                }
                other => {
                    fixture.segment(other, 0, 0, 0);
                }
            }
        }
        fixture.bytes()
    }

    const ALL: [u32; 4] = [DYNAMIC, RELRO, STACK, PROPERTY];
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
        let tagged = library_tagged(&ALL, &[(24, 0), (0x6fff_fffb, 0)], &[(x86, BOTH)]);
        assert!(hardening(&tagged).expect("read").bind_now);
        // No dynamic section: nothing bound at all, nothing said.
        assert!(!without(&[RELRO, STACK, PROPERTY], (0x8, 0), &[(x86, BOTH)]).bind_now);
        // No stack header: the loader makes the stack executable.
        assert!(!without(&[2, RELRO, PROPERTY], (0x8, 0), &[(x86, BOTH)]).stack_not_executable);
        // A stack header that says executable.
        let mut executable = library(&ALL, (0x8, 0), &[(x86, BOTH)]);
        let stack = program_header(&executable, STACK, 0) + 4;
        executable[stack] = 7;
        assert!(!hardening(&executable).expect("read").stack_not_executable);
        // Two stack headers: the last one says it.
        let mut twice = library(
            &[DYNAMIC, RELRO, STACK, PROPERTY, STACK],
            (0x8, 0),
            &[(x86, BOTH)],
        );
        let (first, last) = (
            program_header(&twice, STACK, 0) + 4,
            program_header(&twice, STACK, 1) + 4,
        );
        twice[last] = 7;
        assert!(!hardening(&twice).expect("read").stack_not_executable);
        twice[last] = 6;
        twice[first] = 7;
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
        let note = segment_offset(&library, PROPERTY);
        // The owner's name: "GNU" becomes "GNV".
        let name = note + 14;
        library[name] = b'V';
        let read = hardening(&library).expect("read");
        assert!(!read.indirect_branch_tracking && !read.shadow_stack);
        library[name] = b'U';
        // The note's type: 5 becomes 1, a version note.
        library[note + 8] = 1;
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
        let at = segment_offset(&whole, PROPERTY);
        // The segment moved past the end of the file.
        let mut outside = whole.clone();
        let header = program_header(&whole, PROPERTY, 0);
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

    /// Verifies: REQ-IMAGE-1, REQ-IMAGE-4. Technique: partition and
    /// boundary values of the header's length. Oracle: specification.
    /// What is no ELF file, or one of another class, byte order, type or
    /// machine, says what it is; a file shorter than the file header says
    /// its header stops, whatever its class or machine says -- glibc's
    /// `open_verify` refuses one before it reads a field. Held to: the
    /// gABI's file header and glibc's dl-load.c.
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
        let whole = Builder::new().bytes();
        let i386 = patched(whole.clone(), 4, &[1]);
        let arm = patched(whole.clone(), 0x12, &183u16.to_le_bytes());
        // Cut anywhere short of the file header's 64 bytes: a header that
        // stops, never a binary of another class or machine -- of this
        // machine's, of another class and of another machine alike.
        for length in 4..64 {
            for (cut, of) in [(&whole, "x86-64"), (&i386, "a 32-bit"), (&arm, "an ARM")] {
                assert_eq!(
                    read(&cut[..length]),
                    Err(Error::HeaderCut),
                    "{of} binary cut at {length}"
                );
            }
        }
        // Whole, each is what it says.
        assert_eq!(read(&i386[..64]), Err(Error::Not64Bit));
        let big_endian = patched(whole.clone(), 5, &[2]);
        assert_eq!(
            said(&big_endian),
            Err("it is not a little-endian binary".to_owned())
        );
        assert_eq!(said(&arm), Err("it is not a binary for x86-64".to_owned()));
        let object = patched(whole.clone(), 0x10, &[1]);
        assert!(said(&object).is_err_and(|why| why.contains("object file")));
    }

    /// Verifies: REQ-IMAGE-1. Technique: boundary values and every
    /// truncation. Oracle: specification. An interpreter, a dynamic section
    /// and a table of names each pointing past the end of the file are
    /// refused, never read, and no truncation ends in a panic
    /// (CONTRIBUTING section 7: every parser boundary). Held to: the error
    /// each names.
    #[test]
    fn nothing_outside_the_file_is_read() {
        let mut program = Builder::new();
        program.interpreter("/lib64/ld-linux-x86-64.so.2");
        let program = program.bytes();
        let interpreter = program_header(&program, 3, 0) + 8;
        let past = patched(program.clone(), interpreter, &0x1_0000u64.to_le_bytes());
        assert_eq!(read(&past), Err(Error::InterpreterOutside));
        let dynamic = program_header(&program, DYNAMIC, 0) + 8;
        let past = patched(program, dynamic, &0x1_0000u64.to_le_bytes());
        assert_eq!(read(&past), Err(Error::DynamicOutside));
        let mut names = Builder::new();
        names.tag(1, 0).tag(5, 0x9_0000).tag(10, 8);
        assert_eq!(read(&names.bytes()), Err(Error::NamesUnloaded));
        // Every truncation of a good program is an answer, never a panic.
        let whole = Builder::new().bytes();
        for length in 0..whole.len() {
            let _ = read(&whole[..length]);
        }
        // No program headers at all, wherever the file header places them:
        // nothing to load, as the kernel and the loader read it.
        for place in [0u64, u64::MAX] {
            let mut none = patched(whole.clone(), 0x38, &[0, 0]);
            none[0x20..0x28].copy_from_slice(&place.to_le_bytes());
            assert_eq!(read(&none), read(&sectioned(&[], false)), "{place:#x}");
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
        // No table at all: the writer's DT_STRTAB and DT_STRSZ, the dynamic
        // section's first two entries, made DT_DEBUG.
        let mut missing = Builder::new();
        missing.tag(1, 0);
        let missing = missing.bytes();
        let at = segment_offset(&missing, DYNAMIC);
        let missing = patched(missing, at, &21u64.to_le_bytes());
        let missing = patched(missing, at + 16, &21u64.to_le_bytes());
        assert_eq!(read(&missing), Err(Error::NamesMissing));
        // A table a segment loads that the segment says is past the file.
        let mut outside = Builder::new();
        outside
            .tag(1, 0)
            .tag(5, 0x1_0000)
            .tag(10, 8)
            .segment(1, 0x1_0000, 0x100, 0x1000);
        let outside = outside.bytes();
        let loads = program_header(&outside, 1, 1) + 8;
        let outside = patched(outside, loads, &0x9000_0000u64.to_le_bytes());
        assert_eq!(read(&outside), Err(Error::NamesOutside));
        // An address so high that the table's end wraps around.
        let mut wraps = Builder::new();
        wraps.tag(1, 0).tag(5, u64::MAX).tag(10, 8);
        assert_eq!(read(&wraps.bytes()), Err(Error::NamesUnloaded));
    }

    /// A note of `owner`'s, of the type `kind`, as a segment aligned to
    /// four bytes lays it.
    fn note4(owner: &[u8], kind: u32, description: &[u8]) -> Vec<u8> {
        atomos_testkit::elf::note(owner, kind, description, 4)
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

    /// Verifies: REQ-IMAGE-381. Technique: partition. Oracle: specification.
    /// Held to the gABI's note format, `NT_GNU_BUILD_ID` as GNU's linkers and
    /// lld write it and LLVM's profiling runtime reads it. A program's build ID
    /// is the description of its first GNU note of the type `NT_GNU_BUILD_ID`,
    /// of whichever segment of notes, beside notes of other owners and types; a
    /// program, a library and a program linked statically alike; none where it
    /// has none.
    #[test]
    fn a_build_id_is_the_first_gnu_note_of_its_type_and_none_without_one() {
        let id = [0x5a; 20];
        let mut program = Builder::new();
        program
            .file_type(2)
            .interpreter("/lib64/ld-linux-x86-64.so.2")
            // An ABI tag (GNU's type 1), Go's build ID (type 4) and another
            // owner's note of the type 3 before it, and a second ID after.
            .note(b"GNU", 1, &[0; 16])
            .note(b"Go", 4, b"go-build-id")
            .note(b"FDO", 3, &[0x11; 20])
            .note(b"GNU", 3, &id)
            .note(b"GNU", 3, &[0x22; 8]);
        let program = program.bytes();
        assert_eq!(build_id(&program), Ok(Some(&id[..])));
        // The bytes answered are the file's own, where the note holds them.
        let found = build_id(&program).expect("read").expect("an ID");
        let whole = program.as_ptr_range();
        assert!(whole.start <= found.as_ptr() && found.as_ptr_range().end <= whole.end);
        // A library, and a program linked statically, alike.
        let mut library = Builder::new();
        library.named(14, "liba.so.1").note(b"GNU", 3, &id);
        assert_eq!(build_id(&library.bytes()), Ok(Some(&id[..])));
        let mut fixed = Builder::new();
        fixed.file_type(2).statically_linked().note(b"GNU", 3, &id);
        assert_eq!(build_id(&fixed.bytes()), Ok(Some(&id[..])));
        // None without a note, and none beside notes of other kinds alone.
        assert_eq!(build_id(&Builder::new().bytes()), Ok(None));
        let mut other = Builder::new();
        other.note(b"GNU", 1, &[0; 16]).note(b"FDO", 3, &id);
        assert_eq!(build_id(&other.bytes()), Ok(None));
    }

    /// Verifies: REQ-IMAGE-381. Technique: boundary. Oracle: specification.
    /// The error each names, as [`dlopen`] names it of the same notes, and
    /// every truncation: notes cut short or outside the file are refused, as
    /// the reader of dlopen notes refuses them, never read as a program without
    /// a build ID; what is no program is said as `read` says it; and every
    /// truncation is an answer, never a panic.
    #[test]
    fn build_id_notes_that_cannot_be_read_are_refused_as_dlopen_refuses_them() {
        let with = |size: u64| {
            let mut fixture = Builder::new();
            let note = atomos_testkit::elf::note(b"GNU", 3, &[0x5a; 20], 4);
            let at = fixture.blob(&note);
            fixture.segment(4, at, size, 4);
            fixture.bytes()
        };
        // The segment past the file, and cut in the note's header, in its
        // owner's name and in its description.
        for (size, why) in [
            (0x10_0000, Error::NotesOutside),
            (10, Error::NotesCut),
            (14, Error::NotesCut),
            (30, Error::NotesCut),
        ] {
            let binary = with(size);
            assert_eq!(build_id(&binary), Err(why), "{size}");
            assert_eq!(dlopen(&binary).map(drop), Err(why), "{size}");
        }
        // A cut note after the build ID: the notes are refused whole, as
        // the dlopen notes are, never the first read and the rest ignored.
        let mut cut = Builder::new();
        let note = atomos_testkit::elf::note(b"GNU", 3, &[0x5a; 20], 4);
        let at = cut.blob(&note);
        cut.segment(4, at, note.len() as u64 + 6, 4);
        assert_eq!(build_id(&cut.bytes()), Err(Error::NotesCut));
        // A dlopen note that is no list before it: the notes refused whole
        // before any description is read, by dlopen as by build_id.
        let mut both = Builder::new();
        both.note(b"FDO", DLOPEN, b"{}\0");
        let at = both.blob(&note);
        both.segment(4, at, note.len() as u64 + 6, 4);
        let both = both.bytes();
        assert_eq!(dlopen(&both), Err(Error::NotesCut));
        assert_eq!(build_id(&both), Err(Error::NotesCut));
        // What is no program is said as read says it, an object file among
        // it, which has no segments of notes.
        assert_eq!(build_id(b"MZ"), read(b"MZ").map(|_| None));
        assert_eq!(
            build_id(&Builder::relocatable().bytes()),
            Err(Error::NotProgram)
        );
        let whole = with(36);
        assert_eq!(build_id(&whole), Ok(Some(&[0x5a; 20][..])));
        for length in 0..whole.len() {
            let _ = build_id(&whole[..length]);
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
            Error::NotObject,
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
        let align = program_header(&library, PROPERTY, 0) + 48;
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
        assert_eq!(
            asked(&|object| {
                object.statically_linked();
            }),
            Ok(false)
        );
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
        let alignments = |binary: &[u8]| {
            Loadable::read(Image::Whole(binary)).and_then(|loadable| loadable.alignments())
        };
        // The first header, empty, then `.data`'s and the table of names'.
        let mut binary = sectioned(&[".data"], false);
        let at = headers(&binary);
        for (index, alignment) in [(1usize, 32u64), (2, 1)] {
            let field = at + index * 64 + 48;
            binary[field..field + 8].copy_from_slice(&alignment.to_le_bytes());
        }
        assert_eq!(alignments(&binary), Ok(vec![0, 32, 1]));
        // Without section headers, the address alone says it.
        assert_eq!(alignments(&sectioned(&[], false)), Ok(Vec::new()));
        // Headers past the file are refused, and what is no program is said
        // as read says it.
        let mut past = binary.clone();
        past[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(alignments(&past), Err(Error::SectionsOutside));
        assert_eq!(alignments(b"MZ"), read(b"MZ").map(|_| Vec::new()));
    }

    /// The prologue of a function whose frame Clang 23.1.8 probes in a
    /// loop (measurement 0584), and of one it does not: `sub $216, %rsp`.
    const LOOPED: [u8; 17] = [
        0xf3, 0x0f, 0x1e, 0xfa, 0x41, 0x56, 0x53, 0x49, 0x89, 0xe3, 0x49, 0x81, 0xeb, 0x00, 0x00,
        0x01, 0x00,
    ];
    const UNROLLED: [u8; 9] = [0x48, 0x81, 0xec, 0xd8, 0x00, 0x00, 0x00, 0x89, 0xfb];

    /// A library whose `.text`, at 0x1000, holds `code` at its start, and
    /// whose debugging information describes a variadic function `first`
    /// at `entry` and a function `second` without a `...` after it.
    fn library_with(producer: &str, code: &[u8], entry: u64) -> Builder {
        let (info, abbrev) = described(
            producer,
            &[("first", entry, true), ("second", entry + 0x100, false)],
        );
        let mut text = code.to_vec();
        text.resize(0x200, 0xcc);
        let mut library = Builder::new();
        library
            .section_at(".text", 1, (0x6, 0x1000), &text)
            .section(".debug_abbrev", 1, &abbrev)
            .section(".debug_info", 1, &info);
        library
    }

    /// Verifies: REQ-BUILD-795. Technique: decision table. Oracle:
    /// specification -- DWARF 5's `DW_TAG_unspecified_parameters` (3.3.4),
    /// the producer of its compile unit, and LLVM's prologue (measurement
    /// 0584): a variadic function LLVM compiled with a looped prologue is
    /// exposed, GCC's or an unrolled one is not, a function without a
    /// `...` is none.
    #[test]
    fn a_variadic_function_is_exposed_where_llvm_compiled_it_with_its_frame_probed_in_a_loop() {
        let clang = "clang version 23.1.8 (https://github.com/llvm/llvm-project 8bd1f7f)";
        let looped = library_with(clang, &LOOPED, 0x1000).bytes();
        let found = variadic(&looped);
        assert_eq!(
            found,
            Ok(vec![Variadic {
                name: "first".to_owned(),
                entry: 0x1000,
                producer: clang.to_owned(),
                probed_in_a_loop: true,
            }])
        );
        assert!(found.is_ok_and(|all| all.iter().all(Variadic::exposed)));
        // GCC's loop is its own: the function is variadic and not exposed.
        let gcc = library_with("GNU C17 14.2.0 -O2", &LOOPED, 0x1000).bytes();
        let by_gcc = variadic(&gcc);
        assert!(
            by_gcc
                .as_ref()
                .is_ok_and(|all| all.len() == 1 && !all[0].by_llvm())
        );
        assert!(by_gcc.is_ok_and(|all| !all[0].exposed()));
        // LLVM's code without a loop: variadic, by LLVM, not exposed.
        let unrolled = library_with(clang, &UNROLLED, 0x1000).bytes();
        assert!(variadic(&unrolled).is_ok_and(|all| all.len() == 1
            && all[0].by_llvm()
            && !all[0].probed_in_a_loop
            && !all[0].exposed()));
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary. Oracle: specification
    /// -- the gABI's `sh_addr`, `SHF_EXECINSTR` and `SHF_COMPRESSED`.
    #[test]
    fn a_function_the_link_discarded_is_none_and_what_cannot_be_read_is_refused() {
        let clang = "clang version 23.1.8";
        // Its entry before `.text`, and past it: in no section of code.
        for entry in [0, 0x1200] {
            let binary = library_with(clang, &LOOPED, entry).bytes();
            assert_eq!(variadic(&binary), Ok(Vec::new()), "{entry:#x}");
        }
        // Compressed debugging information.
        let (info, abbrev) = described(clang, &[("first", 0x1000, true)]);
        let mut compressed = Builder::new();
        compressed.section(".debug_abbrev", 1, &abbrev).section_at(
            ".debug_info",
            1,
            (0x800, 0),
            &info,
        );
        assert_eq!(variadic(&compressed.bytes()), Err(Error::DebugCompressed));
        // Debugging information that stops in the middle.
        let mut cut = Builder::new();
        cut.section(".debug_abbrev", 1, &abbrev)
            .section(".debug_info", 1, &info[..info.len() - 3]);
        assert_eq!(variadic(&cut.bytes()), Err(Error::Debug(Unread::Cut)));
        // A section of code, or of debugging information, past the file.
        for name in [".text", ".debug_info"] {
            let mut binary = library_with(clang, &LOOPED, 0x1000).bytes();
            let at = headers(&binary);
            let index = [".text", ".debug_abbrev", ".debug_info"]
                .iter()
                .position(|each| *each == name)
                .unwrap_or(0)
                + 1;
            let field = at + index * 64 + 0x18;
            binary[field..field + 8].copy_from_slice(&u64::MAX.to_le_bytes());
            assert_eq!(variadic(&binary), Err(Error::SectionOutside), "{name}");
        }
        // What is no ELF file is said as read says it.
        assert_eq!(variadic(b"MZ"), read(b"MZ").map(|_| Vec::new()));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition; breaker. Oracle:
    /// specification -- the gABI's `SHF_EXECINSTR`, and DWARF 5's
    /// `.debug_info` (7.5), which a type unit may have a section of its
    /// own of in an object (`-fdebug-types-section`).
    ///
    /// Code that no debugging information describes -- a file stripped of
    /// it, or compiled without `-g` -- is refused: which of its functions
    /// are variadic, it does not say (the review of clangvariadic,
    /// decision 2). A file without code, or whose section of code is empty,
    /// needs none. Two sections of one name of what is read are refused,
    /// as the second would stand for the first (finding 5).
    #[test]
    fn code_no_debugging_information_describes_and_a_section_twice_are_refused() {
        let mut bare = Builder::new();
        bare.section_at(".text", 1, (0x6, 0x1000), &LOOPED);
        assert_eq!(variadic(&bare.bytes()), Err(Error::Undescribed));
        let mut without_code = Builder::new();
        without_code
            .section_at(".text", 1, (0x6, 0x1000), &[])
            .section(".rodata", 1, b"data");
        assert_eq!(variadic(&without_code.bytes()), Ok(Vec::new()));
        let clang = "clang version 23.1.8";
        for name in [
            ".debug_info",
            ".debug_abbrev",
            ".debug_str",
            ".debug_line_str",
            ".debug_str_offsets",
            ".debug_addr",
        ] {
            let mut twice = library_with(clang, &LOOPED, 0x1000);
            twice.section(name, 1, &[]).section(name, 1, &[]);
            assert_eq!(variadic(&twice.bytes()), Err(Error::DebugTwice), "{name}");
        }
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification
    /// -- DWARF 5's forms by index (7.5.6) and its sections of strings and
    /// addresses, as Clang 23 writes a unit.
    ///
    /// A unit of DWARF 5 naming its producer in `.debug_line_str`, its
    /// function's name through `.debug_str_offsets` into `.debug_str` and
    /// its entry through `.debug_addr` is read from those sections of the
    /// file.
    #[test]
    fn a_unit_of_dwarf_5_is_read_through_every_section_it_names_by() {
        // 1 the unit: its producer by `DW_FORM_line_strp`, its bases by
        // `DW_FORM_sec_offset`; 2 a function: its entry by `DW_FORM_addrx`,
        // its name by `DW_FORM_strx1`; 3 a `...`.
        let abbrev = [
            1, 0x11, 1, 0x25, 0x1f, 0x72, 0x17, 0x73, 0x17, 0, 0, //
            2, 0x2e, 1, 0x11, 0x1b, 0x03, 0x25, 0, 0, //
            3, 0x18, 0, 0, 0, //
            0,
        ];
        let mut entries = vec![1];
        for value in [0u32, 8, 8] {
            entries.extend(value.to_le_bytes());
        }
        entries.extend([2, 0, 0, 3, 0, 0]);
        let mut info = u32::try_from(2 + 1 + 1 + 4 + entries.len())
            .expect("a short unit")
            .to_le_bytes()
            .to_vec();
        info.extend(5u16.to_le_bytes());
        info.extend([1, 8]);
        info.extend(0u32.to_le_bytes());
        info.extend(entries);
        let offsets = [[0; 8].as_slice(), &0u32.to_le_bytes()].concat();
        let addresses = [[0; 8].as_slice(), &0x1000u64.to_le_bytes()].concat();
        let clang = "clang version 23.1.8";
        let mut text = LOOPED.to_vec();
        text.resize(0x100, 0xcc);
        let mut library = Builder::new();
        library
            .section_at(".text", 1, (0x6, 0x1000), &text)
            .section(".debug_abbrev", 1, &abbrev)
            .section(".debug_info", 1, &info)
            .section(".debug_str", 1, b"first\0")
            .section(".debug_line_str", 1, format!("{clang}\0").as_bytes())
            .section(".debug_str_offsets", 1, &offsets)
            .section(".debug_addr", 1, &addresses);
        assert_eq!(
            variadic(&library.bytes()),
            Ok(vec![Variadic {
                name: "first".to_owned(),
                entry: 0x1000,
                producer: clang.to_owned(),
                probed_in_a_loop: true,
            }])
        );
    }

    /// A relocation of an object's `.debug_info`: where, against which
    /// symbol, of which type, with which addend.
    type Relocation = (u64, u64, u32, i64);

    /// An object file as Clang writes one with `-ffunction-sections`:
    /// `first`'s code, `LOOPED`, in `.text.first`, `second`'s, `UNROLLED`,
    /// in `.text.second`, each variadic by its debugging information, whose
    /// entries are 0 in place and relocated by `relocations` against
    /// `symbols` (each its section index and value; the first, as every
    /// table's, none); `.rela.debug_info` of the type `table`, linked to the
    /// section at `link` (`.symtab` is the fifth).
    fn object_with(
        relocations: &[Relocation],
        symbols: &[(u16, u64)],
        table: u32,
        link: u32,
    ) -> Vec<u8> {
        let (info, abbrev) = described(
            "clang version 23.1.8",
            &[("first", 0, true), ("second", 0, true)],
        );
        let mut symtab = vec![0; 24];
        for (section, value) in symbols {
            let mut symbol = [0; 24];
            // A section's symbol (STT_SECTION).
            symbol[4] = 3;
            symbol[6..8].copy_from_slice(&section.to_le_bytes());
            symbol[8..16].copy_from_slice(&value.to_le_bytes());
            symtab.extend(symbol);
        }
        let mut rela = Vec::new();
        for (offset, symbol, kind, addend) in relocations {
            rela.extend(offset.to_le_bytes());
            rela.extend(((symbol << 32) | u64::from(*kind)).to_le_bytes());
            rela.extend(addend.to_le_bytes());
        }
        let mut object = Builder::relocatable();
        object
            .section_at(".text.first", 1, (0x6, 0), &LOOPED)
            .section_at(".text.second", 1, (0x6, 0), &UNROLLED)
            .section(".debug_abbrev", 1, &abbrev)
            .section(".debug_info", 1, &info)
            .section(".symtab", 2, &symtab)
            .section(".rela.debug_info", table, &rela);
        let mut binary = object.bytes();
        // `.rela.debug_info`'s link (`sh_link`) and the section it
        // relocates (`sh_info`, `.debug_info`'s index, 4).
        let at = headers(&binary) + 6 * 64;
        binary[at + 0x28..at + 0x2c].copy_from_slice(&link.to_le_bytes());
        binary[at + 0x2c..at + 0x30].copy_from_slice(&4u32.to_le_bytes());
        binary
    }

    /// Where `described` writes the entries of its first two functions in
    /// `.debug_info`: past the unit's header (11 bytes), its entry's code,
    /// the producer and its NUL, and the function's code; the second after
    /// the first's entry, name, `...` and end.
    const FIRST_ENTRY: u64 = 11 + 1 + 20 + 1 + 1;
    const SECOND_ENTRY: u64 = FIRST_ENTRY + 8 + 6 + 1 + 1 + 1;

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification
    /// -- the x86-64 psABI's relocations (4.4) and the gABI's `sh_link`
    /// and `sh_info`.
    ///
    /// An object's sections are laid one after another from 0x1000 and its
    /// debugging information relocated to them: each function's entry is
    /// found in its own section of code, and read as a program's is. Every
    /// relocation debugging information holds is applied, against a
    /// section's symbol, an absolute one and none.
    #[test]
    fn an_object_s_functions_are_read_where_its_sections_are_laid() {
        let both = [(1, 0), (2, 0), (0xfff1, 0x77), (0, 0)];
        let entries = [
            (FIRST_ENTRY, 1, 1, 0),
            (SECOND_ENTRY, 2, 17, 0),
            // The unit's offset into `.debug_abbrev`, written as 0 four
            // times over: by none, an absolute symbol, a 32-bit, a
            // sign-extended 32-bit and a thread's offset.
            (6, 4, 0, 0),
            (6, 3, 10, -0x77),
            (6, 4, 11, 0),
            (6, 4, 21, 0),
        ];
        let found = variadic(&object_with(&entries, &both, 4, 5)).map(|all| {
            all.into_iter()
                .map(|each| {
                    let exposed = each.exposed();
                    (each.name, each.entry, exposed)
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(
            found,
            Ok(vec![
                ("first".to_owned(), 0x1000, true),
                // `.text.first`'s 17 bytes, the next from a multiple of 16.
                ("second".to_owned(), 0x1020, false),
            ])
        );
        // Unrelocated, both entries are 0, in no section: none.
        assert_eq!(variadic(&object_with(&[], &both, 4, 5)), Ok(Vec::new()));
        // A table of another type that names `.debug_info` -- a symbol
        // table's first global, say -- relocates nothing.
        assert_eq!(
            variadic(&object_with(&entries, &both, 2, 5)),
            Ok(Vec::new())
        );
    }

    /// Verifies: REQ-BUILD-795. Technique: partition, boundary. Oracle:
    /// specification -- the x86-64 psABI's relocations (4.4).
    ///
    /// A relocation that cannot be applied is refused, never passed by: a
    /// table without addends, one linked to no symbol table, a type
    /// debugging information does not hold, a symbol the table has not or
    /// of a reserved section, a section past the file's, a place past its
    /// section, a value too wide for its place, an entry cut short.
    #[test]
    fn a_relocation_that_cannot_be_applied_is_refused() {
        let symbols = [(1, 0), (0xfff2, 0), (40, 0), (0xfff1, 0x1_0000_0000)];
        let refused = [
            (vec![(FIRST_ENTRY, 1, 1, 0)], 9, 5),
            (vec![(FIRST_ENTRY, 1, 1, 0)], 4, 4),
            (vec![(FIRST_ENTRY, 1, 1, 0)], 4, 99),
            (vec![(FIRST_ENTRY, 1, 2, 0)], 4, 5),
            (vec![(FIRST_ENTRY, 9, 1, 0)], 4, 5),
            (vec![(FIRST_ENTRY, 2, 1, 0)], 4, 5),
            (vec![(FIRST_ENTRY, 3, 1, 0)], 4, 5),
            (vec![(10_000, 1, 1, 0)], 4, 5),
            (vec![(u64::MAX, 1, 1, 0)], 4, 5),
            (vec![(6, 4, 10, 0)], 4, 5),
            (vec![(6, 4, 11, 0)], 4, 5),
        ];
        for (relocations, table, link) in refused {
            assert_eq!(
                variadic(&object_with(&relocations, &symbols, table, link)),
                Err(Error::DebugRelocation),
                "{relocations:?} {table} {link}"
            );
        }
        let mut cut = object_with(&[(FIRST_ENTRY, 1, 1, 0)], &symbols, 4, 5);
        let at = headers(&cut) + 6 * 64 + 0x20;
        cut[at..at + 8].copy_from_slice(&20u64.to_le_bytes());
        assert_eq!(variadic(&cut), Err(Error::DebugRelocation));
        // An object of another machine holds no code of this backend's.
        let mut foreign = object_with(&[], &symbols, 4, 5);
        foreign[0x12] = 0xb7;
        assert!(variadic(&foreign).is_err_and(Error::foreign));
    }
}

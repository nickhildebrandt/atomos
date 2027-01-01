// SPDX-License-Identifier: Apache-2.0

//! The ingress program's object, read as the loader loads it (decision
//! 0086, roadmap M5.159): the relocatable ELF file clang-19 makes of a BPF
//! program -- ELF-64, little-endian, `EM_BPF` -- by the System V ABI's
//! generic definition of ELF and the kernel's own description of BPF
//! objects (`Documentation/bpf/llvm_reloc.rst`).
//!
//! Its file header and its sections are read by the one reader of ELF,
//! `atomos_elf::relocatable`; the rest -- symbols, relocations, the maps
//! and the programs -- by what BPF's objects alone say, here.
//!
//! What the loader needs of it, and no more: each program -- an executable
//! section, one function -- with its instructions and the map each of its
//! map references names (`R_BPF_64_64` on a 64-bit immediate load); the
//! maps the `maps` section defines in the form libbpf named `struct
//! bpf_map_def`; and the licence. What it does not read, an object may not
//! have: global data, BTF and its CO-RE relocations, calls between
//! functions, a relocation of another kind -- each refused by what it is,
//! so that nothing in an object is passed over that the kernel would then
//! run without. The object the loader reads is the one the build pinned
//! (`layout::COMPILER`'s digest), and this reader holds it all the same to any
//! input: [`read`] reads one, purely, and the afl target
//! `fuzz/targets/read_xdp_object.rs` feeds it.

use std::collections::BTreeMap;

/// `EM_BPF`.
const MACHINE_BPF: u16 = 247;
/// The bytes of an ELF-64 symbol.
const SYMBOL: usize = 24;
/// The bytes of an ELF-64 relocation without an addend.
const RELOCATION: usize = 16;
/// The bytes of a BPF instruction.
const INSTRUCTION: usize = 8;
/// The bytes of `struct bpf_map_def`: five words.
const MAP_DEFINITION: usize = 20;

/// `SHT_NULL`.
const NULL: u32 = 0;
/// `SHT_PROGBITS`.
const PROGBITS: u32 = 1;
/// `SHT_SYMTAB`.
const SYMTAB: u32 = 2;
/// `SHT_STRTAB`.
const STRTAB: u32 = 3;
/// `SHT_REL`.
const REL: u32 = 9;
/// `SHT_LLVM_ADDRSIG`: LLVM's list of the symbols whose address is taken,
/// for a linker's identical-code folding; nothing a loader reads.
const LLVM_ADDRSIG: u32 = 0x6fff_4c03;
/// `SHF_EXECINSTR`.
const EXECUTABLE: u64 = 0x4;
/// `STT_FUNC`.
const FUNCTION: u8 = 2;
/// `R_BPF_64_64`: a 64-bit immediate load of a symbol's address.
const R_BPF_64_64: u32 = 1;
/// `BPF_LD | BPF_IMM | BPF_DW`: the first half of a 64-bit immediate load.
const LOAD_IMMEDIATE: u8 = 0x18;

/// The section of the maps' definitions.
const MAPS: &str = "maps";
/// The section of the licence, by the name libbpf gave it.
const LICENCE: &str = "license";

atomos_error::error! {
    /// What is no object the loader can load.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Not an ELF-64 relocatable file of little-endian BPF, or one whose
        /// sections cannot be read, as the one reader of ELF says.
        #[error(
            "the object is no little-endian ELF-64 relocatable file for BPF whose sections can be read"
        )]
        Elf(#[source] atomos_elf::Error),
        /// A header, section, symbol or string past the file's end, or out of
        /// its own section.
        #[error("the object's {0} lies outside the file")]
        Bounds(&'static str),
        /// A section of a kind the loader does not load.
        #[error(
            "the object's section `{0}` is of a kind no loader here reads: global data, BTF and debugging information are not loaded"
        )]
        Section(String),
        /// Not one symbol table, or one whose strings are no string table.
        #[error("the object has no one symbol table with its strings")]
        Symbols,
        /// A program section that is not one function.
        #[error("the object's program section `{0}` is not one function of its whole length")]
        Program(String),
        /// A map definition that is none.
        #[error("the object's map `{0}` is no `struct bpf_map_def` of the `maps` section")]
        Map(String),
        /// Two maps, or two programs, of one name.
        #[error("the object names `{0}` twice")]
        Twice(String),
        /// A relocation of another kind than a map's reference, or one that
        /// is not on a 64-bit immediate load of its program.
        #[error(
            "the object's relocation at byte {offset} of `{section}` is no map's reference the loader resolves"
        )]
        Relocation {
            /// The program section it is in.
            section: String,
            /// Its byte in the section.
            offset: u64,
        },
        /// A licence that is no string ended by its NUL.
        #[error("the object's licence is no string ended by its NUL")]
        Licence,
        /// A name that is no UTF-8, or longer than the kernel keeps one.
        #[error("the object's {0} has a name that is no UTF-8 or longer than 511 bytes")]
        Name(&'static str),
    }
}

/// A map as the object defines it, `struct bpf_map_def`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapDefinition {
    /// Its symbol's name.
    pub name: String,
    /// `type`, as `enum bpf_map_type` numbers it.
    pub kind: u32,
    /// `key_size`.
    pub key: u32,
    /// `value_size`.
    pub value: u32,
    /// `max_entries`.
    pub entries: u32,
    /// `map_flags`.
    pub flags: u32,
}

/// A reference of a program to a map: the 64-bit immediate load at an
/// instruction, which the loader makes the map's descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// The instruction's place in the program, in instructions.
    pub instruction: usize,
    /// The map's name.
    pub map: String,
}

/// A program of the object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    /// Its function's name.
    pub name: String,
    /// Its section's name, which says its type (`xdp`).
    pub section: String,
    /// Its instructions, each as the machine's order reads its eight bytes.
    pub instructions: Vec<u64>,
    /// Each reference to a map, in the order of its instructions.
    pub references: Vec<Reference>,
}

/// The object: its programs, its maps and its licence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Each program, in the order of its sections.
    pub programs: Vec<Program>,
    /// Each map, in the order of its definitions.
    pub maps: Vec<MapDefinition>,
    /// The licence the kernel is told, without its NUL.
    pub licence: String,
}

atomos_error::error! {
    /// A map's reference that is none: no map of the name was given a
    /// descriptor, or no load of 64 bits is where the reference is.
    #[error("the program's reference to the map `{0}` is to no descriptor or no load of 64 bits")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unresolved(pub String);
}

impl Program {
    /// Its instructions with each map reference made the map's descriptor,
    /// as `descriptor` gives it by the map's name: the load's source
    /// register `BPF_PSEUDO_MAP_FD`, its immediate the descriptor, and the
    /// second half's immediate nought.
    ///
    /// # Errors
    ///
    /// [`Unresolved`] for a map `descriptor` gives none of, or a reference
    /// with no two instructions where it is.
    pub fn relocated(
        &self,
        descriptor: impl Fn(&str) -> Option<u32>,
    ) -> Result<Vec<u64>, Unresolved> {
        /// `BPF_PSEUDO_MAP_FD`, in the source register's nibble.
        const PSEUDO_MAP_FD: u64 = 1 << 12;
        let mut instructions = self.instructions.clone();
        for reference in &self.references {
            let unresolved = || Unresolved(reference.map.clone());
            let fd = descriptor(&reference.map).ok_or_else(unresolved)?;
            let [first, second] = instructions
                .get_mut(reference.instruction..)
                .and_then(<[u64]>::first_chunk_mut::<2>)
                .ok_or_else(unresolved)?;
            *first = (*first & 0x0000_0000_0000_0fff) | PSEUDO_MAP_FD | (u64::from(fd) << 32);
            *second &= 0x0000_0000_ffff_ffff;
        }
        Ok(instructions)
    }
}

/// The bytes at `at` of `bytes`, `N` of them.
fn bytes<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    bytes(data, at).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    bytes(data, at).map(u32::from_le_bytes)
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    bytes(data, at).map(u64::from_le_bytes)
}

/// A section, by its header's fields the reader needs.
#[derive(Debug, Clone)]
struct Section<'a> {
    name: String,
    kind: u32,
    flags: u64,
    link: u32,
    info: u32,
    /// Its bytes; none for a section without any in the file.
    data: &'a [u8],
}

/// The longest name the reader takes, its NUL not counted: the longest
/// the kernel keeps of a symbol (`KSYM_NAME_LEN`, 512 with its NUL). No
/// object of BPF's has a longer one, and the bound keeps every look for a
/// name's end short, however many names point into one long string.
const NAME: usize = 511;

/// The NUL-ended string at `at` of the string table `table`.
fn string(table: &[u8], at: u32, what: &'static str) -> Result<String, Error> {
    let start = usize::try_from(at).map_err(|_| Error::Bounds(what))?;
    let rest = table.get(start..).ok_or(Error::Bounds(what))?;
    let too_long = rest.len() > NAME;
    let end = rest
        .iter()
        .take(NAME + 1)
        .position(|byte| *byte == 0)
        .ok_or(if too_long {
            Error::Name(what)
        } else {
            Error::Bounds(what)
        })?;
    named(&rest[..end], what)
}

/// The name `name` as text: UTF-8, of [`NAME`] bytes at the most.
fn named(name: &[u8], what: &'static str) -> Result<String, Error> {
    if name.len() > NAME {
        return Err(Error::Name(what));
    }
    String::from_utf8(name.to_vec()).map_err(|_| Error::Name(what))
}

/// A number of the file as a place in it.
fn place(number: u64, what: &'static str) -> Result<usize, Error> {
    usize::try_from(number).map_err(|_| Error::Bounds(what))
}

/// The sections of `data`, each with its name and its bytes, as the one
/// reader of ELF reads a relocatable object for BPF.
fn sections(data: &[u8]) -> Result<Vec<Section<'_>>, Error> {
    atomos_elf::relocatable(data, MACHINE_BPF)
        .map_err(Error::Elf)?
        .into_iter()
        .map(|section| {
            Ok(Section {
                name: named(section.name, "section names")?,
                kind: section.kind,
                flags: section.flags,
                link: section.link,
                info: section.info,
                // The reader read every section's bytes from the file.
                data: section.bytes.unwrap_or_default(),
            })
        })
        .collect()
}

/// A symbol of the table.
#[derive(Debug, Clone)]
struct Symbol {
    name: String,
    kind: u8,
    section: usize,
    value: u64,
    size: u64,
}

/// The symbols of the one symbol table of `sections`.
fn symbols(sections: &[Section<'_>]) -> Result<Vec<Symbol>, Error> {
    let mut tables = sections.iter().filter(|section| section.kind == SYMTAB);
    let (Some(table), None) = (tables.next(), tables.next()) else {
        return Err(Error::Symbols);
    };
    let names = usize::try_from(table.link)
        .ok()
        .and_then(|link| sections.get(link))
        .filter(|section| section.kind == STRTAB)
        .ok_or(Error::Symbols)?;
    if !table.data.len().is_multiple_of(SYMBOL) {
        return Err(Error::Bounds("symbol table"));
    }
    table
        .data
        .as_chunks::<SYMBOL>()
        .0
        .iter()
        .map(|each| {
            Ok(Symbol {
                name: string(names.data, u32_at(each, 0).unwrap_or(0), "symbols")?,
                kind: each[4] & 0xf,
                section: usize::from(u16_at(each, 6).unwrap_or(0)),
                value: u64_at(each, 8).unwrap_or(0),
                size: u64_at(each, 16).unwrap_or(0),
            })
        })
        .collect()
}

/// The object `data` is, as the loader loads it.
///
/// # Errors
///
/// [`Error`] where it is not one: no ELF-64 relocatable file of
/// little-endian BPF, a part outside the file, a section the loader does
/// not load, no one symbol table, a program that is not one function, a
/// map that is no definition, a relocation that is no map's reference, or
/// a licence that is no string.
pub fn read(data: &[u8]) -> Result<Object, Error> {
    let sections = sections(data)?;
    let symbols = symbols(&sections)?;
    let mut maps_section = None;
    let mut licence = None;
    let mut program_sections = Vec::new();
    let mut relocations = Vec::new();
    for (index, section) in sections.iter().enumerate() {
        match section.kind {
            NULL | SYMTAB | STRTAB | LLVM_ADDRSIG => {}
            REL => relocations.push(section),
            PROGBITS if section.flags & EXECUTABLE != 0 => {
                if !section.data.is_empty() {
                    program_sections.push(index);
                }
            }
            PROGBITS if section.name == MAPS => maps_section = Some(index),
            PROGBITS if section.name == LICENCE => licence = Some(section.data),
            _ => return Err(Error::Section(section.name.clone())),
        }
    }
    // A relocation of a section that is no program: of data, which no
    // loader here resolves.
    if let Some(relocation) = relocations.iter().find(|relocation| {
        !usize::try_from(relocation.info).is_ok_and(|index| program_sections.contains(&index))
    }) {
        return Err(Error::Section(relocation.name.clone()));
    }
    // Relocations whose symbols are not the one symbol table's.
    let table = sections.iter().position(|section| section.kind == SYMTAB);
    if relocations
        .iter()
        .any(|relocation| usize::try_from(relocation.link).ok() != table)
    {
        return Err(Error::Symbols);
    }
    let licence = licence
        .and_then(|bytes| {
            bytes
                .split(|byte| *byte == 0)
                .next()
                .filter(|_| bytes.contains(&0))
        })
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(Error::Licence)?
        .to_owned();
    let maps = definitions(&sections, &symbols, maps_section)?;
    let mut programs = Vec::new();
    for index in program_sections {
        let section = &sections[index];
        let mut functions = symbols
            .iter()
            .filter(|symbol| symbol.section == index && symbol.kind == FUNCTION);
        let function = match (functions.next(), functions.next()) {
            (Some(function), None)
                if function.value == 0
                    && usize::try_from(function.size) == Ok(section.data.len())
                    && section.data.len().is_multiple_of(INSTRUCTION) =>
            {
                function
            }
            _ => return Err(Error::Program(section.name.clone())),
        };
        let instructions: Vec<u64> = section
            .data
            .as_chunks::<INSTRUCTION>()
            .0
            .iter()
            .map(|each| u64_at(each, 0).unwrap_or(0))
            .collect();
        let mut references = Vec::new();
        for relocation in relocations
            .iter()
            .filter(|relocation| usize::try_from(relocation.info) == Ok(index))
        {
            references.extend(referenced(
                section,
                relocation,
                &symbols,
                (&maps, maps_section),
                &instructions,
            )?);
        }
        references.sort_by_key(|reference| reference.instruction);
        if programs
            .iter()
            .any(|program: &Program| program.name == function.name)
        {
            return Err(Error::Twice(function.name.clone()));
        }
        programs.push(Program {
            name: function.name.clone(),
            section: section.name.clone(),
            instructions,
            references,
        });
    }
    Ok(Object {
        programs,
        maps,
        licence,
    })
}

/// The maps the section `maps` defines, by its symbols.
fn definitions(
    sections: &[Section<'_>],
    symbols: &[Symbol],
    maps: Option<usize>,
) -> Result<Vec<MapDefinition>, Error> {
    let Some(index) = maps else {
        return Ok(Vec::new());
    };
    let section = &sections[index];
    let mut defined: BTreeMap<u64, MapDefinition> = BTreeMap::new();
    for symbol in symbols.iter().filter(|symbol| symbol.section == index) {
        let at = place(symbol.value, "maps")?;
        let definition = (usize::try_from(symbol.size) == Ok(MAP_DEFINITION)
            && at.is_multiple_of(4))
        .then(|| bytes::<MAP_DEFINITION>(section.data, at))
        .flatten()
        .ok_or_else(|| Error::Map(symbol.name.clone()))?;
        let word = |index: usize| u32_at(&definition, index * 4).unwrap_or(0);
        if defined.values().any(|map| map.name == symbol.name)
            || defined.contains_key(&symbol.value)
        {
            return Err(Error::Twice(symbol.name.clone()));
        }
        defined.insert(
            symbol.value,
            MapDefinition {
                name: symbol.name.clone(),
                kind: word(0),
                key: word(1),
                value: word(2),
                entries: word(3),
                flags: word(4),
            },
        );
    }
    Ok(defined.into_values().collect())
}

/// The map references the relocation section `relocations` makes in the
/// program `section`, each a 64-bit immediate load of a map's symbol: a
/// symbol of the maps' section, at the index `maps` gives with the maps.
fn referenced(
    section: &Section<'_>,
    relocations: &Section<'_>,
    symbols: &[Symbol],
    (maps, maps_section): (&[MapDefinition], Option<usize>),
    instructions: &[u64],
) -> Result<Vec<Reference>, Error> {
    if !relocations.data.len().is_multiple_of(RELOCATION) {
        return Err(Error::Bounds("relocations"));
    }
    relocations
        .data
        .as_chunks::<RELOCATION>()
        .0
        .iter()
        .map(|each| {
            let offset = u64_at(each, 0).unwrap_or(0);
            let information = u64_at(each, 8).unwrap_or(0);
            let refused = || Error::Relocation {
                section: section.name.clone(),
                offset,
            };
            let kind = u32::try_from(information & 0xffff_ffff).map_err(|_| refused())?;
            let symbol = usize::try_from(information >> 32)
                .ok()
                .and_then(|index| symbols.get(index))
                .ok_or_else(refused)?;
            let instruction = usize::try_from(offset)
                .ok()
                .filter(|offset| offset.is_multiple_of(INSTRUCTION))
                .map(|offset| offset / INSTRUCTION)
                .ok_or_else(refused)?;
            let is_load = instructions
                .get(instruction)
                .is_some_and(|first| first.to_le_bytes()[0] == LOAD_IMMEDIATE)
                && instruction + 1 < instructions.len();
            let is_map = Some(symbol.section) == maps_section
                && maps.iter().any(|map| map.name == symbol.name);
            if kind != R_BPF_64_64 || !is_load || !is_map {
                return Err(refused());
            }
            Ok(Reference {
                instruction,
                map: symbol.name.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_elf::Error as ElfError;
    use proptest::prelude::*;

    use super::{Error, MapDefinition, Program, Reference, Unresolved, read};

    /// An object as clang writes one: its header, sections and their
    /// headers, built from parts so that each test changes one.
    #[derive(Debug, Clone)]
    pub(crate) struct Built {
        /// Each section: its name, its type, its flags, its link, its info
        /// and its bytes.
        sections: Vec<(String, u32, u64, u32, u32, Vec<u8>)>,
        machine: u16,
    }

    /// `r0 = 2; exit`, preceded by a load of a map's address and a call.
    const PROGRAM: [u64; 5] = [
        0x0000_0000_0000_1118, // r1 = map (first half)
        0x0000_0000_0000_0000, // (second half)
        0x0000_0001_0000_0085, // call 1
        0x0000_0002_0000_00b7, // r0 = 2
        0x0000_0000_0000_0095, // exit
    ];

    fn symbol(name: u32, info: u8, section: u16, value: u64, size: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&name.to_le_bytes());
        bytes.push(info);
        bytes.push(0);
        bytes.extend_from_slice(&section.to_le_bytes());
        bytes.extend_from_slice(&value.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes
    }

    fn relocation(offset: u64, symbol: u64, kind: u64) -> Vec<u8> {
        let mut bytes = offset.to_le_bytes().to_vec();
        bytes.extend_from_slice(&((symbol << 32) | kind).to_le_bytes());
        bytes
    }

    fn map_definition(words: [u32; 5]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    impl Built {
        /// One program `xdp` of `PROGRAM` that loads the map `counts`, a
        /// hash map of four-byte keys and eight-byte values, under the
        /// licence `Apache-2.0`.
        pub(crate) fn new() -> Self {
            Self::of("atomos_test", "xdp", &[("counts", [1, 4, 8, 64, 0])])
        }

        /// One program `program` of `PROGRAM` in the section `section`,
        /// whose first instruction loads the first of `maps` -- each a
        /// name and its definition's five words -- under the licence
        /// `Apache-2.0`, laid out as clang-19 lays the ingress program's
        /// out: `.strtab`, an empty `.text`, the program, its relocations,
        /// `maps`, `license`, the address list, the symbols and their
        /// strings.
        pub(crate) fn of(program: &str, section: &str, maps: &[(&str, [u32; 5])]) -> Self {
            let mut strings = vec![0_u8];
            let mut name = |text: &str| {
                let at = u32::try_from(strings.len()).expect("short");
                strings.extend_from_slice(text.as_bytes());
                strings.push(0);
                at
            };
            let mut symbols = symbol(0, 0, 0, 0, 0);
            symbols.extend(symbol(name(program), 0x12, 3, 0, 40));
            let mut definitions = Vec::new();
            for (index, (map, words)) in maps.iter().enumerate() {
                let at = u64::try_from(index * 20).expect("small");
                symbols.extend(symbol(name(map), 0x11, 5, at, 20));
                definitions.extend(map_definition(*words));
            }
            symbols.extend(symbol(name("licence"), 0x11, 6, 0, 11));
            Self {
                machine: 247,
                sections: vec![
                    (String::new(), 0, 0, 0, 0, Vec::new()),
                    (".strtab".to_owned(), 3, 0, 0, 0, Vec::new()),
                    (".text".to_owned(), 1, 0x6, 0, 0, Vec::new()),
                    (
                        section.to_owned(),
                        1,
                        0x6,
                        0,
                        0,
                        PROGRAM.iter().flat_map(|each| each.to_le_bytes()).collect(),
                    ),
                    (format!(".rel{section}"), 9, 0x40, 8, 3, relocation(0, 2, 1)),
                    ("maps".to_owned(), 1, 0x3, 0, 0, definitions),
                    ("license".to_owned(), 1, 0x3, 0, 0, b"Apache-2.0\0".to_vec()),
                    (
                        ".llvm_addrsig".to_owned(),
                        0x6fff_4c03,
                        0x8000_0000,
                        8,
                        0,
                        vec![2],
                    ),
                    (".symtab".to_owned(), 2, 0, 9, 2, symbols),
                    (".strtab-symbols".to_owned(), 3, 0, 0, 0, strings),
                ],
            }
        }

        /// Its bytes: the header, each section's bytes, then the headers.
        pub(crate) fn bytes(&self) -> Vec<u8> {
            let mut names = vec![0_u8];
            let mut name_at = Vec::new();
            for (name, ..) in &self.sections {
                if name.is_empty() {
                    name_at.push(0_u32);
                } else {
                    name_at.push(u32::try_from(names.len()).expect("short"));
                    names.extend_from_slice(name.as_bytes());
                    names.push(0);
                }
            }
            let mut sections = self.sections.clone();
            sections[1].5.clone_from(&names);
            // The symbols' strings are the table the symbol table links.
            let mut body = Vec::new();
            let mut placed = Vec::new();
            for (_, _, _, _, _, data) in &sections {
                placed.push((64 + body.len(), data.len()));
                body.extend_from_slice(data);
            }
            let table = 64 + body.len();
            let mut bytes = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
            bytes.extend_from_slice(&1_u16.to_le_bytes());
            bytes.extend_from_slice(&self.machine.to_le_bytes());
            bytes.extend_from_slice(&1_u32.to_le_bytes());
            bytes.extend_from_slice(&0_u64.to_le_bytes());
            bytes.extend_from_slice(&0_u64.to_le_bytes());
            bytes.extend_from_slice(&(table as u64).to_le_bytes());
            bytes.extend_from_slice(&0_u32.to_le_bytes());
            bytes.extend_from_slice(&64_u16.to_le_bytes());
            bytes.extend_from_slice(&0_u16.to_le_bytes());
            bytes.extend_from_slice(&0_u16.to_le_bytes());
            bytes.extend_from_slice(&64_u16.to_le_bytes());
            bytes.extend_from_slice(&u16::try_from(sections.len()).expect("few").to_le_bytes());
            bytes.extend_from_slice(&1_u16.to_le_bytes());
            bytes.extend_from_slice(&body);
            for (index, (_, kind, flags, link, info, _)) in sections.iter().enumerate() {
                let (offset, size) = placed[index];
                bytes.extend_from_slice(&name_at[index].to_le_bytes());
                bytes.extend_from_slice(&kind.to_le_bytes());
                bytes.extend_from_slice(&flags.to_le_bytes());
                bytes.extend_from_slice(&0_u64.to_le_bytes());
                bytes.extend_from_slice(&(offset as u64).to_le_bytes());
                bytes.extend_from_slice(&(size as u64).to_le_bytes());
                bytes.extend_from_slice(&link.to_le_bytes());
                bytes.extend_from_slice(&info.to_le_bytes());
                bytes.extend_from_slice(&8_u64.to_le_bytes());
                bytes.extend_from_slice(&0_u64.to_le_bytes());
            }
            bytes
        }

        fn section(&mut self, name: &str) -> &mut (String, u32, u64, u32, u32, Vec<u8>) {
            self.sections
                .iter_mut()
                .find(|section| section.0 == name)
                .expect("a section of the name")
        }
    }

    #[test]
    fn an_object_is_read_with_its_program_its_maps_and_its_licence() {
        let object = read(&Built::new().bytes()).expect("an object");
        assert_eq!(object.licence, "Apache-2.0");
        assert_eq!(
            object.maps,
            [MapDefinition {
                name: "counts".to_owned(),
                kind: 1,
                key: 4,
                value: 8,
                entries: 64,
                flags: 0,
            }]
        );
        assert_eq!(object.programs.len(), 1);
        let program = &object.programs[0];
        assert_eq!(
            (program.name.as_str(), program.section.as_str()),
            ("atomos_test", "xdp")
        );
        assert_eq!(program.instructions, PROGRAM);
        assert_eq!(
            program.references,
            [Reference {
                instruction: 0,
                map: "counts".to_owned()
            }]
        );
    }

    #[test]
    fn a_reference_is_made_the_map_s_descriptor() {
        let object = read(&Built::new().bytes()).expect("an object");
        let program = &object.programs[0];
        let relocated = program
            .relocated(|map| (map == "counts").then_some(7))
            .expect("resolved");
        // The source register BPF_PSEUDO_MAP_FD, the immediate the
        // descriptor; the destination register r1 kept.
        assert_eq!(relocated[0], 0x0000_0007_0000_1118);
        assert_eq!(relocated[1], 0);
        assert_eq!(relocated[2..], PROGRAM[2..]);
        assert_eq!(
            program.relocated(|_| None),
            Err(Unresolved("counts".to_owned()))
        );
        assert_eq!(
            Unresolved("counts".to_owned()).to_string(),
            "the program's reference to the map `counts` is to no descriptor or no load of 64 bits"
        );
        // A load already written, made again: the halves' old immediates
        // and source register replaced.
        let again = Program {
            instructions: vec![0xffff_ffff_0000_f118, 0xffff_ffff_0000_0000],
            ..program.clone()
        };
        assert_eq!(
            again.relocated(|_| Some(3)).expect("resolved"),
            [0x0000_0003_0000_1118, 0]
        );
        // A reference at the program's last instruction, or past it: no
        // load of 64 bits there.
        for instruction in [1, 2] {
            let past = Program {
                references: vec![Reference {
                    instruction,
                    map: "counts".to_owned(),
                }],
                ..again.clone()
            };
            assert_eq!(
                past.relocated(|_| Some(3)),
                Err(Unresolved("counts".to_owned()))
            );
        }
    }

    #[test]
    fn an_object_with_no_maps_defines_none() {
        // The section of the maps an address list, which the reader passes
        // over, and no relocation.
        let mut built = Built::new();
        built.section("maps").1 = 0x6fff_4c03;
        built.section(".relxdp").5 = Vec::new();
        let object = read(&built.bytes()).expect("an object");
        assert_eq!(object.maps, []);
        assert_eq!(object.programs[0].references, []);
    }

    #[test]
    fn what_is_no_bpf_relocatable_file_is_refused_by_what_it_is() {
        let good = Built::new().bytes();
        for (at, byte, said) in [
            (0, b'x', ElfError::NotElf),
            (4, 1, ElfError::Not64Bit),
            (5, 2, ElfError::BigEndian),
            (6, 2, ElfError::NotCurrentVersion),
            (20, 2, ElfError::NotCurrentVersion),
            (16, 2, ElfError::NotRelocatable),
            (58, 40, ElfError::SectionHeaderSize),
        ] {
            let mut bytes = good.clone();
            bytes[at] = byte;
            assert_eq!(read(&bytes), Err(Error::Elf(said)), "{said}");
        }
        let mut built = Built::new();
        built.machine = 62;
        assert_eq!(
            read(&built.bytes()),
            Err(Error::Elf(ElfError::OtherMachine))
        );
        assert_eq!(read(&good[..63]), Err(Error::Elf(ElfError::HeaderCut)));
        assert_eq!(
            read(&good[..good.len() - 1]),
            Err(Error::Elf(ElfError::SectionsOutside))
        );
        let mut far = good.clone();
        far[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(read(&far), Err(Error::Elf(ElfError::SectionsOutside)));
        // A section's bytes past the file.
        // The size of `license`, the fourth header from the end.
        let mut past = good.clone();
        let at = past.len() - 4 * 64 + 32;
        past[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(read(&past), Err(Error::Elf(ElfError::SectionOutside)));
    }

    /// A section's name is held to what the kernel keeps of a name, as a
    /// symbol's is: UTF-8, of 511 bytes at the most.
    #[test]
    fn a_section_s_name_is_held_to_what_the_kernel_keeps_of_a_name() {
        let mut built = Built::new();
        built.section(".text").0 = "t".repeat(511);
        assert_eq!(read(&built.bytes()), read(&Built::new().bytes()));
        let mut built = Built::new();
        built.section(".text").0 = "t".repeat(512);
        assert_eq!(read(&built.bytes()), Err(Error::Name("section names")));
        let mut bytes = Built::new().bytes();
        let at = bytes
            .windows(6)
            .position(|window| window == b"\0.text")
            .expect("the name in the table of names")
            + 1;
        bytes[at] = 0xff;
        assert_eq!(read(&bytes), Err(Error::Name("section names")));
    }

    #[test]
    fn a_section_the_loader_does_not_load_is_refused_by_its_name() {
        for (name, kind, flags) in [
            (".rodata", 1, 0x2),
            (".data", 1, 0x3),
            (".bss", 8, 0x3),
            (".BTF", 1, 0),
            (".BTF.ext", 1, 0),
            (".rela.xdp", 4, 0),
        ] {
            let mut built = Built::new();
            built
                .sections
                .push((name.to_owned(), kind, flags, 0, 0, vec![0; 8]));
            assert_eq!(
                read(&built.bytes()),
                Err(Error::Section(name.to_owned())),
                "{name}"
            );
        }
        // Relocations of a section that is no program: of data.
        let mut built = Built::new();
        built.section(".relxdp").4 = 5;
        assert_eq!(
            read(&built.bytes()),
            Err(Error::Section(".relxdp".to_owned()))
        );
    }

    #[test]
    fn a_program_that_is_not_one_function_of_its_length_is_refused() {
        let mut built = Built::new();
        // A second function in the program's section: a call between
        // functions, which no loader here links.
        let mut symbols = built.section(".symtab").5.clone();
        symbols.extend(super::tests::symbol(8, 0x12, 3, 16, 24));
        built.section(".symtab").5 = symbols;
        assert_eq!(read(&built.bytes()), Err(Error::Program("xdp".to_owned())));
        // A function shorter than its section.
        let mut built = Built::new();
        built.section("xdp").5.extend_from_slice(&[0; 8]);
        assert_eq!(read(&built.bytes()), Err(Error::Program("xdp".to_owned())));
        // Two programs of one name.
        let mut built = Built::new();
        let mut second = built.section("xdp").clone();
        second.0 = "xdp/second".to_owned();
        built.sections.push(second);
        let mut symbols = built.section(".symtab").5.clone();
        symbols.extend(super::tests::symbol(1, 0x12, 10, 0, 40));
        built.section(".symtab").5 = symbols;
        assert_eq!(
            read(&built.bytes()),
            Err(Error::Twice("atomos_test".to_owned()))
        );
        // Code in `.text`: a function no symbol makes the program.
        let mut built = Built::new();
        built.section(".text").5 = vec![0x95, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            read(&built.bytes()),
            Err(Error::Program(".text".to_owned()))
        );
    }

    #[test]
    fn a_relocation_that_is_no_map_s_reference_is_refused_where_it_is() {
        for (relocation, offset) in [
            // Another kind: R_BPF_64_32, a call's.
            (relocation(0, 2, 10), 0),
            // Not on an instruction's start.
            (relocation(4, 2, 1), 4),
            // On a call, no immediate load.
            (relocation(16, 2, 1), 16),
            // On the program's last instruction: no second half.
            (relocation(32, 2, 1), 32),
            // Past the program.
            (relocation(800, 2, 1), 800),
            // Of the program's own symbol, no map.
            (relocation(0, 1, 1), 0),
            // Of a symbol the table does not have.
            (relocation(0, 99, 1), 0),
        ] {
            let mut built = Built::new();
            built.section(".relxdp").5 = relocation;
            assert_eq!(
                read(&built.bytes()),
                Err(Error::Relocation {
                    section: "xdp".to_owned(),
                    offset
                }),
                "{offset}"
            );
        }
        let mut built = Built::new();
        built.section(".relxdp").5.push(0);
        assert_eq!(read(&built.bytes()), Err(Error::Bounds("relocations")));
        // Of a symbol of a map's name outside the maps' section: the
        // licence's, at symbol 4 (`counts` is at 13 of the strings).
        let mut built = Built::new();
        built
            .section(".symtab")
            .5
            .extend(super::tests::symbol(13, 0x11, 6, 0, 4));
        built.section(".relxdp").5 = relocation(0, 4, 1);
        assert_eq!(
            read(&built.bytes()),
            Err(Error::Relocation {
                section: "xdp".to_owned(),
                offset: 0
            })
        );
        // Relocations whose symbols are another table's.
        let mut built = Built::new();
        built.section(".relxdp").3 = 1;
        assert_eq!(read(&built.bytes()), Err(Error::Symbols));
    }

    #[test]
    fn a_map_that_is_no_definition_and_a_name_given_twice_are_refused() {
        // A symbol of another size than `struct bpf_map_def`.
        let mut built = Built::new();
        let mut symbols = built.section(".symtab").5.clone();
        symbols[2 * 24 + 16..2 * 24 + 24].copy_from_slice(&24_u64.to_le_bytes());
        built.section(".symtab").5 = symbols;
        assert_eq!(read(&built.bytes()), Err(Error::Map("counts".to_owned())));
        // Past the section's end.
        let mut built = Built::new();
        built.section("maps").5.truncate(16);
        assert_eq!(read(&built.bytes()), Err(Error::Map("counts".to_owned())));
        // Two symbols at one definition.
        let mut built = Built::new();
        let mut symbols = built.section(".symtab").5.clone();
        symbols.extend(super::tests::symbol(20, 0x11, 5, 0, 20));
        built.section(".symtab").5 = symbols;
        assert_eq!(
            read(&built.bytes()),
            Err(Error::Twice("licence".to_owned()))
        );
    }

    #[test]
    fn a_licence_and_the_symbols_are_held_to_their_form() {
        let mut built = Built::new();
        built.section("license").5 = b"Apache-2.0".to_vec();
        assert_eq!(read(&built.bytes()), Err(Error::Licence));
        let mut built = Built::new();
        built.section("license").5 = b"\xff\0".to_vec();
        assert_eq!(read(&built.bytes()), Err(Error::Licence));
        // No licence: its section an address list, which the reader passes
        // over.
        let mut built = Built::new();
        built.section("license").1 = 0x6fff_4c03;
        assert_eq!(read(&built.bytes()), Err(Error::Licence));
        // No symbol table, or two.
        let mut built = Built::new();
        built.section(".symtab").1 = 1;
        assert_eq!(read(&built.bytes()), Err(Error::Symbols));
        let mut built = Built::new();
        let table = built.section(".symtab").clone();
        built.sections.push(table);
        assert_eq!(read(&built.bytes()), Err(Error::Symbols));
        // Symbols whose strings are no string table, or not whole.
        let mut built = Built::new();
        built.section(".symtab").3 = 3;
        assert_eq!(read(&built.bytes()), Err(Error::Symbols));
        let mut built = Built::new();
        built.section(".symtab").5.push(0);
        assert_eq!(read(&built.bytes()), Err(Error::Bounds("symbol table")));
        let mut built = Built::new();
        built.section(".strtab-symbols").5 = b"\0counts".to_vec();
        assert_eq!(read(&built.bytes()), Err(Error::Bounds("symbols")));
        let mut built = Built::new();
        built.section(".strtab-symbols").5 = b"\0co\xffts\0atomos_test\0licence\0".to_vec();
        assert_eq!(read(&built.bytes()), Err(Error::Name("symbols")));
        // A name longer than the kernel keeps one, ended or not.
        for ended in [true, false] {
            let mut built = Built::new();
            let mut strings = b"\0".to_vec();
            strings.resize(1 + 512, b'a');
            if ended {
                strings.push(0);
            }
            built.section(".strtab-symbols").5 = strings;
            assert_eq!(read(&built.bytes()), Err(Error::Name("symbols")));
        }
    }

    #[test]
    fn each_refusal_says_what_the_object_is_not() {
        assert_eq!(
            Error::Elf(ElfError::OtherMachine).to_string(),
            "the object is no little-endian ELF-64 relocatable file for BPF whose sections can be \
             read"
        );
        assert_eq!(
            atomos_error::said(&Error::Elf(ElfError::OtherMachine)),
            "the object is no little-endian ELF-64 relocatable file for BPF whose sections can be \
             read: it is not for the machine asked for"
        );
        assert_eq!(
            Error::Bounds("relocations").to_string(),
            "the object's relocations lies outside the file"
        );
        assert_eq!(
            Error::Section(".BTF".to_owned()).to_string(),
            "the object's section `.BTF` is of a kind no loader here reads: global data, BTF and \
             debugging information are not loaded"
        );
        assert_eq!(
            Error::Symbols.to_string(),
            "the object has no one symbol table with its strings"
        );
        assert_eq!(
            Error::Program("xdp".to_owned()).to_string(),
            "the object's program section `xdp` is not one function of its whole length"
        );
        assert_eq!(
            Error::Map("counts".to_owned()).to_string(),
            "the object's map `counts` is no `struct bpf_map_def` of the `maps` section"
        );
        assert_eq!(
            Error::Twice("counts".to_owned()).to_string(),
            "the object names `counts` twice"
        );
        assert_eq!(
            Error::Relocation {
                section: "xdp".to_owned(),
                offset: 8
            }
            .to_string(),
            "the object's relocation at byte 8 of `xdp` is no map's reference the loader resolves"
        );
        assert_eq!(
            Error::Licence.to_string(),
            "the object's licence is no string ended by its NUL"
        );
        assert_eq!(
            Error::Name("symbols").to_string(),
            "the object's symbols has a name that is no UTF-8 or longer than 511 bytes"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_reader_takes_any_input_without_a_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = read(&data);
        }

        #[test]
        fn an_object_with_any_byte_changed_is_read_or_refused_without_a_panic(
            at in 0..1000_usize,
            byte in any::<u8>(),
        ) {
            let mut bytes = Built::new().bytes();
            let at = at % bytes.len();
            bytes[at] = byte;
            let _ = read(&bytes);
        }
    }
}

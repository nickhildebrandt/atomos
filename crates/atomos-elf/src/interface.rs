// SPDX-License-Identifier: Apache-2.0

//! What a linker reads of a shared library when it links a program or
//! another library against it: its interface, and nothing of its code.
//!
//! A linker given a shared library reads its dynamic section and its
//! dynamic symbols, never its code: its own name (`DT_SONAME`), which the
//! program then needs it by; the libraries it needs (`DT_NEEDED`) and where
//! it says to look for them (`DT_RUNPATH`, `DT_RPATH`), which BFD follows to
//! find what they need in turn; the versions it defines and requires, which
//! a reference is bound at; every symbol it defines for another object,
//! with its version, type, binding and visibility -- and, of every symbol
//! but a function, the size and alignment a program's copy of it is given,
//! which lld and BFD take from the symbol's size, the lowest set bit of its
//! address and its section's alignment (lld's `SharedFile::parse` and
//! `getAlignment`); which of its definitions share one address, since a
//! linker that copies a data object into a program redirects every alias of
//! it to the copy (lld's `getSymbolsAt`: glibc's `environ` and
//! `__environ`); and every symbol it takes from another object, since a
//! linker exports from a program what a library it links takes from it.
//!
//! A program linked against two builds of a library whose interfaces are
//! equal is the same bytes; that is what makes an artefact's interface
//! digest a sound key for what links against it (02-recipekeys, the base's
//! key). Whatever else is unsure is in the interface: the order of the
//! symbol table as the library has it, an address shared by two functions.
//! A doubt costs a rebuild, never a wrong key.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use super::image::Image;
use super::{
    Binding, Definition, Error, Kind, Loadable, Object, Requirement, Symbol, Version, Visibility,
    symbols, views_agree,
};

/// A shared library's interface to a linker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// Its own name (`DT_SONAME`).
    pub soname: Option<String>,
    /// The libraries it needs, in its order.
    pub needed: Vec<String>,
    /// Where it says to look for what it needs (`DT_RUNPATH`).
    pub runpath: Option<Vec<String>>,
    /// Where it says to look for what it and what it loads need
    /// (`DT_RPATH`).
    pub rpath: Option<Vec<String>>,
    /// The versions it defines.
    pub definitions: Vec<Definition>,
    /// The versions it requires, by library.
    pub requirements: Vec<Requirement>,
    /// What it defines for another object, in its table's order.
    pub defined: Vec<Exported>,
    /// Which of [`Interface::defined`] share one address in one section:
    /// each group of two or more, by their indices, in the order of their
    /// first member.
    pub aliases: Vec<Vec<usize>>,
    /// What it takes from another object, in its table's order.
    pub undefined: Vec<Imported>,
}

/// A symbol a library defines, as a linker reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    /// Its name.
    pub name: String,
    /// Its version, where it has one.
    pub version: Option<Version>,
    /// What it is.
    pub kind: Kind,
    /// How it binds.
    pub binding: Binding,
    /// Who may see it.
    pub visibility: Visibility,
    /// Of anything but a function, what a program's copy of it is given;
    /// none of a function, whose size is its code's.
    pub copied: Option<Copied>,
}

/// What a program's copy of a library's data object is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copied {
    /// Its size in bytes.
    pub size: u64,
    /// Its alignment: the lowest set bit of its address where it has one,
    /// bounded by its section's alignment where its section is known; 0
    /// where neither bounds it (lld's `getAlignment`).
    pub alignment: u64,
}

/// A symbol a library takes from another object, as a linker reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    /// Its name.
    pub name: String,
    /// The version it requires, where it requires one.
    pub version: Option<Version>,
    /// What it is.
    pub kind: Kind,
    /// How it binds.
    pub binding: Binding,
}

/// The interface of `binary` to a linker, where it is a shared library
/// ([`library`](super::library)); none for a program.
///
/// # Errors
///
/// As [`read`](super::read) for what is no program for this machine, and
/// the errors of [`symbols()`](super::symbols()) and of its section headers
/// for tables that cannot be read;
/// [`Error::ViewsApart`] for a library whose section headers, which a
/// linker reads it by, place a dynamic table elsewhere than its program
/// headers, which this reader reads it by -- held whole by a recipe's
/// interface digest, never read as narrower than a linker reads it.
pub fn interface(binary: &[u8]) -> Result<Option<Interface>, Error> {
    let binary = Image::Whole(binary);
    let loadable = Loadable::read(binary)?;
    let Some(dynamic) = loadable.library() else {
        return Ok(None);
    };
    if !views_agree(binary, &loadable.headers, &dynamic)? {
        return Err(Error::ViewsApart);
    }
    let read_symbols = symbols::read(&dynamic)?;
    let alignments = loadable.alignments()?;
    let Object {
        soname,
        needed,
        runpath,
        rpath,
        ..
    } = loadable.object;
    let defined: Vec<Exported> = read_symbols
        .defined
        .iter()
        .map(|symbol| Exported {
            name: symbol.name.clone(),
            version: symbol.version.clone(),
            kind: symbol.kind,
            binding: symbol.binding,
            visibility: symbol.visibility,
            copied: (!matches!(symbol.kind, Kind::Function | Kind::Indirect)).then(|| Copied {
                size: symbol.size,
                alignment: copied_alignment(symbol, &alignments),
            }),
        })
        .collect();
    let undefined = read_symbols
        .undefined
        .iter()
        .map(|symbol| Imported {
            name: symbol.name.clone(),
            version: symbol.version.clone(),
            kind: symbol.kind,
            binding: symbol.binding,
        })
        .collect();
    Ok(Some(Interface {
        soname,
        needed,
        runpath,
        rpath,
        definitions: read_symbols.definitions,
        requirements: read_symbols.requirements,
        aliases: aliases(&read_symbols.defined),
        defined,
        undefined,
    }))
}

/// Which of `defined` share an address in one section: each group of two
/// or more, by the indices of its members, the groups in the order of
/// their first member.
fn aliases(defined: &[Symbol]) -> Vec<Vec<usize>> {
    let mut groups: BTreeMap<(u16, u64), Vec<usize>> = BTreeMap::new();
    for (index, symbol) in defined.iter().enumerate() {
        groups
            .entry((symbol.section, symbol.value))
            .or_default()
            .push(index);
    }
    let mut shared: Vec<Vec<usize>> = groups
        .into_values()
        .filter(|members| members.len() > 1)
        .collect();
    shared.sort();
    shared
}

/// The alignment a linker gives a program's copy of `symbol`, as lld works
/// it out (`getAlignment`): the lowest set bit of its address where it has
/// one, bounded by the alignment of its section where `alignments` holds
/// it; 0 where neither bounds it.
fn copied_alignment(symbol: &Symbol, alignments: &[u64]) -> u64 {
    let by_address = (symbol.value != 0).then(|| 1u64 << symbol.value.trailing_zeros());
    let by_section = alignments.get(usize::from(symbol.section)).copied();
    match (by_address, by_section) {
        (Some(address), Some(section)) => address.min(section),
        (Some(alignment), None) | (None, Some(alignment)) => alignment,
        (None, None) => 0,
    }
}

impl Interface {
    /// The interface as one text, a line a fact, the same text for the
    /// same interface and another for another -- every name quoted and
    /// escaped, so that no name can stand for a line of its own: what a
    /// digest of it is taken over, and what a reviewer reads when two
    /// digests differ.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut text = String::new();
        let list = |text: &mut String, label: &str, list: Option<&Vec<String>>| match list {
            None => {
                let _ = writeln!(text, "{label} none");
            }
            Some(list) => {
                let _ = writeln!(text, "{label} {}", list.len());
                for each in list {
                    let _ = writeln!(text, "  {each:?}");
                }
            }
        };
        list(
            &mut text,
            "soname",
            self.soname.as_ref().map(|name| vec![name.clone()]).as_ref(),
        );
        list(&mut text, "needed", Some(&self.needed));
        list(&mut text, "runpath", self.runpath.as_ref());
        list(&mut text, "rpath", self.rpath.as_ref());
        for definition in &self.definitions {
            let _ = writeln!(
                text,
                "definition {:?} base={} weak={} parents={:?}",
                definition.name, definition.base, definition.weak, definition.parents
            );
        }
        for requirement in &self.requirements {
            let _ = write!(text, "requirement {:?}", requirement.library);
            for version in &requirement.versions {
                let _ = write!(text, " {:?} weak={}", version.name, version.weak);
            }
            text.push('\n');
        }
        for exported in &self.defined {
            let _ = write!(
                text,
                "defined {:?} {}",
                exported.name,
                Described(exported.version.as_ref(), exported.kind, exported.binding)
            );
            let _ = write!(text, " visibility={}", exported.visibility.number());
            if let Some(Copied { size, alignment }) = exported.copied {
                let _ = write!(text, " size={size} alignment={alignment}");
            }
            text.push('\n');
        }
        for group in &self.aliases {
            let members: Vec<String> = group.iter().map(ToString::to_string).collect();
            let _ = writeln!(text, "aliases {}", members.join(","));
        }
        for imported in &self.undefined {
            let _ = writeln!(
                text,
                "undefined {:?} {}",
                imported.name,
                Described(imported.version.as_ref(), imported.kind, imported.binding)
            );
        }
        text
    }
}

/// A symbol's version, type and binding, as [`Interface::canonical`]
/// writes them.
struct Described<'a>(Option<&'a Version>, Kind, Binding);

impl fmt::Display for Described<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(version, kind, binding) = self;
        match version {
            None => formatter.write_str("unversioned")?,
            Some(Version { name, hidden, weak }) => {
                write!(formatter, "{name:?} hidden={hidden} weak={weak}")?;
            }
        }
        write!(
            formatter,
            " type={} binding={}",
            kind.number(),
            binding.number()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Copied, Exported, Imported, Interface, copied_alignment, interface};
    use crate::image::Image;
    use crate::symbols::tests::{glibc_requirements, zlib, zlib_definitions};
    use crate::{Binding, Error, Kind, Loadable, Symbol, Version, Visibility};

    /// A version as the fixture names it.
    fn version(name: &str, hidden: bool, weak: bool) -> Version {
        Version {
            name: name.to_owned(),
            hidden,
            weak,
        }
    }

    /// One symbol the zlib of the fixture defines.
    fn exported(
        name: &str,
        version: Option<Version>,
        (kind, binding, visibility): (Kind, Binding, Visibility),
        copied: Option<(u64, u64)>,
    ) -> Exported {
        Exported {
            name: name.to_owned(),
            version,
            kind,
            binding,
            visibility,
            copied: copied.map(|(size, alignment)| Copied { size, alignment }),
        }
    }

    /// The zlib of the fixture, its symbol table's entry `row` (from 1,
    /// past the null symbol) changed by `change` at its bytes.
    fn changed(row: usize, change: impl Fn(&mut [u8])) -> Vec<u8> {
        let mut table = 0;
        let mut bytes = zlib(|_, (symbols, ..)| table = symbols);
        let at = usize::try_from(table).expect("an offset") + row * 24;
        change(&mut bytes[at..at + 24]);
        bytes
    }

    /// One section header the tests lay: its type, address, offset in the
    /// file, size and link.
    type Section = (u32, u64, u64, u64, u32);

    /// One section header of a table, by its row, changed alone.
    type Moved = (usize, fn(&mut Section));

    /// `binary` with the section headers `sections` laid after it, each
    /// aligned to a page, so that no symbol's copy is aligned otherwise.
    fn sectioned(mut binary: Vec<u8>, sections: &[Section]) -> Vec<u8> {
        let at = binary.len() as u64;
        for &(kind, address, offset, size, link) in sections {
            let mut header = [0u8; 64];
            header[4..8].copy_from_slice(&kind.to_le_bytes());
            header[16..24].copy_from_slice(&address.to_le_bytes());
            header[24..32].copy_from_slice(&offset.to_le_bytes());
            header[32..40].copy_from_slice(&size.to_le_bytes());
            header[40..44].copy_from_slice(&link.to_le_bytes());
            header[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
            binary.extend_from_slice(&header);
        }
        binary[0x28..0x30].copy_from_slice(&at.to_le_bytes());
        binary[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        let count = u16::try_from(sections.len()).expect("a count");
        binary[0x3c..0x3e].copy_from_slice(&count.to_le_bytes());
        binary
    }

    /// Verifies: REQ-IMAGE-324. Technique: fault injection -- the zlib of
    /// the fixture given section headers that place each dynamic table
    /// where its program headers do, then each placed elsewhere alone.
    /// Oracle: lld and BFD read a library by its section headers
    /// (`SharedFile::parse`; measurement 0385, whose `llvm-ifs` stub this
    /// reader read narrower; the review of 02-recipekeys, finding 5): one
    /// the two views read apart is refused, so that a recipe's interface
    /// digest holds it whole.
    #[test]
    fn a_library_whose_section_headers_place_a_table_elsewhere_is_refused() {
        use crate::dynamic::{
            DT_STRSZ, DT_STRTAB, DT_SYMTAB, DT_VERDEF, DT_VERNEED, DT_VERSYM, PT_DYNAMIC,
        };
        let bytes = zlib(|_, _| {});
        let loadable = Loadable::read(Image::Whole(&bytes)).expect("read");
        let dynamic = loadable.dynamic().expect("a dynamic section");
        let value = |tag| dynamic.value(tag).expect("the tag");
        let segment = (loadable.headers.iter())
            .find(|header| header.kind == PT_DYNAMIC)
            .expect("its dynamic segment");
        let entries = crate::symbols::count(&dynamic).expect("counted") * 24;
        let agreeing: Vec<Section> = vec![
            (0, 0, 0, 0, 0),
            (11, value(DT_SYMTAB), 0, entries, 2),
            (3, value(DT_STRTAB), 0, value(DT_STRSZ), 0),
            (6, segment.address, segment.offset, segment.size, 2),
            (0x6fff_ffff, value(DT_VERSYM), 0, 0, 1),
            (0x6fff_fffd, value(DT_VERDEF), 0, 0, 2),
            (0x6fff_fffe, value(DT_VERNEED), 0, 0, 2),
        ];
        let read = |sections: &[Section]| interface(&sectioned(bytes.clone(), sections));
        assert_eq!(read(&agreeing), interface(&bytes), "one view, read alike");
        let apart: [Moved; 10] = [
            (1, |section| section.1 += 24),
            (1, |section| section.3 -= 24),
            (1, |section| section.4 = 9),
            (2, |section| section.1 += 1),
            (2, |section| section.3 += 1),
            (3, |section| section.2 += 16),
            (3, |section| section.3 -= 16),
            (4, |section| section.1 += 2),
            (5, |section| section.1 += 4),
            (6, |section| section.1 += 4),
        ];
        for (row, change) in apart {
            let mut sections = agreeing.clone();
            change(sections.get_mut(row).expect("a row of the table"));
            let refused = read(&sections);
            assert_eq!(refused, Err(Error::ViewsApart), "{sections:?}");
        }
        assert!(
            Error::ViewsApart
                .to_string()
                .ends_with("elsewhere than its program headers do")
        );
    }

    /// `value` written at `at` of a symbol's entry.
    fn set(entry: &mut [u8], at: usize, value: u64) {
        entry[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// Verifies: REQ-IMAGE-324. Technique: partition, one library with a
    /// symbol of each kind. Oracle: specification -- what lld and BFD read
    /// of a shared library (`SharedFile::parse`, `getAlignment`,
    /// `getSymbolsAt`): its names and versions, each definition with what
    /// a copy of a data object is given, the definitions at one address,
    /// and what it takes.
    #[test]
    fn a_library_s_interface_is_what_a_linker_reads_of_it() {
        let global = (Binding::Global, Visibility::Default);
        let read = interface(&zlib(|_, _| {}))
            .expect("read")
            .expect("a library");
        assert_eq!(
            read,
            Interface {
                soname: None,
                needed: Vec::new(),
                runpath: None,
                rpath: None,
                definitions: zlib_definitions(),
                requirements: glibc_requirements(),
                defined: vec![
                    exported(
                        "deflate",
                        Some(version("ZLIB_1.2.0", false, false)),
                        (Kind::Function, global.0, global.1),
                        None
                    ),
                    exported(
                        "deflate_old",
                        Some(version("ZLIB_1.0", true, false)),
                        (Kind::Function, global.0, global.1),
                        None
                    ),
                    exported(
                        "z_errmsg",
                        Some(version("ZLIB_1.0", false, false)),
                        (Kind::Object, Binding::Global, Visibility::Protected),
                        Some((80, 8))
                    ),
                    exported(
                        "z_slot",
                        None,
                        (Kind::ThreadLocal, Binding::Weak, Visibility::Default),
                        Some((8, 16))
                    ),
                    exported(
                        "z_one",
                        None,
                        (Kind::Indirect, Binding::Unique, Visibility::Default),
                        None
                    ),
                    exported(
                        "stdout",
                        Some(version("GLIBC_2.2.5", false, false)),
                        (Kind::Object, global.0, global.1),
                        Some((8, 0x1000))
                    ),
                ],
                aliases: vec![vec![0, 1]],
                undefined: vec![
                    Imported {
                        name: "malloc".to_owned(),
                        version: Some(version("GLIBC_2.2.5", false, false)),
                        kind: Kind::Function,
                        binding: Binding::Global,
                    },
                    Imported {
                        name: "dlopen".to_owned(),
                        version: Some(version("GLIBC_2.34", false, true)),
                        kind: Kind::Function,
                        binding: Binding::Global,
                    },
                    Imported {
                        name: "__gmon_start__".to_owned(),
                        version: None,
                        kind: Kind::Untyped,
                        binding: Binding::Weak,
                    },
                ],
            }
        );
    }

    /// Verifies: REQ-IMAGE-324. Technique: metamorphic -- the library's
    /// code changed in ways that keep what a linker reads, and each thing
    /// a linker reads changed alone. Oracle: the invariant that a program
    /// linked against either build is the same bytes exactly where the
    /// interfaces are equal (lld's `SharedFile::parse`).
    #[test]
    fn code_that_keeps_the_interface_keeps_it_and_what_a_linker_reads_changes_it() {
        let base = interface(&zlib(|_, _| {})).expect("read");
        let same = |bytes: &[u8]| assert_eq!(interface(bytes).expect("read"), base);
        let other = |bytes: &[u8]| {
            let read = interface(bytes).expect("read");
            assert_ne!(read, base);
            let text = |read: &Option<Interface>| read.as_ref().map(Interface::canonical);
            assert_ne!(text(&read), text(&base), "its text tells it apart too");
        };
        // More code, laid where no table points: the same interface.
        same(&zlib(|fixture, _| {
            fixture.blob(&[0x90; 256]);
        }));
        // A function grown, and both names of one moved together.
        same(&changed(1, |entry| set(entry, 16, 4096)));
        same(&{
            let mut table = 0;
            let mut bytes = zlib(|_, (symbols, ..)| table = symbols);
            for row in [1, 2] {
                let at = usize::try_from(table).expect("an offset") + row * 24;
                set(&mut bytes[at..at + 24], 8, 0x5000);
            }
            bytes
        });
        // A data object grown, or moved to another alignment.
        other(&changed(3, |entry| set(entry, 16, 96)));
        other(&changed(3, |entry| set(entry, 8, 0x2010)));
        // One function of two names moved apart from the other.
        other(&changed(1, |entry| set(entry, 8, 0x1010)));
        // What it takes, bound otherwise.
        other(&changed(10, |entry| entry[4] = 0x10));
        // Its own name, what it needs and where it looks.
        other(&zlib(|fixture, _| {
            fixture.named(14, "libz.so.1");
        }));
        other(&zlib(|fixture, _| {
            fixture.named(1, "libc.so.6");
        }));
        other(&zlib(|fixture, _| {
            fixture.named(29, "/usr/lib/zlib");
        }));
    }

    /// Verifies: REQ-IMAGE-324. Technique: partition. Oracle:
    /// specification -- a program has no interface to a linker, and what
    /// is no program is said as the reader says it.
    #[test]
    fn a_program_has_no_interface_and_what_is_none_is_refused() {
        let program = zlib(|fixture, _| {
            fixture.tag(0x6fff_fffb, 0x0800_0000);
        });
        assert_eq!(interface(&program), Ok(None));
        assert_eq!(interface(b"MZ\0\0"), Err(Error::NotElf));
    }

    /// Verifies: REQ-IMAGE-324. Technique: partition, each of the four
    /// cases. Oracle: lld's `getAlignment` -- the lowest set bit of the
    /// address, bounded by the section's alignment, either alone where the
    /// other is unknown, 0 where neither is.
    #[test]
    fn a_copy_is_aligned_by_its_address_bounded_by_its_section() {
        let symbol = |value, section| Symbol {
            name: "z".to_owned(),
            version: None,
            library: None,
            kind: Kind::Object,
            binding: Binding::Global,
            visibility: Visibility::Default,
            size: 8,
            value,
            section,
        };
        let sections = [0, 1, 16];
        assert_eq!(copied_alignment(&symbol(0x2040, 2), &sections), 16);
        assert_eq!(copied_alignment(&symbol(0x2008, 2), &sections), 8);
        assert_eq!(copied_alignment(&symbol(0x2040, 7), &sections), 0x40);
        assert_eq!(copied_alignment(&symbol(0, 2), &sections), 16);
        assert_eq!(copied_alignment(&symbol(0, 7), &sections), 0);
    }

    /// Verifies: REQ-IMAGE-324. Technique: error guessing -- a name that
    /// holds a line break and what would follow it. Oracle: invariant --
    /// no name stands for a line of its own, so two interfaces have one
    /// text only where they are one interface.
    #[test]
    fn no_name_writes_a_line_of_its_own() {
        let base = interface(&zlib(|_, _| {}))
            .expect("read")
            .expect("a library");
        let mut forged = base.clone();
        forged.needed = vec!["libc.so.6\ndefined \"x\"".to_owned()];
        let mut plain = base;
        plain.needed = vec!["libc.so.6".to_owned()];
        assert_ne!(forged.canonical(), plain.canonical());
        assert_eq!(
            forged.canonical().lines().count(),
            plain.canonical().lines().count()
        );
    }
}

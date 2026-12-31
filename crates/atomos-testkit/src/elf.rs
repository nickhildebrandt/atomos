// SPDX-License-Identifier: Apache-2.0

//! The one writer of a test's ELF files: an ELF64 object for x86-64 of a
//! test's making, as far as the loader and a reader of its sections read
//! it -- the file header, the program headers, every table laid out from
//! 0x400 in one segment the file loads from its start, at 0 or at the
//! address it is given ([`Builder::load_at`]), as a program linked without
//! `-pie` is loaded at 0x400000, and the section headers with the table of
//! their names after it. A shared object
//! or a program linked dynamically ([`Builder::new`]), a program linked
//! statically ([`Builder::statically_linked`]) and a relocatable object, as
//! a compiler or the kernel's build leaves one ([`Builder::relocatable`]).
//! The tests of `atomos_elf`, the one reader of ELF, and of everything
//! that reads a binary through it build their files with it. And what a
//! test's initramfs lays of the build machine's to start a program, found
//! by that reader's search ([`with_their_libraries`]).

/// Where the first table lies: past the file header and room for fifteen
/// program headers.
const DATA: u64 = 0x400;

/// The file header's index of the table of section names that says the
/// first section's header holds it instead (`SHN_XINDEX`).
const SHN_XINDEX: u16 = 0xffff;

/// A section's type that holds what its program gives it
/// (`SHT_PROGBITS`): code, data, a kernel module's `.modinfo`.
pub const SHT_PROGBITS: u32 = 1;

/// A section's type: a table of names (`SHT_STRTAB`).
const SHT_STRTAB: u32 = 3;

/// A section's type that holds no bytes in the file (`SHT_NOBITS`), as
/// `.bss` does.
pub const SHT_NOBITS: u32 = 8;

/// How the object is linked, which says what of the loader's it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Linking {
    /// A loaded segment and a dynamic section, with its table of names.
    Dynamically,
    /// A loaded segment and no dynamic section.
    Statically,
    /// No program header at all, as a compiler leaves an object.
    Relocatable,
}

/// A section a test adds ([`Builder::section_at`]): its name, its type,
/// its flags, the address its header gives it and its bytes.
#[derive(Debug, Clone)]
struct Laid {
    name: String,
    kind: u32,
    flags: u64,
    address: u64,
    bytes: Vec<u8>,
}

/// A section's header as [`Builder::bytes`] writes it: the place of its
/// name in the table of names, its type, flags and address, and where its
/// bytes lie in the file and how many there are.
#[derive(Debug, Clone, Copy, Default)]
struct Placed {
    name: u32,
    kind: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
}

/// An object being built.
#[derive(Debug, Clone)]
pub struct Builder {
    kind: u16,
    linking: Linking,
    base: u64,
    strings: Vec<u8>,
    dynamic: Vec<(u64, u64)>,
    blobs: Vec<u8>,
    segments: Vec<(u32, u32, u64, u64, u64)>,
    sections: Vec<Laid>,
    extended: bool,
}

impl Builder {
    /// A shared object with nothing in it yet but an empty dynamic section.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A relocatable object (`ET_REL`) with nothing in it yet: no program
    /// header and no dynamic section, as a compiler leaves an object and
    /// the kernel's build a module. What it holds are its sections
    /// ([`Self::section`]).
    #[must_use]
    pub fn relocatable() -> Self {
        Self {
            kind: 1,
            linking: Linking::Relocatable,
            ..Self::default()
        }
    }

    /// Linked statically: no dynamic section and no table of names, its
    /// loaded segment and the segments added its only program headers.
    pub fn statically_linked(&mut self) -> &mut Self {
        self.linking = Linking::Statically;
        self
    }

    /// Where `text` is in the table of names, added to it.
    pub fn string(&mut self, text: &str) -> u64 {
        let at = self.strings.len() as u64;
        self.strings.extend_from_slice(text.as_bytes());
        self.strings.push(0);
        at
    }

    /// A tag of the dynamic section with its value.
    pub fn tag(&mut self, tag: u64, value: u64) -> &mut Self {
        self.dynamic.push((tag, value));
        self
    }

    /// A tag of the dynamic section whose value is `text` in the table of
    /// names.
    pub fn named(&mut self, tag: u64, text: &str) -> &mut Self {
        let at = self.string(text);
        self.tag(tag, at)
    }

    /// Loaded at `address`: the address its loaded segment, and with it
    /// the file's first byte, is mapped to, so that every table lies at its
    /// address less `address` in the file -- as a program linked without
    /// `-pie` is loaded at 0x400000. Where none is given, 0, every address
    /// the offset of what it names. Given before [`Self::blob`] or a
    /// table's address is taken.
    pub fn load_at(&mut self, address: u64) -> &mut Self {
        self.base = address;
        self
    }

    /// The address `bytes` are loaded at, laid out at the next multiple of
    /// eight.
    pub fn blob(&mut self, bytes: &[u8]) -> u64 {
        self.blobs.resize(self.blobs.len().next_multiple_of(8), 0);
        let at = self.base + DATA + self.blobs.len() as u64;
        self.blobs.extend_from_slice(bytes);
        at
    }

    /// A program header of the type `kind` over `size` bytes at `address`,
    /// aligned to `align`, of no flags.
    pub fn segment(&mut self, kind: u32, address: u64, size: u64, align: u64) -> &mut Self {
        self.flagged_segment(kind, 0, address, size, align)
    }

    /// A program header as [`Self::segment`] adds one, with the flags the
    /// loader maps it by, `flags`: `PF_X` (1), `PF_W` (2) and `PF_R` (4).
    pub fn flagged_segment(
        &mut self,
        kind: u32,
        flags: u32,
        address: u64,
        size: u64,
        align: u64,
    ) -> &mut Self {
        self.segments.push((kind, flags, address, size, align));
        self
    }

    /// The interpreter it names.
    pub fn interpreter(&mut self, path: &str) -> &mut Self {
        let mut bytes = path.as_bytes().to_vec();
        bytes.push(0);
        let at = self.blob(&bytes);
        self.segment(3, at, bytes.len() as u64, 1)
    }

    /// The file's type (`e_type`): 3, a shared object or a program linked
    /// `-pie`, where none is given.
    pub fn file_type(&mut self, kind: u16) -> &mut Self {
        self.kind = kind;
        self
    }

    /// A segment of notes (`PT_NOTE`, aligned to four bytes) holding one
    /// note of `owner`'s, of the type `kind`, with `description`.
    pub fn note(&mut self, owner: &[u8], kind: u32, description: &[u8]) -> &mut Self {
        let note = note(owner, kind, description, 4);
        let at = self.blob(&note);
        self.segment(4, at, note.len() as u64, 4)
    }

    /// A string of its `.comment` section, as a compiler or a linker names
    /// itself there: the section, of [`SHT_PROGBITS`], is added with the
    /// first string, and each later one follows the strings before it.
    pub fn comment(&mut self, text: &str) -> &mut Self {
        if let Some(laid) = self
            .sections
            .iter_mut()
            .find(|laid| laid.name == ".comment")
        {
            laid.bytes.extend_from_slice(text.as_bytes());
            laid.bytes.push(0);
        } else {
            let mut bytes = vec![0];
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(0);
            self.section(".comment", SHT_PROGBITS, &bytes);
        }
        self
    }

    /// A section named `name`, of the type `kind` (`sh_type`), holding
    /// `bytes`, after those added before it. Its header follows the first,
    /// empty one, and the table of the sections' names, `.shstrtab`, is the
    /// last.
    pub fn section(&mut self, name: &str, kind: u32, bytes: &[u8]) -> &mut Self {
        self.section_at(name, kind, (0, 0), bytes)
    }

    /// A section as [`Self::section`] adds one, with its flags (`sh_flags`)
    /// and the address its header says it is loaded at (`sh_addr`),
    /// `placed` as `(flags, address)`: a section of code, at the address
    /// a reader finds a function's instructions by.
    pub fn section_at(
        &mut self,
        name: &str,
        kind: u32,
        (flags, address): (u64, u64),
        bytes: &[u8],
    ) -> &mut Self {
        self.sections.push(Laid {
            name: name.to_owned(),
            kind,
            flags,
            address,
            bytes: bytes.to_vec(),
        });
        self
    }

    /// The section `.go.buildinfo` of a Go program built by the Go `go`
    /// names (`go1.26.12`), whose module information is `modules` -- the
    /// lines `path`, `mod`, `dep`, `=>` and `build`, as Go writes them --
    /// laid out as Go's linker lays it out since Go 1.18
    /// (`cmd/link/internal/ld`, `debug/buildinfo`): Go's magic, the size of
    /// a pointer and the flag of strings written inline, padded to 32
    /// bytes, then each string after its length as a uvarint -- the
    /// module information between Go's two sentinels of 16 bytes.
    pub fn go_build_information(&mut self, go: &str, modules: &str) -> &mut Self {
        /// What Go writes before the module information.
        const START: &[u8] = b"0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6";
        /// What Go writes after it.
        const END: &[u8] = b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2";
        let mut section = b"\xff Go buildinf:".to_vec();
        section.extend([8, 2]);
        section.resize(32, 0);
        for string in [go.as_bytes(), &[START, modules.as_bytes(), END].concat()] {
            let mut length = string.len();
            while length >= 0x80 {
                section.push(u8::try_from(length & 0x7f).unwrap_or_default() | 0x80);
                length >>= 7;
            }
            section.push(u8::try_from(length).unwrap_or_default());
            section.extend_from_slice(string);
        }
        self.section(".go.buildinfo", SHT_PROGBITS, &section)
    }

    /// Its sections numbered as those of an object of more than 65,279
    /// sections are (`SHN_XINDEX`): their count and the index of the table
    /// of their names in the first section's header, the file header saying
    /// none and `SHN_XINDEX`.
    pub fn extended_numbering(&mut self) -> &mut Self {
        self.extended = true;
        self
    }

    /// The object's bytes: where it is linked dynamically, its table of
    /// names and its dynamic section, `DT_STRTAB` and `DT_STRSZ` added
    /// before every other tag, laid after every other table; then each
    /// section's bytes and the table of their names; and, past what is
    /// loaded, the section headers, where it has a section.
    ///
    /// # Panics
    ///
    /// Where an object not linked dynamically was given a tag or a name of
    /// its dynamic section, which it has none to hold; where a relocatable
    /// object was given a segment or an address to be loaded at, which it
    /// has no program header to hold; where a segment lies below the
    /// address the object is loaded at, before its file begins; and where
    /// 65,280 sections or more are not numbered as extended, as the file
    /// header cannot count them.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        assert!(
            self.linking == Linking::Dynamically
                || (self.dynamic.is_empty() && self.strings.len() == 1),
            "only an object linked dynamically holds a dynamic section and its names"
        );
        assert!(
            self.linking != Linking::Relocatable || (self.segments.is_empty() && self.base == 0),
            "a relocatable object holds no segment and is loaded nowhere"
        );
        let mut built = Self {
            strings: Vec::new(),
            sections: Vec::new(),
            ..self.clone()
        };
        let mut headers = Vec::new();
        if self.linking == Linking::Dynamically {
            // The table's tags first, so that a test's own, later, take their
            // place as the loader takes the last of a tag.
            let strings = built.blob(&self.strings);
            built
                .dynamic
                .splice(0..0, [(5, strings), (10, self.strings.len() as u64)]);
            built.dynamic.push((0, 0));
            let section: Vec<u8> = built
                .dynamic
                .iter()
                .flat_map(|(tag, value)| [tag.to_le_bytes(), value.to_le_bytes()].concat())
                .collect();
            let dynamic = built.blob(&section);
            headers.push((2, 0, dynamic, section.len() as u64, 8));
        }
        let sections = built.lay_sections(&self.sections);
        if self.linking != Linking::Relocatable {
            headers.insert(
                0,
                (1, 0, self.base, DATA + built.blobs.len() as u64, 0x1000),
            );
            headers.extend(built.segments.iter().copied());
        }
        let mut out = vec![0u8; usize::try_from(DATA).unwrap_or(0)];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&self.kind.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        if self.linking != Linking::Relocatable {
            out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
            out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        }
        out[0x38..0x3a].copy_from_slice(&u16::try_from(headers.len()).unwrap_or(0).to_le_bytes());
        for (index, (kind, flags, address, size, align)) in headers.iter().enumerate() {
            let at = 0x40 + index * 56;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            let offset = address
                .checked_sub(self.base)
                .expect("a segment at or above the address the object is loaded at");
            for (field, value) in [
                (8, &offset),
                (16, address),
                (32, size),
                (40, size),
                (48, align),
            ] {
                out[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        out.extend_from_slice(&built.blobs);
        if !sections.is_empty() {
            self.section_headers(&mut out, &sections);
        }
        out
    }

    /// Each of `sections` laid out as a table is, and the table of their
    /// names after them: for each, the place of its name in that table,
    /// its type, where its bytes lie and how many there are -- the empty
    /// first section's first and the table's last. None where there is no
    /// section.
    fn lay_sections(&mut self, sections: &[Laid]) -> Vec<Placed> {
        if sections.is_empty() {
            return Vec::new();
        }
        let mut names = vec![0u8];
        let mut name = |text: &str| {
            let at = u32::try_from(names.len()).unwrap_or(u32::MAX);
            names.extend_from_slice(text.as_bytes());
            names.push(0);
            at
        };
        let offsets: Vec<u32> = sections.iter().map(|laid| name(&laid.name)).collect();
        let table = name(".shstrtab");
        let mut placed = vec![Placed::default()];
        for (laid, at) in sections.iter().zip(offsets) {
            let offset = self.blob(&laid.bytes) - self.base;
            placed.push(Placed {
                name: at,
                kind: laid.kind,
                flags: laid.flags,
                address: laid.address,
                offset,
                size: laid.bytes.len() as u64,
            });
        }
        let offset = self.blob(&names) - self.base;
        placed.push(Placed {
            name: table,
            kind: SHT_STRTAB,
            offset,
            size: names.len() as u64,
            ..Placed::default()
        });
        placed
    }

    /// The section headers of `sections`, as [`Self::lay_sections`] laid them,
    /// appended to `out` at the next multiple of eight, and the file header
    /// told where they are and how many, by the numbering asked for.
    fn section_headers(&self, out: &mut Vec<u8>, sections: &[Placed]) {
        out.resize(out.len().next_multiple_of(8), 0);
        let table = out.len() as u64;
        let count = sections.len() as u64;
        let names = count - 1;
        for (index, placed) in sections.iter().enumerate() {
            let mut header = [0u8; 64];
            header[..4].copy_from_slice(&placed.name.to_le_bytes());
            header[4..8].copy_from_slice(&placed.kind.to_le_bytes());
            header[0x08..0x10].copy_from_slice(&placed.flags.to_le_bytes());
            header[0x10..0x18].copy_from_slice(&placed.address.to_le_bytes());
            header[0x18..0x20].copy_from_slice(&placed.offset.to_le_bytes());
            header[0x20..0x28].copy_from_slice(&placed.size.to_le_bytes());
            if index == 0 && self.extended {
                header[0x20..0x28].copy_from_slice(&count.to_le_bytes());
                let names = u32::try_from(names).expect("fewer sections than a u32 counts");
                header[0x28..0x2c].copy_from_slice(&names.to_le_bytes());
            }
            if index != 0 {
                header[0x30..0x38].copy_from_slice(&1u64.to_le_bytes());
            }
            out.extend_from_slice(&header);
        }
        // The file header holds a count and an index below 0xff00 alone
        // (SHN_LORESERVE); more is numbered as extended.
        let (count, names) = if self.extended {
            (0, SHN_XINDEX)
        } else {
            let below = |value: u64| u16::try_from(value).ok().filter(|value| *value < 0xff00);
            below(count)
                .zip(below(names))
                .expect("fewer than 65,280 sections, or numbered as extended")
        };
        out[0x28..0x30].copy_from_slice(&table.to_le_bytes());
        out[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        out[0x3c..0x3e].copy_from_slice(&count.to_le_bytes());
        out[0x3e..0x40].copy_from_slice(&names.to_le_bytes());
    }
}

impl Default for Builder {
    /// As [`Builder::new`].
    fn default() -> Self {
        Self {
            kind: 3,
            linking: Linking::Dynamically,
            base: 0,
            strings: vec![0],
            dynamic: Vec::new(),
            blobs: Vec::new(),
            segments: Vec::new(),
            sections: Vec::new(),
            extended: false,
        }
    }
}

/// The debugging information of one compile unit of DWARF 4 whose
/// producer (`DW_AT_producer`) is `producer`, describing `functions`, each
/// by its name, the address of its code and whether it is variadic -- a
/// child `DW_TAG_unspecified_parameters`, its `...` (DWARF 5, 3.3.4): the
/// bytes of its `.debug_info` and its `.debug_abbrev`, every string inline
/// and every address given, as a reader of the format takes them.
///
/// # Panics
///
/// Where the unit would be 4 GiB or more, which no test's is.
#[must_use]
pub fn described(producer: &str, functions: &[(&str, u64, bool)]) -> (Vec<u8>, Vec<u8>) {
    // 1: the unit, its producer; 2: a function, its entry and its name; 3:
    // a `...`. Tag, children, then each attribute's name and form.
    let abbrev = vec![
        1, 0x11, 1, 0x25, 0x08, 0, 0, //
        2, 0x2e, 1, 0x11, 0x01, 0x03, 0x08, 0, 0, //
        3, 0x18, 0, 0, 0, //
        0,
    ];
    let mut entries = vec![1];
    entries.extend(producer.as_bytes());
    entries.push(0);
    for (name, entry, variadic) in functions {
        entries.push(2);
        entries.extend(entry.to_le_bytes());
        entries.extend(name.as_bytes());
        entries.push(0);
        if *variadic {
            entries.push(3);
        }
        entries.push(0);
    }
    entries.push(0);
    // Its version, its abbreviations' offset and the size of an address
    // after its length.
    let length = u32::try_from(2 + 4 + 1 + entries.len()).expect("a unit shorter than 4 GiB");
    let mut info = length.to_le_bytes().to_vec();
    info.extend(4u16.to_le_bytes());
    info.extend(0u32.to_le_bytes());
    info.push(8);
    info.extend(entries);
    (info, abbrev)
}

/// A note of `owner`'s, of the type `kind`, holding `description`, as a
/// segment of notes aligned to `align` lays it (the System V gABI's note
/// section): the sizes of the name and of the description and the type,
/// then the name and the description, each padded to `align` -- four for a
/// note of most kinds, eight for ELF64's property notes.
#[must_use]
pub fn note(owner: &[u8], kind: u32, description: &[u8], align: usize) -> Vec<u8> {
    let mut note = Vec::new();
    for field in [owner.len() + 1, description.len()] {
        note.extend_from_slice(&u32::try_from(field).unwrap_or(u32::MAX).to_le_bytes());
    }
    note.extend_from_slice(&kind.to_le_bytes());
    note.extend_from_slice(owner);
    note.push(0);
    note.resize(note.len().next_multiple_of(align), 0);
    note.extend_from_slice(description);
    note.resize(note.len().next_multiple_of(align), 0);
    note
}

/// Each of `programs` -- its path relative to the root, and its bytes --
/// with what the loader loads to start it, each once, out of the tree at
/// `root` (the build machine's `/` for a test's initramfs), as the one
/// search finds it ([`atomos_elf::closure`] over glibc's trusted
/// directories): the loader at the path the programs name it by, and each
/// library under the name the search found it by -- the name a program
/// needs, which on Debian is a link to a versioned file -- in the directory
/// where it really is, the bytes those of the file the name ends at. Paths
/// relative to the root, the programs last.
///
/// # Panics
///
/// Where the tree cannot start a program: the loader's own refusal said,
/// the library it would not find named.
#[must_use]
pub fn with_their_libraries(
    root: &std::path::Path,
    programs: Vec<(&str, Vec<u8>)>,
) -> Vec<(String, Vec<u8>)> {
    let root = std::fs::canonicalize(root).expect("the tree's root is there");
    // A path where it really is, relative to the root; none outside it.
    let inside = |path: &std::path::Path| {
        let real = std::fs::canonicalize(path).ok()?;
        let relative = real.strip_prefix(&root).ok()?;
        Some(relative.to_string_lossy().into_owned())
    };
    let in_tree = |path: &str| root.join(path.trim_start_matches('/'));
    let mut out = Vec::new();
    let mut added = std::collections::BTreeSet::new();
    for (path, binary) in programs {
        let closure = atomos_elf::closure(
            &format!("/{path}"),
            String::new(),
            &binary,
            &atomos_elf::Loader::trusted(),
            |candidate| {
                let found = inside(&in_tree(candidate))?;
                // Kept for the test's run, as a tree's bytes are for a
                // build's.
                let bytes: &'static [u8] = std::fs::read(root.join(&found)).ok()?.leak();
                Some((found, bytes))
            },
        )
        .unwrap_or_else(|unmet| {
            panic!(
                "/{path} cannot be started out of the tree: {}",
                atomos_error::said(&unmet)
            )
        });
        let interpreted = closure.objects[0].object.interpreter.is_some();
        for (at, object) in closure.objects.iter().enumerate().skip(1) {
            let placed = if at == 1 && interpreted {
                object.path.trim_start_matches('/').to_owned()
            } else {
                let searched = std::path::Path::new(&object.path);
                let directory = searched
                    .parent()
                    .and_then(|directory| inside(&in_tree(&directory.to_string_lossy())))
                    .expect("the directory the search found it in is in the tree");
                let name = searched
                    .file_name()
                    .expect("the search names a file")
                    .to_string_lossy();
                format!("{directory}/{name}")
            };
            if added.insert(placed.clone()) {
                let bytes =
                    std::fs::read(root.join(&object.found)).expect("the object is readable");
                out.push((placed, bytes));
            }
        }
        out.push((path.to_owned(), binary));
    }
    out
}

/// A symbol an object of a test takes from a library ([`interface`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken<'a> {
    /// Its name; empty for a version required with no symbol taken at it,
    /// as a library linked with packed relative relocations requires
    /// `GLIBC_ABI_DT_RELR`.
    pub symbol: &'a str,
    /// The library it requires the version of; unread where it has none.
    pub library: &'a str,
    /// The version it takes it at, if any.
    pub version: Option<&'a str>,
    /// Bound weakly (`STB_WEAK`): where every symbol taken at a version is,
    /// the version is required weakly too (`VER_FLG_WEAK`), as GNU's linker
    /// marks it.
    pub weak: bool,
    /// Copied out of the library into the object (a copy relocation): a
    /// data object the object defines at the version it requires.
    pub copied: bool,
}

/// An object as far as the symbol versioning of the LSB goes: its own name
/// (`DT_SONAME`), the libraries it needs (`DT_NEEDED`), the interpreter a
/// program names, every symbol it `defines` at its version -- each version
/// defined (`DT_VERDEF`) after the object's own name -- and every symbol it
/// takes (`DT_VERNEED`), in a dynamic symbol table GNU's hash table counts;
/// a builder still, for a test to add to it (where it looks for libraries,
/// say) before it takes its [`Builder::bytes`].
#[must_use]
pub fn interface(
    soname: Option<&str>,
    interpreter: Option<&str>,
    needed: &[&str],
    defines: &[(&str, &str)],
    takes: &[Taken<'_>],
) -> Builder {
    let mut fixture = Builder::new();
    if let Some(path) = interpreter {
        fixture.interpreter(path);
    }
    for library in needed {
        fixture.named(1, library);
    }
    if let Some(name) = soname {
        fixture.named(14, name);
    }
    // The versions defined, from index 2 (1 is the object's own name), then
    // those required, each library's in turn.
    let mut own: Vec<&str> = Vec::new();
    for (_, version) in defines {
        if !own.contains(version) {
            own.push(version);
        }
    }
    let required = required(takes);
    // Each version required, by its library and name, with its index.
    let mut indices = std::collections::BTreeMap::new();
    for (library, versions) in &required {
        for (name, _) in versions {
            let index = 2 + own.len() + indices.len();
            indices.insert((*library, *name), index);
        }
    }
    let mut rows: Vec<(&str, u8, bool, usize)> = defines
        .iter()
        .map(|(symbol, version)| {
            let index = own.iter().position(|each| each == version).unwrap_or(0) + 2;
            (*symbol, 0x12, true, index)
        })
        .collect();
    for taken in takes.iter().filter(|taken| !taken.symbol.is_empty()) {
        let index = taken
            .version
            .map_or(1, |version| indices[&(taken.library, version)]);
        // A data object copied out of its library is defined, global; a
        // symbol taken is a function, global or weak.
        let info = match (taken.copied, taken.weak) {
            (true, _) => 0x11,
            (false, true) => 0x22,
            (false, false) => 0x12,
        };
        rows.push((taken.symbol, info, taken.copied, index));
    }
    symbol_table(&mut fixture, &rows);
    let first_required = 2 + own.len();
    if soname.is_some() || !own.is_empty() {
        let names: Vec<&str> = std::iter::once(soname.unwrap_or("")).chain(own).collect();
        let verdef = version_definitions(&mut fixture, &names);
        fixture
            .tag(0x6fff_fffc, verdef)
            .tag(0x6fff_fffd, names.len() as u64);
    }
    if !required.is_empty() {
        let verneed = version_requirements(&mut fixture, &required, first_required);
        fixture
            .tag(0x6fff_fffe, verneed)
            .tag(0x6fff_ffff, required.len() as u64);
    }
    fixture
}

/// The versions `takes` requires, by library in the order first taken,
/// each weak where every symbol taken at it is.
fn required<'a>(takes: &[Taken<'a>]) -> Vec<(&'a str, Vec<(&'a str, bool)>)> {
    let mut required: Vec<(&str, Vec<(&str, bool)>)> = Vec::new();
    for taken in takes {
        let Some(version) = taken.version else {
            continue;
        };
        let at = if let Some(at) = required
            .iter()
            .position(|(library, _)| *library == taken.library)
        {
            at
        } else {
            required.push((taken.library, Vec::new()));
            required.len() - 1
        };
        let versions = &mut required[at].1;
        if let Some((_, weak)) = versions.iter_mut().find(|(name, _)| *name == version) {
            *weak &= taken.weak;
        } else {
            versions.push((version, taken.weak));
        }
    }
    required
}

/// The dynamic symbol table of `rows` -- each a name, its `st_info`,
/// whether it is defined, and its version's index -- after the null
/// symbol, its versions (`DT_VERSYM`), and GNU's hash table counting them:
/// one bucket, naming the first symbol after the null one where there is
/// any, and nothing where there is none.
fn symbol_table(fixture: &mut Builder, rows: &[(&str, u8, bool, usize)]) {
    let mut symbols = vec![0u8; 24];
    let mut indices = vec![0u8; 2];
    for (name, info, defined, index) in rows {
        let at = fixture.string(name);
        symbols.extend_from_slice(&u32::try_from(at).unwrap_or(0).to_le_bytes());
        symbols.extend_from_slice(&[*info, 0]);
        symbols.extend_from_slice(&u16::from(*defined).to_le_bytes());
        symbols.extend_from_slice(&[0; 16]);
        indices.extend_from_slice(&u16::try_from(*index).unwrap_or(0).to_le_bytes());
    }
    let count = u32::try_from(rows.len() + 1).unwrap_or(0);
    let mut hash = Vec::new();
    for field in [1u32, 1, 1, 6] {
        hash.extend_from_slice(&field.to_le_bytes());
    }
    hash.extend_from_slice(&u64::MAX.to_le_bytes());
    hash.extend_from_slice(&u32::from(count > 1).to_le_bytes());
    for index in 1..count {
        let last = u32::from(index + 1 == count);
        hash.extend_from_slice(&(index * 2 + last).to_le_bytes());
    }
    let symbols_at = fixture.blob(&symbols);
    let indices_at = fixture.blob(&indices);
    let hash_at = fixture.blob(&hash);
    fixture
        .tag(6, symbols_at)
        .tag(11, 24)
        .tag(0x6fff_fef5, hash_at)
        .tag(0x6fff_fff0, indices_at);
}

/// The System V hash of `name` (the gABI's `elf_hash`), which a version's
/// definition and requirement carry and the loader compares first.
fn elf_hash(name: &str) -> u32 {
    let mut hash = 0u32;
    for byte in name.bytes() {
        hash = (hash << 4).wrapping_add(u32::from(byte));
        let high = hash & 0xf000_0000;
        if high != 0 {
            hash ^= high >> 24;
        }
        hash &= !high;
    }
    hash
}

/// `DT_VERDEF` of `names`, each by one name: the object's own first
/// (`VER_FLG_BASE`, index 1), then each version it defines.
fn version_definitions(fixture: &mut Builder, names: &[&str]) -> u64 {
    let mut out = Vec::new();
    for (at, each) in names.iter().enumerate() {
        let name = fixture.string(each);
        let next: u32 = if at + 1 == names.len() { 0 } else { 28 };
        let index = u16::try_from(at + 1).unwrap_or(0);
        for value in [1u16, u16::from(at == 0), index, 1] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        let hash = elf_hash(each);
        for value in [hash, 20, next, u32::try_from(name).unwrap_or(0), 0] {
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
    fixture.blob(&out)
}

/// `DT_VERNEED` of `required`: each library, its versions after it, numbered
/// from `first`.
fn version_requirements(
    fixture: &mut Builder,
    required: &[(&str, Vec<(&str, bool)>)],
    first: usize,
) -> u64 {
    let mut out = Vec::new();
    let mut index = first;
    for (at, (library, versions)) in required.iter().enumerate() {
        let library = fixture.string(library);
        let next = if at + 1 == required.len() {
            0
        } else {
            16 + 16 * versions.len()
        };
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&u16::try_from(versions.len()).unwrap_or(0).to_le_bytes());
        for value in [library, 16, next as u64] {
            out.extend_from_slice(&u32::try_from(value).unwrap_or(0).to_le_bytes());
        }
        for (each, (version, weak)) in versions.iter().enumerate() {
            let name = fixture.string(version);
            let following: u32 = if each + 1 == versions.len() { 0 } else { 16 };
            out.extend_from_slice(&elf_hash(version).to_le_bytes());
            out.extend_from_slice(&if *weak { 2u16 } else { 0 }.to_le_bytes());
            out.extend_from_slice(&u16::try_from(index).unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&u32::try_from(name).unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&following.to_le_bytes());
            index += 1;
        }
    }
    fixture.blob(&out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::{Builder, SHT_PROGBITS, with_their_libraries};

    /// A tree as Debian lays one: `/lib` a link to `usr/lib`, the loader at
    /// `/lib64`, and a library whose name a program needs a link to its
    /// versioned file -- as `liblzma.so.5` is to `liblzma.so.5.8.1`.
    fn debian_tree() -> (tempfile::TempDir, Vec<u8>, Vec<u8>) {
        let tree = tempfile::tempdir().expect("a directory");
        let root = tree.path();
        let multiarch = root.join("usr/lib/x86_64-linux-gnu");
        std::fs::create_dir_all(&multiarch).expect("made");
        std::fs::create_dir_all(root.join("lib64")).expect("made");
        symlink("usr/lib", root.join("lib")).expect("linked");
        let loader = Builder::new().bytes();
        std::fs::write(root.join("lib64/ld-linux-x86-64.so.2"), &loader).expect("written");
        let library = Builder::new().named(14, "libx.so.5").bytes();
        std::fs::write(multiarch.join("libx.so.5.8.1"), &library).expect("written");
        symlink("libx.so.5.8.1", multiarch.join("libx.so.5")).expect("linked");
        (tree, loader, library)
    }

    /// A program that names the loader and needs `needed`.
    fn program(needed: &[&str]) -> Vec<u8> {
        let mut fixture = Builder::new();
        fixture.interpreter("/lib64/ld-linux-x86-64.so.2");
        for library in needed {
            fixture.named(1, library);
        }
        fixture.bytes()
    }

    /// Verifies: what a test's initramfs lays starts its programs -- the
    /// guest's loader finds every library a program needs by the name it
    /// needs it by (QA's effect run of foldtrain5, 2026-12-24: `atomos`
    /// without `liblzma.so.5`, `atomos-testd` without `libz.so.1`, each laid
    /// only as its versioned file). Technique: partition -- a library
    /// reached through a link, the loader named by the program. Oracle:
    /// glibc's loader, which opens `<directory>/<needed name>`.
    #[test]
    fn a_library_reached_through_a_link_is_laid_under_the_name_a_program_needs() {
        let (tree, loader, library) = debian_tree();
        let program = program(&["libx.so.5"]);
        let laid = with_their_libraries(tree.path(), vec![("usr/bin/x", program.clone())]);
        assert_eq!(
            laid,
            [
                ("lib64/ld-linux-x86-64.so.2".to_owned(), loader),
                ("usr/lib/x86_64-linux-gnu/libx.so.5".to_owned(), library),
                ("usr/bin/x".to_owned(), program),
            ]
        );
    }

    /// Verifies: two programs that need one library and one loader are laid
    /// with each once, both programs after them. Technique: partition -- a
    /// library a later program shares with an earlier one. Oracle: an
    /// initramfs holds one file at a path.
    #[test]
    fn a_library_two_programs_share_is_laid_once() {
        let (tree, loader, library) = debian_tree();
        let first = program(&["libx.so.5"]);
        let second = program(&["libx.so.5"]);
        let laid = with_their_libraries(
            tree.path(),
            vec![("usr/bin/x", first.clone()), ("usr/bin/y", second.clone())],
        );
        assert_eq!(
            laid,
            [
                ("lib64/ld-linux-x86-64.so.2".to_owned(), loader),
                ("usr/lib/x86_64-linux-gnu/libx.so.5".to_owned(), library),
                ("usr/bin/x".to_owned(), first),
                ("usr/bin/y".to_owned(), second),
            ]
        );
    }

    /// Verifies: a program whose library the tree lacks is refused, naming
    /// the program and the library left out, rather than laid without it.
    /// Technique: fault injection -- the needed library missing. Oracle:
    /// the loader's own refusal, `error while loading shared libraries`.
    #[test]
    #[should_panic(expected = "libgone.so.1")]
    fn a_program_whose_library_is_left_out_is_refused_naming_it() {
        let (tree, ..) = debian_tree();
        let _ = with_their_libraries(tree.path(), vec![("usr/bin/x", program(&["libgone.so.1"]))]);
    }

    /// Verifies: REQ-IMAGE-325, REQ-IMAGE-1. Technique: partition. Oracle:
    /// specification. The writer lays a relocatable object as a compiler
    /// and the kernel's build leave one -- no program header, no dynamic
    /// section, its sections and the table of their names last -- and a
    /// program linked statically with its loaded segment alone, as the
    /// System V gABI's file header says them at its offsets.
    #[test]
    fn each_form_of_linking_lays_the_program_headers_it_has() {
        let half = |bytes: &[u8], at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let object = Builder::relocatable()
            .section(".modinfo", SHT_PROGBITS, b"name=a\0")
            .bytes();
        assert_eq!((half(&object, 0x10), half(&object, 0x12)), (1, 62));
        assert_eq!(half(&object, 0x38), 0, "no program header");
        assert_eq!((half(&object, 0x3c), half(&object, 0x3e)), (3, 2));
        let program = Builder::new().file_type(2).statically_linked().bytes();
        assert_eq!(half(&program, 0x38), 1, "the loaded segment alone");
        assert_eq!(half(&program, 0x3c), 0, "no section");
        assert_eq!(
            half(&Builder::new().bytes(), 0x38),
            2,
            "and the dynamic one"
        );
        let flagged = Builder::new()
            .file_type(2)
            .statically_linked()
            .flagged_segment(1, 6, 0x400, 8, 0x1000)
            .bytes();
        assert_eq!(
            half(&flagged, 0x40 + 4),
            0,
            "the loaded segment of no flags"
        );
        assert_eq!(half(&flagged, 0x40 + 56 + 4), 6, "the flags given");
        let mut extended = Builder::relocatable();
        extended
            .section(".modinfo", SHT_PROGBITS, b"")
            .extended_numbering();
        let extended = extended.bytes();
        assert_eq!((half(&extended, 0x3c), half(&extended, 0x3e)), (0, 0xffff));
    }

    /// Verifies: REQ-IMAGE-325. Technique: fault-injection. Oracle:
    /// specification. A relocatable object is given no segment, which it
    /// has no program header to hold.
    #[test]
    #[should_panic(expected = "a relocatable object holds no segment and is loaded nowhere")]
    fn a_relocatable_object_given_a_segment_is_refused() {
        let _ = Builder::relocatable().segment(1, 0, 0, 1).bytes();
    }

    /// Verifies: REQ-IMAGE-325. Technique: fault-injection. Oracle:
    /// specification. Nor an address to be loaded at, which no program
    /// header of it says.
    #[test]
    #[should_panic(expected = "a relocatable object holds no segment and is loaded nowhere")]
    fn a_relocatable_object_given_an_address_is_refused() {
        let _ = Builder::relocatable().load_at(0x40_0000).bytes();
    }

    /// Verifies: REQ-IMAGE-1. Technique: fault-injection. Oracle:
    /// specification. A program linked statically is given no library to
    /// need and no name of a dynamic section, which it has none to hold --
    /// never written without them, so that a test of what such a program
    /// needs would pass without asking (the review of elfleaf, finding 3).
    #[test]
    #[should_panic(expected = "only an object linked dynamically holds a dynamic section")]
    fn a_static_program_given_a_library_to_need_is_refused() {
        let _ = Builder::new()
            .named(1, "libc.so.6")
            .statically_linked()
            .bytes();
    }

    /// Verifies: REQ-IMAGE-1. Technique: fault-injection. Oracle:
    /// specification. Nor a name in a table of names alone.
    #[test]
    #[should_panic(expected = "only an object linked dynamically holds a dynamic section")]
    fn a_static_program_given_a_name_is_refused() {
        let mut program = Builder::new();
        program.string("libc.so.6");
        let _ = program.statically_linked().bytes();
    }

    /// Verifies: REQ-IMAGE-1. Technique: partition. Oracle: specification.
    /// An object loaded at an address lays its loaded segment there from
    /// the file's first byte, and every table at its address less it in
    /// the file, as the System V gABI's program header says a segment by
    /// its offset (`p_offset`) and its address (`p_vaddr`); one loaded at
    /// none, at its offset.
    #[test]
    fn an_object_loaded_at_an_address_lays_each_table_at_its_address_less_it() {
        let word = |bytes: &[u8], at: usize| {
            u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
        };
        for base in [0, 0x40_0000] {
            let mut program = Builder::new();
            let interpreter = b"/lib64/ld-linux-x86-64.so.2\0";
            program
                .load_at(base)
                .interpreter("/lib64/ld-linux-x86-64.so.2");
            let bytes = program.bytes();
            // The loaded segment: offset 0, at the address given.
            assert_eq!((word(&bytes, 0x48), word(&bytes, 0x50)), (0, base));
            // The interpreter's, the third header, after the dynamic one.
            let header = 0x40 + 2 * 56;
            assert_eq!(bytes[header..header + 4], 3u32.to_le_bytes());
            let (offset, address) = (word(&bytes, header + 8), word(&bytes, header + 16));
            assert_eq!(address - offset, base, "at {base:#x}");
            let offset = usize::try_from(offset).expect("an offset");
            assert_eq!(&bytes[offset..offset + interpreter.len()], interpreter);
        }
    }

    /// Verifies: REQ-IMAGE-1. Technique: fault-injection. Oracle:
    /// specification. A segment below the address the object is loaded at
    /// would begin before the file does, and is refused.
    #[test]
    #[should_panic(expected = "a segment at or above the address the object is loaded at")]
    fn a_segment_below_the_load_address_is_refused() {
        let _ = Builder::new()
            .load_at(0x40_0000)
            .segment(4, 0x1000, 8, 4)
            .bytes();
    }

    /// Verifies: REQ-IMAGE-2. Technique: partition. Oracle: specification.
    /// A note is laid as the gABI's note section says one: the sizes of
    /// its owner's name (with its NUL) and of its description, its type,
    /// then the name and the description, each padded to the segment's
    /// alignment.
    #[test]
    fn a_note_is_its_sizes_its_type_and_its_padded_name_and_description() {
        let mut four = Vec::new();
        for word in [4u32, 3, 5] {
            four.extend_from_slice(&word.to_le_bytes());
        }
        four.extend_from_slice(b"GNU\0abc\0");
        assert_eq!(super::note(b"GNU", 5, b"abc", 4), four);
        let mut eight = Vec::new();
        for word in [3u32, 3, 1] {
            eight.extend_from_slice(&word.to_le_bytes());
        }
        eight.extend_from_slice(b"XY\0\0abc\0\0\0\0\0");
        assert_eq!(super::note(b"XY", 1, b"abc", 8), eight);
    }

    /// Verifies: Go's build information is laid out as Go's linker lays it
    /// out. Technique: partition -- a release's string, shorter than 128
    /// bytes, its length one byte; module lines past 128, theirs two.
    /// Oracle: Go's `debug/buildinfo`, by hand: the magic, the size of a
    /// pointer and the flag of the inline form in 32 bytes, then each
    /// string after its length as a uvarint, the lines between Go's
    /// sentinels.
    #[test]
    fn go_s_build_information_is_its_header_and_each_string_after_its_length() {
        let lines = format!("path\texample.org/{}\n", "a".repeat(200));
        let mut fixture = Builder::new();
        fixture.go_build_information("go1.26.12", &lines);
        let laid = fixture.sections.last().expect("a section");
        assert_eq!(
            (laid.name.as_str(), laid.kind),
            (".go.buildinfo", SHT_PROGBITS)
        );
        let mut expected = b"\xff Go buildinf:\x08\x02".to_vec();
        expected.resize(32, 0);
        expected.push(9);
        expected.extend_from_slice(b"go1.26.12");
        let framed = 16 + lines.len() + 16;
        assert!((0x80..0x4000).contains(&framed));
        expected.push(u8::try_from(framed & 0x7f).expect("seven bits") | 0x80);
        expected.push(u8::try_from(framed >> 7).expect("seven bits"));
        expected.extend_from_slice(b"0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6");
        expected.extend_from_slice(lines.as_bytes());
        expected.extend_from_slice(b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2");
        assert_eq!(laid.bytes, expected);
    }

    /// Verifies: a version's definition and requirement carry its name's
    /// hash as the loader compares it. Technique: partition -- a name, and
    /// the empty one. Oracle: the gABI's `elf_hash`, and the hash every
    /// program linked against glibc carries for `GLIBC_2.2.5` in its
    /// `.gnu.version_r`, 0x09691a75.
    #[test]
    fn a_version_carries_the_hash_of_its_name() {
        assert_eq!(super::elf_hash("GLIBC_2.2.5"), 0x0969_1a75);
        assert_eq!(super::elf_hash(""), 0);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! An ELF64 object for x86-64 of a test's making, as far as the loader
//! reads it: the file header, the program headers, and every table laid out
//! from 0x400 in one segment the file loads at the address of its offset, so
//! that an address a table is named by is where it is in the file; and,
//! where it is given comments, the `.comment` section after it. The tests
//! of `atomos_image::elf`, the one reader of ELF, and of what draws edges
//! from what it reads build their objects with it. And what a test's
//! initramfs lays of the build machine's to start a program, found by that
//! reader's search ([`with_their_libraries`]).

/// Where the first table lies: past the file header and room for fifteen
/// program headers.
const DATA: u64 = 0x400;

/// An object being built.
#[derive(Debug, Clone)]
pub struct Builder {
    kind: u16,
    strings: Vec<u8>,
    dynamic: Vec<(u64, u64)>,
    blobs: Vec<u8>,
    segments: Vec<(u32, u64, u64, u64)>,
    comments: Vec<u8>,
}

impl Builder {
    /// A shared object with nothing in it yet but an empty dynamic section.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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

    /// The address `bytes` are loaded at, laid out at the next multiple of
    /// eight.
    pub fn blob(&mut self, bytes: &[u8]) -> u64 {
        self.blobs.resize(self.blobs.len().next_multiple_of(8), 0);
        let at = DATA + self.blobs.len() as u64;
        self.blobs.extend_from_slice(bytes);
        at
    }

    /// A program header of the type `kind` over `size` bytes at `address`,
    /// aligned to `align`.
    pub fn segment(&mut self, kind: u32, address: u64, size: u64, align: u64) -> &mut Self {
        self.segments.push((kind, address, size, align));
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
        let mut note = Vec::new();
        for field in [owner.len() + 1, description.len()] {
            note.extend_from_slice(&u32::try_from(field).unwrap_or(u32::MAX).to_le_bytes());
        }
        note.extend_from_slice(&kind.to_le_bytes());
        note.extend_from_slice(owner);
        note.push(0);
        note.resize(note.len().next_multiple_of(4), 0);
        note.extend_from_slice(description);
        note.resize(note.len().next_multiple_of(4), 0);
        let at = self.blob(&note);
        self.segment(4, at, note.len() as u64, 4)
    }

    /// A string of its `.comment` section, as a compiler or a linker names
    /// itself there.
    pub fn comment(&mut self, text: &str) -> &mut Self {
        if self.comments.is_empty() {
            self.comments.push(0);
        }
        self.comments.extend_from_slice(text.as_bytes());
        self.comments.push(0);
        self
    }

    /// The object's bytes: its table of names and its dynamic section,
    /// `DT_STRTAB` and `DT_STRSZ` added before every other tag, laid after
    /// every other table; and where it has comments, its `.comment` section
    /// and the section headers that name it after what it loads.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut built = Self {
            kind: self.kind,
            strings: Vec::new(),
            dynamic: self.dynamic.clone(),
            blobs: self.blobs.clone(),
            segments: self.segments.clone(),
            comments: Vec::new(),
        };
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
        let mut headers = vec![
            (1, 0, DATA + built.blobs.len() as u64, 0x1000),
            (2, dynamic, section.len() as u64, 8),
        ];
        headers.extend(built.segments.iter().copied());
        let mut out = vec![0u8; usize::try_from(DATA).unwrap_or(0)];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&self.kind.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out[0x38..0x3a].copy_from_slice(&u16::try_from(headers.len()).unwrap_or(0).to_le_bytes());
        for (index, (kind, address, size, align)) in headers.iter().enumerate() {
            let at = 0x40 + index * 56;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            for (field, value) in [
                (8, address),
                (16, address),
                (32, size),
                (40, size),
                (48, align),
            ] {
                out[at + field..at + field + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        out.extend_from_slice(&built.blobs);
        if !self.comments.is_empty() {
            self.sections(&mut out);
        }
        out
    }

    /// `out` given its `.comment` section, the table of section names, and
    /// three section headers: the null one, the comments' and the table's.
    fn sections(&self, out: &mut Vec<u8>) {
        let names = b"\0.comment\0.shstrtab\0";
        let comments_at = out.len() as u64;
        out.extend_from_slice(&self.comments);
        let names_at = out.len() as u64;
        out.extend_from_slice(names);
        out.resize(out.len().next_multiple_of(8), 0);
        let headers_at = out.len() as u64;
        for (name, offset, size) in [
            (0u32, 0, 0),
            (1, comments_at, self.comments.len() as u64),
            (10, names_at, names.len() as u64),
        ] {
            let mut header = [0u8; 64];
            header[..4].copy_from_slice(&name.to_le_bytes());
            header[24..32].copy_from_slice(&offset.to_le_bytes());
            header[32..40].copy_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&header);
        }
        out[0x28..0x30].copy_from_slice(&headers_at.to_le_bytes());
        out[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        out[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        out[0x3e..0x40].copy_from_slice(&2u16.to_le_bytes());
    }
}

impl Default for Builder {
    /// As [`Builder::new`].
    fn default() -> Self {
        Self {
            kind: 3,
            strings: vec![0],
            dynamic: Vec::new(),
            blobs: Vec::new(),
            segments: Vec::new(),
            comments: Vec::new(),
        }
    }
}

/// Each of `programs` -- its path relative to the root, and its bytes --
/// with what the loader loads to start it, each once, out of the tree at
/// `root` (the build machine's `/` for a test's initramfs), as the one
/// search finds it ([`atomos_image::elf::closure`] over glibc's trusted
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
        let closure = atomos_image::elf::closure(
            &format!("/{path}"),
            String::new(),
            &binary,
            &atomos_image::elf::Loader::trusted(),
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

    use super::{Builder, with_their_libraries};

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

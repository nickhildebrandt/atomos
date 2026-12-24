// SPDX-License-Identifier: Apache-2.0

//! An ELF64 object for x86-64 of a test's making, as far as the loader
//! reads it: the file header, the program headers, and every table laid out
//! from 0x400 in one segment the file loads at the address of its offset, so
//! that an address a table is named by is where it is in the file. The tests
//! of `atomos_image::elf`, the one reader of ELF, and of what draws edges
//! from what it reads build their objects with it.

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

    /// The object's bytes: its table of names and its dynamic section,
    /// `DT_STRTAB` and `DT_STRSZ` added before every other tag, laid after
    /// every other table.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut built = Self {
            kind: self.kind,
            strings: Vec::new(),
            dynamic: self.dynamic.clone(),
            blobs: self.blobs.clone(),
            segments: self.segments.clone(),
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
        out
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
        }
    }
}

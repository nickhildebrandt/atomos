// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A folder: the coders of a 7z archive's solid block, bound into one
//! stream that decodes its packed streams to its files' data.
//!
//! Each coder has one output and as many inputs as its method takes -- four
//! for BCJ2, one for every other -- and every input is bound to another
//! coder's output or is one of the folder's packed streams; the output no
//! binding takes is the folder's. A folder is checked whole before a byte
//! of it is decoded: its coders form a tree from that output, every coder
//! reached once, so that no binding leads in a circle or leaves a coder
//! aside; at most 64 coders and 64 inputs, 7-Zip's own bound; every
//! coder's stated memory together within [`Limits::memory`], and what
//! they leave shared among them.
//!
//! The coders are atomos's one implementation of each (decision 0039,
//! CONTRIBUTING §4): LZMA and LZMA2 under their filters -- Delta and the
//! branch converters -- one chain of liblzma's raw decoder, and the filters
//! over any other coder liblzma's too, that coder's output carried as
//! LZMA2's stored chunks, which LZMA2 copies; Deflate, bzip2
//! and Zstandard their libraries', every one through
//! `atomos-archive-decoder`, the one bounded decoder; PPMd variant H the
//! crate's own model ([`crate::ppmd`], decision 0339) with 7z's range
//! decoder; BCJ2 ported from the public-domain LZMA SDK ([`super::bcj2`]).
//! Deflate64, 7z's AES and a method of no known identifier are refused by
//! name.
//!
//! [`Limits::memory`]: crate::limits::Limits::memory

use std::cell::RefCell;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;

use atomos_archive_decoder::{
    Architecture, Bounds, Coder as Chained, Decoder, Encoding, Filter, Raw,
};
use atomos_archive_methods::{Deflate, Plain, Zstd};

use super::Error;
use super::bcj2::Bcj2;
use super::ppmd::Ppmd;

/// The most coders a folder has, and the most inputs its coders have
/// together: 7-Zip's `k_NumCodersStreams_in_Folder_MAX`.
pub(super) const MOST_CODERS: usize = 64;

/// A coder's method, as its identifier names it (7-Zip's `Methods.txt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Method {
    /// `00`: the data as it is.
    Copy,
    /// `03 01 01`: LZMA.
    Lzma,
    /// `21`: LZMA2.
    Lzma2,
    /// `03 04 01`: PPMd variant H.
    Ppmd,
    /// `03 03 01 1B`: BCJ2, x86's branch converter of four streams.
    Bcj2,
    /// A branch converter of one stream: `03 03 01 03` x86, `03 03 02 05`
    /// PowerPC, `03 03 04 01` IA-64, `03 03 05 01` ARM, `03 03 07 01` ARM
    /// Thumb, `03 03 08 05` SPARC, `0A` ARM64, `0B` RISC-V.
    Branch(Architecture),
    /// `03`: Delta.
    Delta,
    /// `04 01 08`: Deflate.
    Deflate,
    /// `04 01 09`: Deflate64, which zlib does not decode.
    Deflate64,
    /// `04 02 02`: bzip2.
    Bzip2,
    /// `04 F7 11 01`: Zstandard, as 7-Zip's Zstandard edition writes it.
    Zstd,
    /// `06 F1 07 01`: 7z's AES-256 with its SHA-256 key derivation.
    Aes,
    /// Any other identifier.
    Unknown(Vec<u8>),
}

impl Method {
    /// The method `id` names.
    pub(super) fn of(id: &[u8]) -> Self {
        match id {
            [0x00] => Self::Copy,
            [0x03] => Self::Delta,
            [0x0a] => Self::Branch(Architecture::Arm64),
            [0x0b] => Self::Branch(Architecture::RiscV),
            [0x21] => Self::Lzma2,
            [0x03, 0x01, 0x01] => Self::Lzma,
            [0x03, 0x03, 0x01, 0x03] => Self::Branch(Architecture::X86),
            [0x03, 0x03, 0x01, 0x1b] => Self::Bcj2,
            [0x03, 0x03, 0x02, 0x05] => Self::Branch(Architecture::PowerPc),
            [0x03, 0x03, 0x04, 0x01] => Self::Branch(Architecture::Ia64),
            [0x03, 0x03, 0x05, 0x01] => Self::Branch(Architecture::Arm),
            [0x03, 0x03, 0x07, 0x01] => Self::Branch(Architecture::ArmThumb),
            [0x03, 0x03, 0x08, 0x05] => Self::Branch(Architecture::Sparc),
            [0x03, 0x04, 0x01] => Self::Ppmd,
            [0x04, 0x01, 0x08] => Self::Deflate,
            [0x04, 0x01, 0x09] => Self::Deflate64,
            [0x04, 0x02, 0x02] => Self::Bzip2,
            [0x04, 0xf7, 0x11, 0x01] => Self::Zstd,
            [0x06, 0xf1, 0x07, 0x01] => Self::Aes,
            other => Self::Unknown(other.to_vec()),
        }
    }

    /// Its name, as 7-Zip says it; an unknown one's identifier in hex.
    pub(crate) fn name(&self) -> String {
        match self {
            Self::Copy => "Copy".to_owned(),
            Self::Lzma => "LZMA".to_owned(),
            Self::Lzma2 => "LZMA2".to_owned(),
            Self::Ppmd => "PPMd".to_owned(),
            Self::Bcj2 => "BCJ2".to_owned(),
            Self::Branch(architecture) => format!("the {architecture:?} branch converter"),
            Self::Delta => "Delta".to_owned(),
            Self::Deflate => "Deflate".to_owned(),
            Self::Deflate64 => "Deflate64".to_owned(),
            Self::Bzip2 => "BZip2".to_owned(),
            Self::Zstd => "Zstandard".to_owned(),
            Self::Aes => "7z's AES-256".to_owned(),
            Self::Unknown(id) => {
                // An identifier is at most 15 bytes, which a u128 holds.
                let value = id
                    .iter()
                    .fold(0_u128, |value, &byte| value << 8 | u128::from(byte));
                format!("the method {value:#X}")
            }
        }
    }

    /// The inputs its coder takes: four for BCJ2, one for every other.
    fn inputs(&self) -> usize {
        if *self == Self::Bcj2 { 4 } else { 1 }
    }

    /// Whether its coder is a filter of liblzma's chain, over an LZMA or
    /// LZMA2 coder or another such filter.
    fn is_filter(&self) -> bool {
        matches!(self, Self::Branch(_) | Self::Delta)
    }
}

/// One coder of a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Coder {
    /// Its method.
    pub(crate) method: Method,
    /// Its properties, as the method states them.
    pub(crate) properties: Vec<u8>,
    /// How many inputs it takes.
    pub(crate) inputs: usize,
    /// The folder's number of its first input: the inputs are numbered
    /// coder by coder.
    pub(crate) first_input: usize,
}

/// A folder: its coders, how they are bound, and the packed streams it
/// decodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Folder {
    /// The coders.
    pub(crate) coders: Vec<Coder>,
    /// For each input, the coder whose output it takes; none for a packed
    /// stream's.
    pub(crate) bound: Vec<Option<usize>>,
    /// The inputs the packed streams go to, in the packed streams' order.
    pub(crate) packed: Vec<usize>,
    /// The archive's number of the folder's first packed stream.
    pub(crate) first_packed: usize,
    /// The coder whose output is the folder's.
    pub(crate) main: usize,
    /// The size each coder decodes to.
    pub(crate) sizes: Vec<u64>,
    /// The CRC-32 of what the folder decodes to, where it is stated.
    pub(crate) crc: Option<u32>,
}

impl Folder {
    /// The size the folder decodes to.
    pub(crate) fn size(&self) -> u64 {
        self.sizes[self.main]
    }

    /// Whether 7z's AES encrypts it.
    pub(crate) fn is_encrypted(&self) -> bool {
        self.coders.iter().any(|coder| coder.method == Method::Aes)
    }

    /// The folder's coders as one tree from its output -- their counts held
    /// to [`MOST_CODERS`] as they are read --: each coder of the inputs its
    /// method takes; every coder reached from the folder's output once.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] and [`Error::Cycle`].
    pub(crate) fn check(&self) -> Result<(), Error> {
        for coder in &self.coders {
            let known = !matches!(coder.method, Method::Unknown(_));
            if known && coder.inputs != coder.method.inputs() {
                return Err(Error::Malformed(
                    "a coder of more inputs or fewer than it takes",
                ));
            }
        }
        let mut reached = vec![false; self.coders.len()];
        let mut waiting = vec![self.main];
        while let Some(coder) = waiting.pop() {
            if std::mem::replace(&mut reached[coder], true) {
                return Err(Error::Cycle);
            }
            let Coder {
                inputs,
                first_input,
                ..
            } = self.coders[coder];
            waiting.extend(
                self.bound[first_input..first_input + inputs]
                    .iter()
                    .filter_map(|output| *output),
            );
        }
        if reached.contains(&false) {
            return Err(Error::Cycle);
        }
        Ok(())
    }
}

/// The archive, shared by every packed stream a folder reads at once.
pub(super) type Shared<'s, R> = Rc<RefCell<&'s mut R>>;

/// A packed stream: its part of the archive, read at its own place.
struct Region<'s, R> {
    /// The archive.
    source: Shared<'s, R>,
    /// Where the next byte lies.
    at: u64,
    /// What is left.
    left: u64,
}

impl<R: Read + Seek> Read for Region<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let room = usize::try_from(self.left).map_or(buffer.len(), |left| left.min(buffer.len()));
        if room == 0 {
            return Ok(0);
        }
        let mut source = self.source.borrow_mut();
        source.seek(SeekFrom::Start(self.at))?;
        let read = source.read(&mut buffer[..room])?;
        self.at += read as u64;
        self.left -= read as u64;
        Ok(read)
    }
}

/// A folder being built into its stream: its packed streams where they lie
/// in the archive, and the memory each coder may take.
pub(super) struct Building<'f, 's, R> {
    /// The folder.
    pub(super) folder: &'f Folder,
    /// The archive's packed streams, where each lies and how long it is.
    pub(super) packed: &'f [(u64, u64)],
    /// The archive.
    pub(super) source: Shared<'s, R>,
    /// The memory the coders may take together.
    pub(super) memory: u64,
}

impl<'s, R: Read + Seek + 's> Building<'_, 's, R> {
    /// What the folder decodes to, held to its size by its last coder.
    ///
    /// # Errors
    ///
    /// [`Error::Encrypted`] for a folder 7z's AES encrypts,
    /// [`Error::Unsupported`] for a method or a chain of them no coder
    /// here decodes, [`Error::Properties`] for properties its method does
    /// not take, and [`Error::Memory`] for coders that state more memory
    /// together than they may take.
    pub(super) fn stream(&self) -> Result<Box<dyn Read + 's>, Error> {
        if self.folder.is_encrypted() {
            return Err(Error::Encrypted);
        }
        let stated = self.stated()?;
        if stated > self.memory {
            return Err(Error::Memory { limit: self.memory });
        }
        // What the coders leave beside what they state, shared among them
        // alike: Zstandard's window, which only its frame states, and a
        // decoder's own buffers.
        let coders = u64::try_from(self.folder.coders.len()).unwrap_or(u64::MAX);
        self.output(self.folder.main, (self.memory - stated) / coders.max(1))
    }

    /// The memory every coder states together: LZMA's and LZMA2's
    /// dictionaries, cut to what they decode to; PPMd's model; Deflate's
    /// window and bzip2's blocks. Zstandard states its window in its frame,
    /// and is held to what the others leave.
    fn stated(&self) -> Result<u64, Error> {
        let mut sum = 0_u64;
        for (coder, size) in self.folder.coders.iter().zip(&self.folder.sizes) {
            let need = match coder.method {
                Method::Lzma | Method::Lzma2 => chained(coder, &[], Some(*size))?
                    .memory()
                    .ok_or_else(|| properties(coder))?,
                Method::Ppmd => u64::from(
                    Ppmd::properties(&coder.properties)
                        .ok_or_else(|| properties(coder))?
                        .1,
                ),
                Method::Deflate => Encoding::Deflate.least_memory(),
                Method::Bzip2 => Encoding::Bzip2.least_memory(),
                _ => 0,
            };
            sum = sum.saturating_add(need);
        }
        Ok(sum)
    }

    /// The bounds of `coder`'s output: its size, and its share of the
    /// memory the coders leave, `spare`, with its own.
    fn bounds(&self, coder: usize, own: u64, spare: u64) -> Bounds {
        Bounds {
            expanded_bytes: self.folder.sizes[coder],
            memory_bytes: own.saturating_add(spare),
        }
    }

    /// The input `place` of `coder`: another coder's output, or a packed
    /// stream.
    fn input(&self, coder: usize, place: usize, spare: u64) -> Result<Box<dyn Read + 's>, Error> {
        let input = self.folder.coders[coder].first_input + place;
        if let Some(output) = self.folder.bound[input] {
            return self.output(output, spare);
        }
        // A checked folder's unbound input is one of its packed streams.
        let order = self
            .folder
            .packed
            .iter()
            .position(|packed| *packed == input)
            .ok_or(Error::Malformed("an input neither bound nor packed"))?;
        let (at, left) = *self
            .packed
            .get(self.folder.first_packed + order)
            .ok_or(Error::Malformed("a packed stream the archive lacks"))?;
        Ok(Box::new(Region {
            source: Rc::clone(&self.source),
            at,
            left,
        }))
    }

    /// What `coder` decodes to, `spare` its share of the memory the coders
    /// leave.
    fn output(&self, coder: usize, spare: u64) -> Result<Box<dyn Read + 's>, Error> {
        let this = &self.folder.coders[coder];
        let size = self.folder.sizes[coder];
        Ok(match &this.method {
            Method::Copy => Box::new(Decoder::new(
                Plain,
                self.input(coder, 0, spare)?,
                self.bounds(coder, 0, spare),
            )),
            Method::Deflate => Box::new(Decoder::new(
                Deflate::default(),
                self.input(coder, 0, spare)?,
                self.bounds(coder, Encoding::Deflate.least_memory(), spare),
            )),
            Method::Zstd => Box::new(Decoder::new(
                Zstd::default(),
                self.input(coder, 0, spare)?,
                self.bounds(coder, 0, spare),
            )),
            Method::Bzip2 => self.bzip2(coder, spare)?,
            Method::Lzma | Method::Lzma2 | Method::Branch(_) | Method::Delta => {
                self.chain(coder, spare)?
            }
            Method::Ppmd => {
                let (order, memory) =
                    Ppmd::properties(&this.properties).ok_or_else(|| properties(this))?;
                Box::new(
                    Ppmd::new(self.input(coder, 0, spare)?, order, memory, size)
                        .ok_or_else(|| properties(this))?,
                )
            }
            Method::Bcj2 => Box::new(Bcj2::new(
                [
                    self.input(coder, 0, spare)?,
                    self.input(coder, 1, spare)?,
                    self.input(coder, 2, spare)?,
                    self.input(coder, 3, spare)?,
                ],
                size,
            )),
            Method::Deflate64 | Method::Aes | Method::Unknown(_) => {
                return Err(Error::Unsupported(this.method.name()));
            }
        })
    }

    /// bzip2's stream of `coder`, by libbz2 where the crate is built with
    /// the feature `bzip2`.
    #[cfg(feature = "bzip2")]
    fn bzip2(&self, coder: usize, spare: u64) -> Result<Box<dyn Read + 's>, Error> {
        Ok(Box::new(Decoder::new(
            atomos_archive_methods::Bzip2::default(),
            self.input(coder, 0, spare)?,
            self.bounds(coder, Encoding::Bzip2.least_memory(), spare),
        )))
    }

    /// bzip2 is not decoded where the crate is built without libbz2.
    #[cfg(not(feature = "bzip2"))]
    #[expect(
        clippy::unused_self,
        reason = "the one call of both forms, the other of which reads the folder"
    )]
    fn bzip2(&self, _: usize, _: u64) -> Result<Box<dyn Read + 's>, Error> {
        Err(Error::Unsupported(Method::Bzip2.name()))
    }

    /// The chain of liblzma's raw decoder from `coder` down: its filters,
    /// then the LZMA or LZMA2 coder beneath them, whose input is the
    /// chain's -- or, where the filters lie over another coder or over a
    /// packed stream, as 7-Zip lays BCJ over PPMd, bzip2, Deflate or Copy
    /// for a program, that coder's output or that stream carried
    /// ([`Carried`]).
    fn chain(&self, coder: usize, spare: u64) -> Result<Box<dyn Read + 's>, Error> {
        let mut filters = Vec::new();
        let mut at = coder;
        while self.folder.coders[at].method.is_filter() {
            let this = &self.folder.coders[at];
            filters.push(filter(this)?);
            let Some(beneath) = self.folder.bound[this.first_input] else {
                let input = self.input(at, 0, spare)?;
                return self.carried(coder, &filters, at, input, spare);
            };
            at = beneath;
        }
        let bottom = &self.folder.coders[at];
        if !matches!(bottom.method, Method::Lzma | Method::Lzma2) {
            let input = self.output(at, spare)?;
            return self.carried(coder, &filters, at, input, spare);
        }
        let raw = chained(bottom, &filters, Some(self.folder.sizes[at]))?;
        let own = raw.memory().ok_or_else(|| properties(bottom))?;
        Ok(Box::new(Decoder::new(
            raw,
            self.input(at, 0, spare)?,
            self.bounds(coder, own, spare),
        )))
    }

    /// `filters` over `input`, which coder `at` decodes to, the chain from
    /// `coder`: liblzma's filters over LZMA2 of the least dictionary, the
    /// input carried as its stored chunks, which LZMA2 copies.
    fn carried(
        &self,
        coder: usize,
        filters: &[Filter],
        at: usize,
        input: Box<dyn Read + 's>,
        spare: u64,
    ) -> Result<Box<dyn Read + 's>, Error> {
        let raw = Raw::new(filters, Chained::Lzma2(0), Some(self.folder.sizes[at]))
            .ok_or_else(|| Error::Unsupported("a chain of more than three filters".to_owned()))?;
        let own = raw.memory().unwrap_or(LEAST_DICTIONARY);
        Ok(Box::new(Decoder::new(
            raw,
            Carried::new(input),
            self.bounds(coder, own, spare),
        )))
    }
}

/// The bytes LZMA2's dictionary byte 0 states, 4 KiB: liblzma's least.
const LEAST_DICTIONARY: u64 = 4 << 10;

/// The most bytes of an LZMA2 stored chunk: its size is stated less one,
/// in 16 bits.
const STORED_CHUNK: u64 = 1 << 16;

/// A stream carried as LZMA2's stored chunks, so that liblzma's filters --
/// which its raw decoder chains over LZMA or LZMA2 alone -- decode what
/// another coder decodes: each chunk of up to 64 KiB its control byte, the
/// first resetting the dictionary, and its size less one, big-endian; the
/// stream's end LZMA2's end, a 0 (the LZMA SDK's `Lzma2Dec.c`). LZMA2
/// copies a stored chunk as it is, so the filters see the stream itself:
/// atomos has one of each branch converter and of Delta, liblzma's.
struct Carried<'s> {
    /// What is carried.
    input: Box<dyn Read + 's>,
    /// The chunk being handed on: its three bytes, then its data.
    chunk: Vec<u8>,
    /// How much of it is handed on.
    at: usize,
    /// Whether a chunk was made: the first resets the dictionary.
    begun: bool,
    /// Whether the end was made.
    ended: bool,
}

impl<'s> Carried<'s> {
    /// `input`, carried.
    fn new(input: Box<dyn Read + 's>) -> Self {
        Self {
            input,
            chunk: Vec::new(),
            at: 0,
            begun: false,
            ended: false,
        }
    }

    /// The next chunk made: up to [`STORED_CHUNK`] bytes of the input, or
    /// the end where it has none left.
    fn next_chunk(&mut self) -> Result<(), io::Error> {
        self.chunk.clear();
        self.chunk.extend([0, 0, 0]);
        self.at = 0;
        let read = (&mut self.input)
            .take(STORED_CHUNK)
            .read_to_end(&mut self.chunk)?;
        let Some(stated) = read.checked_sub(1) else {
            self.chunk.truncate(1);
            self.ended = true;
            return Ok(());
        };
        let [high, low] = u16::try_from(stated).unwrap_or(u16::MAX).to_be_bytes();
        self.chunk[..3].copy_from_slice(&[if self.begun { 2 } else { 1 }, high, low]);
        self.begun = true;
        Ok(())
    }
}

impl Read for Carried<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.at == self.chunk.len() {
            if self.ended {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let length = buffer.len().min(self.chunk.len() - self.at);
        buffer[..length].copy_from_slice(&self.chunk[self.at..self.at + length]);
        self.at += length;
        Ok(length)
    }
}

/// The raw chain of `filters` over the LZMA or LZMA2 `coder`, which
/// decodes to `size` bytes.
fn chained(coder: &Coder, filters: &[Filter], size: Option<u64>) -> Result<Raw, Error> {
    let bottom = match (&coder.method, coder.properties.as_slice()) {
        (Method::Lzma, stated) => <[u8; 5]>::try_from(stated).ok().map(Chained::Lzma),
        (Method::Lzma2, [byte]) => Some(Chained::Lzma2(*byte)),
        _ => None,
    }
    .ok_or_else(|| properties(coder))?;
    Raw::new(filters, bottom, size)
        .ok_or_else(|| Error::Unsupported("a chain of more than three filters".to_owned()))
}

/// The filter of `coder`, a branch converter or Delta.
fn filter(coder: &Coder) -> Result<Filter, Error> {
    match (&coder.method, coder.properties.as_slice()) {
        (Method::Delta, [distance]) => Ok(Filter::Delta(*distance)),
        (Method::Branch(architecture), []) => Ok(Filter::Branch {
            architecture: *architecture,
            start: 0,
        }),
        (Method::Branch(architecture), [a, b, c, d]) => Ok(Filter::Branch {
            architecture: *architecture,
            start: u32::from_le_bytes([*a, *b, *c, *d]),
        }),
        _ => Err(properties(coder)),
    }
}

/// The refusal of `coder`'s properties.
fn properties(coder: &Coder) -> Error {
    Error::Properties(coder.method.name())
}

/// A coder's stream that is not one of its method: the coders here that
/// are not `atomos-archive-decoder`'s, BCJ2 and PPMd, say so, as an
/// [`io::ErrorKind::InvalidData`].
#[derive(Debug, thiserror::Error)]
#[error("the {coder} stream {why}")]
pub(super) struct Damaged {
    /// The coder.
    pub(super) coder: &'static str,
    /// What is wrong.
    pub(super) why: &'static str,
}

impl Damaged {
    /// The refusal as a read says it.
    pub(super) fn refused(coder: &'static str, why: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self { coder, why })
    }
}

#[cfg(test)]
mod tests {
    use atomos_archive_decoder::{Architecture, Filter, Raw};

    use super::{Coder, Error, Folder, Method, chained, filter};

    /// A coder of `method` and `properties`, taking the inputs its method
    /// takes from `first_input` on.
    fn coder(method: Method, properties: &[u8], first_input: usize) -> Coder {
        Coder {
            inputs: method.inputs(),
            method,
            properties: properties.to_vec(),
            first_input,
        }
    }

    /// Verifies: M12.29 (a method refused is refused by its name).
    /// Technique: partition (each method). Oracle: specification (7-Zip's
    /// `Methods.txt`).
    #[test]
    fn every_method_is_told_by_its_identifier_and_said_by_its_name() {
        let named = [
            (&[0x00][..], "Copy"),
            (&[0x21], "LZMA2"),
            (&[0x03, 0x01, 0x01], "LZMA"),
            (&[0x03, 0x04, 0x01], "PPMd"),
            (&[0x03, 0x03, 0x01, 0x1b], "BCJ2"),
            (&[0x03, 0x03, 0x01, 0x03], "the X86 branch converter"),
            (&[0x0b], "the RiscV branch converter"),
            (&[0x03], "Delta"),
            (&[0x04, 0x01, 0x08], "Deflate"),
            (&[0x04, 0x01, 0x09], "Deflate64"),
            (&[0x04, 0x02, 0x02], "BZip2"),
            (&[0x04, 0xf7, 0x11, 0x01], "Zstandard"),
            (&[0x06, 0xf1, 0x07, 0x01], "7z's AES-256"),
            (&[0x7f, 0x01], "the method 0x7F01"),
        ];
        for (id, name) in named {
            assert_eq!(Method::of(id).name(), name);
        }
    }

    /// Verifies: REQ-SEC-12. Technique: breaker (a coder reached twice
    /// from the folder's output, which the bindings as read never make).
    /// Oracle: specification (a folder's coders are a tree).
    #[test]
    fn a_coder_reached_twice_or_of_inputs_its_method_does_not_take_is_refused() {
        // BCJ2's first two inputs both bound to coder 1's output.
        let twice = Folder {
            coders: vec![coder(Method::Bcj2, &[], 0), coder(Method::Copy, &[], 4)],
            bound: vec![Some(1), Some(1), None, None, None],
            packed: vec![2, 3, 4],
            first_packed: 0,
            main: 0,
            sizes: vec![0, 0],
            crc: None,
        };
        assert!(matches!(twice.check(), Err(Error::Cycle)));
        let mut one = coder(Method::Bcj2, &[], 0);
        one.inputs = 1;
        let fewer = Folder {
            coders: vec![one],
            bound: vec![None],
            packed: vec![0],
            first_packed: 0,
            main: 0,
            sizes: vec![0],
            crc: None,
        };
        assert!(matches!(
            fewer.check(),
            Err(Error::Malformed(
                "a coder of more inputs or fewer than it takes"
            ))
        ));
    }

    /// Verifies: REQ-SEC-12. Technique: boundary (three filters, four).
    /// Oracle: specification (liblzma's chain of at most three filters
    /// over its coder; 7-Zip's branch converters' start offset).
    #[test]
    fn a_chain_holds_three_filters_and_a_branch_converter_its_start() {
        let lzma2 = coder(Method::Lzma2, &[18], 0);
        let three = vec![Filter::Delta(1); Raw::MOST_FILTERS];
        assert!(chained(&lzma2, &three, Some(4)).is_ok());
        let mut four = three;
        four.push(Filter::Delta(1));
        assert!(matches!(
            chained(&lzma2, &four, Some(4)),
            Err(Error::Unsupported(what)) if what == "a chain of more than three filters"
        ));
        assert!(matches!(
            chained(&coder(Method::Lzma, &[93, 0, 0], 0), &[], None),
            Err(Error::Properties(name)) if name == "LZMA"
        ));
        let arm = Method::Branch(Architecture::Arm);
        assert_eq!(
            filter(&coder(arm.clone(), &[0, 16, 0, 0], 0)).ok(),
            Some(Filter::Branch {
                architecture: Architecture::Arm,
                start: 4096
            })
        );
        assert!(matches!(
            filter(&coder(arm, &[0, 16], 0)),
            Err(Error::Properties(_))
        ));
    }
}

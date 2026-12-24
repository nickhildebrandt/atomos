// SPDX-License-Identifier: Apache-2.0

//! An artefact's manifest: each of its parts a tree in its normal form
//! ([`super::tree`]), written in one canonical form and named by the
//! framed SHA-256 of it -- so that one artefact is one manifest, whoever
//! kept it, and a manifest read back is the one that was named.
//!
//! ## The form
//!
//! Every number little-endian, every run of bytes its length first (a
//! `u32`), nothing implied by where it lies:
//!
//! ```text
//! "atomos-cache-manifest\n"
//! u8 parts, then each part in order:
//!   u8 part (0 runtime, 1 development, 2 debug)
//!   u8 times (0 one moment: i64 seconds, u32 nanoseconds; 1 each entry's own)
//!   u64 entries, then each entry in the order of its path's bytes:
//!     bytes path
//!     [i64 seconds, u32 nanoseconds: where the tree keeps each entry's time]
//!     u8 kind, then
//!       0 directory: u32 mode
//!       1 file:      u32 mode, [32] content, u64 length,
//!                    u8 capability (0 none, 1 bytes capability)
//!       2 link:      bytes target
//!       3 hard link: bytes path of the file
//! ```
//!
//! A reading refuses anything a writing would not have written -- parts
//! or entries out of order or twice, a byte left over, a tree that does
//! not hold together ([`Tree::new`]) -- so that the bytes of a manifest
//! read are the bytes it was named by: `read(b)` succeeds only where
//! `encode(read(b)) == b`.

use std::collections::BTreeMap;

use atomos_cryptography::digest::framed;

use super::Digest;
use super::tree::{Entry, Kind, Malformed, Moment, RelativePath, Times, Tree};

/// What every manifest starts with: its format's name, and no number of a
/// form (Q-535).
const MAGIC: &[u8; 22] = b"atomos-cache-manifest\n";

/// A part of an artefact, as a recipe's outputs name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// What an image ships.
    Runtime,
    /// What other recipes build against, never shipped: headers, the
    /// unversioned link, static libraries.
    Development,
    /// The debug information separated from every ELF file, never shipped,
    /// served by build ID.
    Debug,
}

impl Part {
    /// Every part, in their order.
    pub const ALL: [Self; 3] = [Self::Runtime, Self::Development, Self::Debug];

    /// The byte the form writes it as.
    fn tag(self) -> u8 {
        match self {
            Self::Runtime => 0,
            Self::Development => 1,
            Self::Debug => 2,
        }
    }

    /// The part written as `tag`.
    fn of(tag: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|part| part.tag() == tag)
    }
}

/// An artefact's manifest: a tree for each of its parts that it has.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Manifest {
    /// Each part it has, and its tree.
    pub parts: BTreeMap<Part, Tree>,
}

impl Manifest {
    /// It in its one form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        // Three parts at most: one byte holds the count.
        out.push(u8::try_from(self.parts.len()).unwrap_or(u8::MAX));
        for (part, tree) in &self.parts {
            out.push(part.tag());
            match tree.times() {
                Times::Epoch(moment) => {
                    out.push(0);
                    moment_into(&mut out, moment);
                }
                Times::Own => out.push(1),
            }
            out.extend((tree.entries().len() as u64).to_le_bytes());
            for (path, entry) in tree.entries() {
                bytes_into(&mut out, path.as_bytes());
                if tree.times() == Times::Own {
                    moment_into(&mut out, entry.time);
                }
                kind_into(&mut out, &entry.kind);
            }
        }
        out
    }

    /// The manifest written as `bytes`, where they are one in its one form.
    ///
    /// # Errors
    ///
    /// [`Malformed`], saying the first thing that is not.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut reading = Cursor { bytes };
        if reading.take(MAGIC.len())? != MAGIC {
            return Err(Malformed("no manifest of this form"));
        }
        let count = reading.byte()?;
        let mut parts = BTreeMap::new();
        for _ in 0..count {
            let part = Part::of(reading.byte()?).ok_or(Malformed("no such part"))?;
            if parts.keys().next_back().is_some_and(|last| *last >= part) {
                return Err(Malformed("parts out of order, or one twice"));
            }
            let times = match reading.byte()? {
                0 => Times::Epoch(reading.moment()?),
                1 => Times::Own,
                _ => return Err(Malformed("no such kind of times")),
            };
            let mut entries = BTreeMap::new();
            for _ in 0..reading.u64()? {
                let path = RelativePath::new(reading.bytes()?.to_vec())?;
                if entries
                    .keys()
                    .next_back()
                    .is_some_and(|last: &RelativePath| *last >= path)
                {
                    return Err(Malformed("entries out of order, or one twice"));
                }
                let time = match times {
                    Times::Own => reading.moment()?,
                    Times::Epoch(moment) => moment,
                };
                let kind = reading.kind()?;
                entries.insert(path, Entry { kind, time });
            }
            parts.insert(part, Tree::new(times, entries)?);
        }
        if !reading.bytes.is_empty() {
            return Err(Malformed("bytes after the manifest's end"));
        }
        Ok(Self { parts })
    }

    /// The name it is kept under: the framed SHA-256 of its one form.
    #[must_use]
    pub fn digest(&self) -> Digest {
        digest_of(&self.encode())
    }

    /// Every content its parts hold, once each, with its length.
    #[must_use]
    pub fn contents(&self) -> BTreeMap<Digest, u64> {
        self.parts.values().flat_map(Tree::contents).collect()
    }
}

/// The name of a manifest written as `encoded`.
pub(super) fn digest_of(encoded: &[u8]) -> Digest {
    Digest(framed("atomos manifest", &[encoded]))
}

/// `moment` as the form writes it.
fn moment_into(out: &mut Vec<u8>, moment: Moment) {
    out.extend(moment.seconds.to_le_bytes());
    out.extend(moment.nanoseconds.to_le_bytes());
}

/// `bytes`, their length first.
fn bytes_into(out: &mut Vec<u8>, bytes: &[u8]) {
    // A path, a link's target and a capability are each far below 4 GiB:
    // the system's own limits are 4 KiB and a page.
    out.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend(bytes);
}

/// `kind` as the form writes it.
fn kind_into(out: &mut Vec<u8>, kind: &Kind) {
    match kind {
        Kind::Directory { mode } => {
            out.push(0);
            out.extend(mode.to_le_bytes());
        }
        Kind::File {
            mode,
            content,
            length,
            capability,
        } => {
            out.push(1);
            out.extend(mode.to_le_bytes());
            out.extend(content.0);
            out.extend(length.to_le_bytes());
            match capability {
                None => out.push(0),
                Some(capability) => {
                    out.push(1);
                    bytes_into(out, capability);
                }
            }
        }
        Kind::SymbolicLink { target } => {
            out.push(2);
            bytes_into(out, target);
        }
        Kind::Hardlink { file } => {
            out.push(3);
            bytes_into(out, file.as_bytes());
        }
    }
}

/// What is left of a manifest's bytes to read.
struct Cursor<'b> {
    bytes: &'b [u8],
}

impl<'b> Cursor<'b> {
    fn take(&mut self, count: usize) -> Result<&'b [u8], Malformed> {
        let (taken, rest) = self
            .bytes
            .split_at_checked(count)
            .ok_or(Malformed("a manifest cut short"))?;
        self.bytes = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        let (taken, rest) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or(Malformed("a manifest cut short"))?;
        self.bytes = rest;
        Ok(*taken)
    }

    fn byte(&mut self) -> Result<u8, Malformed> {
        Ok(self.array::<1>()?[0])
    }

    fn u32(&mut self) -> Result<u32, Malformed> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn bytes(&mut self) -> Result<&'b [u8], Malformed> {
        let length = usize::try_from(self.u32()?).map_err(|_| Malformed("a length past memory"))?;
        self.take(length)
    }

    fn moment(&mut self) -> Result<Moment, Malformed> {
        let seconds = i64::from_le_bytes(self.array()?);
        let nanoseconds = self.u32()?;
        if nanoseconds >= 1_000_000_000 {
            return Err(Malformed(
                "a time with a second's worth of nanoseconds or more",
            ));
        }
        Ok(Moment {
            seconds,
            nanoseconds,
        })
    }

    fn kind(&mut self) -> Result<Kind, Malformed> {
        Ok(match self.byte()? {
            0 => Kind::Directory { mode: self.u32()? },
            1 => {
                let mode = self.u32()?;
                let content = Digest(self.array()?);
                let length = self.u64()?;
                let capability = match self.byte()? {
                    0 => None,
                    1 => Some(self.bytes()?.to_vec()),
                    _ => return Err(Malformed("no such kind of capability")),
                };
                Kind::File {
                    mode,
                    content,
                    length,
                    capability,
                }
            }
            2 => Kind::SymbolicLink {
                target: self.bytes()?.to_vec(),
            },
            3 => Kind::Hardlink {
                file: RelativePath::new(self.bytes()?.to_vec())?,
            },
            _ => return Err(Malformed("no such kind of entry")),
        })
    }
}

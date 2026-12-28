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
//!   u8 times (0 one moment for the top and every entry: i64 seconds,
//!             u32 nanoseconds; 1 each entry's own, the top's the epoch)
//!   u64 entries below the top, then each in the order of its path's bytes:
//!     bytes path
//!     [i64 seconds, u32 nanoseconds: where the tree keeps each entry's time]
//!     u8 kind, then
//!       0 directory: u32 mode
//!       1 file:      u32 mode, [32] content, u64 length,
//!                    u8 capability (0 none, 1 bytes capability)
//!       2 link:      bytes target
//!       3 hard link: bytes path of the file's first name
//! ```
//!
//! The top is the normal form's ([`tree::top`]), and so is all a tree's
//! entries leave unsaid: every entry root's, a link's mode Linux's, a
//! file's further names numbered in their first names' order. One moment
//! is written where every entry has the top's, each entry's own where not.
//!
//! A reading refuses anything a writing would not have written -- parts
//! or entries out of order or twice, a byte left over, times written one by
//! one that are all one, a tree out of the normal form ([`tree::normal`])
//! -- so that the bytes of a manifest read are the bytes it was named by:
//! `read(b)` succeeds only where `encode(read(b)) == b`.

use std::collections::BTreeMap;

use atomos_cryptography::digest::framed;
use atomos_tree_digest::{Body, Entry, Time, Tree};

use super::Digest;
use super::tree::{self, CAPABILITY, Malformed, RelativePath, Times, is_moment};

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
            let moment = tree.top().time;
            let one = tree.below().values().all(|entry| entry.time == moment);
            if one {
                out.push(0);
                time_into(&mut out, moment);
            } else {
                out.push(1);
            }
            out.extend((tree.below().len() as u64).to_le_bytes());
            // The first name of each file of several.
            let mut firsts: BTreeMap<u64, &[u8]> = BTreeMap::new();
            for (path, entry) in tree.below() {
                bytes_into(&mut out, path);
                if !one {
                    time_into(&mut out, entry.time);
                }
                entry_into(&mut out, path, entry, &mut firsts);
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
                0 => Times::Epoch(reading.time()?),
                1 => Times::Own,
                _ => return Err(Malformed("no such kind of times")),
            };
            parts.insert(part, reading.tree(times)?);
        }
        if !reading.bytes.is_empty() {
            return Err(Malformed("bytes after the manifest's end"));
        }
        let manifest = Self { parts };
        // Times written one by one that are all one, the one thing of a
        // tree two writings could say: never what a writing writes.
        if manifest.encode() != bytes {
            return Err(Malformed("a manifest out of its one form"));
        }
        Ok(manifest)
    }

    /// The name it is kept under: the framed SHA-256 of its one form.
    #[must_use]
    pub fn digest(&self) -> Digest {
        digest_of(&self.encode())
    }

    /// Every content its parts hold, once each, with its length.
    #[must_use]
    pub fn contents(&self) -> BTreeMap<Digest, u64> {
        self.parts.values().flat_map(tree::contents).collect()
    }
}

/// The name of a manifest written as `encoded`.
pub(super) fn digest_of(encoded: &[u8]) -> Digest {
    Digest(framed("atomos manifest", &[encoded]))
}

/// `time` as the form writes it.
fn time_into(out: &mut Vec<u8>, time: Time) {
    out.extend(time.seconds.to_le_bytes());
    out.extend(time.nanoseconds.to_le_bytes());
}

/// `bytes`, their length first.
fn bytes_into(out: &mut Vec<u8>, bytes: &[u8]) {
    // A path, a link's target and a capability are each far below 4 GiB:
    // the system's own limits are 4 KiB and a page.
    out.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend(bytes);
}

/// `entry` at `path` as the form writes it: a further name of a file of
/// several -- its number in `firsts` already -- as a hard link to its
/// first.
fn entry_into<'t>(
    out: &mut Vec<u8>,
    path: &'t [u8],
    entry: &Entry,
    firsts: &mut BTreeMap<u64, &'t [u8]>,
) {
    match &entry.body {
        Body::File {
            node: Some(node), ..
        } if firsts.contains_key(node) => {
            out.push(3);
            bytes_into(out, firsts[node]);
        }
        Body::File {
            content,
            length,
            node,
        } => {
            if let Some(node) = node {
                firsts.insert(*node, path);
            }
            out.push(1);
            out.extend(entry.mode.to_le_bytes());
            out.extend(content);
            out.extend(length.to_le_bytes());
            match entry.attributes.get(CAPABILITY) {
                None => out.push(0),
                Some(capability) => {
                    out.push(1);
                    bytes_into(out, capability);
                }
            }
        }
        Body::Link { target } => {
            out.push(2);
            bytes_into(out, target);
        }
        // A directory, and every kind no kept tree holds, which
        // [`tree::normal`] refuses before a manifest is written.
        _ => {
            out.push(0);
            out.extend(entry.mode.to_le_bytes());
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

    fn time(&mut self) -> Result<Time, Malformed> {
        let seconds = i64::from_le_bytes(self.array()?);
        let nanoseconds = self.u32()?;
        let time = Time {
            seconds,
            nanoseconds,
        };
        if !is_moment(time) {
            return Err(Malformed(
                "a time with a second's worth of nanoseconds or more",
            ));
        }
        Ok(time)
    }

    /// A part's tree, its entries' times as `times` says: every further
    /// name of a file of several numbered in the order of its first
    /// name's path, and the tree held to the normal form.
    fn tree(&mut self, times: Times) -> Result<Tree, Malformed> {
        let mut entries: BTreeMap<RelativePath, Entry> = BTreeMap::new();
        // The first names of the files of several, as their further names
        // name them.
        let mut firsts: BTreeMap<RelativePath, Vec<RelativePath>> = BTreeMap::new();
        for _ in 0..self.u64()? {
            let path = RelativePath::new(self.bytes()?.to_vec())?;
            if entries.keys().next_back().is_some_and(|last| *last >= path) {
                return Err(Malformed("entries out of order, or one twice"));
            }
            let time = match times {
                Times::Own => self.time()?,
                Times::Epoch(moment) => moment,
            };
            let entry = match self.byte()? {
                0 => Entry::new(Body::Directory, self.u32()?),
                1 => {
                    let mode = self.u32()?;
                    let content = self.array()?;
                    let length = self.u64()?;
                    let file = Entry::new(
                        Body::File {
                            content,
                            length,
                            node: None,
                        },
                        mode,
                    );
                    match self.byte()? {
                        0 => file,
                        1 => file.attribute(CAPABILITY, self.bytes()?.to_vec()),
                        _ => return Err(Malformed("no such kind of capability")),
                    }
                }
                2 => Entry::link(self.bytes()?.to_vec()),
                3 => {
                    let first = RelativePath::new(self.bytes()?.to_vec())?;
                    let held = entries
                        .get(&first)
                        .filter(|held| matches!(held.body, Body::File { node: None, .. }))
                        .ok_or(Malformed(
                            "a hard link to no file kept under an earlier path",
                        ))?
                        .clone();
                    firsts.entry(first).or_default().push(path.clone());
                    held
                }
                _ => return Err(Malformed("no such kind of entry")),
            };
            entries.insert(path, entry.at(time));
        }
        // Each name of a file of several, numbered in the order of the
        // file's first name.
        let numbers: BTreeMap<RelativePath, u64> = (0_u64..)
            .zip(firsts)
            .flat_map(|(number, (first, further))| {
                std::iter::once(first)
                    .chain(further)
                    .map(move |path| (path, number))
            })
            .collect();
        let mut tree = Tree::new(tree::top(times));
        for (path, mut entry) in entries {
            if let (Some(number), Body::File { node, .. }) = (numbers.get(&path), &mut entry.body) {
                *node = Some(*number);
            }
            tree.insert(path.as_bytes(), entry);
        }
        tree::normal(&tree)?;
        Ok(tree)
    }
}

// SPDX-License-Identifier: Apache-2.0

//! One object of a Git repository, by Git's protocol version 2 over HTTP
//! (Git's `gitprotocol-v2(5)`, `gitprotocol-http(5)`, `gitprotocol-common(5)`
//! and `gitformat-pack(5)`): the one file a module downloads from a
//! repository whose project publishes it nowhere else (D-20261230-2239,
//! noto-emoji's `Noto-COLRv1.ttf`). Reading only, and the requests it
//! sends; the transport is the caller's -- the build's one fetcher -- and
//! so is what an object is trusted by: atomos's SHA-256 of it, which the
//! module pins. Git's SHA-1 names find an object, and never protect one
//! (the cryptography standard of 2026-12-13).
//!
//! - **pkt-lines** ([`line`](mod@line)): every answer is a stream of
//!   packets, each its length in four hexadecimal digits and its data,
//!   or one of the three special packets -- flush, delimiter, response
//!   end -- and none longer than 65520 bytes.
//! - **The advertisement** ([`advertisement`]): the host says version 2 and
//!   a `fetch` that filters and deepens, or is refused before anything is
//!   asked of it: without `filter`, a want of a commit or a tree would be
//!   answered with all it reaches -- a commit with the repository's
//!   history, 1.17 GB for noto-emoji's tag (measured 2026-12-31).
//! - **The requests** ([`request`]): `ls-refs` for a tag, and a `fetch` of
//!   one object by its name with `filter tree:0` -- Git sends an object
//!   wanted by name whatever the filter leaves out of what it reaches -- and
//!   `deepen 1` for a commit.
//! - **The answers** ([`answer`]): the references; the fetch's sections, a
//!   `shallow-info` before the pack read past, and the pack's bytes out of
//!   side band 1, its progress (band 2) ignored and band 3 said as the
//!   host's refusal.
//! - **One object's pack** ([`pack`]): `PACK`, version 2, one object -- a
//!   commit, a tree, a blob or a tag, never a delta, which one object has
//!   nothing to be a delta of -- its size held to the most the caller takes
//!   before a byte of it is inflated, its zlib stream inflated as it
//!   arrives within that size into the caller's writer, never whole in
//!   memory, its name recomputed and held to the one wanted, and the pack's
//!   SHA-1 trailer checked.
//! - **Commits and trees** ([`object`]): the tree a commit names, and the
//!   entry a tree holds under a name, so that a path is walked object by
//!   object.
//! - **A checkout's index** ([`index`]): what Git records of each path of a
//!   working tree -- its mode, its object and its stage -- versions 2, 3
//!   and 4, its trailer held; and the Git directory a `.git` file names,
//!   where a worktree's or a submodule's index lies. What a build judges a
//!   person's checkout by (the coordinator's ruling of 2027-01-01 on
//!   archreview-r186 R186-8; roadmap M2.42): the bytes are the caller's to
//!   read, as a host's answers are.
//!
//! A host's advertisement read, and the fetch of one blob by its name
//! written for it:
//!
//! ```
//! use atomos_git_object::{ObjectName, advertisement, line, request};
//!
//! let mut answer = Vec::new();
//! for capability in ["version 2\n", "ls-refs\n", "fetch=shallow filter\n"] {
//!     line::write(&mut answer, capability.as_bytes())?;
//! }
//! answer.extend_from_slice(line::FLUSH);
//! let capabilities = advertisement::read(answer.as_slice())?;
//! let blob = ObjectName::read("d1c82373d26e6949d81bbaefa4323f1e19f77262")?;
//! let asked = request::fetch(&capabilities, &blob, false);
//! assert!(asked.windows(13).any(|said| said == b"filter tree:0"));
//! # Ok::<(), atomos_git_object::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod advertisement;
pub mod answer;
pub mod index;
pub mod line;
pub mod object;
pub mod pack;
pub mod request;

use std::fmt;
use std::io;
use std::sync::Arc;

/// How many bytes of another's text an error keeps, at most: what is said
/// of a line it could not read, never all of it.
const SAID: usize = 160;

/// An object's name, as Git names it: the SHA-1 of its kind, its size and
/// its content (`gitformat-pack(5)`;
/// [`atomos_cryptography::digest::git_object_name`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectName([u8; 20]);

impl ObjectName {
    /// The name whose bytes are `bytes`.
    #[must_use]
    pub const fn new(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// The name `text` writes: forty lower-case hexadecimal digits, as Git
    /// writes one.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for any other text.
    pub fn read(text: &str) -> Result<Self, Error> {
        atomos_hexadecimal::decode::<[u8; 20]>(text)
            .map(Self)
            .map_err(|_| Error::Name {
                said: said(text.as_bytes()),
            })
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

/// As Git writes it: forty lower-case hexadecimal digits.
impl fmt::Display for ObjectName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// The kind of an object, as a pack's header numbers it and Git's name of
/// it spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A commit: its tree, its parents, who made it and why.
    Commit,
    /// A tree: a directory's entries, each a name, a mode and an object.
    Tree,
    /// A blob: a file's bytes.
    Blob,
    /// An annotated tag: the object it names, and its words.
    Tag,
}

impl Kind {
    /// Git's word for it, which its name's header begins with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }

    /// The kind a pack's object header numbers `code`: none for the two
    /// deltas (6, 7) and the numbers no object has (0, 5).
    const fn of(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Commit),
            2 => Some(Self::Tree),
            3 => Some(Self::Blob),
            4 => Some(Self::Tag),
            _ => None,
        }
    }
}

/// Why an answer, a pack or an object was refused.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// A packet's length that is not four hexadecimal digits.
    #[error("a packet's length that is not four hexadecimal digits: {said}")]
    Length {
        /// What stood there.
        said: String,
    },
    /// A packet of the length 0003, which Git gives no packet.
    #[error("a packet of the length 0003, which no packet has")]
    Reserved,
    /// A packet longer than a packet may be.
    #[error(
        "a packet of {length} bytes, past the {} a packet may be",
        line::LARGEST
    )]
    Oversized {
        /// The length it names.
        length: usize,
    },
    /// The answer ends where more of it must come.
    #[error("the answer ends inside {inside}")]
    Cut {
        /// What it ends inside of.
        inside: &'static str,
    },
    /// The answer could not be read.
    #[error("the answer could not be read")]
    Unread(#[source] Arc<io::Error>),
    /// The host speaks a version of the protocol before version 2.
    #[error("the host does not speak Git's protocol version 2: it begins with {said}")]
    NotVersionTwo {
        /// The line it begins with.
        said: String,
    },
    /// The host offers no command the request needs.
    #[error("the host offers no `{capability}`")]
    Unoffered {
        /// The command.
        capability: &'static str,
    },
    /// The host's `fetch` lacks a feature that keeps its answer to one
    /// object.
    #[error(
        "the host's fetch offers no `{feature}`: a want of a commit or a tree would be answered \
         with all it reaches"
    )]
    FetchWithout {
        /// The feature.
        feature: &'static str,
    },
    /// The repository names its objects by another hash than SHA-1.
    #[error("the repository names its objects by {said}, and only SHA-1 names are read")]
    ObjectFormat {
        /// The hash it names.
        said: String,
    },
    /// The host refused, in its own words: an `ERR` packet, or side band 3.
    #[error("the host refused: {said}")]
    Host {
        /// What it said.
        said: String,
    },
    /// A line that is none of what the request is answered with.
    #[error("an answer the request is not answered with: {said}")]
    Unexpected {
        /// The line.
        said: String,
    },
    /// Side band data on a band that is none of the three.
    #[error("the pack's side band {band}, which is none of 1, 2 and 3")]
    Band {
        /// The band.
        band: u8,
    },
    /// More references than a tag's prefix can be answered with.
    #[error("more than {most} references answer one tag's prefix")]
    References {
        /// The most read.
        most: usize,
    },
    /// Bytes after the answer's last packet.
    #[error("bytes follow the answer's end")]
    Trailing,
    /// No pack: its first bytes are not `PACK`.
    #[error("the pack does not begin with PACK")]
    NotAPack,
    /// A pack of a version that is not 2.
    #[error("a pack of version {version}, where version 2 is read")]
    PackVersion {
        /// Its version.
        version: u32,
    },
    /// A pack of other than one object.
    #[error("a pack of {count} objects, where one object was wanted")]
    Objects {
        /// How many it says it holds.
        count: u32,
    },
    /// A delta, which one object has nothing to be a delta of.
    #[error(
        "the pack's object is a delta, and a pack of one object holds nothing it can be one of"
    )]
    Delta,
    /// An object header's kind that no object has.
    #[error("the pack's object is of the kind {code}, which no object has")]
    UnknownKind {
        /// The kind's number.
        code: u8,
    },
    /// An object header whose size does not fit 64 bits.
    #[error("the pack's object names a size past 64 bits")]
    SizeLength,
    /// An object larger than the caller takes.
    #[error("the pack's object is {size} bytes, more than the {most} taken")]
    Larger {
        /// The size its header says.
        size: u64,
        /// The most taken.
        most: u64,
    },
    /// The object's zlib stream does not inflate to its size.
    #[error("the object's zlib stream does not inflate to the {size} bytes its header says")]
    Inflated {
        /// The size its header says.
        size: u64,
        /// What the decoder said.
        #[source]
        why: atomos_archive_decoder::Error,
    },
    /// The object's zlib stream ends before its size.
    #[error("the object's zlib stream ends after {made} of the {size} bytes its header says")]
    Shorter {
        /// The size its header says.
        size: u64,
        /// How many it inflated to.
        made: u64,
    },
    /// The object is another than the one wanted.
    #[error("the pack holds the {kind} {found}, where {wanted} was wanted")]
    Unwanted {
        /// Its kind.
        kind: &'static str,
        /// Its name, recomputed from its bytes.
        found: ObjectName,
        /// The name wanted.
        wanted: ObjectName,
    },
    /// Bytes between the object and the pack's trailer: a second object,
    /// or none.
    #[error("bytes follow the object before the pack's trailer")]
    AfterObject,
    /// The pack's trailer is not the SHA-1 of what it closes.
    #[error("the pack's trailer is {written}, and its bytes' SHA-1 is {found}")]
    Checksum {
        /// The trailer, in hexadecimal.
        written: String,
        /// The SHA-1 of the pack's bytes, in hexadecimal.
        found: String,
    },
    /// The object could not be written where the caller keeps it.
    #[error("the object could not be written")]
    Written(#[source] Arc<io::Error>),
    /// A name that is not forty lower-case hexadecimal digits.
    #[error("an object's name that is not forty lower-case hexadecimal digits: {said}")]
    Name {
        /// What stood there.
        said: String,
    },
    /// A commit whose first line names no tree.
    #[error("a commit whose first line names no tree")]
    Commit,
    /// A tree that is no list of entries.
    #[error("a tree whose entry at byte {at} is none")]
    Tree {
        /// Where the entry begins.
        at: usize,
    },
    /// No index: its first bytes are not `DIRC`.
    #[error("the index does not begin with DIRC")]
    NotAnIndex,
    /// An index of a version that is not read.
    #[error("an index of version {version}, where versions 2, 3 and 4 are read")]
    IndexVersion {
        /// Its version.
        version: u32,
    },
    /// The index ends where more of it must come.
    #[error("the index ends inside {inside}")]
    IndexCut {
        /// What it ends inside of.
        inside: &'static str,
    },
    /// The index's trailer is not the SHA-1 of what it closes.
    #[error("the index's trailer is {written}, and its bytes' SHA-1 is {found}")]
    IndexChecksum {
        /// The trailer, in hexadecimal.
        written: String,
        /// The SHA-1 of the index's bytes, in hexadecimal.
        found: String,
    },
    /// An entry of the index the format does not allow.
    #[error("the index's entry {number} {why}")]
    IndexEntry {
        /// Its number, the first 0.
        number: u32,
        /// What it does that no entry does.
        why: &'static str,
    },
    /// An extension the index needs read that is not read.
    #[error("the index needs its extension `{signature}` read, which is not read{stands}")]
    IndexExtension {
        /// Its signature.
        signature: String,
        /// What the extension makes of the index, where it is one known.
        stands: &'static str,
    },
    /// A `.git` file that names no Git directory.
    #[error("a .git file that names no Git directory: {said}")]
    Gitfile {
        /// What it holds.
        said: String,
    },
}

impl Error {
    /// The error `error` carries, where a reader of this crate's made it;
    /// else the failure of the reading itself.
    #[must_use]
    pub fn of(error: io::Error) -> Self {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Self>())
        {
            Some(carried) => carried.clone(),
            None => Self::Unread(Arc::new(error)),
        }
    }
}

/// Carried through an [`io::Read`], for [`Error::of`] to take back.
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        Self::other(error)
    }
}

/// What an error keeps of `bytes`, another's text: its first [`SAID`]
/// bytes, as UTF-8 where they are.
fn said(bytes: &[u8]) -> String {
    let kept = &bytes[..bytes.len().min(SAID)];
    String::from_utf8_lossy(kept).into_owned()
}

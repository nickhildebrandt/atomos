// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! tar archives (POSIX.1-2024's `pax` and `ustar` interchange formats, and
//! GNU's extensions to them), read one member at a time from a stream.
//!
//! What a member is, is what the formats say it is: a pax header's `path`,
//! `linkpath`, `uid`, `gid`, `uname`, `gname`, `size` and `mtime` over the
//! header's own fields, and a GNU long name or long link over the header's
//! hundred bytes, for the one member that follows them. A sparse file --
//! GNU's type `S` with its map in the header and the blocks after it, or
//! pax's versions 0.0, 0.1 and 1.0 -- is read as the file it was, its holes
//! zeros. Data follows a header by its size only where the member has
//! some: a regular or contiguous file, a sparse one, the metadata of a pax
//! header, a global header, a long name or a long link, and a kind no
//! format this reader knows defines. A link, a device, a FIFO and a
//! directory are their header alone, the next header the block after it:
//! POSIX's ustar stores no data for them. A reader that passed a size such
//! a header states over as data takes for the next member what another
//! takes for data, and the other way round (CVE-2025-62518's class), so
//! the size is read as every reader reads it, or the archive refused where
//! they part ways. A directory's size is nought to GNU tar, Go's
//! `archive/tar` (`isHeaderOnlyType`), Python's `tarfile` and libarchive
//! alike, and read so. Any other size not nought such a member states is
//! refused: GNU tar 1.35, listing an archive, passes a symbolic link's, a
//! device's, a FIFO's and an old archive's directory's size field over as
//! data, which its extraction, its newest (`read_header` and
//! `member_is_dir`, 2026) and the others read as the next header;
//! libarchive reads a hard link's as data in an archive it takes for pax;
//! GNU tar applies a pax `size` record after the header's field. The
//! refusal names the member, its kind and the size. A member
//! of a kind with data whose name ends in a slash is refused too: a
//! directory to libarchive (and a regular or contiguous file's to GNU
//! tar), a member with data to Go and Python -- but GNU's dump directory
//! (`D`), a directory with its list of names as data to every reader; and
//! so is a sparse map on a member that is no regular file, read as a
//! sparse file's by GNU tar whatever its kind and refused by Go. A link's
//! target is handed for a link alone, and a device's numbers for a device
//! alone: another kind's header fields say nothing of it.
//! A global pax header is handed over as a member of its own, its
//! records unapplied, as Go's `archive/tar` and libarchive hand it: a
//! default that changes every later member is the caller's to accept. A
//! member is described by one pax header, one long name and one long link
//! at most, its name or its link's target by a pax record or a GNU header
//! but not both, and a global header by none of them; anything else is
//! refused. Readers part ways over such archives -- GNU tar takes the last
//! of two headers of a kind and a pax record over a GNU header, and carries
//! what comes before a global header over it to the next member; bsdtar
//! fails on a second pax header, takes the first of a pax path and a long
//! name, and lays no link of a long link's target there; this reader merged
//! two pax headers and spent what came before a global header on it -- and
//! an archive that lays other files than it reads as here is none to trust.
//! Two long names, which GNU tar and bsdtar both take the last of, are
//! refused alike: no writer writes them. Every block of somebody else's
//! bytes is checked before it is believed -- a header's checksum, a
//! number's digits, a record's length, a sparse map's order -- every count
//! and size is held to the reader's [`Limits`], and a stream that ends in
//! the middle of a member is an error rather than a shorter archive. A
//! member's kind and the header's layout are `atomos_archive::tar`'s, which
//! its writer writes by.

mod header;
mod pax;
mod sparse;

use std::io::{self, Read};

use atomos_archive::tar::Kind;
use atomos_archive::tar::layout::{
    BLOCK, BLOCK_BYTES, EXTENDED, EXTENDED_EXTENSION, REAL_SIZE, SPARSE, SPARSE_EXTENSION,
};

use crate::limits::Limits;
use header::Fields;
use sparse::{Map, Version};

pub use pax::Record;

atomos_error::error! {
    /// Why a tar archive could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// The stream underneath could not be read.
        #[error("the tar archive could not be read")]
        Read(#[from] io::Error),
        /// The stream ended inside a header or a member.
        #[error("the tar archive ends in the middle of {0}")]
        Truncated(&'static str),
        /// A pax header or a long name with no member after it.
        #[error("the tar archive ends after a header that describes a member")]
        Dangling,
        /// A second header of one kind for one member -- a pax header, a long
        /// name, a long link: GNU tar takes the last, bsdtar fails on a second
        /// pax header and lays no link of a second long link's target.
        #[error("the tar archive has a second {0} for one member")]
        Repeated(&'static str),
        /// A member's name or link's target said by a pax record and by a GNU
        /// long name or long link both: GNU tar takes the record, bsdtar the
        /// name of the header that came first and no link at all.
        #[error("the tar archive says one member's {0} in a pax header and a GNU header both")]
        Both(&'static str),
        /// A header that describes a member before a global header, which is
        /// none: GNU tar carries it over the global header to the member after
        /// it, bsdtar a pax header and a long name but not a long link.
        #[error("the tar archive has a {0} before a global header, which describes no member")]
        BeforeGlobal(&'static str),
        /// A size not nought for a member of a kind that has no data -- a
        /// link, a device, a FIFO, an old archive's directory -- where readers
        /// part ways over it. GNU tar 1.35, listing an archive, passes such a
        /// size over as data but for a hard link's size field (its extraction
        /// does not, nor does its newest, Go's `archive/tar` or Python's
        /// `tarfile`); libarchive reads a hard link's as data in an archive it
        /// takes for pax, and an old archive's directory's in 3.8; GNU tar
        /// applies a pax `size` record after the header's field. A directory's
        /// size every reader takes for no data. Refused rather than read as
        /// nought, as POSIX would have it and the newest GNU tar does
        /// (decision 0135, amended 2026-12-28): an archive that extractors read
        /// differently is none to trust.
        #[error(
            "the tar archive gives the {kind} {name} a size of {size} bytes, though a {kind} has no data"
        )]
        SizedWithoutData {
            /// The member.
            name: String,
            /// Its kind.
            kind: Kind,
            /// The size its header or a pax `size` record states.
            size: u64,
        },
        /// A member of a kind with data -- a regular or contiguous file, a
        /// sparse one, a flag this reader does not know -- whose name ends in a
        /// slash: GNU tar and libarchive read a regular or contiguous one, and
        /// libarchive every one, as a directory -- GNU tar's newest with no
        /// data after it, libarchive 3.8 with as much as its size says -- Go's
        /// `archive/tar` and Python's `tarfile` as a member with its data. Not
        /// GNU's dump directory (`D`), which every reader takes for a directory
        /// with its list of names as data, nor a global header.
        #[error("the tar archive has a member {0} whose name ends in a slash but that is no directory")]
        Slashed(String),
        /// A header whose checksum is not its sum.
        #[error("the tar archive has a header whose checksum is wrong")]
        Checksum,
        /// A numeric field that is not a number, or not one that fits.
        #[error("the tar archive has a header whose {0} is not a number")]
        Number(&'static str),
        /// A pax record that is not one.
        #[error("the tar archive has a pax record that is not one")]
        Record,
        /// A pax record that should hold a number and does not.
        #[error("the tar archive has a pax {0} record that is not a number")]
        RecordNumber(String),
        /// A sparse file's map that is not one.
        #[error("the tar archive has a sparse file whose map {0}")]
        Sparse(&'static str),
        /// Metadata larger than the reader holds in memory.
        #[error("the tar archive has a {what} larger than the {limit} bytes it may have")]
        Metadata {
            /// What it was.
            what: &'static str,
            /// The bound.
            limit: u64,
        },
        /// More members than the reader counts.
        #[error("the tar archive holds more than the {limit} members it may hold")]
        Entries {
            /// The bound.
            limit: usize,
        },
        /// A name or a link longer than the reader takes.
        #[error("the tar archive has a {what} longer than the {limit} bytes it may have")]
        Name {
            /// A name or a link's target.
            what: &'static str,
            /// The bound.
            limit: usize,
        },
        /// Members whose data is larger than the reader hands on.
        #[error("the tar archive's members are larger than the {limit} bytes they may be")]
        Expanded {
            /// The bound that was passed: of one member, or of all.
            limit: u64,
        },
    }
}

/// One member: its header, as the formats say to read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its name, as bytes: the archive does not say they are text.
    pub name: Vec<u8>,
    /// What kind of file it is.
    pub kind: Kind,
    /// Its permission bits, and the set-id and sticky bits.
    pub mode: u32,
    /// Its owner.
    pub uid: u64,
    /// Its group.
    pub gid: u64,
    /// Its owner's name, where the archive gives one: empty where it does
    /// not. What dpkg goes by first, the id only where no account has it.
    pub user: Vec<u8>,
    /// Its group's name, the same way.
    pub group: Vec<u8>,
    /// How many bytes its data is: what [`Reader::data`] reads, a sparse
    /// file's holes counted; nought for a kind that has no data
    /// ([`Kind::has_data`]). Such a member stating a size is read so only
    /// where every reader reads it so -- a size of nought, a directory's of
    /// type flag `5` -- and refused otherwise ([`Error::SizedWithoutData`]).
    pub size: u64,
    /// When it was last modified, in seconds since the epoch.
    pub mtime: i64,
    /// Where a link points, as bytes; empty for a member that is no link.
    pub link: Vec<u8>,
    /// A device's major and minor numbers; nought for anything else,
    /// whatever its header's fields say.
    pub device: (u32, u32),
    /// Whether the archive stores it as a sparse file, its holes left out.
    pub sparse: bool,
    /// Every record its pax header carried, in the order written: the
    /// extended attributes (`SCHILY.xattr.*`) among them; a global
    /// header's records, for one.
    pub records: Vec<Record>,
}

/// The one record of a global pax header that changes no member after
/// it: a comment, in which `git archive` writes its commit's name, and
/// which POSIX's `pax` says every reader ignores.
pub const COMMENT: &str = "comment";

impl Member {
    /// The keyword of this global header's first record but a
    /// [`COMMENT`]: one that, applied, changes the members after it --
    /// their names, owners, sizes -- so that a reader applying it reads
    /// another archive than one passing it over. None for a global header
    /// of comments alone, and for a member of any other kind. Every reader
    /// that takes a global header as structure refuses an archive where
    /// this is some, rather than decide for itself which records matter.
    #[must_use]
    pub fn applied_global_record(&self) -> Option<&str> {
        if self.kind != Kind::GlobalHeader {
            return None;
        }
        self.records
            .iter()
            .map(|(keyword, _)| keyword.as_str())
            .find(|keyword| *keyword != COMMENT)
    }
}

/// The members of a tar, one at a time.
#[derive(Debug)]
pub struct Reader<R> {
    /// The archive.
    bytes: R,
    /// What it may make the reader count and hold.
    limits: Limits,
    /// What is left of the current member's stored data.
    unread: u64,
    /// The padding after it, to the next block.
    padding: u64,
    /// Where the current member's data lies, and its holes.
    map: Map,
    /// How far the current member's data was read.
    position: u64,
    /// The segment of the map that position is in or before.
    segment: usize,
    /// How many members were handed over.
    members: usize,
    /// What their data adds up to.
    expanded: u64,
    /// Whether the archive's end was read, or something was refused:
    /// nothing is read after either.
    done: bool,
}

/// What holding a pax record costs beside its bytes, counted against the
/// metadata bound: its key's and its value's allocations and their places.
const RECORD_HELD: u64 = 64;

/// What follows `size` bytes of data to the end of their last block: a
/// size near `u64::MAX` too, which a header may say.
fn padding(size: u64) -> u64 {
    (BLOCK_BYTES - size % BLOCK_BYTES) % BLOCK_BYTES
}

/// How many bytes of data follow the header of a member of `kind`, its
/// type flag and size field `flag` and `field`, named `name`, `sparse`
/// where pax records give it a sparse map, a pax `size` record having
/// `said` how many where there is one; refused where the readers part
/// ways over the member. A member of a kind that
/// has none has no data: its header is the whole member, the next header
/// the block after it. Every reader takes a directory's size so; any
/// other size not nought such a member states, some reader takes for
/// data, and the refusal says the member, its kind and that size. A name
/// that says a directory on a member of a kind with data is a directory to
/// libarchive and a member with data to the others, but for GNU's dump
/// directory (`D`), a directory with data to every reader; a
/// sparse map on a member that is no regular file a sparse file's to GNU
/// tar whatever its flag, and refused by Go's `archive/tar` for a kind
/// without data.
fn stored(
    kind: Kind,
    (flag, field): (u8, u64),
    name: &[u8],
    sparse: bool,
    said: Option<u64>,
) -> Result<u64, Error> {
    let shown = || String::from_utf8_lossy(name).into_owned();
    // GNU's dump directory is a directory to every reader, its data the
    // names it held; a global header names no member.
    let directory_with_data = matches!(kind, Kind::GlobalHeader | Kind::Other(b'D'));
    if kind.has_data() && !directory_with_data && name.ends_with(b"/") {
        return Err(Error::Slashed(shown()));
    }
    if sparse && kind != Kind::Regular && flag != b'S' {
        return Err(Error::Sparse("describes a member that is no regular file"));
    }
    let stated = said.unwrap_or(field);
    if kind.has_data() {
        Ok(stated)
    } else if stated == 0 || flag == b'5' {
        Ok(0)
    } else {
        Err(Error::SizedWithoutData {
            name: shown(),
            kind,
            size: stated,
        })
    }
}

/// Where a member of `kind` links, as a pax `linkpath` among `records`, a
/// GNU long link `long` or its header's field `field` says: for a link
/// alone, since the field another kind's header may carry says nothing of
/// it.
fn link(kind: Kind, records: &[Record], long: Option<Vec<u8>>, field: Vec<u8>) -> Vec<u8> {
    if kind.is_link() {
        pax::last(records, "linkpath")
            .map(<[u8]>::to_vec)
            .or(long)
            .unwrap_or(field)
    } else {
        Vec::new()
    }
}

/// What a pax header, a long name or a long link said of the member after
/// it.
#[derive(Debug, Default)]
struct Preamble {
    /// The pax header's records.
    records: Option<Vec<Record>>,
    /// GNU's long name.
    name: Option<Vec<u8>>,
    /// GNU's long link.
    link: Option<Vec<u8>>,
}

impl Preamble {
    /// The first kind of header it holds, by its name; none where it holds
    /// none.
    fn held(&self) -> Option<&'static str> {
        if self.records.is_some() {
            Some("pax header")
        } else if self.name.is_some() {
            Some("long name")
        } else if self.link.is_some() {
            Some("long link")
        } else {
            None
        }
    }
}

impl<R: Read> Reader<R> {
    /// A reader of the archive `bytes` is, held to [`Limits::default`].
    pub fn new(bytes: R) -> Self {
        Self::bounded(bytes, Limits::default())
    }

    /// A reader of the archive `bytes` is, held to `limits`.
    pub fn bounded(bytes: R, limits: Limits) -> Self {
        Self {
            bytes,
            limits,
            unread: 0,
            padding: 0,
            map: Map::whole(0),
            position: 0,
            segment: 0,
            members: 0,
            expanded: 0,
            done: false,
        }
    }

    /// The next member, or `None` after the last.
    ///
    /// Whatever of the member before it was not read is skipped. The
    /// archive ends at a block of zeros -- the first of the two its end
    /// marker is -- or where the stream ends between members.
    ///
    /// # Errors
    ///
    /// [`Error`]: a header whose checksum is wrong, a field that is not a
    /// number, a pax record or a sparse map that is not one, a bound of
    /// the reader's passed, or a stream that ends inside a member. Nothing
    /// is read after an error.
    pub fn next_member(&mut self) -> Result<Option<Member>, Error> {
        if self.done {
            return Ok(None);
        }
        let read = self.read_member();
        if !matches!(read, Ok(Some(_))) {
            self.done = true;
        }
        read
    }

    /// The current member's data, as a reader of its own: its holes read
    /// as zeros, and a stream that ends before it does is an error of
    /// [`io::ErrorKind::InvalidData`].
    pub fn data(&mut self) -> Data<'_, R> {
        Data { reader: self }
    }

    /// The current member's data from where it was read to, at most `most`
    /// bytes of it.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], for a stream that ends before the data does.
    pub fn contents(&mut self, most: u64) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        let mut piece = vec![0u8; BLOCK * 128];
        while (out.len() as u64) < most {
            let wanted = usize::try_from(most - out.len() as u64)
                .unwrap_or(usize::MAX)
                .min(piece.len());
            let got = self.read_data(&mut piece[..wanted])?;
            if got == 0 {
                break;
            }
            out.extend_from_slice(&piece[..got]);
        }
        Ok(out)
    }

    /// Reads the next of the current member's data into `buffer`.
    fn read_data(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        let size = self.map.size;
        while self
            .map
            .segments
            .get(self.segment)
            .is_some_and(|segment| segment.offset + segment.length <= self.position)
            && self.position < size
        {
            self.segment += 1;
        }
        if self.position >= size || buffer.is_empty() {
            return Ok(0);
        }
        let room = buffer.len() as u64;
        let (hole, end) = match self.map.segments.get(self.segment) {
            Some(segment) if self.position >= segment.offset => {
                (false, segment.offset + segment.length)
            }
            Some(segment) => (true, segment.offset),
            None => (true, size),
        };
        let wanted = usize::try_from((end - self.position).min(room)).unwrap_or(buffer.len());
        if hole {
            buffer[..wanted].fill(0);
            self.position += wanted as u64;
            return Ok(wanted);
        }
        let got = loop {
            match self.bytes.read(&mut buffer[..wanted]) {
                Ok(got) => break got,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Error::Read(error)),
            }
        };
        if got == 0 {
            self.done = true;
            return Err(Error::Truncated("a member's data"));
        }
        self.position += got as u64;
        self.unread -= got as u64;
        Ok(got)
    }

    /// The next member, its preamble read and applied.
    fn read_member(&mut self) -> Result<Option<Member>, Error> {
        // Saturating: a size no stream holds is refused by the stream
        // ending.
        self.skip(self.unread.saturating_add(self.padding))?;
        self.unread = 0;
        self.padding = 0;
        self.map = Map::whole(0);
        self.position = 0;
        self.segment = 0;
        let mut preamble = Preamble::default();
        // What the headers before a member may hold together: the metadata
        // bound, each pax record counted as what holding it costs too, so
        // that a run of headers is no way past it.
        let mut left = self.limits.metadata_bytes;
        loop {
            let Some(block) = self.header()? else {
                return if preamble.held().is_some() {
                    Err(Error::Dangling)
                } else {
                    Ok(None)
                };
            };
            let fields = Fields::read(&block)?;
            match fields.flag {
                b'x' if preamble.records.is_some() => return Err(Error::Repeated("pax header")),
                b'L' if preamble.name.is_some() => return Err(Error::Repeated("long name")),
                b'K' if preamble.link.is_some() => return Err(Error::Repeated("long link")),
                b'g' => {
                    if let Some(held) = preamble.held() {
                        return Err(Error::BeforeGlobal(held));
                    }
                    return self.member(&block, fields, preamble).map(Some);
                }
                b'x' => {
                    let contents = self.metadata(fields.size, "pax header", &mut left)?;
                    let records = pax::read(&contents)?;
                    let held = (records.len() as u64).saturating_mul(RECORD_HELD);
                    left = left.checked_sub(held).ok_or(Error::Metadata {
                        what: "pax header",
                        limit: self.limits.metadata_bytes,
                    })?;
                    preamble.records = Some(records);
                }
                b'L' => {
                    let name = self.metadata(fields.size, "long name", &mut left)?;
                    preamble.name = Some(header::trimmed(&name));
                }
                b'K' => {
                    let link = self.metadata(fields.size, "long link", &mut left)?;
                    preamble.link = Some(header::trimmed(&link));
                }
                _ => return self.member(&block, fields, preamble).map(Some),
            }
        }
    }

    /// The member `block` begins, with what its preamble said.
    fn member(
        &mut self,
        block: &[u8; BLOCK],
        fields: Fields,
        preamble: Preamble,
    ) -> Result<Member, Error> {
        if self.members >= self.limits.entries {
            return Err(Error::Entries {
                limit: self.limits.entries,
            });
        }
        let mut records = preamble.records.unwrap_or_default();
        // A name or a link's target said by a pax record and a GNU header
        // both: GNU tar takes the record, bsdtar the first header's name
        // and no link.
        for (keyword, said, what) in [
            ("path", preamble.name.is_some(), "name"),
            ("linkpath", preamble.link.is_some(), "link's target"),
        ] {
            if said && records.iter().any(|(named, _)| named == keyword) {
                return Err(Error::Both(what));
            }
        }
        let version = sparse::version(&records);
        let name = version
            .and_then(|_| pax::last(&records, "GNU.sparse.name"))
            .or_else(|| pax::last(&records, "path"))
            .map(<[u8]>::to_vec)
            .or(preamble.name)
            .unwrap_or(fields.name);
        let mut kind = Kind::of(fields.flag, &name);
        let link = link(kind, &records, preamble.link, fields.link);
        for (what, bytes) in [("name", &name), ("link's target", &link)] {
            if !self.limits.holds_name(bytes) {
                return Err(Error::Name {
                    what,
                    limit: self.limits.name_bytes,
                });
            }
        }
        let stored = stored(
            kind,
            (fields.flag, fields.size),
            &name,
            version.is_some(),
            pax::decimal(&records, "size")?,
        )?;
        let user = pax::last(&records, "uname").map_or(fields.user, <[u8]>::to_vec);
        let group = pax::last(&records, "gname").map_or(fields.group, <[u8]>::to_vec);
        let uid = pax::decimal(&records, "uid")?.unwrap_or(fields.uid);
        let gid = pax::decimal(&records, "gid")?.unwrap_or(fields.gid);
        let mtime = pax::seconds(&records, "mtime")?.unwrap_or(fields.mtime);
        let mode = u32::try_from(fields.mode & 0o7777).unwrap_or_default();
        self.unread = stored;
        self.padding = padding(stored);
        let mut sparse = false;
        if kind == Kind::GlobalHeader {
            let mut left = self.limits.metadata_bytes;
            records = pax::read(&self.metadata(stored, "global pax header", &mut left)?)?;
            self.unread = 0;
            self.padding = 0;
        } else if fields.flag == b'S' {
            kind = Kind::Regular;
            sparse = true;
            self.map = self.gnu_map(block, stored)?;
        } else if let (Kind::Regular, Some(version)) = (kind, version) {
            sparse = true;
            self.map = self.pax_map(version, &records, stored)?;
        } else {
            self.map = Map::whole(stored);
        }
        let size = self.map.size;
        self.expanded = self.expanded.saturating_add(size);
        if size > self.limits.entry_bytes || self.expanded > self.limits.expanded_bytes {
            return Err(Error::Expanded {
                limit: if size > self.limits.entry_bytes {
                    self.limits.entry_bytes
                } else {
                    self.limits.expanded_bytes
                },
            });
        }
        self.members += 1;
        Ok(Member {
            name,
            kind,
            mode,
            uid,
            gid,
            user,
            group,
            size,
            mtime,
            link,
            device: if kind.is_device() {
                fields.device
            } else {
                (0, 0)
            },
            sparse,
            records,
        })
    }

    /// The map of GNU's old sparse member `block` begins, `stored` bytes of
    /// data: four entries in the header, and twenty-one in each block after
    /// it while the one before says another follows.
    fn gnu_map(&mut self, block: &[u8; BLOCK], stored: u64) -> Result<Map, Error> {
        let size = header::number(&block[REAL_SIZE], "sparse file's size")?;
        let mut segments = sparse::gnu(&block[SPARSE], 4)?;
        let mut extended = block[EXTENDED] != 0;
        let mut read = 0u64;
        while extended {
            read += BLOCK_BYTES;
            if read > self.limits.metadata_bytes {
                return Err(Error::Metadata {
                    what: "sparse map",
                    limit: self.limits.metadata_bytes,
                });
            }
            let block = self
                .header()?
                .ok_or(Error::Truncated("a sparse file's map"))?;
            segments.extend(sparse::gnu(&block[SPARSE_EXTENSION], 21)?);
            extended = block[EXTENDED_EXTENSION] != 0;
        }
        Map::checked(segments, size, stored)
    }

    /// The map of a sparse member in pax's form `version`, whose records
    /// are `records`, `stored` bytes of data.
    fn pax_map(&mut self, version: Version, records: &[Record], stored: u64) -> Result<Map, Error> {
        let size = pax::decimal(records, "GNU.sparse.realsize")?
            .or(pax::decimal(records, "GNU.sparse.size")?)
            .ok_or(Error::Sparse("has no size"))?;
        let segments = match version {
            Version::Records => sparse::records(records)?,
            Version::Listed => sparse::listed(records, self.limits.metadata_bytes)?,
            Version::Data => return self.data_map(size, stored),
        };
        Map::checked(segments, size, stored)
    }

    /// The map of pax's version 1.0 at the start of the data, read a block
    /// at a time until it is whole.
    fn data_map(&mut self, size: u64, stored: u64) -> Result<Map, Error> {
        // The map's bytes and the numbers it holds are held to the metadata
        // bound as it is read (sparse::Lines).
        let mut lines = sparse::Lines::new(self.limits.metadata_bytes);
        let mut read = 0u64;
        loop {
            if read >= stored {
                return Err(Error::Sparse("is longer than the data it begins"));
            }
            let block = self
                .header_bytes()?
                .ok_or(Error::Truncated("a sparse file's map"))?;
            read += BLOCK_BYTES;
            if let Some((segments, taken)) = lines.read(&block)? {
                self.unread = stored
                    .checked_sub(taken as u64)
                    .ok_or(Error::Sparse("is longer than the data it begins"))?;
                return Map::checked(segments, size, self.unread);
            }
        }
    }

    /// The next header block, or `None` where the archive ends: at a block
    /// of zeros, or where the stream does.
    fn header(&mut self) -> Result<Option<[u8; BLOCK]>, Error> {
        Ok(self
            .header_bytes()?
            .filter(|block| block.iter().any(|byte| *byte != 0)))
    }

    /// The next block whole, or `None` where the stream ends before it.
    fn header_bytes(&mut self) -> Result<Option<[u8; BLOCK]>, Error> {
        let mut block = [0u8; BLOCK];
        let mut filled = 0;
        while filled < BLOCK {
            match self.bytes.read(&mut block[filled..]) {
                Ok(0) => break,
                Ok(got) => filled += got,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Error::Read(error)),
            }
        }
        match filled {
            0 => Ok(None),
            BLOCK => Ok(Some(block)),
            _ => Err(Error::Truncated("a header")),
        }
    }

    /// A metadata member's data and its padding, held to what `left` of the
    /// metadata bound there is, which it takes from.
    fn metadata(
        &mut self,
        size: u64,
        what: &'static str,
        left: &mut u64,
    ) -> Result<Vec<u8>, Error> {
        *left = left.checked_sub(size).ok_or(Error::Metadata {
            what,
            limit: self.limits.metadata_bytes,
        })?;
        let mut out = Vec::new();
        (&mut self.bytes).take(size).read_to_end(&mut out)?;
        if (out.len() as u64) < size {
            return Err(Error::Truncated(what));
        }
        self.skip(padding(size))?;
        Ok(out)
    }

    /// Reads `count` bytes past.
    fn skip(&mut self, count: u64) -> Result<(), Error> {
        let skipped = io::copy(&mut (&mut self.bytes).take(count), &mut io::sink())?;
        if skipped < count {
            return Err(Error::Truncated("a member's data"));
        }
        Ok(())
    }
}

/// A member's data, read by [`Reader::data`].
#[derive(Debug)]
pub struct Data<'a, R> {
    /// The reader whose current member it is.
    reader: &'a mut Reader<R>,
}

impl<R: Read> Read for Data<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reader.read_data(buffer).map_err(|error| match error {
            Error::Read(source) => source,
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        })
    }
}

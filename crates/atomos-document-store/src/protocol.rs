// SPDX-License-Identifier: Apache-2.0

//! The kernel's FUSE protocol as the store speaks it over `/dev/fuse`: a
//! request read whole from what one `read(2)` returned, and each reply
//! written whole for one `write(2)` (Linux's `include/uapi/linux/fuse.h`,
//! major version 7). Nothing here reads or writes a descriptor.
//!
//! **A request** is `fuse_in_header` -- its length, its opcode, the unique
//! number its reply answers, the node it is about, who asks -- then its
//! argument, a structure of the opcode's, a name ended by a NUL or a
//! write's data, then the extensions the header counts in units of eight
//! bytes. Every number is in the machine's own byte order, as the kernel
//! writes it. The store asks for none of the extensions (`FUSE_SECURITY_CTX`,
//! `FUSE_CREATE_SUPP_GROUP`), so they are passed over where a kernel sends
//! them; so are bytes after a structure of a fixed size, which a later
//! protocol adds at its end. A name and a write's data are held whole to
//! what the header and the argument say, never cut to fit.
//!
//! **A reply** is `fuse_out_header` -- its length, `0` or an error number
//! negated, the request's unique number -- then the structure the opcode
//! answers with. The kernel refuses a reply whose length is not the bytes
//! written, and an error's reply that carries anything after its header.

use std::time::Duration;

use atomos_syscall_process::Errno;

/// The protocol's major version.
pub const MAJOR: u32 = 7;

/// The minor version the store asks for at `INIT`: 7.31, whose requests
/// and replies are all the store reads and writes; the kernel speaks the
/// lower of its own and this. One flag of a later minor is used beyond it,
/// [`FOPEN_NOFLUSH`] (7.35), which no structure carries anew: the kernel
/// reads an open's flags whatever minor was agreed.
pub const MINOR: u32 = 31;

/// The largest write the store accepts, said at `INIT`.
pub const MAX_WRITE: u32 = 128 * 1024;

/// A buffer one request always fits: [`MAX_WRITE`] and a page for the
/// header and a write's argument. The kernel refuses a read into less than
/// both together, or than `FUSE_MIN_READ_BUFFER`, 8192 bytes.
pub const BUFFER: usize = MAX_WRITE as usize + 4096;

/// The node of the file system's root, `FUSE_ROOT_ID`.
pub const ROOT: u64 = 1;

/// A directory's kind in a listing: `DT_DIR`.
pub const DIRECTORY: u32 = 4;

/// A regular file's kind in a listing: `DT_REG`.
pub const REGULAR: u32 = 8;

/// `FUSE_ATOMIC_O_TRUNC`: an open with `O_TRUNC` is the store's to
/// truncate.
pub const INIT_ATOMIC_O_TRUNC: u64 = 1 << 3;

/// `FUSE_BIG_WRITES`: a write may be longer than a page.
pub const INIT_BIG_WRITES: u64 = 1 << 5;

/// `FUSE_INIT_EXT`: the flags go on in a second word, `flags2`.
pub const INIT_EXT: u64 = 1 << 30;

/// `FOPEN_NOFLUSH`: a descriptor's close asks nothing of the file system.
/// Without it every close -- by any process holding a descriptor, a bus
/// broker passing one on among them -- waits for the server's answer to a
/// `FLUSH`. It is fuse.h's since 7.35, beyond the [`MINOR`] the store asks
/// for: the kernel honours an open's flags at any minor (`fuse_flush`
/// reads the flag alone), so the store needs nothing else of 7.35.
pub const FOPEN_NOFLUSH: u32 = 1 << 5;

/// `fuse_in_header`'s size.
const IN_HEADER: usize = 40;

/// `fuse_out_header`'s size.
const OUT_HEADER: usize = 16;

/// `fuse_dirent`'s size before its name.
const DIRENT: usize = 24;

/// The page `max_pages` counts in: the smallest of a machine Linux runs
/// on, so that `max_write` fits on every one.
const PAGE: u32 = 4096;

/// The unit `total_extlen` counts extensions in.
const EXTENSION_UNIT: usize = 8;

/// `FUSE_GETATTR_FH`: a `GETATTR` names the open file it asks about.
const GETATTR_FH: u32 = 1 << 0;

/// `FUSE_FSYNC_FDATASYNC`: the data alone, not the attributes.
const FSYNC_FDATASYNC: u32 = 1 << 0;

// `fuse_setattr_in`'s `valid` bits.
const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_FH: u32 = 1 << 6;
const FATTR_ATIME_NOW: u32 = 1 << 7;
const FATTR_MTIME_NOW: u32 = 1 << 8;
const FATTR_CTIME: u32 = 1 << 10;

// `enum fuse_opcode`: the operations read; any other is
// `Operation::Unsupported`.
const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const SETATTR: u32 = 4;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const FSYNC: u32 = 20;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const FSYNCDIR: u32 = 30;
const ACCESS: u32 = 34;
const CREATE: u32 = 35;
const INTERRUPT: u32 = 36;
const DESTROY: u32 = 38;
const BATCH_FORGET: u32 = 42;

/// Who asks, and about what: `fuse_in_header` but for what [`read`] takes
/// apart itself -- the length, the opcode and the extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The number the request's reply answers.
    pub unique: u64,
    /// The node the request is about; [`ROOT`] for the root.
    pub node: u64,
    /// The user of the process that asks, in the mount's user namespace.
    pub uid: u32,
    /// Its group, alike.
    pub gid: u32,
    /// Its process, in the mount's process namespace; 0 where it has none
    /// there.
    pub pid: u32,
}

/// What a request asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation<'a> {
    /// `INIT`: the kernel's protocol and what it offers.
    Init {
        /// The kernel's major version.
        major: u32,
        /// The kernel's minor version.
        minor: u32,
        /// The most the kernel reads ahead, in bytes.
        max_readahead: u32,
        /// What the kernel offers: `flags`, and `flags2` above it where
        /// [`INIT_EXT`] is among them.
        flags: u64,
    },
    /// `LOOKUP`: the entry of the node's directory named so.
    Lookup {
        /// The name, without the NUL that ends it.
        name: &'a [u8],
    },
    /// `FORGET`: the kernel lets go of lookups of the node. It has no reply.
    Forget {
        /// How many.
        lookups: u64,
    },
    /// `BATCH_FORGET`: [`Operation::Forget`] of several nodes. It has no
    /// reply.
    BatchForget {
        /// Each node and how many lookups of it are let go.
        nodes: Vec<(u64, u64)>,
    },
    /// `GETATTR`: the node's attributes.
    GetAttr {
        /// The open file asked through, where the kernel names one.
        handle: Option<u64>,
    },
    /// `SETATTR`: attributes of the node changed.
    SetAttr(SetAttr),
    /// `OPEN`: the node opened as a file.
    Open {
        /// `open(2)`'s flags.
        flags: u32,
    },
    /// `OPENDIR`: the node opened as a directory.
    OpenDir {
        /// `open(2)`'s flags.
        flags: u32,
    },
    /// `READ`: bytes of an open file.
    Read {
        /// The open file.
        handle: u64,
        /// Where the bytes begin.
        offset: u64,
        /// How many the kernel takes at most.
        size: u32,
    },
    /// `READDIR`: entries of an open directory.
    ReadDir {
        /// The open directory.
        handle: u64,
        /// Where the listing goes on: 0, or an entry's next offset.
        offset: u64,
        /// The most bytes of entries the kernel takes.
        size: u32,
    },
    /// `WRITE`: bytes into an open file.
    Write {
        /// The open file.
        handle: u64,
        /// Where they go.
        offset: u64,
        /// The bytes.
        data: &'a [u8],
    },
    /// `RELEASE`: an open file's last descriptor closed.
    Release {
        /// The open file.
        handle: u64,
        /// The flags it was opened with.
        flags: u32,
    },
    /// `RELEASEDIR`: an open directory's last descriptor closed.
    ReleaseDir {
        /// The open directory.
        handle: u64,
    },
    /// `FLUSH`: a descriptor of an open file closed.
    Flush {
        /// The open file.
        handle: u64,
    },
    /// `FSYNC`: an open file's changes made durable.
    Fsync {
        /// The open file.
        handle: u64,
        /// Its data alone, not its attributes (`fdatasync(2)`).
        data_only: bool,
    },
    /// `FSYNCDIR`: an open directory's changes made durable.
    FsyncDir {
        /// The open directory.
        handle: u64,
    },
    /// `STATFS`: the file system's numbers.
    StatFs,
    /// `ACCESS`: whether the caller may reach the node so.
    Access {
        /// `access(2)`'s mask.
        mask: u32,
    },
    /// `CREATE`: a file made in the node's directory, and opened.
    Create {
        /// `open(2)`'s flags.
        flags: u32,
        /// The new file's mode.
        mode: u32,
        /// The caller's umask, where `FUSE_DONT_MASK` -- which the store
        /// does not ask for -- leaves it to the store.
        umask: u32,
        /// The name, without the NUL that ends it.
        name: &'a [u8],
    },
    /// `INTERRUPT`: an earlier request called off.
    Interrupt {
        /// The unique number of the request called off.
        unique: u64,
    },
    /// `DESTROY`: the file system is unmounted.
    Destroy,
    /// Any other opcode: answered `ENOSYS` by the store.
    Unsupported {
        /// The opcode.
        opcode: u32,
    },
}

/// What a `SETATTR` changes: each attribute that `fuse_setattr_in`'s
/// `valid` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetAttr {
    /// The open file it is changed through, where the kernel names one.
    pub handle: Option<u64>,
    /// The new size.
    pub size: Option<u64>,
    /// The new mode.
    pub mode: Option<u32>,
    /// The new owner.
    pub uid: Option<u32>,
    /// The new group.
    pub gid: Option<u32>,
    /// The new time of access.
    pub atime: Option<Time>,
    /// The new time of modification.
    pub mtime: Option<Time>,
    /// The new time of change.
    pub ctime: Option<Time>,
}

/// A time a `SETATTR` sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Time {
    /// The store's present time: `FATTR_ATIME_NOW`, `FATTR_MTIME_NOW`.
    Now,
    /// A time the caller names, since the epoch.
    At {
        /// The seconds, as the kernel writes them.
        seconds: u64,
        /// The nanoseconds within the second.
        nanoseconds: u32,
    },
}

atomos_error::error! {
    /// Why bytes are no request the kernel writes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// Fewer bytes than the header, the opcode's argument and the
        /// extensions need together.
        #[error("a FUSE request needs {needed} bytes and has {got}")]
        Short {
            /// How many it needs.
            needed: usize,
            /// How many it has.
            got: usize,
        },
        /// A header whose length is not the bytes read.
        #[error("a FUSE request says it is {said} bytes long and is {got}")]
        LengthDiffers {
            /// The length the header says.
            said: u32,
            /// The bytes read.
            got: usize,
        },
        /// A name not ended by a NUL at the end of its argument, or with a NUL
        /// inside.
        #[error("a name in a FUSE request is not ended by its one NUL")]
        Unterminated,
        /// A write whose size is not the bytes of data after its argument.
        #[error("a FUSE write says {said} bytes of data and carries {got}")]
        DataDiffers {
            /// The size the argument says.
            said: u32,
            /// The bytes after it.
            got: usize,
        },
        /// A batch of forgets whose count is not the entries after it.
        #[error("a FUSE batch forget counts {count} entries and carries {got} bytes of them")]
        BatchCount {
            /// The count the argument says.
            count: u32,
            /// The bytes of entries after it.
            got: usize,
        },
    }
}

/// What `INIT`'s reply says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitReply {
    /// The minor version the store speaks: [`MINOR`], or the kernel's where
    /// it is lower.
    pub minor: u32,
    /// The most the kernel may read ahead, in bytes.
    pub max_readahead: u32,
    /// What the store takes of what the kernel offered.
    pub flags: u64,
    /// The most requests the kernel has outstanding in the background.
    pub max_background: u16,
    /// The background requests at which the kernel counts the file system
    /// congested.
    pub congestion_threshold: u16,
    /// The largest write the store accepts: [`MAX_WRITE`].
    pub max_write: u32,
    /// The granularity of the store's times, in nanoseconds.
    pub time_granularity: u32,
}

/// A node's attributes, `fuse_attr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attributes {
    /// The node.
    pub node: u64,
    /// Its size in bytes.
    pub size: u64,
    /// Its blocks of 512 bytes.
    pub blocks: u64,
    /// The time of its last access: seconds since the epoch and
    /// nanoseconds.
    pub atime: (i64, u32),
    /// The time of its last modification, alike.
    pub mtime: (i64, u32),
    /// The time of its last change, alike.
    pub ctime: (i64, u32),
    /// Its type and permissions, `st_mode`.
    pub mode: u32,
    /// Its links.
    pub links: u32,
    /// Its owner.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// The block size for its I/O; 0 for the file system's.
    pub block_size: u32,
}

/// An entry a `LOOKUP` or a `CREATE` answers with, `fuse_entry_out`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// The node; 0 for a name that is not there, which the kernel then
    /// remembers for `valid`.
    pub node: u64,
    /// The node's generation: together with the node, unique for the file
    /// system's life.
    pub generation: u64,
    /// How long the kernel may keep the entry and its attributes.
    pub valid: Duration,
    /// The node's attributes.
    pub attributes: Attributes,
}

/// The file system's numbers, `fuse_kstatfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSystemStatus {
    /// Its blocks, of `fragment_size`.
    pub blocks: u64,
    /// The blocks free.
    pub free_blocks: u64,
    /// The blocks free to the caller.
    pub available_blocks: u64,
    /// Its nodes.
    pub files: u64,
    /// The nodes free.
    pub free_files: u64,
    /// Its block size.
    pub block_size: u32,
    /// The longest name it takes.
    pub name_length: u32,
    /// The size its blocks count in.
    pub fragment_size: u32,
}

/// A `READDIR` reply, filled entry by entry up to the size the kernel asked.
#[derive(Debug, Clone)]
pub struct Listing {
    /// The reply so far: room for its header, then each `fuse_dirent`.
    bytes: Vec<u8>,
    /// The most bytes of entries the kernel takes.
    size: usize,
}

/// The argument of a request: the bytes between its header and its
/// extensions.
struct Argument<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// The request's bytes beside them: its header and its extensions.
    beside: usize,
}

impl<'a> Argument<'a> {
    /// Its first `N` bytes, a structure of that size.
    fn structure<const N: usize>(&self) -> Result<&'a [u8; N], Malformed> {
        self.bytes.first_chunk::<N>().ok_or(Malformed::Short {
            needed: self.beside + N,
            got: self.beside + self.bytes.len(),
        })
    }

    /// What follows a structure of `N` bytes, which it holds.
    fn after<const N: usize>(&self) -> Result<(&'a [u8; N], &'a [u8]), Malformed> {
        let structure = self.structure::<N>()?;
        Ok((structure, &self.bytes[N..]))
    }
}

/// Reads one request whole from what one `read(2)` of `/dev/fuse` returned.
///
/// # Errors
///
/// [`Malformed`] for bytes that are no request the kernel writes: shorter
/// than their header or their argument, of another length than their header
/// says, a name not ended by its one NUL, a write's data or a batch's
/// entries not what their argument counts.
pub fn read(bytes: &[u8]) -> Result<(Header, Operation<'_>), Malformed> {
    let header = bytes.first_chunk::<IN_HEADER>().ok_or(Malformed::Short {
        needed: IN_HEADER,
        got: bytes.len(),
    })?;
    let said = u32_at(header, 0);
    if usize::try_from(said).ok() != Some(bytes.len()) {
        return Err(Malformed::LengthDiffers {
            said,
            got: bytes.len(),
        });
    }
    let extensions = usize::from(u16::from_ne_bytes([header[36], header[37]])) * EXTENSION_UNIT;
    let end = bytes
        .len()
        .checked_sub(extensions)
        .filter(|end| *end >= IN_HEADER)
        .ok_or(Malformed::Short {
            needed: IN_HEADER + extensions,
            got: bytes.len(),
        })?;
    let argument = Argument {
        bytes: &bytes[IN_HEADER..end],
        beside: IN_HEADER + extensions,
    };
    let operation = operation(u32_at(header, 4), &argument)?;
    let header = Header {
        unique: u64_at(header, 8),
        node: u64_at(header, 16),
        uid: u32_at(header, 24),
        gid: u32_at(header, 28),
        pid: u32_at(header, 32),
    };
    Ok((header, operation))
}

/// The operation `opcode` asks with `argument`.
fn operation<'a>(opcode: u32, argument: &Argument<'a>) -> Result<Operation<'a>, Malformed> {
    Ok(match opcode {
        INIT => init_in(argument)?,
        LOOKUP => Operation::Lookup {
            name: name(argument.bytes)?,
        },
        FORGET => Operation::Forget {
            lookups: u64_at(argument.structure::<8>()?, 0),
        },
        BATCH_FORGET => batch_forget_in(argument)?,
        GETATTR => {
            let getattr = argument.structure::<16>()?;
            Operation::GetAttr {
                handle: (u32_at(getattr, 0) & GETATTR_FH != 0).then(|| u64_at(getattr, 8)),
            }
        }
        SETATTR => Operation::SetAttr(setattr_in(argument.structure::<88>()?)),
        OPEN => Operation::Open {
            flags: u32_at(argument.structure::<8>()?, 0),
        },
        OPENDIR => Operation::OpenDir {
            flags: u32_at(argument.structure::<8>()?, 0),
        },
        READ => {
            let read = argument.structure::<40>()?;
            Operation::Read {
                handle: u64_at(read, 0),
                offset: u64_at(read, 8),
                size: u32_at(read, 16),
            }
        }
        READDIR => {
            let read = argument.structure::<40>()?;
            Operation::ReadDir {
                handle: u64_at(read, 0),
                offset: u64_at(read, 8),
                size: u32_at(read, 16),
            }
        }
        WRITE => write_in(argument)?,
        RELEASE => {
            let release = argument.structure::<24>()?;
            Operation::Release {
                handle: u64_at(release, 0),
                flags: u32_at(release, 8),
            }
        }
        RELEASEDIR => Operation::ReleaseDir {
            handle: u64_at(argument.structure::<24>()?, 0),
        },
        FLUSH => Operation::Flush {
            handle: u64_at(argument.structure::<24>()?, 0),
        },
        FSYNC => {
            let fsync = argument.structure::<16>()?;
            Operation::Fsync {
                handle: u64_at(fsync, 0),
                data_only: u32_at(fsync, 8) & FSYNC_FDATASYNC != 0,
            }
        }
        FSYNCDIR => Operation::FsyncDir {
            handle: u64_at(argument.structure::<16>()?, 0),
        },
        STATFS => Operation::StatFs,
        ACCESS => Operation::Access {
            mask: u32_at(argument.structure::<8>()?, 0),
        },
        CREATE => {
            let (create, name_bytes) = argument.after::<16>()?;
            Operation::Create {
                flags: u32_at(create, 0),
                mode: u32_at(create, 4),
                umask: u32_at(create, 8),
                name: name(name_bytes)?,
            }
        }
        INTERRUPT => Operation::Interrupt {
            unique: u64_at(argument.structure::<8>()?, 0),
        },
        DESTROY => Operation::Destroy,
        opcode => Operation::Unsupported { opcode },
    })
}

/// `fuse_init_in`: 16 bytes, or 64 with `flags2` where the flags say
/// [`INIT_EXT`] (since 7.36).
fn init_in<'a>(argument: &Argument<'a>) -> Result<Operation<'a>, Malformed> {
    let init = argument.structure::<16>()?;
    let low = u64::from(u32_at(init, 12));
    let high = if low & INIT_EXT == 0 {
        0
    } else {
        u64::from(u32_at(argument.structure::<64>()?, 16))
    };
    Ok(Operation::Init {
        major: u32_at(init, 0),
        minor: u32_at(init, 4),
        max_readahead: u32_at(init, 8),
        flags: low | high << 32,
    })
}

/// `fuse_batch_forget_in`, then its count of `fuse_forget_one`, 16 bytes
/// each.
fn batch_forget_in<'a>(argument: &Argument<'a>) -> Result<Operation<'a>, Malformed> {
    let (batch, entries) = argument.after::<8>()?;
    let count = u32_at(batch, 0);
    if usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(16))
        != Some(entries.len())
    {
        return Err(Malformed::BatchCount {
            count,
            got: entries.len(),
        });
    }
    let nodes = entries
        .as_chunks::<16>()
        .0
        .iter()
        .map(|entry| (u64_at(entry, 0), u64_at(entry, 8)))
        .collect();
    Ok(Operation::BatchForget { nodes })
}

/// `fuse_write_in`, then its data.
fn write_in<'a>(argument: &Argument<'a>) -> Result<Operation<'a>, Malformed> {
    let (write, data) = argument.after::<40>()?;
    let said = u32_at(write, 16);
    if usize::try_from(said).ok() != Some(data.len()) {
        return Err(Malformed::DataDiffers {
            said,
            got: data.len(),
        });
    }
    Ok(Operation::Write {
        handle: u64_at(write, 0),
        offset: u64_at(write, 8),
        data,
    })
}

/// `fuse_setattr_in`, each field taken where `valid` names it.
fn setattr_in(setattr: &[u8; 88]) -> SetAttr {
    let valid = u32_at(setattr, 0);
    let has = |bit: u32| valid & bit != 0;
    let time = |bit: u32, now: u32, seconds: usize, nanoseconds: usize| {
        has(bit).then(|| {
            if has(now) {
                Time::Now
            } else {
                Time::At {
                    seconds: u64_at(setattr, seconds),
                    nanoseconds: u32_at(setattr, nanoseconds),
                }
            }
        })
    };
    SetAttr {
        handle: has(FATTR_FH).then(|| u64_at(setattr, 8)),
        size: has(FATTR_SIZE).then(|| u64_at(setattr, 16)),
        mode: has(FATTR_MODE).then(|| u32_at(setattr, 68)),
        uid: has(FATTR_UID).then(|| u32_at(setattr, 76)),
        gid: has(FATTR_GID).then(|| u32_at(setattr, 80)),
        atime: time(FATTR_ATIME, FATTR_ATIME_NOW, 32, 56),
        mtime: time(FATTR_MTIME, FATTR_MTIME_NOW, 40, 60),
        // No "now" of its own: the kernel sets a change's time as it sets
        // the time of modification, or names it.
        ctime: time(FATTR_CTIME, 0, 48, 64),
    }
}

/// A name: the bytes before the NUL that ends them, with no NUL inside.
fn name(bytes: &[u8]) -> Result<&[u8], Malformed> {
    match bytes.split_last() {
        Some((0, name)) if !name.contains(&0) => Ok(name),
        _ => Err(Malformed::Unterminated),
    }
}

/// The 32-bit number at `at` of `bytes`, which hold it.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The 64-bit number at `at` of `bytes`, which hold it.
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_ne_bytes(word)
}

/// `value` written at `at` of `bytes`, which have room for it.
fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// A reply of `bytes`, room for its header first: the header written. A
/// reply longer than a 32-bit length counts says `u32::MAX`, which the
/// kernel refuses as not the bytes written rather than taking a part.
fn sealed(mut bytes: Vec<u8>, unique: u64, error: i32) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    put(&mut bytes, 0, &length.to_ne_bytes());
    put(&mut bytes, 4, &error.to_ne_bytes());
    put(&mut bytes, 8, &unique.to_ne_bytes());
    bytes
}

/// A reply of `payload` after its header.
fn framed(unique: u64, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(OUT_HEADER + payload.len());
    bytes.resize(OUT_HEADER, 0);
    bytes.extend_from_slice(payload);
    sealed(bytes, unique, 0)
}

/// `valid` as the protocol says a time of validity: seconds, nanoseconds.
fn validity(valid: Duration) -> ([u8; 8], [u8; 4]) {
    (
        valid.as_secs().to_ne_bytes(),
        valid.subsec_nanos().to_ne_bytes(),
    )
}

/// `fuse_attr` of `attributes`, 88 bytes at `at` of `bytes`.
fn put_attributes(bytes: &mut [u8], at: usize, attributes: &Attributes) {
    let times = [attributes.atime, attributes.mtime, attributes.ctime];
    put(bytes, at, &attributes.node.to_ne_bytes());
    put(bytes, at + 8, &attributes.size.to_ne_bytes());
    put(bytes, at + 16, &attributes.blocks.to_ne_bytes());
    for (index, (seconds, nanoseconds)) in times.into_iter().enumerate() {
        put(bytes, at + 24 + 8 * index, &seconds.to_ne_bytes());
        put(bytes, at + 48 + 4 * index, &nanoseconds.to_ne_bytes());
    }
    put(bytes, at + 60, &attributes.mode.to_ne_bytes());
    put(bytes, at + 64, &attributes.links.to_ne_bytes());
    put(bytes, at + 68, &attributes.uid.to_ne_bytes());
    put(bytes, at + 72, &attributes.gid.to_ne_bytes());
    // rdev at 76 and flags at 84 stay 0: the store has no device and no
    // submount.
    put(bytes, at + 80, &attributes.block_size.to_ne_bytes());
}

/// `fuse_entry_out` of `entry`, 128 bytes at `at` of `bytes`.
fn put_entry(bytes: &mut [u8], at: usize, entry: &Entry) {
    let (seconds, nanoseconds) = validity(entry.valid);
    put(bytes, at, &entry.node.to_ne_bytes());
    put(bytes, at + 8, &entry.generation.to_ne_bytes());
    put(bytes, at + 16, &seconds);
    put(bytes, at + 24, &seconds);
    put(bytes, at + 32, &nanoseconds);
    put(bytes, at + 36, &nanoseconds);
    put_attributes(bytes, at + 40, &entry.attributes);
}

/// `fuse_open_out`, 16 bytes at `at` of `bytes`: no backing file.
fn put_opened(bytes: &mut [u8], at: usize, handle: u64, flags: u32) {
    put(bytes, at, &handle.to_ne_bytes());
    put(bytes, at + 8, &flags.to_ne_bytes());
}

/// The reply that a request failed with `errno`: its header alone, the
/// number negated. The kernel takes a number from 1 to 511.
#[must_use]
pub fn error(unique: u64, errno: Errno) -> Vec<u8> {
    sealed(
        vec![0; OUT_HEADER],
        unique,
        errno.raw_os_error().saturating_neg(),
    )
}

/// The reply of a request that succeeded with nothing to say: its header
/// alone.
#[must_use]
pub fn empty(unique: u64) -> Vec<u8> {
    framed(unique, &[])
}

/// `INIT`'s reply, `fuse_init_out`: [`MAJOR`], what `init` says, and
/// `max_pages` the pages of the smallest size `max_write` takes, so that
/// `FUSE_MAX_PAGES` never bounds a write below it.
#[must_use]
pub fn init(unique: u64, init: &InitReply) -> Vec<u8> {
    let mut payload = [0; 64];
    let [low, high] = [init.flags & 0xffff_ffff, init.flags >> 32]
        .map(|half| u32::try_from(half).unwrap_or(u32::MAX));
    let max_pages = u16::try_from(init.max_write.div_ceil(PAGE)).unwrap_or(u16::MAX);
    put(&mut payload, 0, &MAJOR.to_ne_bytes());
    put(&mut payload, 4, &init.minor.to_ne_bytes());
    put(&mut payload, 8, &init.max_readahead.to_ne_bytes());
    put(&mut payload, 12, &low.to_ne_bytes());
    put(&mut payload, 16, &init.max_background.to_ne_bytes());
    put(&mut payload, 18, &init.congestion_threshold.to_ne_bytes());
    put(&mut payload, 20, &init.max_write.to_ne_bytes());
    put(&mut payload, 24, &init.time_granularity.to_ne_bytes());
    put(&mut payload, 28, &max_pages.to_ne_bytes());
    // map_alignment at 30 stays 0: the store has no DAX.
    put(&mut payload, 32, &high.to_ne_bytes());
    // max_stack_depth at 36 and the unused words after it stay 0.
    framed(unique, &payload)
}

/// A `LOOKUP`'s reply, `fuse_entry_out`.
#[must_use]
pub fn entry(unique: u64, entry: &Entry) -> Vec<u8> {
    let mut payload = [0; 128];
    put_entry(&mut payload, 0, entry);
    framed(unique, &payload)
}

/// A `GETATTR`'s or a `SETATTR`'s reply, `fuse_attr_out`: `attributes`,
/// which the kernel may keep for `valid`.
#[must_use]
pub fn attributes(unique: u64, valid: Duration, attributes: &Attributes) -> Vec<u8> {
    let mut payload = [0; 104];
    let (seconds, nanoseconds) = validity(valid);
    put(&mut payload, 0, &seconds);
    put(&mut payload, 8, &nanoseconds);
    put_attributes(&mut payload, 16, attributes);
    framed(unique, &payload)
}

/// An `OPEN`'s or an `OPENDIR`'s reply, `fuse_open_out`: the handle the
/// file's further requests name, and its `FOPEN_*` flags
/// ([`FOPEN_NOFLUSH`] alone of them the store sets).
#[must_use]
pub fn opened(unique: u64, handle: u64, flags: u32) -> Vec<u8> {
    let mut payload = [0; 16];
    put_opened(&mut payload, 0, handle, flags);
    framed(unique, &payload)
}

/// A `CREATE`'s reply: `fuse_entry_out`, then `fuse_open_out`.
#[must_use]
pub fn created(unique: u64, entry: &Entry, handle: u64, flags: u32) -> Vec<u8> {
    let mut payload = [0; 144];
    put_entry(&mut payload, 0, entry);
    put_opened(&mut payload, 128, handle, flags);
    framed(unique, &payload)
}

/// A `READ`'s reply: the bytes read, as many as there are up to the size
/// asked; fewer is the end of the file.
#[must_use]
pub fn data(unique: u64, bytes: &[u8]) -> Vec<u8> {
    framed(unique, bytes)
}

/// A `WRITE`'s reply, `fuse_write_out`: how many bytes were written.
#[must_use]
pub fn written(unique: u64, size: u32) -> Vec<u8> {
    let mut payload = [0; 8];
    put(&mut payload, 0, &size.to_ne_bytes());
    framed(unique, &payload)
}

/// A `STATFS`'s reply, `fuse_statfs_out`: `fuse_kstatfs`.
#[must_use]
pub fn file_system_status(unique: u64, status: &FileSystemStatus) -> Vec<u8> {
    let mut payload = [0; 80];
    put(&mut payload, 0, &status.blocks.to_ne_bytes());
    put(&mut payload, 8, &status.free_blocks.to_ne_bytes());
    put(&mut payload, 16, &status.available_blocks.to_ne_bytes());
    put(&mut payload, 24, &status.files.to_ne_bytes());
    put(&mut payload, 32, &status.free_files.to_ne_bytes());
    put(&mut payload, 40, &status.block_size.to_ne_bytes());
    put(&mut payload, 44, &status.name_length.to_ne_bytes());
    put(&mut payload, 48, &status.fragment_size.to_ne_bytes());
    framed(unique, &payload)
}

/// `FUSE_NOTIFY_INVAL_INODE`: a notification's code, in its header's
/// error field.
const NOTIFY_INVAL_INODE: i32 = 2;

/// `FUSE_NOTIFY_INVAL_ENTRY`, alike.
const NOTIFY_INVAL_ENTRY: i32 = 3;

/// A notification that the kernel forget what it keeps of `node`:
/// `fuse_out_header` with no unique number and the code where an error
/// goes, then `fuse_notify_inval_inode_out` -- the node, the offset 0 and
/// the length 0, which `fs/fuse/dev.c` reads as its cached data from the
/// start to the end; its attributes are dropped with it. The kernel locks
/// the node's pages while it takes it: written by the thread that answers
/// requests while one of them waits for an answer, it can wait for that
/// answer for ever.
#[must_use]
pub fn invalidated_inode(node: u64) -> Vec<u8> {
    let mut bytes = vec![0; OUT_HEADER + 24];
    put(&mut bytes, OUT_HEADER, &node.to_ne_bytes());
    sealed(bytes, 0, NOTIFY_INVAL_INODE)
}

/// A notification that the kernel forget the entry `name` of the
/// directory `parent`: the header as [`invalidated_inode`]'s, then
/// `fuse_notify_inval_entry_out` -- the parent, the name's length, no
/// flags -- then the name and a NUL, which the kernel reads with it. The
/// kernel refuses a name longer than it takes, and locks the directory
/// while it takes it: written by the thread that answers requests while a
/// request in that directory waits for an answer, it can wait for that
/// answer for ever.
#[must_use]
pub fn invalidated_entry(parent: u64, name: &[u8]) -> Vec<u8> {
    let length = u32::try_from(name.len()).unwrap_or(u32::MAX);
    let mut bytes = Vec::with_capacity(OUT_HEADER + 16 + name.len() + 1);
    bytes.resize(OUT_HEADER + 16, 0);
    put(&mut bytes, OUT_HEADER, &parent.to_ne_bytes());
    put(&mut bytes, OUT_HEADER + 8, &length.to_ne_bytes());
    bytes.extend_from_slice(name);
    bytes.push(0);
    sealed(bytes, 0, NOTIFY_INVAL_ENTRY)
}

impl Listing {
    /// An empty listing for a `READDIR` that takes `size` bytes of entries.
    #[must_use]
    pub fn new(size: u32) -> Self {
        Self {
            bytes: vec![0; OUT_HEADER],
            size: usize::try_from(size).unwrap_or(usize::MAX),
        }
    }

    /// Adds the entry `name` of `node`, of `kind` -- `d_type`'s, such as
    /// [`DIRECTORY`] or [`REGULAR`] -- whose next entry is at the offset
    /// `next`: a `fuse_dirent`, its name after it and noughts up to the
    /// next eight bytes. False, and nothing added, where the entry would
    /// pass the size the kernel takes. The kernel refuses the whole reply
    /// (`EIO`) where a name is empty, holds a `/` or is longer than it
    /// takes.
    pub fn add(&mut self, node: u64, next: u64, kind: u32, name: &[u8]) -> bool {
        let end = self.bytes.len() + (DIRENT + name.len()).next_multiple_of(8);
        if end - OUT_HEADER > self.size {
            return false;
        }
        // The size is a 32-bit number, so a name that fits it fits one.
        let length = u32::try_from(name.len()).unwrap_or(u32::MAX);
        self.bytes.extend_from_slice(&node.to_ne_bytes());
        self.bytes.extend_from_slice(&next.to_ne_bytes());
        self.bytes.extend_from_slice(&length.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(name);
        self.bytes.resize(end, 0);
        true
    }

    /// The reply: the entries added, none being the end of the directory.
    #[must_use]
    pub fn reply(self, unique: u64) -> Vec<u8> {
        sealed(self.bytes, unique, 0)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::{
        Attributes, BUFFER, DIRECTORY, Entry, FOPEN_NOFLUSH, FileSystemStatus, Header,
        INIT_ATOMIC_O_TRUNC, INIT_BIG_WRITES, INIT_EXT, InitReply, Listing, MAJOR, MAX_WRITE,
        MINOR, Malformed, Operation, REGULAR, ROOT, SetAttr, Time, attributes, created, data,
        empty, entry, error, file_system_status, init, invalidated_entry, invalidated_inode,
        opened, read, written,
    };

    /// The header the tests' requests carry: every field a value of its own.
    const CALLER: Header = Header {
        unique: 0x0102_0304_0506_0708,
        node: 0x1112_1314_1516_1718,
        uid: 1000,
        gid: 1001,
        pid: 4242,
    };

    /// The opcodes of fuse.h the store reads, by name.
    const KNOWN: [u32; 21] = [
        1, 2, 3, 4, 14, 15, 16, 17, 18, 20, 25, 26, 27, 28, 29, 30, 34, 35, 36, 38, 42,
    ];

    /// A structure of `size` bytes, each field `(offset, bytes)` at its
    /// offset in fuse.h, the rest noughts.
    fn structure(size: usize, fields: &[(usize, &[u8])]) -> Vec<u8> {
        let mut bytes = vec![0; size];
        for (at, value) in fields {
            bytes[*at..*at + value.len()].copy_from_slice(value);
        }
        bytes
    }

    /// A request as the kernel writes one (`fuse_dev_do_read`):
    /// `fuse_in_header`, then `argument`, then `extensions`, a multiple of
    /// eight bytes that `total_extlen` counts in eights; its length the
    /// whole.
    fn request(opcode: u32, header: &Header, argument: &[u8], extensions: &[u8]) -> Vec<u8> {
        let length = u32::try_from(40 + argument.len() + extensions.len()).expect("a length");
        let units = u16::try_from(extensions.len() / 8).expect("a count of extensions");
        let mut bytes = structure(
            40,
            &[
                (0, &length.to_ne_bytes()),
                (4, &opcode.to_ne_bytes()),
                (8, &header.unique.to_ne_bytes()),
                (16, &header.node.to_ne_bytes()),
                (24, &header.uid.to_ne_bytes()),
                (28, &header.gid.to_ne_bytes()),
                (32, &header.pid.to_ne_bytes()),
                (36, &units.to_ne_bytes()),
            ],
        );
        bytes.extend_from_slice(argument);
        bytes.extend_from_slice(extensions);
        bytes
    }

    /// `name` and the NUL that ends it.
    fn named(name: &[u8]) -> Vec<u8> {
        let mut bytes = name.to_vec();
        bytes.push(0);
        bytes
    }

    /// `structure` followed by `rest`.
    fn joined(mut structure: Vec<u8>, rest: &[u8]) -> Vec<u8> {
        structure.extend_from_slice(rest);
        structure
    }

    /// `fuse_setattr_in` of `set`: `valid` names each field there, and a
    /// time "now" is the time's bit and its `_NOW` bit.
    fn setattr_in(set: &SetAttr) -> Vec<u8> {
        let mut bytes = vec![0; 88];
        let mut valid = 0_u32;
        let mut field = |bit: u32, at: usize, value: Option<Vec<u8>>| {
            if let Some(value) = value {
                valid |= bit;
                bytes[at..at + value.len()].copy_from_slice(&value);
            }
        };
        field(64, 8, set.handle.map(|value| value.to_ne_bytes().to_vec()));
        field(8, 16, set.size.map(|value| value.to_ne_bytes().to_vec()));
        field(1, 68, set.mode.map(|value| value.to_ne_bytes().to_vec()));
        field(2, 76, set.uid.map(|value| value.to_ne_bytes().to_vec()));
        field(4, 80, set.gid.map(|value| value.to_ne_bytes().to_vec()));
        for (time, bit, now, seconds, nanoseconds) in [
            (set.atime, 16, 128, 32, 56),
            (set.mtime, 32, 256, 40, 60),
            (set.ctime, 1024, 0, 48, 64),
        ] {
            match time {
                None => {}
                Some(Time::Now) => valid |= bit | now,
                Some(Time::At {
                    seconds: whole,
                    nanoseconds: part,
                }) => {
                    valid |= bit;
                    bytes[seconds..seconds + 8].copy_from_slice(&whole.to_ne_bytes());
                    bytes[nanoseconds..nanoseconds + 4].copy_from_slice(&part.to_ne_bytes());
                }
            }
        }
        bytes[..4].copy_from_slice(&valid.to_ne_bytes());
        bytes
    }

    /// `operation` as the kernel writes it: its opcode and its argument,
    /// each field at its offset in fuse.h.
    fn written_as_the_kernel(operation: &Operation<'_>) -> (u32, Vec<u8>) {
        match operation {
            Operation::Init {
                major,
                minor,
                max_readahead,
                flags,
            } => (26, init_in(*major, *minor, *max_readahead, *flags)),
            Operation::Lookup { name } => (1, named(name)),
            Operation::Forget { lookups } => (2, structure(8, &[(0, &lookups.to_ne_bytes())])),
            Operation::BatchForget { nodes } => (42, batch_forget_in(nodes)),
            Operation::GetAttr { handle } => (
                3,
                structure(
                    16,
                    &[
                        (0, &u32::from(handle.is_some()).to_ne_bytes()),
                        (8, &handle.unwrap_or(0).to_ne_bytes()),
                    ],
                ),
            ),
            Operation::SetAttr(set) => (4, setattr_in(set)),
            Operation::Open { flags } => (14, structure(8, &[(0, &flags.to_ne_bytes())])),
            Operation::OpenDir { flags } => (27, structure(8, &[(0, &flags.to_ne_bytes())])),
            Operation::Read {
                handle,
                offset,
                size,
            } => (15, read_in(*handle, *offset, *size)),
            Operation::ReadDir {
                handle,
                offset,
                size,
            } => (28, read_in(*handle, *offset, *size)),
            Operation::Write {
                handle,
                offset,
                data,
            } => {
                let size = u32::try_from(data.len()).expect("a size");
                (16, joined(read_in(*handle, *offset, size), data))
            }
            Operation::Release { handle, flags } => (
                18,
                structure(24, &[(0, &handle.to_ne_bytes()), (8, &flags.to_ne_bytes())]),
            ),
            Operation::ReleaseDir { handle } => (29, structure(24, &[(0, &handle.to_ne_bytes())])),
            Operation::Flush { handle } => (25, structure(24, &[(0, &handle.to_ne_bytes())])),
            Operation::Fsync { handle, data_only } => (
                20,
                structure(
                    16,
                    &[
                        (0, &handle.to_ne_bytes()),
                        (8, &u32::from(*data_only).to_ne_bytes()),
                    ],
                ),
            ),
            Operation::FsyncDir { handle } => (30, structure(16, &[(0, &handle.to_ne_bytes())])),
            Operation::StatFs => (17, Vec::new()),
            Operation::Access { mask } => (34, structure(8, &[(0, &mask.to_ne_bytes())])),
            Operation::Create {
                flags,
                mode,
                umask,
                name,
            } => (
                35,
                joined(
                    structure(
                        16,
                        &[
                            (0, &flags.to_ne_bytes()),
                            (4, &mode.to_ne_bytes()),
                            (8, &umask.to_ne_bytes()),
                        ],
                    ),
                    &named(name),
                ),
            ),
            Operation::Interrupt { unique } => (36, structure(8, &[(0, &unique.to_ne_bytes())])),
            Operation::Destroy => (38, Vec::new()),
            Operation::Unsupported { opcode } => (*opcode, b"anything".to_vec()),
        }
    }

    /// `fuse_init_in`: 64 bytes with `flags2` where the flags say
    /// `FUSE_INIT_EXT` (bit 30), the 16 before 7.36 otherwise.
    fn init_in(major: u32, minor: u32, max_readahead: u32, flags: u64) -> Vec<u8> {
        let low = u32::try_from(flags & 0xffff_ffff).expect("a word");
        let high = u32::try_from(flags >> 32).expect("a word");
        let mut init = structure(
            64,
            &[
                (0, &major.to_ne_bytes()),
                (4, &minor.to_ne_bytes()),
                (8, &max_readahead.to_ne_bytes()),
                (12, &low.to_ne_bytes()),
                (16, &high.to_ne_bytes()),
            ],
        );
        if flags & (1 << 30) == 0 {
            init.truncate(16);
        }
        init
    }

    /// `fuse_batch_forget_in`, then a `fuse_forget_one` of each node.
    fn batch_forget_in(nodes: &[(u64, u64)]) -> Vec<u8> {
        let count = u32::try_from(nodes.len()).expect("a count");
        let mut batch = structure(8, &[(0, &count.to_ne_bytes())]);
        for (node, lookups) in nodes {
            batch.extend(structure(
                16,
                &[(0, &node.to_ne_bytes()), (8, &lookups.to_ne_bytes())],
            ));
        }
        batch
    }

    /// `fuse_read_in` and `fuse_write_in` alike: the handle, the offset and
    /// the size.
    fn read_in(handle: u64, offset: u64, size: u32) -> Vec<u8> {
        structure(
            40,
            &[
                (0, &handle.to_ne_bytes()),
                (8, &offset.to_ne_bytes()),
                (16, &size.to_ne_bytes()),
            ],
        )
    }

    /// `operation` read back from the request the kernel writes of it, with
    /// `extensions` after its argument.
    fn round_trip<'a>(
        header: &Header,
        operation: &Operation<'_>,
        extensions: &[u8],
        bytes: &'a mut Vec<u8>,
    ) -> Result<(Header, Operation<'a>), Malformed> {
        let (opcode, argument) = written_as_the_kernel(operation);
        *bytes = request(opcode, header, &argument, extensions);
        read(bytes)
    }

    /// The operation `bytes` read as, or why they do not.
    fn operation_of(bytes: &[u8]) -> Result<Operation<'_>, Malformed> {
        read(bytes).map(|(_, operation)| operation)
    }

    /// The 32-bit number at `at` of a reply.
    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
    }

    /// The 64-bit number at `at` of a reply.
    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
    }

    /// The 16-bit number at `at` of a reply.
    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_ne_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
    }

    /// Asserts `fuse_out_header`: the reply's length, error and unique.
    fn assert_header(reply: &[u8], length: usize, error: i32, unique: u64) {
        assert_eq!(reply.len(), length);
        assert_eq!(usize::try_from(u32_at(reply, 0)).expect("a length"), length);
        assert_eq!(u32_at(reply, 4).cast_signed(), error);
        assert_eq!(u64_at(reply, 8), unique);
    }

    /// Attributes whose every field is a value of its own, a time before
    /// the epoch among them.
    const ATTRIBUTES: Attributes = Attributes {
        node: 0x21,
        size: 0x22,
        blocks: 0x23,
        atime: (-1, 24),
        mtime: (0x25, 26),
        ctime: (0x27, 28),
        mode: 0o100_644,
        links: 1,
        uid: 1000,
        gid: 1001,
        block_size: 4096,
    };

    /// Asserts `fuse_attr` of [`ATTRIBUTES`] at `at` of a reply.
    fn assert_attributes(reply: &[u8], at: usize) {
        assert_eq!(u64_at(reply, at), 0x21);
        assert_eq!(u64_at(reply, at + 8), 0x22);
        assert_eq!(u64_at(reply, at + 16), 0x23);
        assert_eq!(
            u64_at(reply, at + 24),
            u64::MAX,
            "-1 s as the kernel reads it"
        );
        assert_eq!(u64_at(reply, at + 32), 0x25);
        assert_eq!(u64_at(reply, at + 40), 0x27);
        assert_eq!(u32_at(reply, at + 48), 24);
        assert_eq!(u32_at(reply, at + 52), 26);
        assert_eq!(u32_at(reply, at + 56), 28);
        assert_eq!(u32_at(reply, at + 60), 0o100_644);
        assert_eq!(u32_at(reply, at + 64), 1);
        assert_eq!(u32_at(reply, at + 68), 1000);
        assert_eq!(u32_at(reply, at + 72), 1001);
        assert_eq!(u32_at(reply, at + 76), 0, "rdev");
        assert_eq!(u32_at(reply, at + 80), 4096);
        assert_eq!(u32_at(reply, at + 84), 0, "flags");
    }

    /// An entry of [`ATTRIBUTES`], valid for 2.5 seconds.
    const ENTRY: Entry = Entry {
        node: 0x31,
        generation: 0x32,
        valid: Duration::from_millis(2500),
        attributes: ATTRIBUTES,
    };

    /// Asserts `fuse_entry_out` of [`ENTRY`] at `at` of a reply.
    fn assert_entry(reply: &[u8], at: usize) {
        assert_eq!(u64_at(reply, at), 0x31);
        assert_eq!(u64_at(reply, at + 8), 0x32);
        assert_eq!(u64_at(reply, at + 16), 2, "entry_valid");
        assert_eq!(u64_at(reply, at + 24), 2, "attr_valid");
        assert_eq!(u32_at(reply, at + 32), 500_000_000, "entry_valid_nsec");
        assert_eq!(u32_at(reply, at + 36), 500_000_000, "attr_valid_nsec");
        assert_attributes(reply, at + 40);
    }

    /// One operation of every opcode the store reads, every field a value
    /// of its own.
    fn every_operation() -> Vec<Operation<'static>> {
        vec![
            Operation::Init {
                major: 7,
                minor: 41,
                max_readahead: 0x2_0000,
                flags: 0x0000_00a5_4000_0021,
            },
            Operation::Lookup {
                name: b"report.odt",
            },
            Operation::Forget { lookups: 3 },
            Operation::BatchForget {
                nodes: vec![(5, 1), (6, u64::MAX)],
            },
            Operation::GetAttr { handle: Some(9) },
            Operation::GetAttr { handle: None },
            Operation::SetAttr(SetAttr {
                handle: Some(9),
                size: Some(10),
                mode: Some(0o600),
                uid: Some(11),
                gid: Some(12),
                atime: Some(Time::Now),
                mtime: Some(Time::At {
                    seconds: 13,
                    nanoseconds: 14,
                }),
                ctime: Some(Time::At {
                    seconds: 15,
                    nanoseconds: 16,
                }),
            }),
            Operation::Open { flags: 0o2 },
            Operation::OpenDir { flags: 0o200_000 },
            Operation::Read {
                handle: 17,
                offset: 18,
                size: 19,
            },
            Operation::ReadDir {
                handle: 20,
                offset: 21,
                size: 22,
            },
            Operation::Write {
                handle: 23,
                offset: 24,
                data: b"hello",
            },
            Operation::Release {
                handle: 25,
                flags: 0o100_002,
            },
            Operation::ReleaseDir { handle: 26 },
            Operation::Flush { handle: 27 },
            Operation::Fsync {
                handle: 28,
                data_only: true,
            },
            Operation::Fsync {
                handle: 29,
                data_only: false,
            },
            Operation::FsyncDir { handle: 30 },
            Operation::StatFs,
            Operation::Access { mask: 0o4 },
            Operation::Create {
                flags: 0o100_101,
                mode: 0o100_644,
                umask: 0o022,
                name: b"new.txt",
            },
            Operation::Interrupt { unique: 31 },
            Operation::Destroy,
            Operation::Unsupported { opcode: 5 },
        ]
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition, one operation of every opcode the store reads.
    /// Oracle: relation -- the kernel's writing, each field at fuse.h's
    /// offset, read back.
    #[test]
    fn every_operation_reads_back_as_the_kernel_wrote_it() {
        for operation in every_operation() {
            let mut bytes = Vec::new();
            assert_eq!(
                round_trip(&CALLER, &operation, &[], &mut bytes),
                Ok((CALLER, operation.clone())),
                "{operation:?}"
            );
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- fuse.h's
    /// `fuse_in_header`, written byte by byte here.
    #[test]
    fn the_header_is_read_at_fuse_h_s_offsets() {
        let mut bytes = vec![0_u8; 40];
        bytes[0] = 40;
        bytes[4] = 17;
        bytes[8..16].copy_from_slice(&0x0807_0605_0403_0201_u64.to_ne_bytes());
        bytes[16..24].copy_from_slice(&ROOT.to_ne_bytes());
        bytes[24..28].copy_from_slice(&7_u32.to_ne_bytes());
        bytes[28..32].copy_from_slice(&8_u32.to_ne_bytes());
        bytes[32..36].copy_from_slice(&9_u32.to_ne_bytes());
        assert_eq!(
            read(&bytes),
            Ok((
                Header {
                    unique: 0x0807_0605_0403_0201,
                    node: 1,
                    uid: 7,
                    gid: 8,
                    pid: 9,
                },
                Operation::StatFs
            ))
        );
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: decision-table, `getattr_flags`' bit. Oracle:
    /// specification -- `FUSE_GETATTR_FH` is bit 0.
    #[test]
    fn a_getattr_names_its_handle_only_where_the_kernel_flags_it() {
        for (flags, handle) in [(0_u32, None), (1, Some(99)), (2, None), (3, Some(99))] {
            let argument = structure(16, &[(0, &flags.to_ne_bytes()), (8, &99_u64.to_ne_bytes())]);
            let bytes = request(3, &CALLER, &argument, &[]);
            assert_eq!(
                read(&bytes).map(|(_, operation)| operation),
                Ok(Operation::GetAttr { handle }),
                "{flags}"
            );
        }
    }

    /// `fuse_setattr_in` whose every field after `valid` holds its own
    /// offset, so that a field read at another offset says which.
    fn setattr_of_its_offsets() -> Vec<u8> {
        let mut argument = vec![0_u8; 88];
        for at in (8..56).step_by(8) {
            let offset = u64::try_from(at).expect("an offset");
            argument[at..at + 8].copy_from_slice(&offset.to_ne_bytes());
        }
        for at in (56..88).step_by(4) {
            let offset = u32::try_from(at).expect("an offset");
            argument[at..at + 4].copy_from_slice(&offset.to_ne_bytes());
        }
        argument
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: decision-table, every bit of `valid` alone and none.
    /// Oracle: specification -- fuse.h's `FATTR_*` and `fuse_setattr_in`'s
    /// offsets.
    #[test]
    fn a_setattr_takes_only_the_fields_its_valid_names() {
        let at = |seconds, nanoseconds| {
            Some(Time::At {
                seconds,
                nanoseconds,
            })
        };
        let nothing = SetAttr::default();
        let cases = [
            (0_u32, nothing),
            (
                1,
                SetAttr {
                    mode: Some(68),
                    ..nothing
                },
            ),
            (
                2,
                SetAttr {
                    uid: Some(76),
                    ..nothing
                },
            ),
            (
                4,
                SetAttr {
                    gid: Some(80),
                    ..nothing
                },
            ),
            (
                8,
                SetAttr {
                    size: Some(16),
                    ..nothing
                },
            ),
            (
                16,
                SetAttr {
                    atime: at(32, 56),
                    ..nothing
                },
            ),
            (
                32,
                SetAttr {
                    mtime: at(40, 60),
                    ..nothing
                },
            ),
            (
                64,
                SetAttr {
                    handle: Some(8),
                    ..nothing
                },
            ),
            // A `_NOW` bit alone names no time: the kernel sets it beside
            // the time's own.
            (128, nothing),
            (256, nothing),
            (
                16 | 128,
                SetAttr {
                    atime: Some(Time::Now),
                    ..nothing
                },
            ),
            (
                32 | 256,
                SetAttr {
                    mtime: Some(Time::Now),
                    ..nothing
                },
            ),
            // FATTR_LOCKOWNER and FATTR_KILL_SUIDGID: nothing the store
            // changes.
            (512, nothing),
            (
                1024,
                SetAttr {
                    ctime: at(48, 64),
                    ..nothing
                },
            ),
            (2048, nothing),
        ];
        let mut argument = setattr_of_its_offsets();
        for (valid, expected) in cases {
            argument[..4].copy_from_slice(&valid.to_ne_bytes());
            let bytes = request(4, &CALLER, &argument, &[]);
            assert_eq!(
                read(&bytes).map(|(_, operation)| operation),
                Ok(Operation::SetAttr(expected)),
                "{valid}"
            );
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: decision-table, `fsync_flags`' bit. Oracle: specification
    /// -- `FUSE_FSYNC_FDATASYNC` is bit 0.
    #[test]
    fn an_fsync_is_of_the_data_alone_where_the_kernel_flags_fdatasync() {
        for (flags, data_only) in [(0_u32, false), (1, true), (2, false)] {
            let argument = structure(16, &[(0, &5_u64.to_ne_bytes()), (8, &flags.to_ne_bytes())]);
            let bytes = request(20, &CALLER, &argument, &[]);
            assert_eq!(
                read(&bytes).map(|(_, operation)| operation),
                Ok(Operation::Fsync {
                    handle: 5,
                    data_only
                }),
                "{flags}"
            );
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition -- the 16-byte form before 7.36, the 64-byte
    /// form with and without `FUSE_INIT_EXT`, and that bit with the short
    /// form. Oracle: specification -- `fuse_init_in`.
    #[test]
    fn an_init_reads_flags2_only_where_the_kernel_says_init_ext() {
        let init = |size: usize, flags: u32| {
            let argument = structure(
                64,
                &[
                    (0, &7_u32.to_ne_bytes()),
                    (4, &26_u32.to_ne_bytes()),
                    (8, &4096_u32.to_ne_bytes()),
                    (12, &flags.to_ne_bytes()),
                    (16, &0x5a_u32.to_ne_bytes()),
                ],
            );
            request(26, &CALLER, &argument[..size], &[])
        };
        let expected = |flags| {
            Ok(Operation::Init {
                major: 7,
                minor: 26,
                max_readahead: 4096,
                flags,
            })
        };
        assert_eq!(operation_of(&init(16, 0x21)), expected(0x21));
        assert_eq!(operation_of(&init(64, 0x21)), expected(0x21));
        assert_eq!(
            operation_of(&init(64, 0x4000_0021)),
            expected(0x5a_4000_0021)
        );
        assert_eq!(
            operation_of(&init(16, 0x4000_0021)),
            Err(Malformed::Short {
                needed: 104,
                got: 56
            })
        );
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition -- extensions after a name, after a write's
    /// data and after a structure. Oracle: specification --
    /// `total_extlen` counts eights of bytes after the argument.
    #[test]
    fn extensions_after_the_argument_are_passed_over() {
        let extensions = [0xee_u8; 16];
        for operation in every_operation() {
            let mut bytes = Vec::new();
            assert_eq!(
                round_trip(&CALLER, &operation, &extensions, &mut bytes),
                Ok((CALLER, operation.clone())),
                "{operation:?}"
            );
        }
    }

    /// Verifies: REQ-DOC-12. Technique: boundary. Oracle: specification.
    /// Technique: boundary -- extensions said one unit longer than the
    /// bytes after the header. Oracle: specification.
    #[test]
    fn extensions_longer_than_the_request_are_short() {
        let mut bytes = request(17, &CALLER, &[0; 8], &[]);
        bytes[36..38].copy_from_slice(&1_u16.to_ne_bytes());
        assert_eq!(
            read(&bytes).map(|(_, operation)| operation),
            Ok(Operation::StatFs)
        );
        bytes[36..38].copy_from_slice(&2_u16.to_ne_bytes());
        assert_eq!(
            read(&bytes),
            Err(Malformed::Short {
                needed: 56,
                got: 48
            })
        );
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- a structure grows at
    /// its end in a later protocol, and its fields stay where they were.
    #[test]
    fn bytes_after_a_fixed_structure_are_passed_over() {
        let argument = structure(24, &[(0, &0o2_u32.to_ne_bytes()), (8, &[0xff; 16])]);
        let bytes = request(14, &CALLER, &argument, &[]);
        assert_eq!(
            read(&bytes).map(|(_, operation)| operation),
            Ok(Operation::Open { flags: 0o2 })
        );
    }

    /// Verifies: REQ-DOC-12. Technique: boundary. Oracle: specification.
    /// Technique: boundary -- each structure one byte short, and whole.
    /// Oracle: specification -- fuse.h's sizes.
    #[test]
    fn one_byte_short_of_each_structure_is_short() {
        for (opcode, size) in [
            (2_u32, 8_usize),
            (3, 16),
            (4, 88),
            (14, 8),
            (15, 40),
            (16, 40),
            (18, 24),
            (20, 16),
            (25, 24),
            (26, 16),
            (27, 8),
            (28, 40),
            (29, 24),
            (30, 16),
            (34, 8),
            (35, 16),
            (36, 8),
            (42, 8),
        ] {
            let short = request(opcode, &CALLER, &vec![0; size - 1], &[]);
            assert_eq!(
                read(&short),
                Err(Malformed::Short {
                    needed: 40 + size,
                    got: 39 + size
                }),
                "{opcode}"
            );
            let whole = request(opcode, &CALLER, &vec![0; size], &[]);
            assert!(
                !matches!(read(&whole), Err(Malformed::Short { .. })),
                "{opcode}"
            );
        }
    }

    /// Verifies: REQ-DOC-12. Technique: boundary. Oracle: specification.
    /// Technique: boundary -- no bytes, and one short of the header.
    /// Oracle: specification -- `fuse_in_header` is 40 bytes.
    #[test]
    fn a_request_shorter_than_its_header_is_short() {
        assert_eq!(read(&[]), Err(Malformed::Short { needed: 40, got: 0 }));
        let mut bytes = request(17, &CALLER, &[], &[]);
        bytes.pop();
        assert_eq!(
            read(&bytes),
            Err(Malformed::Short {
                needed: 40,
                got: 39
            })
        );
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: boundary -- the length one more and one less than the
    /// bytes. Oracle: specification.
    #[test]
    fn a_length_that_is_not_the_bytes_read_is_refused() {
        for said in [47_u32, 49] {
            let mut bytes = request(2, &CALLER, &[0; 8], &[]);
            bytes[..4].copy_from_slice(&said.to_ne_bytes());
            assert_eq!(
                read(&bytes),
                Err(Malformed::LengthDiffers { said, got: 48 })
            );
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition -- no NUL, a NUL inside, bytes after the NUL,
    /// nothing; and the empty name. Oracle: specification -- a name is
    /// ended by one NUL.
    #[test]
    fn a_name_is_ended_by_its_one_nul() {
        let create = structure(16, &[]);
        for name in [&b""[..], b"a", b"a\0b\0", b"a\0b"] {
            let lookup = request(1, &CALLER, name, &[]);
            assert_eq!(read(&lookup), Err(Malformed::Unterminated), "{name:?}");
            let create = request(35, &CALLER, &joined(create.clone(), name), &[]);
            assert_eq!(read(&create), Err(Malformed::Unterminated), "{name:?}");
        }
        let lookup = request(1, &CALLER, b"\0", &[]);
        assert_eq!(
            read(&lookup).map(|(_, operation)| operation),
            Ok(Operation::Lookup { name: b"" })
        );
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: boundary -- a size one more and one less than the data.
    /// Oracle: specification -- `fuse_write_in.size` is the data's.
    #[test]
    fn a_write_whose_size_is_not_its_data_is_refused() {
        for said in [4_u32, 6] {
            let argument = joined(read_in(1, 0, said), b"hello");
            let bytes = request(16, &CALLER, &argument, &[]);
            assert_eq!(read(&bytes), Err(Malformed::DataDiffers { said, got: 5 }));
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: boundary -- a count one more than the entries, the
    /// largest count, a byte beyond the entries; and none. Oracle:
    /// specification -- `fuse_forget_one` is 16 bytes.
    #[test]
    fn a_batch_whose_count_is_not_its_entries_is_refused() {
        let batch = |count: u32, entries: usize| {
            let argument = joined(
                structure(8, &[(0, &count.to_ne_bytes())]),
                &vec![0; entries],
            );
            request(42, &CALLER, &argument, &[])
        };
        assert_eq!(
            operation_of(&batch(3, 32)),
            Err(Malformed::BatchCount { count: 3, got: 32 })
        );
        assert_eq!(
            operation_of(&batch(u32::MAX, 0)),
            Err(Malformed::BatchCount {
                count: u32::MAX,
                got: 0
            })
        );
        assert_eq!(
            operation_of(&batch(1, 17)),
            Err(Malformed::BatchCount { count: 1, got: 17 })
        );
        assert_eq!(
            operation_of(&batch(0, 0)),
            Ok(Operation::BatchForget { nodes: Vec::new() })
        );
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition -- opcodes of fuse.h the store does not read,
    /// CUSE's, and none at all. Oracle: specification.
    #[test]
    fn any_other_opcode_is_unsupported() {
        for opcode in [0_u32, 5, 9, 39, 41, 43, 53, 4096, u32::MAX] {
            assert!(!KNOWN.contains(&opcode));
            let bytes = request(opcode, &CALLER, b"whatever", &[]);
            assert_eq!(
                read(&bytes),
                Ok((CALLER, Operation::Unsupported { opcode }))
            );
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition, every variant. Oracle: specification -- each
    /// says what was needed and what came.
    #[test]
    fn a_malformed_request_says_what_it_needed_and_got() {
        let cases = [
            (
                Malformed::Short {
                    needed: 48,
                    got: 47,
                },
                "a FUSE request needs 48 bytes and has 47",
            ),
            (
                Malformed::LengthDiffers { said: 9, got: 40 },
                "a FUSE request says it is 9 bytes long and is 40",
            ),
            (
                Malformed::Unterminated,
                "a name in a FUSE request is not ended by its one NUL",
            ),
            (
                Malformed::DataDiffers { said: 4, got: 5 },
                "a FUSE write says 4 bytes of data and carries 5",
            ),
            (
                Malformed::BatchCount { count: 3, got: 32 },
                "a FUSE batch forget counts 3 entries and carries 32 bytes of them",
            ),
        ];
        for (malformed, said) in cases {
            assert_eq!(malformed.to_string(), said);
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- fuse.h's numbers and
    /// the kernel's `FUSE_MIN_READ_BUFFER` and write's bound.
    #[test]
    fn the_constants_are_fuse_h_s() {
        assert_eq!((MAJOR, MINOR, ROOT, DIRECTORY, REGULAR), (7, 31, 1, 4, 8));
        assert_eq!(
            [INIT_ATOMIC_O_TRUNC, INIT_BIG_WRITES, INIT_EXT],
            [8, 32, 0x4000_0000]
        );
        assert_eq!(FOPEN_NOFLUSH, 32);
        // fuse_dev_do_read refuses a buffer smaller than the header, a
        // write's argument and max_write, or than 8192 bytes.
        let max_write = usize::try_from(MAX_WRITE).expect("a size");
        assert!(BUFFER >= 40 + 40 + max_write);
        assert_eq!(BUFFER, 135_168);
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- an error is its
    /// header alone, the number negated (errno-base.h: ENOENT 2, EIO 5).
    #[test]
    fn an_error_reply_is_its_header_with_the_number_negated() {
        assert_header(&error(7, Errno::NOENT), 16, -2, 7);
        assert_header(&error(u64::MAX, Errno::IO), 16, -5, u64::MAX);
        assert_header(&error(1, Errno::NOSYS), 16, -38, 1);
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification.
    #[test]
    fn an_empty_reply_is_its_header_alone() {
        assert_header(&empty(8), 16, 0, 8);
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- `fuse_init_out`, 64
    /// bytes.
    #[test]
    fn an_init_reply_is_fuse_init_out_field_by_field() {
        let reply = init(
            3,
            &InitReply {
                minor: 31,
                max_readahead: 0x2_0000,
                flags: 0x0000_0042_4040_0068,
                max_background: 12,
                congestion_threshold: 9,
                max_write: MAX_WRITE,
                time_granularity: 1,
            },
        );
        assert_header(&reply, 80, 0, 3);
        let payload = &reply[16..];
        assert_eq!(u32_at(payload, 0), 7, "major");
        assert_eq!(u32_at(payload, 4), 31, "minor");
        assert_eq!(u32_at(payload, 8), 0x2_0000, "max_readahead");
        assert_eq!(u32_at(payload, 12), 0x4040_0068, "flags");
        assert_eq!(u16_at(payload, 16), 12, "max_background");
        assert_eq!(u16_at(payload, 18), 9, "congestion_threshold");
        assert_eq!(u32_at(payload, 20), 128 * 1024, "max_write");
        assert_eq!(u32_at(payload, 24), 1, "time_gran");
        assert_eq!(u16_at(payload, 28), 32, "max_pages: 128 KiB in 4 KiB pages");
        assert_eq!(u16_at(payload, 30), 0, "map_alignment");
        assert_eq!(u32_at(payload, 32), 0x42, "flags2");
        assert_eq!(&payload[36..], &[0; 28], "max_stack_depth and unused");
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: boundary -- a write one byte past a page, and none.
    /// Oracle: specification -- `max_pages` counts whole pages.
    #[test]
    fn an_init_reply_s_pages_hold_its_largest_write() {
        for (max_write, pages) in [(4097_u32, 2_u16), (0, 0), (u32::MAX, u16::MAX)] {
            let reply = init(
                1,
                &InitReply {
                    minor: 31,
                    max_readahead: 0,
                    flags: 0,
                    max_background: 0,
                    congestion_threshold: 0,
                    max_write,
                    time_granularity: 0,
                },
            );
            assert_eq!(u16_at(&reply, 16 + 28), pages, "{max_write}");
        }
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- `fuse_entry_out`,
    /// 128 bytes, and `fuse_attr` in it.
    #[test]
    fn an_entry_reply_is_fuse_entry_out_field_by_field() {
        let reply = entry(4, &ENTRY);
        assert_header(&reply, 144, 0, 4);
        assert_entry(&reply, 16);
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- `fuse_attr_out`, 104
    /// bytes.
    #[test]
    fn an_attributes_reply_is_fuse_attr_out_field_by_field() {
        let reply = attributes(5, Duration::new(3, 7), &ATTRIBUTES);
        assert_header(&reply, 120, 0, 5);
        assert_eq!(u64_at(&reply, 16), 3, "attr_valid");
        assert_eq!(u32_at(&reply, 24), 7, "attr_valid_nsec");
        assert_eq!(u32_at(&reply, 28), 0, "dummy");
        assert_attributes(&reply, 32);
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- `fuse_open_out`, 16
    /// bytes, its backing file none.
    #[test]
    fn an_open_reply_is_fuse_open_out_field_by_field() {
        // FOPEN_KEEP_CACHE.
        let reply = opened(6, 0xabc, 2);
        assert_header(&reply, 32, 0, 6);
        assert_eq!(u64_at(&reply, 16), 0xabc, "fh");
        assert_eq!(u32_at(&reply, 24), 2, "open_flags");
        assert_eq!(u32_at(&reply, 28), 0, "backing_id");
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- `fuse_entry_out`,
    /// then `fuse_open_out`.
    #[test]
    fn a_create_reply_is_the_entry_then_the_open_file() {
        // FOPEN_DIRECT_IO.
        let reply = created(7, &ENTRY, 0xdef, 1);
        assert_header(&reply, 160, 0, 7);
        assert_entry(&reply, 16);
        assert_eq!(u64_at(&reply, 144), 0xdef, "fh");
        assert_eq!(u32_at(&reply, 152), 1, "open_flags");
        assert_eq!(u32_at(&reply, 156), 0, "backing_id");
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition -- data and none. Oracle: specification.
    #[test]
    fn a_read_reply_is_its_header_then_the_data() {
        let reply = data(8, b"contents");
        assert_header(&reply, 24, 0, 8);
        assert_eq!(&reply[16..], b"contents");
        assert_header(&data(9, &[]), 16, 0, 9);
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- `fuse_write_out`, 8
    /// bytes.
    #[test]
    fn a_write_reply_is_fuse_write_out() {
        let reply = written(10, 4096);
        assert_header(&reply, 24, 0, 10);
        assert_eq!(u32_at(&reply, 16), 4096, "size");
        assert_eq!(u32_at(&reply, 20), 0, "padding");
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- `fuse_kstatfs`, 80
    /// bytes.
    #[test]
    fn a_statfs_reply_is_fuse_kstatfs_field_by_field() {
        let reply = file_system_status(
            11,
            &FileSystemStatus {
                blocks: 41,
                free_blocks: 42,
                available_blocks: 43,
                files: 44,
                free_files: 45,
                block_size: 4096,
                name_length: 255,
                fragment_size: 512,
            },
        );
        assert_header(&reply, 96, 0, 11);
        let payload = &reply[16..];
        for (at, value) in [(0, 41), (8, 42), (16, 43), (24, 44), (32, 45)] {
            assert_eq!(u64_at(payload, at), value, "{at}");
        }
        assert_eq!(u32_at(payload, 40), 4096, "bsize");
        assert_eq!(u32_at(payload, 44), 255, "namelen");
        assert_eq!(u32_at(payload, 48), 512, "frsize");
        assert_eq!(&payload[52..], &[0; 28], "padding and spare");
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition. Oracle: specification -- a notification's
    /// header (unique 0, `FUSE_NOTIFY_INVAL_INODE` 2 as its error) and
    /// `fuse_notify_inval_inode_out`, 24 bytes.
    #[test]
    fn an_inode_s_invalidation_is_fuse_notify_inval_inode_out() {
        let notification = invalidated_inode(0x61);
        assert_header(&notification, 40, 2, 0);
        assert_eq!(u64_at(&notification, 16), 0x61, "ino");
        assert_eq!(u64_at(&notification, 24), 0, "off: from the start");
        assert_eq!(u64_at(&notification, 32), 0, "len: to the end");
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition -- a name, and the empty one. Oracle:
    /// specification -- `FUSE_NOTIFY_INVAL_ENTRY` 3 and
    /// `fuse_notify_inval_entry_out`, 16 bytes, then the name and its NUL.
    #[test]
    fn an_entry_s_invalidation_is_fuse_notify_inval_entry_out_and_the_name() {
        let notification = invalidated_entry(0x62, b"a.odt");
        assert_header(&notification, 16 + 16 + 6, 3, 0);
        assert_eq!(u64_at(&notification, 16), 0x62, "parent");
        assert_eq!(u32_at(&notification, 24), 5, "namelen");
        assert_eq!(u32_at(&notification, 28), 0, "flags");
        assert_eq!(&notification[32..], b"a.odt\0");
        let empty_name = invalidated_entry(ROOT, b"");
        assert_header(&empty_name, 33, 3, 0);
        assert_eq!(u32_at(&empty_name, 24), 0, "namelen");
        assert_eq!(empty_name[32], 0);
    }

    /// Verifies: REQ-DOC-12. Technique: syntax. Oracle: specification.
    /// Technique: partition -- a name whose entry ends on eight bytes and
    /// one padded. Oracle: specification -- `fuse_dirent` and
    /// `FUSE_DIRENT_ALIGN`.
    #[test]
    fn a_listing_holds_each_entry_padded_to_eight_bytes() {
        let mut listing = Listing::new(4096);
        assert!(listing.add(ROOT, 1, DIRECTORY, b"."));
        assert!(listing.add(0x51, 2, REGULAR, b"12345678"));
        let reply = listing.reply(12);
        assert_header(&reply, 16 + 32 + 32, 0, 12);
        let first = &reply[16..48];
        assert_eq!(u64_at(first, 0), 1, "ino");
        assert_eq!(u64_at(first, 8), 1, "off");
        assert_eq!(u32_at(first, 16), 1, "namelen");
        assert_eq!(u32_at(first, 20), 4, "type");
        assert_eq!(&first[24..], b".\0\0\0\0\0\0\0");
        let second = &reply[48..];
        assert_eq!(u64_at(second, 0), 0x51, "ino");
        assert_eq!(u64_at(second, 8), 2, "off");
        assert_eq!(u32_at(second, 16), 8, "namelen");
        assert_eq!(u32_at(second, 20), 8, "type");
        assert_eq!(&second[24..], b"12345678");
    }

    /// Verifies: REQ-DOC-12. Technique: boundary. Oracle: specification.
    /// Technique: boundary -- an entry that fills the size exactly, one a
    /// byte beyond it, and a size too small for any. Oracle: specification
    /// -- the kernel takes at most the size it asked.
    #[test]
    fn a_listing_refuses_an_entry_past_its_size_and_adds_nothing() {
        let mut listing = Listing::new(32);
        assert!(listing.add(2, 1, REGULAR, b"a.odt"));
        assert!(!listing.add(3, 2, REGULAR, b"b"));
        assert_header(&listing.reply(13), 48, 0, 13);
        let mut listing = Listing::new(31);
        assert!(!listing.add(2, 1, REGULAR, b"a.odt"));
        assert_header(&listing.reply(14), 16, 0, 14);
        assert_header(&Listing::new(0).reply(15), 16, 0, 15);
    }

    /// What a material for one request draws: an opcode's choice, numbers,
    /// a name and data, nodes, and a `SETATTR`.
    #[derive(Debug, Clone)]
    struct Material {
        choice: usize,
        numbers: (u64, u64),
        words: (u32, u32, u32),
        name: Vec<u8>,
        data: Vec<u8>,
        nodes: Vec<(u64, u64)>,
        set: SetAttr,
        flag: bool,
    }

    impl Material {
        /// The operation it makes: every variant reached.
        fn operation(&self) -> Operation<'_> {
            let (first, second) = self.numbers;
            let (one, two, three) = self.words;
            match self.choice {
                0 => Operation::Init {
                    major: one,
                    minor: two,
                    max_readahead: three,
                    // flags2 where FUSE_INIT_EXT is among the flags; the
                    // 16-byte form, and no high word, where it is not.
                    flags: if u64::from(two) & INIT_EXT == 0 {
                        u64::from(two)
                    } else {
                        u64::from(two) | first << 32
                    },
                },
                1 => Operation::Lookup { name: &self.name },
                2 => Operation::Forget { lookups: first },
                3 => Operation::BatchForget {
                    nodes: self.nodes.clone(),
                },
                4 => Operation::GetAttr {
                    handle: self.flag.then_some(first),
                },
                5 => Operation::SetAttr(self.set),
                6 => Operation::Open { flags: one },
                7 => Operation::OpenDir { flags: one },
                8 => Operation::Read {
                    handle: first,
                    offset: second,
                    size: one,
                },
                9 => Operation::ReadDir {
                    handle: first,
                    offset: second,
                    size: one,
                },
                10 => Operation::Write {
                    handle: first,
                    offset: second,
                    data: &self.data,
                },
                11 => Operation::Release {
                    handle: first,
                    flags: one,
                },
                12 => Operation::ReleaseDir { handle: first },
                13 => Operation::Flush { handle: first },
                14 => Operation::Fsync {
                    handle: first,
                    data_only: self.flag,
                },
                15 => Operation::FsyncDir { handle: first },
                16 => Operation::StatFs,
                17 => Operation::Access { mask: one },
                18 => Operation::Create {
                    flags: one,
                    mode: two,
                    umask: three,
                    name: &self.name,
                },
                19 => Operation::Interrupt { unique: first },
                20 => Operation::Destroy,
                _ => Operation::Unsupported {
                    opcode: if KNOWN.contains(&one) { 0 } else { one },
                },
            }
        }
    }

    fn any_time() -> impl Strategy<Value = Time> {
        prop_oneof![
            Just(Time::Now),
            (any::<u64>(), 0..1_000_000_000_u32).prop_map(|(seconds, nanoseconds)| Time::At {
                seconds,
                nanoseconds
            }),
        ]
    }

    fn any_set_attr() -> impl Strategy<Value = SetAttr> {
        let ids = (
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u32>()),
            proptest::option::of(any::<u32>()),
            proptest::option::of(any::<u32>()),
        );
        let at = (any::<u64>(), 0..1_000_000_000_u32).prop_map(|(seconds, nanoseconds)| Time::At {
            seconds,
            nanoseconds,
        });
        let times = (
            proptest::option::of(any_time()),
            proptest::option::of(any_time()),
            proptest::option::of(at),
        );
        (ids, times).prop_map(
            |((handle, size, mode, uid, gid), (atime, mtime, ctime))| SetAttr {
                handle,
                size,
                mode,
                uid,
                gid,
                atime,
                mtime,
                ctime,
            },
        )
    }

    fn any_material() -> impl Strategy<Value = Material> {
        (
            0..22_usize,
            any::<(u64, u64)>(),
            any::<(u32, u32, u32)>(),
            proptest::collection::vec(1..=u8::MAX, 0..64),
            proptest::collection::vec(any::<u8>(), 0..256),
            proptest::collection::vec(any::<(u64, u64)>(), 0..8),
            any_set_attr(),
            any::<bool>(),
        )
            .prop_map(
                |(choice, numbers, words, name, data, nodes, set, flag)| Material {
                    choice,
                    numbers,
                    words,
                    name,
                    data,
                    nodes,
                    set,
                    flag,
                },
            )
    }

    fn any_header() -> impl Strategy<Value = Header> {
        any::<(u64, u64, u32, u32, u32)>().prop_map(|(unique, node, uid, gid, pid)| Header {
            unique,
            node,
            uid,
            gid,
            pid,
        })
    }

    /// The entries of a listing's reply, each read at fuse.h's offsets:
    /// node, next offset, kind, name; and that each begins on eight bytes
    /// and is padded with noughts.
    fn entries_of(reply: &[u8]) -> Vec<(u64, u64, u32, Vec<u8>)> {
        let mut entries = Vec::new();
        let mut at = 16;
        while at < reply.len() {
            assert_eq!(at % 8, 0);
            let length = usize::try_from(u32_at(reply, at + 16)).expect("a length");
            let end = at + 24 + length;
            entries.push((
                u64_at(reply, at),
                u64_at(reply, at + 8),
                u32_at(reply, at + 20),
                reply[at + 24..end].to_vec(),
            ));
            let padded = end.next_multiple_of(8);
            assert!(reply[end..padded].iter().all(|byte| *byte == 0));
            at = padded;
        }
        entries
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DOC-12. Technique: property. Oracle: invariant.
        /// Technique: property, any bytes and any bytes whose length field
        /// is theirs. Oracle: invariant -- no panic; what reads holds the
        /// header's numbers, names without a NUL and data inside the
        /// request; what is refused says a need beyond what came.
        #[test]
        fn any_bytes_read_as_a_request_or_are_malformed(
            mut bytes in proptest::collection::vec(any::<u8>(), 0..320),
            opcode in proptest::sample::select(KNOWN.to_vec()),
            framed in any::<bool>(),
        ) {
            if framed && bytes.len() >= 40 {
                let length = u32::try_from(bytes.len()).expect("a length");
                bytes[..4].copy_from_slice(&length.to_ne_bytes());
                bytes[4..8].copy_from_slice(&opcode.to_ne_bytes());
                bytes[36..38].copy_from_slice(&0_u16.to_ne_bytes());
            }
            match read(&bytes) {
                Ok((header, operation)) => {
                    prop_assert_eq!(header.unique, u64_at(&bytes, 8));
                    prop_assert_eq!(header.node, u64_at(&bytes, 16));
                    match operation {
                        Operation::Lookup { name } | Operation::Create { name, .. } => {
                            prop_assert!(!name.contains(&0));
                            prop_assert!(name.len() < bytes.len() - 40);
                        }
                        Operation::Write { data, .. } => {
                            prop_assert!(data.len() <= bytes.len() - 80);
                        }
                        Operation::BatchForget { nodes } => {
                            prop_assert!(48 + 16 * nodes.len() <= bytes.len());
                        }
                        _ => {}
                    }
                }
                Err(Malformed::Short { needed, got }) => prop_assert!(needed > got),
                Err(Malformed::LengthDiffers { said, got }) => {
                    prop_assert_ne!(usize::try_from(said).ok(), Some(got));
                }
                Err(Malformed::DataDiffers { said, got }) => {
                    prop_assert_ne!(usize::try_from(said).ok(), Some(got));
                }
                Err(Malformed::BatchCount { count, got }) => {
                    prop_assert_ne!(usize::try_from(count).ok().map(|count| count * 16), Some(got));
                }
                Err(Malformed::Unterminated) => {}
            }
        }

        /// Verifies: REQ-DOC-12. Technique: property. Oracle: relation.
        /// Technique: property, every variant with any fields and any
        /// extensions. Oracle: relation -- written as the kernel writes it,
        /// it reads back as itself.
        #[test]
        fn a_request_written_as_the_kernel_writes_it_reads_back_whole(
            header in any_header(),
            material in any_material(),
            extensions in (0..4_usize, any::<u8>()),
        ) {
            let operation = material.operation();
            let extensions = vec![extensions.1; extensions.0 * 8];
            let mut bytes = Vec::new();
            prop_assert_eq!(
                round_trip(&header, &operation, &extensions, &mut bytes),
                Ok((header, operation.clone()))
            );
        }

        /// Verifies: REQ-DOC-12. Technique: property. Oracle: invariant.
        /// Technique: property, any size and any entries. Oracle:
        /// invariant -- the reply never passes the size, every entry
        /// begins on eight bytes, an entry refused adds nothing, and the
        /// entries added read back in order.
        #[test]
        fn a_listing_never_passes_its_size_and_its_entries_read_back(
            size in 0..2048_u32,
            entries in proptest::collection::vec(
                (any::<u64>(), any::<u64>(), any::<u32>(), proptest::collection::vec(any::<u8>(), 0..80)),
                0..40,
            ),
        ) {
            let mut listing = Listing::new(size);
            let mut added = Vec::new();
            for (node, next, kind, name) in entries {
                let before = listing.clone().reply(0);
                if listing.add(node, next, kind, &name) {
                    added.push((node, next, kind, name));
                } else {
                    prop_assert_eq!(listing.clone().reply(0), before);
                }
            }
            let reply = listing.reply(1);
            prop_assert!(reply.len() <= 16 + usize::try_from(size).expect("a size"));
            prop_assert_eq!(usize::try_from(u32_at(&reply, 0)).ok(), Some(reply.len()));
            prop_assert_eq!(entries_of(&reply), added);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The file system one app sees (decision 0334): a directory for each
//! document it was granted anything on, named by the document's id, and in
//! it the document's one file under its own name -- nothing else, of no
//! other app's and none of the person's.
//!
//! ```text
//! $XDG_RUNTIME_DIR/doc/            (the app's view)
//!   3f2a91c0/                      (a document it was granted)
//!     report.odt                   (the document's file)
//! ```
//!
//! Every view is the FUSE file system of one connection the store made for
//! one app ([`crate::mount`]), so the app a request is for is the
//! connection it came on: the store never asks which process sent it.
//!
//! **What each request may.** A document's directory is found only where
//! the app holds a permission on it; its file is read only with `read`,
//! written, truncated, its times set and, where it is not there, made only
//! with `write`. A file's permission bits say the same -- `0400`, `0600`
//! -- and the kernel checks them first (`default_permissions`). Each read
//! and write asks the store's table again, so a permission taken back ends
//! what it gave at the next request, open descriptors included. Nothing
//! else changes the tree: no directory, link, rename or removal, no
//! extended attribute, no mode, no owner. Every file is reached through
//! [`Document::opened`] -- its own name in its own directory, with no link
//! followed -- so a link, a directory or a device put in its place is
//! never reached, nor, where the document is a new name an app gave in a
//! directory, any file but the one made through a view for it.
//!
//! **No close waits for the store.** Every file is opened with
//! `FOPEN_NOFLUSH`: without it the kernel asks the store at every close of
//! a descriptor of a view, whoever closes it -- and a process the store
//! waits for, the bus broker passing an app's descriptor on, would wait for
//! the store in turn.
//!
//! **Nodes.** The root is node 1; a document of serial `s` has its
//! directory at `2 + 2s` and its file at `3 + 2s`. A serial is never given
//! twice while the store runs, so a node is never another document's, and
//! the kernel's counts of lookups need not be kept.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::FileExt as _;
use std::time::{Duration, SystemTime};

use atomos_syscall::fs::{AtFlags, Mode, OFlags, Timestamps};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::documents::{Document, Documents, Permissions};
use crate::protocol::{
    self, Attributes, Entry, FileSystemStatus, Header, InitReply, Listing, Operation, SetAttr, Time,
};

/// How long the kernel may keep a name or an attribute it was told,
/// before it asks again: a file changed by the host is seen within it.
pub const VALID: Duration = Duration::from_secs(1);

/// The most handles one view holds open at once, each a descriptor of the
/// store's: an app's opens past them are refused (`EMFILE`), so that no app
/// spends the descriptors every view and the bus share.
pub const HANDLES: usize = 1024;

/// The kernel's `O_ACCMODE`, `O_WRONLY`, `O_RDWR` and `O_TRUNC`, as an
/// open request carries them.
const ACCESS_MODE: u32 = 0o3;
/// `O_WRONLY`.
const WRITE_ONLY: u32 = 0o1;
/// `O_RDWR`.
const READ_WRITE: u32 = 0o2;
/// `O_TRUNC`.
const TRUNCATE: u32 = 0o1000;

/// `S_IFDIR` and `S_IFREG`.
const DIRECTORY_TYPE: u32 = 0o040_000;
/// `S_IFREG`.
const REGULAR_TYPE: u32 = 0o100_000;

/// `access(2)`'s `R_OK`, `W_OK` and `X_OK`.
const READ_OK: u32 = 4;
/// `W_OK`.
const WRITE_OK: u32 = 2;
/// `X_OK`.
const EXECUTE_OK: u32 = 1;

/// The opcodes that would change the tree or a file's extended attributes
/// -- `SYMLINK`, `MKNOD`, `MKDIR`, `UNLINK`, `RMDIR`, `RENAME`, `LINK`,
/// `SETXATTR`, `REMOVEXATTR`, `RENAME2`, `TMPFILE` -- refused as not
/// permitted rather than unknown.
const CHANGES: [u32; 11] = [6, 8, 9, 10, 11, 12, 13, 21, 24, 45, 51];

/// What a node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    /// The view's root.
    Root,
    /// The directory of the document of this serial.
    Directory(u64),
    /// The file of the document of this serial.
    File(u64),
}

impl Node {
    /// The node of number `number`.
    #[must_use]
    pub const fn of(number: u64) -> Option<Self> {
        match number {
            0 => None,
            protocol::ROOT => Some(Self::Root),
            _ => {
                let serial = (number - 2) / 2;
                if number.is_multiple_of(2) {
                    Some(Self::Directory(serial))
                } else {
                    Some(Self::File(serial))
                }
            }
        }
    }

    /// Its number.
    #[must_use]
    pub const fn number(self) -> u64 {
        match self {
            Self::Root => protocol::ROOT,
            Self::Directory(serial) => 2 + 2 * serial,
            Self::File(serial) => 3 + 2 * serial,
        }
    }
}

/// What an open handle holds.
#[derive(Debug)]
enum Handle {
    /// A directory read: the view's root (`None`), or the directory of the
    /// document of this serial.
    Directory(Option<u64>),
    /// A document's file, opened for what the app asked.
    File {
        /// The document's serial.
        serial: u64,
        /// The file.
        file: File,
        /// What the open asked: `read`, `write` or both.
        access: Permissions,
    },
}

/// The file system one app sees.
#[derive(Debug)]
pub struct View {
    app: String,
    owner: (u32, u32),
    made: (i64, u32),
    handles: BTreeMap<u64, Handle>,
    next: u64,
    valid: Duration,
}

impl View {
    /// The view of `app`, its files owned by `owner` (the person's user and
    /// group as the file system's user namespace maps them), each name and
    /// attribute it tells the kernel kept by it for `valid` ([`VALID`] for
    /// the store's own).
    #[must_use]
    pub fn new(app: &str, owner: (u32, u32), valid: Duration) -> Self {
        let made = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or((0, 0), |since| {
                (
                    i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
                    since.subsec_nanos(),
                )
            });
        Self {
            app: app.to_owned(),
            owner,
            made,
            handles: BTreeMap::new(),
            next: 1,
            valid,
        }
    }

    /// The app it is.
    #[must_use]
    pub fn app(&self) -> &str {
        &self.app
    }

    /// How many handles are open.
    #[must_use]
    pub fn open(&self) -> usize {
        self.handles.len()
    }

    /// Every open handle of the document of `serial` let go: its document
    /// was deleted.
    pub fn forget(&mut self, serial: u64) {
        self.handles.retain(|_, handle| match handle {
            Handle::File { serial: held, .. } => *held != serial,
            Handle::Directory(held) => *held != Some(serial),
        });
    }

    /// The reply to the request `operation` of `header` over `documents`:
    /// none for a request the kernel wants no answer to.
    pub fn answer(
        &mut self,
        documents: &Documents,
        header: &Header,
        operation: &Operation<'_>,
    ) -> Option<Vec<u8>> {
        let unique = header.unique;
        let node = Node::of(header.node);
        let answered = match *operation {
            Operation::Forget { .. }
            | Operation::BatchForget { .. }
            | Operation::Interrupt { .. } => return None,
            Operation::Init {
                major,
                minor,
                max_readahead,
                flags,
            } => Ok(init(unique, major, minor, max_readahead, flags)),
            Operation::Destroy => Ok(protocol::empty(unique)),
            Operation::Lookup { name } => node
                .ok_or(Errno::NOENT)
                .and_then(|parent| self.lookup(documents, parent, name))
                .map(|entry| protocol::entry(unique, &entry)),
            Operation::GetAttr { .. } => node
                .ok_or(Errno::NOENT)
                .and_then(|node| self.attributes(documents, node))
                .map(|attributes| protocol::attributes(unique, self.valid, &attributes)),
            Operation::SetAttr(change) => node
                .ok_or(Errno::NOENT)
                .and_then(|node| self.changed(documents, node, &change))
                .map(|attributes| protocol::attributes(unique, self.valid, &attributes)),
            Operation::Open { flags } => node
                .ok_or(Errno::NOENT)
                .and_then(|node| self.opened(documents, node, flags))
                .map(|handle| protocol::opened(unique, handle, protocol::FOPEN_NOFLUSH)),
            Operation::OpenDir { .. } => node
                .ok_or(Errno::NOENT)
                .and_then(|node| self.opened_directory(documents, node))
                .map(|handle| protocol::opened(unique, handle, 0)),
            Operation::Create {
                flags,
                mode,
                umask,
                name,
            } => node
                .ok_or(Errno::NOENT)
                .and_then(|parent| self.created(documents, parent, name, flags, mode & !umask))
                .map(|(entry, handle)| {
                    protocol::created(unique, &entry, handle, protocol::FOPEN_NOFLUSH)
                }),
            Operation::Read {
                handle,
                offset,
                size,
            } => self
                .read(documents, handle, offset, size)
                .map(|bytes| protocol::data(unique, &bytes)),
            Operation::Write {
                handle,
                offset,
                data,
            } => self
                .written(documents, handle, offset, data)
                .map(|size| protocol::written(unique, size)),
            Operation::ReadDir {
                handle,
                offset,
                size,
            } => self
                .listed(documents, handle, offset, size)
                .map(|listing| listing.reply(unique)),
            Operation::Release { handle, .. } | Operation::ReleaseDir { handle } => {
                self.handles.remove(&handle);
                Ok(protocol::empty(unique))
            }
            Operation::Flush { handle } | Operation::FsyncDir { handle } => self
                .handles
                .get(&handle)
                .map(|_| protocol::empty(unique))
                .ok_or(Errno::BADF),
            Operation::Fsync { handle, data_only } => self
                .synced(handle, data_only)
                .map(|()| protocol::empty(unique)),
            Operation::StatFs => Ok(protocol::file_system_status(
                unique,
                &self.file_system(documents, node),
            )),
            Operation::Access { mask } => node
                .ok_or(Errno::NOENT)
                .and_then(|node| self.accessible(documents, node, mask))
                .map(|()| protocol::empty(unique)),
            Operation::Unsupported { opcode } => Err(if CHANGES.contains(&opcode) {
                Errno::PERM
            } else {
                Errno::NOSYS
            }),
        };
        Some(answered.unwrap_or_else(|errno| protocol::error(unique, errno)))
    }

    /// The document of `serial`, where this app holds a permission on it.
    fn document<'a>(
        &self,
        documents: &'a Documents,
        serial: u64,
    ) -> Result<(&'a str, &'a Document, Permissions), Errno> {
        let (id, document) = documents.by_serial(serial).ok_or(Errno::NOENT)?;
        let granted = document.granted(&self.app);
        if granted.is_empty() {
            Err(Errno::NOENT)
        } else {
            Ok((id, document, granted))
        }
    }

    /// The entry of `name` in `parent`.
    fn lookup(&self, documents: &Documents, parent: Node, name: &[u8]) -> Result<Entry, Errno> {
        let node = match parent {
            Node::Root => documents
                .of_app(&self.app)
                .find(|(id, _)| id.as_bytes() == name)
                .map(|(_, document)| Node::Directory(document.serial()))
                .ok_or(Errno::NOENT)?,
            Node::Directory(serial) => {
                let (_, document, _) = self.document(documents, serial)?;
                if document.name().as_bytes() != name {
                    return Err(Errno::NOENT);
                }
                Node::File(serial)
            }
            Node::File(_) => return Err(Errno::NOTDIR),
        };
        Ok(Entry {
            node: node.number(),
            generation: 0,
            valid: self.valid,
            attributes: self.attributes(documents, node)?,
        })
    }

    /// The attributes of `node`.
    fn attributes(&self, documents: &Documents, node: Node) -> Result<Attributes, Errno> {
        let (uid, gid) = self.owner;
        let directory = |mode| Attributes {
            node: node.number(),
            size: 0,
            blocks: 0,
            atime: self.made,
            mtime: self.made,
            ctime: self.made,
            mode: DIRECTORY_TYPE | mode,
            links: 2,
            uid,
            gid,
            block_size: 4096,
        };
        match node {
            Node::Root => Ok(directory(0o500)),
            Node::Directory(serial) => {
                let (_, _, granted) = self.document(documents, serial)?;
                Ok(directory(if granted.contains(Permissions::WRITE) {
                    0o700
                } else {
                    0o500
                }))
            }
            Node::File(serial) => {
                let (_, document, granted) = self.document(documents, serial)?;
                let status = document.status()?;
                let mut mode = REGULAR_TYPE;
                if granted.contains(Permissions::READ) {
                    mode |= 0o400;
                }
                if granted.contains(Permissions::WRITE) {
                    mode |= 0o200;
                }
                let time = |seconds: i64, nanoseconds: i64| {
                    (seconds, u32::try_from(nanoseconds).unwrap_or(0))
                };
                Ok(Attributes {
                    node: node.number(),
                    size: u64::try_from(status.st_size).unwrap_or(0),
                    blocks: u64::try_from(status.st_blocks).unwrap_or(0),
                    atime: time(status.st_atime, status.st_atime_nsec),
                    mtime: time(status.st_mtime, status.st_mtime_nsec),
                    ctime: time(status.st_ctime, status.st_ctime_nsec),
                    mode,
                    links: 1,
                    uid,
                    gid,
                    block_size: u32::try_from(status.st_blksize).unwrap_or(4096),
                })
            }
        }
    }

    /// Whether one more handle may be held: [`Errno::MFILE`] at
    /// [`HANDLES`].
    fn room(&self) -> Result<(), Errno> {
        if self.handles.len() < HANDLES {
            Ok(())
        } else {
            Err(Errno::MFILE)
        }
    }

    /// A new handle's number for `handle`.
    fn hold(&mut self, handle: Handle) -> u64 {
        let number = self.next;
        self.next += 1;
        self.handles.insert(number, handle);
        number
    }

    /// `node` opened with the kernel's `flags`.
    fn opened(&mut self, documents: &Documents, node: Node, flags: u32) -> Result<u64, Errno> {
        let Node::File(serial) = node else {
            return Err(Errno::ACCESS);
        };
        let (_, document, granted) = self.document(documents, serial)?;
        self.room()?;
        let (access, mut open) = asked(flags)?;
        if flags & TRUNCATE != 0 {
            open |= OFlags::TRUNC;
        }
        let needs = if flags & TRUNCATE == 0 {
            access
        } else {
            access | Permissions::WRITE
        };
        if !granted.contains(needs) {
            return Err(Errno::ACCESS);
        }
        let file = File::from(document.opened(open, Mode::empty())?);
        Ok(self.hold(Handle::File {
            serial,
            file,
            access,
        }))
    }

    /// The directory `node` opened for reading.
    fn opened_directory(&mut self, documents: &Documents, node: Node) -> Result<u64, Errno> {
        let held = match node {
            Node::Root => None,
            Node::Directory(serial) => {
                self.document(documents, serial)?;
                Some(serial)
            }
            Node::File(_) => return Err(Errno::NOTDIR),
        };
        self.room()?;
        Ok(self.hold(Handle::Directory(held)))
    }

    /// The document's file `name` in `parent` made, where the app may
    /// write it and it is not there, and opened.
    fn created(
        &mut self,
        documents: &Documents,
        parent: Node,
        name: &[u8],
        flags: u32,
        mode: u32,
    ) -> Result<(Entry, u64), Errno> {
        let Node::Directory(serial) = parent else {
            return Err(Errno::ACCESS);
        };
        let (_, document, granted) = self.document(documents, serial)?;
        if document.name().as_bytes() != name {
            return Err(Errno::PERM);
        }
        let (access, open) = asked(flags)?;
        if !granted.contains(access | Permissions::WRITE) {
            return Err(Errno::ACCESS);
        }
        self.room()?;
        let file =
            File::from(document.opened(open | OFlags::CREATE, Mode::from_raw_mode(mode & 0o666))?);
        let handle = self.hold(Handle::File {
            serial,
            file,
            access,
        });
        let node = Node::File(serial);
        let entry = Entry {
            node: node.number(),
            generation: 0,
            valid: self.valid,
            attributes: self.attributes(documents, node)?,
        };
        Ok((entry, handle))
    }

    /// The open file `handle` of a document the app still holds `needs`
    /// on, asked for it when it was opened.
    fn file(&self, documents: &Documents, handle: u64, needs: Permissions) -> Result<&File, Errno> {
        let Some(Handle::File {
            serial,
            file,
            access,
        }) = self.handles.get(&handle)
        else {
            return Err(Errno::BADF);
        };
        // A document deleted, or no longer granted, holds nothing for it.
        let granted = documents
            .by_serial(*serial)
            .map_or_else(Permissions::empty, |(_, document)| {
                document.granted(&self.app)
            });
        if access.contains(needs) && granted.contains(needs) {
            Ok(file)
        } else {
            Err(Errno::ACCESS)
        }
    }

    /// At most `size` bytes of `handle` from `offset`.
    fn read(
        &self,
        documents: &Documents,
        handle: u64,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>, Errno> {
        let file = self.file(documents, handle, Permissions::READ)?;
        let mut bytes = vec![0_u8; usize::try_from(size).unwrap_or(usize::MAX)];
        let mut filled = 0;
        while filled < bytes.len() {
            let at = offset + u64::try_from(filled).unwrap_or(u64::MAX);
            match io(file.read_at(&mut bytes[filled..], at))? {
                0 => break,
                read => filled += read,
            }
        }
        bytes.truncate(filled);
        Ok(bytes)
    }

    /// `data` written to `handle` at `offset`: how much.
    fn written(
        &self,
        documents: &Documents,
        handle: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<u32, Errno> {
        let file = self.file(documents, handle, Permissions::WRITE)?;
        io(file.write_all_at(data, offset))?;
        u32::try_from(data.len()).map_err(|_| Errno::INVAL)
    }

    /// `handle` written through to its disk.
    fn synced(&self, handle: u64, data_only: bool) -> Result<(), Errno> {
        let Some(Handle::File { file, .. }) = self.handles.get(&handle) else {
            return Err(Errno::BADF);
        };
        let synced = if data_only {
            file.sync_data()
        } else {
            file.sync_all()
        };
        io(synced)
    }

    /// `change` made to `node`, a document's file the app may write: its
    /// size and times, never its mode or owner.
    fn changed(
        &self,
        documents: &Documents,
        node: Node,
        change: &SetAttr,
    ) -> Result<Attributes, Errno> {
        let Node::File(serial) = node else {
            return Err(Errno::PERM);
        };
        let (_, document, granted) = self.document(documents, serial)?;
        if change.mode.is_some() || change.uid.is_some() || change.gid.is_some() {
            return Err(Errno::PERM);
        }
        if !granted.contains(Permissions::WRITE) {
            return Err(Errno::ACCESS);
        }
        let held = change
            .handle
            .map(|handle| self.file(documents, handle, Permissions::WRITE))
            .transpose()?;
        let opened;
        let file = if let Some(file) = held {
            file
        } else {
            opened = File::from(document.opened(OFlags::WRONLY, Mode::empty())?);
            &opened
        };
        if let Some(size) = change.size {
            io(file.set_len(size))?;
        }
        if change.atime.is_some() || change.mtime.is_some() {
            // The moment of the call is set as `UTIME_NOW`, never as a
            // moment named: writing the file lets set the one, only owning
            // it the other, as `touch` on the file itself would.
            let times = Timestamps {
                last_access: change.atime.map_or(Ok(Timestamps::OMIT), moment)?,
                last_modification: change.mtime.map_or(Ok(Timestamps::OMIT), moment)?,
            };
            atomos_syscall::fs::utimensat(file, "", &times, AtFlags::EMPTY_PATH)?;
        }
        self.attributes(documents, node)
    }

    /// The listing of the directory `handle` from entry `offset`, at most
    /// `size` bytes of it.
    fn listed(
        &self,
        documents: &Documents,
        handle: u64,
        offset: u64,
        size: u32,
    ) -> Result<Listing, Errno> {
        let Some(Handle::Directory(held)) = self.handles.get(&handle) else {
            return Err(Errno::BADF);
        };
        let itself = held.map_or(protocol::ROOT, |serial| Node::Directory(serial).number());
        let mut names: Vec<(u64, u32, Vec<u8>)> = vec![
            (itself, protocol::DIRECTORY, b".".to_vec()),
            (protocol::ROOT, protocol::DIRECTORY, b"..".to_vec()),
        ];
        match *held {
            None => names.extend(documents.of_app(&self.app).map(|(id, document)| {
                (
                    Node::Directory(document.serial()).number(),
                    protocol::DIRECTORY,
                    id.as_bytes().to_vec(),
                )
            })),
            Some(serial) => {
                let (_, document, _) = self.document(documents, serial)?;
                if document.status().is_ok() {
                    names.push((
                        Node::File(serial).number(),
                        protocol::REGULAR,
                        document.name().as_bytes().to_vec(),
                    ));
                }
            }
        }
        let mut listing = Listing::new(size);
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        for (index, (number, kind, name)) in names.iter().enumerate().skip(skip) {
            let next = u64::try_from(index + 1).unwrap_or(u64::MAX);
            if !listing.add(*number, next, *kind, name) {
                break;
            }
        }
        Ok(listing)
    }

    /// Whether the app may `mask` (`access(2)`'s `R_OK`, `W_OK`, `X_OK`)
    /// `node`.
    fn accessible(&self, documents: &Documents, node: Node, mask: u32) -> Result<(), Errno> {
        let granted = match node {
            Node::Root => return refuse_write(mask),
            Node::Directory(serial) => {
                let (_, _, granted) = self.document(documents, serial)?;
                if granted.contains(Permissions::WRITE) {
                    return Ok(());
                }
                return refuse_write(mask);
            }
            Node::File(serial) => self.document(documents, serial)?.2,
        };
        let wanted = [(READ_OK, Permissions::READ), (WRITE_OK, Permissions::WRITE)];
        let allowed = mask & EXECUTE_OK == 0
            && wanted
                .iter()
                .all(|(bit, permission)| mask & bit == 0 || granted.contains(*permission));
        if allowed { Ok(()) } else { Err(Errno::ACCESS) }
    }

    /// The status of the file system `node` is on: a document's
    /// directory's, and none at the root.
    fn file_system(&self, documents: &Documents, node: Option<Node>) -> FileSystemStatus {
        let empty = FileSystemStatus {
            blocks: 0,
            free_blocks: 0,
            available_blocks: 0,
            files: 0,
            free_files: 0,
            block_size: 4096,
            name_length: 255,
            fragment_size: 4096,
        };
        let Some(Node::Directory(serial) | Node::File(serial)) = node else {
            return empty;
        };
        let Ok((_, document, _)) = self.document(documents, serial) else {
            return empty;
        };
        document.file_system().map_or(empty, |status| {
            let fragment = u32::try_from(status.f_frsize).unwrap_or(4096);
            FileSystemStatus {
                blocks: status.f_blocks,
                free_blocks: status.f_bfree,
                available_blocks: status.f_bavail,
                block_size: fragment,
                fragment_size: fragment,
                ..empty
            }
        })
    }
}

/// [`Errno::ACCESS`] where `mask` asks to write.
const fn refuse_write(mask: u32) -> Result<(), Errno> {
    if mask & WRITE_OK == 0 {
        Ok(())
    } else {
        Err(Errno::ACCESS)
    }
}

/// What an open's `flags` ask -- `read`, `write` or both -- and the flags
/// the file is opened with for it.
fn asked(flags: u32) -> Result<(Permissions, OFlags), Errno> {
    match flags & ACCESS_MODE {
        0 => Ok((Permissions::READ, OFlags::RDONLY)),
        WRITE_ONLY => Ok((Permissions::WRITE, OFlags::WRONLY)),
        READ_WRITE => Ok((Permissions::READ | Permissions::WRITE, OFlags::RDWR)),
        _ => Err(Errno::INVAL),
    }
}

/// The reply to the kernel's `INIT`: the minor it and the store both
/// speak, and of the features it offers the two the store uses -- a
/// truncation inside the open, and writes of more than a page.
fn init(unique: u64, major: u32, minor: u32, max_readahead: u32, flags: u64) -> Vec<u8> {
    if major < protocol::MAJOR {
        return protocol::error(unique, Errno::PROTO);
    }
    let minor = if major > protocol::MAJOR {
        protocol::MINOR
    } else {
        minor.min(protocol::MINOR)
    };
    protocol::init(
        unique,
        &InitReply {
            minor,
            max_readahead,
            flags: flags & (protocol::INIT_ATOMIC_O_TRUNC | protocol::INIT_BIG_WRITES),
            max_background: 16,
            congestion_threshold: 12,
            max_write: protocol::MAX_WRITE,
            time_granularity: 1,
        },
    )
}

/// The moment `time` names as `utimensat(2)` takes it: `UTIME_NOW` for
/// the moment of the call; [`Errno::INVAL`] for one past what the kernel's
/// clock holds, or nanoseconds past a second.
fn moment(time: Time) -> Result<Timespec, Errno> {
    match time {
        Time::Now => Ok(Timestamps::NOW),
        Time::At {
            seconds,
            nanoseconds,
        } if nanoseconds < 1_000_000_000 => Ok(Timespec {
            tv_sec: i64::try_from(seconds).map_err(|_| Errno::INVAL)?,
            tv_nsec: i64::from(nanoseconds),
        }),
        Time::At { .. } => Err(Errno::INVAL),
    }
}

/// `result` with its error as its error number; `EIO` where it has none.
fn io<T>(result: Result<T, std::io::Error>) -> Result<T, Errno> {
    result.map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
}

#[cfg(test)]
mod tests {
    //! Technique: partition by node kind and permission, state transition
    //! (opened, written, taken back, released), boundary (a listing's
    //! offset and size, a time past the clock's range). Oracle: fuse.h's
    //! replies and decision 0334's rules, the file on the host side.

    use std::fs;
    use std::os::fd::OwnedFd;

    use atomos_peer::unit::Principal;
    use atomos_syscall::fs::Timestamps;
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::{HANDLES, Node, VALID, View, init, io, moment};
    use crate::documents::{Changes, Documents, Permissions, Target};
    use crate::protocol::{self, Header, Operation, SetAttr, Time};

    /// The app the view is of.
    const EDITOR: &str = "org.example.Editor";

    /// A request's header about `node`.
    const fn header(node: u64) -> Header {
        Header {
            unique: 7,
            node,
            uid: 1000,
            gid: 1000,
            pid: 1,
        }
    }

    /// The error number a reply carries; 0 for none.
    fn errno(reply: &[u8]) -> i32 {
        -i32::from_ne_bytes([reply[4], reply[5], reply[6], reply[7]])
    }

    /// The reply to `operation` about `node`, which must be one.
    fn ask(
        view: &mut View,
        documents: &Documents,
        node: u64,
        operation: &Operation<'_>,
    ) -> Vec<u8> {
        view.answer(documents, &header(node), operation)
            .expect("an answer")
    }

    /// The 64-bit number of `reply` at `at`.
    fn word(reply: &[u8], at: usize) -> u64 {
        u64::from_ne_bytes(reply[at..at + 8].try_into().expect("eight bytes"))
    }

    /// A document of a file `name` holding `contents` under `directory`,
    /// granted to the editor with `permissions`: its id and serial.
    fn document(
        documents: &mut Documents,
        directory: &std::path::Path,
        name: &str,
        permissions: Permissions,
    ) -> (String, u64) {
        let path = directory.join(name);
        fs::write(&path, b"0123456789").expect("written");
        let file: OwnedFd = fs::File::open(&path).expect("opened").into();
        let target = Target::of_file(&file).expect("a target");
        let mut serial = u32::try_from(documents.of_app(EDITOR).count()).expect("few");
        let id = documents
            .add(
                target,
                false,
                &Principal::Host,
                &[(EDITOR.to_owned(), permissions)],
                &mut || {
                    serial += 1;
                    Ok(serial)
                },
                &mut Changes::default(),
            )
            .expect("added");
        let serial = documents.get(&id).expect("there").serial();
        (id, serial)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DOC-5. Technique: property. Oracle: relation.
        #[test]
        fn a_node_s_number_reads_back_as_the_node(serial in 0_u64..(1 << 62)) {
            for node in [Node::Root, Node::Directory(serial), Node::File(serial)] {
                prop_assert_eq!(Node::of(node.number()), Some(node));
            }
        }
    }

    /// Verifies: REQ-DOC-5. Technique: boundary. Oracle: specification.
    #[test]
    fn node_nought_is_none() {
        assert_eq!(Node::of(0), None);
        assert_eq!(Node::of(protocol::ROOT), Some(Node::Root));
        assert_eq!(Node::of(2), Some(Node::Directory(0)));
        assert_eq!(Node::of(3), Some(Node::File(0)));
    }

    /// Verifies: REQ-DOC-12. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn init_answers_the_minor_both_speak_and_the_two_features_used() {
        let offered = protocol::INIT_ATOMIC_O_TRUNC
            | protocol::INIT_BIG_WRITES
            // FUSE_DONT_MASK, which the store does not ask for.
            | 1 << 6
            | protocol::INIT_EXT;
        let reply = init(7, 7, 41, 65_536, offered);
        assert_eq!(errno(&reply), 0);
        let minor = u32::from_ne_bytes(reply[20..24].try_into().expect("four bytes"));
        assert_eq!(minor, protocol::MINOR);
        let flags = u32::from_ne_bytes(reply[28..32].try_into().expect("four bytes"));
        assert_eq!(
            u64::from(flags),
            protocol::INIT_ATOMIC_O_TRUNC | protocol::INIT_BIG_WRITES
        );
        let older = init(7, 7, 26, 0, 0);
        assert_eq!(
            u32::from_ne_bytes(older[20..24].try_into().expect("four bytes")),
            26
        );
        let newer = init(7, 8, 1, 0, 0);
        assert_eq!(
            u32::from_ne_bytes(newer[20..24].try_into().expect("four bytes")),
            protocol::MINOR
        );
        assert_eq!(errno(&init(7, 6, 0, 0, 0)), Errno::PROTO.raw_os_error());
    }

    /// Verifies: REQ-DOC-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_time_past_the_clock_s_range_is_refused_and_now_is_the_kernel_s() {
        for refused in [
            Time::At {
                seconds: u64::MAX,
                nanoseconds: 999_999_999,
            },
            Time::At {
                seconds: 1,
                nanoseconds: 1_000_000_000,
            },
        ] {
            assert_eq!(moment(refused), Err(Errno::INVAL));
        }
        assert_eq!(
            moment(Time::At {
                seconds: 1,
                nanoseconds: 5
            }),
            Ok(Timespec {
                tv_sec: 1,
                tv_nsec: 5
            })
        );
        assert_eq!(moment(Time::Now), Ok(Timestamps::NOW));
    }

    /// Verifies: REQ-DOC-12. Technique: partition. Oracle: specification.
    #[test]
    fn a_failed_call_is_answered_by_its_error_number_and_one_without_by_eio() {
        assert_eq!(io(Ok(3)), Ok(3));
        assert_eq!(
            io::<()>(Err(std::io::Error::from(Errno::NOSPC))),
            Err(Errno::NOSPC)
        );
        assert_eq!(
            io::<()>(Err(std::io::Error::other("no number"))),
            Err(Errno::IO)
        );
    }

    /// Verifies: REQ-DOC-5. Technique: partition. Oracle: specification.
    #[test]
    fn the_view_s_tree_holds_the_app_s_documents_alone() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let (id, serial) = document(&mut documents, home.path(), "a.txt", Permissions::READ);
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        assert_eq!(view.app(), EDITOR);
        let root = protocol::ROOT;
        let directory = Node::Directory(serial).number();
        let file = Node::File(serial).number();
        // Found by its id at the root, its file by its name.
        let found = ask(
            &mut view,
            &documents,
            root,
            &Operation::Lookup {
                name: id.as_bytes(),
            },
        );
        assert_eq!(errno(&found), 0);
        assert_eq!(word(&found, 16), directory);
        let found = ask(
            &mut view,
            &documents,
            directory,
            &Operation::Lookup { name: b"a.txt" },
        );
        assert_eq!(word(&found, 16), file);
        for (node, name, wanted) in [
            (root, &b"ffffffff"[..], Errno::NOENT),
            (directory, b"b.txt", Errno::NOENT),
            (file, b"x", Errno::NOTDIR),
            (0, b"x", Errno::NOENT),
        ] {
            let reply = ask(&mut view, &documents, node, &Operation::Lookup { name });
            assert_eq!(errno(&reply), wanted.raw_os_error());
        }
        // Another app's view finds nothing.
        let mut other = View::new("org.example.Viewer", (1000, 1000), VALID);
        let reply = ask(
            &mut other,
            &documents,
            root,
            &Operation::Lookup {
                name: id.as_bytes(),
            },
        );
        assert_eq!(errno(&reply), Errno::NOENT.raw_os_error());
        let reply = ask(
            &mut other,
            &documents,
            file,
            &Operation::GetAttr { handle: None },
        );
        assert_eq!(errno(&reply), Errno::NOENT.raw_os_error());
        // Attributes: the root and the directory read-only, the file as
        // granted.
        for (node, mode) in [(root, 0o040_500), (directory, 0o040_500), (file, 0o100_400)] {
            let reply = ask(
                &mut view,
                &documents,
                node,
                &Operation::GetAttr { handle: None },
            );
            let at = 16 + 16 + 8 * 6 + 4 * 3;
            let got = u32::from_ne_bytes(reply[at..at + 4].try_into().expect("four bytes"));
            assert_eq!(got, mode, "{node}");
        }
        // Granted to write alone: the file is written, never read; a
        // directory is no file to open.
        let (_, written) = document(&mut documents, home.path(), "b.txt", Permissions::WRITE);
        let (directory, file) = (
            Node::Directory(written).number(),
            Node::File(written).number(),
        );
        let reply = ask(
            &mut view,
            &documents,
            file,
            &Operation::GetAttr { handle: None },
        );
        let at = 16 + 16 + 8 * 6 + 4 * 3;
        let got = u32::from_ne_bytes(reply[at..at + 4].try_into().expect("four bytes"));
        assert_eq!(got, 0o100_200);
        for node in [root, directory] {
            let refused = ask(&mut view, &documents, node, &Operation::Open { flags: 0 });
            assert_eq!(errno(&refused), Errno::ACCESS.raw_os_error(), "{node}");
        }
    }

    /// Verifies: REQ-DOC-5. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_root_lists_the_app_s_documents_and_a_directory_its_file() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let (id, serial) = document(&mut documents, home.path(), "a.txt", Permissions::READ);
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let root = protocol::ROOT;
        let directory = Node::Directory(serial).number();
        let file = Node::File(serial).number();
        // The root lists its one document, read in pieces by offset.
        let opened = ask(
            &mut view,
            &documents,
            root,
            &Operation::OpenDir { flags: 0 },
        );
        let handle = word(&opened, 16);
        let listed = ask(
            &mut view,
            &documents,
            root,
            &Operation::ReadDir {
                handle,
                offset: 2,
                size: 4096,
            },
        );
        assert!(listed.windows(8).any(|window| window == id.as_bytes()));
        let small = ask(
            &mut view,
            &documents,
            root,
            &Operation::ReadDir {
                handle,
                offset: 0,
                size: 1,
            },
        );
        assert_eq!(small.len(), 16);
        let opened = ask(
            &mut view,
            &documents,
            directory,
            &Operation::OpenDir { flags: 0 },
        );
        let in_directory = word(&opened, 16);
        let listed = ask(
            &mut view,
            &documents,
            directory,
            &Operation::ReadDir {
                handle: in_directory,
                offset: 2,
                size: 4096,
            },
        );
        assert!(listed.windows(5).any(|window| window == b"a.txt"));
        assert_eq!(view.open(), 2);
        for operation in [
            Operation::ReleaseDir { handle },
            Operation::ReleaseDir {
                handle: in_directory,
            },
        ] {
            assert_eq!(errno(&ask(&mut view, &documents, root, &operation)), 0);
        }
        assert_eq!(view.open(), 0);
        let reply = ask(
            &mut view,
            &documents,
            file,
            &Operation::OpenDir { flags: 0 },
        );
        assert_eq!(errno(&reply), Errno::NOTDIR.raw_os_error());
    }

    /// Verifies: REQ-DOC-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_view_holds_at_most_its_bound_of_handles_and_one_let_go_makes_room() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let both = Permissions::READ | Permissions::WRITE;
        let (_, serial) = document(&mut documents, home.path(), "a.txt", both);
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let root = protocol::ROOT;
        let mut last = 0;
        for _ in 0..HANDLES {
            let opened = ask(
                &mut view,
                &documents,
                root,
                &Operation::OpenDir { flags: 0 },
            );
            assert_eq!(errno(&opened), 0);
            last = word(&opened, 16);
        }
        assert_eq!(view.open(), HANDLES);
        // At the bound every kind of open is refused, and nothing made.
        fs::remove_file(home.path().join("a.txt")).expect("removed");
        for (node, operation) in [
            (root, Operation::OpenDir { flags: 0 }),
            (Node::File(serial).number(), Operation::Open { flags: 0 }),
            (
                Node::Directory(serial).number(),
                Operation::Create {
                    flags: 0o2,
                    mode: 0o600,
                    umask: 0,
                    name: b"a.txt",
                },
            ),
        ] {
            let refused = ask(&mut view, &documents, node, &operation);
            assert_eq!(errno(&refused), Errno::MFILE.raw_os_error());
        }
        assert!(!home.path().join("a.txt").exists());
        let released = ask(
            &mut view,
            &documents,
            root,
            &Operation::ReleaseDir { handle: last },
        );
        assert_eq!(errno(&released), 0);
        let opened = ask(
            &mut view,
            &documents,
            root,
            &Operation::OpenDir { flags: 0 },
        );
        assert_eq!(errno(&opened), 0);
    }

    /// Verifies: REQ-DOC-6. Technique: state-transition. Oracle: observation.
    #[test]
    fn reading_writing_and_taking_back_follow_the_grant() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let both = Permissions::READ | Permissions::WRITE;
        let (_, serial) = document(&mut documents, home.path(), "a.txt", both);
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let file = Node::File(serial).number();
        let opened = ask(&mut view, &documents, file, &Operation::Open { flags: 0o2 });
        assert_eq!(errno(&opened), 0);
        let handle = word(&opened, 16);
        // A close asks nothing of the view: no process that closes a
        // descriptor waits for the store; a flush the kernel sends all the
        // same is answered.
        assert_eq!(
            u32::from_ne_bytes(opened[24..28].try_into().expect("four bytes")),
            protocol::FOPEN_NOFLUSH
        );
        let flushed = ask(&mut view, &documents, file, &Operation::Flush { handle });
        assert_eq!(errno(&flushed), 0);
        let read = ask(
            &mut view,
            &documents,
            file,
            &Operation::Read {
                handle,
                offset: 2,
                size: 3,
            },
        );
        assert_eq!(&read[16..], b"234");
        let written = ask(
            &mut view,
            &documents,
            file,
            &Operation::Write {
                handle,
                offset: 0,
                data: b"AB",
            },
        );
        assert_eq!(errno(&written), 0);
        for data_only in [true, false] {
            let synced = ask(
                &mut view,
                &documents,
                file,
                &Operation::Fsync { handle, data_only },
            );
            assert_eq!(errno(&synced), 0);
        }
        assert_eq!(
            fs::read(home.path().join("a.txt")).expect("read"),
            b"AB23456789"
        );
        // Size and times, through the handle and without one.
        let change = SetAttr {
            handle: Some(handle),
            size: Some(4),
            atime: Some(Time::Now),
            mtime: Some(Time::At {
                seconds: 1_700_000_000,
                nanoseconds: 0,
            }),
            ..SetAttr::default()
        };
        let changed = ask(&mut view, &documents, file, &Operation::SetAttr(change));
        assert_eq!(errno(&changed), 0);
        let changed = ask(
            &mut view,
            &documents,
            file,
            &Operation::SetAttr(SetAttr {
                size: Some(3),
                ..SetAttr::default()
            }),
        );
        assert_eq!(errno(&changed), 0);
        assert_eq!(fs::read(home.path().join("a.txt")).expect("read"), b"AB2");
    }

    /// Verifies: REQ-DOC-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_mode_an_owner_a_directory_and_a_time_past_the_clock_are_refused() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let both = Permissions::READ | Permissions::WRITE;
        let (_, serial) = document(&mut documents, home.path(), "a.txt", both);
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let file = Node::File(serial).number();
        // Mode and owner never; a directory's nothing; a time past the
        // clock's refused.
        for (node, change, wanted) in [
            (
                file,
                SetAttr {
                    mode: Some(0o777),
                    ..SetAttr::default()
                },
                Errno::PERM,
            ),
            (
                file,
                SetAttr {
                    uid: Some(0),
                    ..SetAttr::default()
                },
                Errno::PERM,
            ),
            (
                Node::Directory(serial).number(),
                SetAttr::default(),
                Errno::PERM,
            ),
            (
                file,
                SetAttr {
                    mtime: Some(Time::At {
                        seconds: u64::MAX,
                        nanoseconds: 999_999_999,
                    }),
                    ..SetAttr::default()
                },
                Errno::INVAL,
            ),
        ] {
            let reply = ask(&mut view, &documents, node, &Operation::SetAttr(change));
            assert_eq!(errno(&reply), wanted.raw_os_error());
        }
    }

    /// Verifies: REQ-DOC-6. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_permission_taken_back_ends_what_it_gave_and_a_deletion_its_handles() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let both = Permissions::READ | Permissions::WRITE;
        let (id, serial) = document(&mut documents, home.path(), "a.txt", both);
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let file = Node::File(serial).number();
        let opened = ask(&mut view, &documents, file, &Operation::Open { flags: 0o2 });
        let handle = word(&opened, 16);
        // A handle opened to read changes nothing, even where the app may
        // write.
        let reading = word(
            &ask(&mut view, &documents, file, &Operation::Open { flags: 0 }),
            16,
        );
        let refused = ask(
            &mut view,
            &documents,
            file,
            &Operation::SetAttr(SetAttr {
                handle: Some(reading),
                size: Some(0),
                ..SetAttr::default()
            }),
        );
        assert_eq!(errno(&refused), Errno::ACCESS.raw_os_error());
        // Taken back: the open handle writes no more, and nothing is
        // changed or opened for writing.
        documents
            .revoke(&id, EDITOR, Permissions::WRITE, &Principal::Host)
            .expect("taken back");
        let refused = ask(
            &mut view,
            &documents,
            file,
            &Operation::Write {
                handle,
                offset: 0,
                data: b"x",
            },
        );
        assert_eq!(errno(&refused), Errno::ACCESS.raw_os_error());
        let refused = ask(
            &mut view,
            &documents,
            file,
            &Operation::SetAttr(SetAttr {
                size: Some(0),
                ..SetAttr::default()
            }),
        );
        assert_eq!(errno(&refused), Errno::ACCESS.raw_os_error());
        for flags in [0o1, 0o2, 0o1000] {
            let refused = ask(&mut view, &documents, file, &Operation::Open { flags });
            assert_eq!(errno(&refused), Errno::ACCESS.raw_os_error(), "{flags:o}");
        }
        assert_eq!(
            errno(&ask(
                &mut view,
                &documents,
                file,
                &Operation::Open { flags: 0o3 }
            )),
            Errno::INVAL.raw_os_error()
        );
        // Deleted: its handles go with it, its directory's among them; the
        // root's stays.
        let directory = Node::Directory(serial).number();
        for node in [protocol::ROOT, directory] {
            let opened = ask(
                &mut view,
                &documents,
                node,
                &Operation::OpenDir { flags: 0 },
            );
            assert_eq!(errno(&opened), 0);
        }
        documents.delete(&id, &Principal::Host).expect("deleted");
        view.forget(serial);
        assert_eq!(view.open(), 1);
        let gone = ask(
            &mut view,
            &documents,
            file,
            &Operation::Read {
                handle: reading,
                offset: 0,
                size: 1,
            },
        );
        assert_eq!(errno(&gone), Errno::BADF.raw_os_error());
    }

    /// Verifies: REQ-DOC-7. Technique: partition. Oracle: observation.
    #[test]
    fn a_document_s_file_is_made_by_its_own_name_alone() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let folder: OwnedFd = fs::File::open(home.path()).expect("opened").into();
        let target =
            Target::of_directory(&folder, std::ffi::OsStr::new("new.txt")).expect("a target");
        let id = documents
            .add(
                target,
                false,
                &Principal::Host,
                &[(EDITOR.to_owned(), Permissions::READ | Permissions::WRITE)],
                &mut || Ok(1),
                &mut Changes::default(),
            )
            .expect("added");
        let serial = documents.get(&id).expect("there").serial();
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let directory = Node::Directory(serial).number();
        let create = |name| Operation::Create {
            flags: 0o2,
            mode: 0o644,
            umask: 0o022,
            name,
        };
        for (node, name, wanted) in [
            (directory, &b"other.txt"[..], Errno::PERM),
            (protocol::ROOT, b"new.txt", Errno::ACCESS),
        ] {
            let reply = ask(&mut view, &documents, node, &create(name));
            assert_eq!(errno(&reply), wanted.raw_os_error());
        }
        let made = ask(&mut view, &documents, directory, &create(b"new.txt"));
        assert_eq!(errno(&made), 0);
        // fuse_entry_out's 128 bytes, then fuse_open_out's handle and flags.
        assert_eq!(
            u32::from_ne_bytes(made[152..156].try_into().expect("four bytes")),
            protocol::FOPEN_NOFLUSH
        );
        assert_eq!(word(&made, 16), Node::File(serial).number());
        assert!(home.path().join("new.txt").is_file());
        let again = ask(&mut view, &documents, directory, &create(b"new.txt"));
        assert_eq!(errno(&again), Errno::EXIST.raw_os_error());
        // Without write, nothing is made.
        documents
            .revoke(&id, EDITOR, Permissions::WRITE, &Principal::Host)
            .expect("taken back");
        fs::remove_file(home.path().join("new.txt")).expect("removed");
        let refused = ask(&mut view, &documents, directory, &create(b"new.txt"));
        assert_eq!(errno(&refused), Errno::ACCESS.raw_os_error());
    }

    /// Verifies: REQ-DOC-8. Technique: partition. Oracle: specification.
    #[test]
    fn what_changes_the_tree_is_not_permitted_and_the_rest_unknown() {
        let documents = Documents::new();
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let root = protocol::ROOT;
        for (opcode, wanted) in [
            (10, Errno::PERM),
            (12, Errno::PERM),
            (9, Errno::PERM),
            (22, Errno::NOSYS),
            (46, Errno::NOSYS),
        ] {
            let reply = ask(
                &mut view,
                &documents,
                root,
                &Operation::Unsupported { opcode },
            );
            assert_eq!(errno(&reply), wanted.raw_os_error(), "{opcode}");
        }
        // What wants no answer gets none; the end, an empty one.
        for silent in [
            Operation::Forget { lookups: 1 },
            Operation::BatchForget {
                nodes: vec![(2, 1)],
            },
            Operation::Interrupt { unique: 3 },
        ] {
            assert_eq!(view.answer(&documents, &header(root), &silent), None);
        }
        assert_eq!(
            ask(&mut view, &documents, root, &Operation::Destroy).len(),
            16
        );
        // Handles that are none.
        for operation in [
            Operation::Flush { handle: 9 },
            Operation::FsyncDir { handle: 9 },
            Operation::Fsync {
                handle: 9,
                data_only: true,
            },
            Operation::ReadDir {
                handle: 9,
                offset: 0,
                size: 100,
            },
            Operation::Read {
                handle: 9,
                offset: 0,
                size: 1,
            },
        ] {
            let reply = ask(&mut view, &documents, root, &operation);
            assert_eq!(errno(&reply), Errno::BADF.raw_os_error(), "{operation:?}");
        }
        assert_eq!(
            errno(&ask(
                &mut view,
                &documents,
                root,
                &Operation::Release {
                    handle: 9,
                    flags: 0
                }
            )),
            0
        );
        // The root's file system is none; asked to be written, refused.
        let status = ask(&mut view, &documents, root, &Operation::StatFs);
        assert_eq!(word(&status, 16), 0);
        assert_eq!(
            errno(&ask(
                &mut view,
                &documents,
                root,
                &Operation::Access { mask: 4 }
            )),
            0
        );
        assert_eq!(
            errno(&ask(
                &mut view,
                &documents,
                root,
                &Operation::Access { mask: 2 }
            )),
            Errno::ACCESS.raw_os_error()
        );
        assert_eq!(
            errno(&ask(
                &mut view,
                &documents,
                0,
                &Operation::Access { mask: 4 }
            )),
            Errno::NOENT.raw_os_error()
        );
    }

    /// Verifies: REQ-DOC-6. Technique: partition. Oracle: specification.
    #[test]
    fn access_and_the_file_system_follow_the_document() {
        let home = tempfile::tempdir().expect("a directory");
        let mut documents = Documents::new();
        let (_, serial) = document(&mut documents, home.path(), "a.txt", Permissions::READ);
        let mut view = View::new(EDITOR, (1000, 1000), VALID);
        let (directory, file) = (
            Node::Directory(serial).number(),
            Node::File(serial).number(),
        );
        for (node, mask, wanted) in [
            (file, 4, 0),
            (file, 2, Errno::ACCESS.raw_os_error()),
            (file, 1, Errno::ACCESS.raw_os_error()),
            (directory, 4, 0),
            (directory, 2, Errno::ACCESS.raw_os_error()),
        ] {
            let reply = ask(&mut view, &documents, node, &Operation::Access { mask });
            assert_eq!(errno(&reply), wanted, "{node} {mask}");
        }
        let status = ask(&mut view, &documents, file, &Operation::StatFs);
        assert!(
            word(&status, 16) > 0,
            "the blocks of the file's file system"
        );
        // Write granted: its directory may be written.
        documents
            .grant(
                documents
                    .by_serial(serial)
                    .expect("there")
                    .0
                    .to_owned()
                    .as_str(),
                EDITOR,
                Permissions::WRITE,
                &Principal::Host,
            )
            .expect("granted");
        let reply = ask(
            &mut view,
            &documents,
            directory,
            &Operation::Access { mask: 2 },
        );
        assert_eq!(errno(&reply), 0);
        let attributes = ask(
            &mut view,
            &documents,
            directory,
            &Operation::GetAttr { handle: None },
        );
        let at = 16 + 16 + 8 * 6 + 4 * 3;
        let mode = u32::from_ne_bytes(attributes[at..at + 4].try_into().expect("four bytes"));
        assert_eq!(mode, 0o040_700);
        // A file of another app's document, or none, has no file system of
        // its own to tell.
        let mut other = View::new("org.example.Viewer", (1000, 1000), VALID);
        let status = ask(&mut other, &documents, file, &Operation::StatFs);
        assert_eq!(word(&status, 16), 0);
    }
}

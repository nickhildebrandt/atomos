// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! fanotify(7): what happens to the files of a file system, told through a
//! descriptor -- by the handle of the directory a name is in and the name,
//! where the descriptor reports file identifiers.
//!
//! A mark on a whole file system (`FAN_MARK_FILESYSTEM`) needs
//! `CAP_SYS_ADMIN`; a mark on one directory needs only the right to read
//! it. Reading the events needs neither: a descriptor made by a process
//! that may mark is handed to one that may not, which reads what the mark
//! tells and can do nothing else with it.
//!
//! The kernel writes the events as records, each `struct
//! fanotify_event_metadata` followed by the information records its
//! report flags ask for: for a file identifier, `struct
//! fanotify_event_info_fid` -- the file system's identifier and a `struct
//! file_handle` -- and, for a directory's with a name, the name ending
//! with a NUL. They are read from the bytes by safe code ([`read`]),
//! which takes no record further than the bytes the kernel said it wrote,
//! rather than through a C structure.

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use bitflags::bitflags;

use super::{FileHandle, OFlags};
use crate::raw;

bitflags! {
    /// `FAN_*` of `fanotify_init(2)`: how the descriptor is made and what an
    /// event reports. A notification group (`FAN_CLASS_NOTIF`) is the
    /// kernel's nought and needs no flag.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct InitFlags: u32 {
        /// `FAN_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::FAN_CLOEXEC;
        /// `FAN_NONBLOCK`: a read waits for nothing.
        const NONBLOCK = libc::FAN_NONBLOCK;
        /// `FAN_REPORT_FID`: an event names its file by a handle.
        const REPORT_FID = libc::FAN_REPORT_FID;
        /// `FAN_REPORT_DIR_FID`: an event names the directory its file is
        /// in by a handle.
        const REPORT_DIR_FID = libc::FAN_REPORT_DIR_FID;
        /// `FAN_REPORT_NAME`: an event names its file in that directory.
        const REPORT_NAME = libc::FAN_REPORT_NAME;
        /// `FAN_REPORT_TARGET_FID`: a name made, removed or moved names
        /// its file by a handle too, beside its directory and name.
        const REPORT_TARGET_FID = libc::FAN_REPORT_TARGET_FID;
    }
}

bitflags! {
    /// `FAN_MARK_*` of `fanotify_mark(2)`: what a mark does and what it is
    /// on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct MarkFlags: u32 {
        /// `FAN_MARK_ADD`: the events are added to the mark.
        const ADD = libc::FAN_MARK_ADD;
        /// `FAN_MARK_REMOVE`: the events are taken off the mark.
        const REMOVE = libc::FAN_MARK_REMOVE;
        /// `FAN_MARK_FILESYSTEM`: the mark is on the whole file system the
        /// file is on, not on the file.
        const FILESYSTEM = libc::FAN_MARK_FILESYSTEM;
    }
}

bitflags! {
    /// `FAN_*` of a mark's mask and of an event's: what happened.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct EventFlags: u64 {
        /// `FAN_ACCESS`: a file read.
        const ACCESS = libc::FAN_ACCESS;
        /// `FAN_OPEN`: a file opened.
        const OPEN = libc::FAN_OPEN;
        /// `FAN_MODIFY`: a file written.
        const MODIFY = libc::FAN_MODIFY;
        /// `FAN_ATTRIB`: a file's metadata changed.
        const ATTRIB = libc::FAN_ATTRIB;
        /// `FAN_CLOSE_WRITE`: a file open for writing closed.
        const CLOSE_WRITE = libc::FAN_CLOSE_WRITE;
        /// `FAN_MOVED_FROM`: a name moved out of a directory.
        const MOVED_FROM = libc::FAN_MOVED_FROM;
        /// `FAN_MOVED_TO`: a name moved into a directory.
        const MOVED_TO = libc::FAN_MOVED_TO;
        /// `FAN_CREATE`: a name made.
        const CREATE = libc::FAN_CREATE;
        /// `FAN_DELETE`: a name removed.
        const DELETE = libc::FAN_DELETE;
        /// `FAN_DELETE_SELF`: a marked file removed.
        const DELETE_SELF = libc::FAN_DELETE_SELF;
        /// `FAN_MOVE_SELF`: a marked file moved.
        const MOVE_SELF = libc::FAN_MOVE_SELF;
        /// `FAN_Q_OVERFLOW`: events were lost, the queue being full.
        const Q_OVERFLOW = libc::FAN_Q_OVERFLOW;
        /// `FAN_RENAME`: a name moved, the old and the new told in one
        /// event.
        const RENAME = libc::FAN_RENAME;
        /// `FAN_ONDIR`: the file is a directory; in a mask, directories
        /// are told too.
        const ONDIR = libc::FAN_ONDIR;
        /// `FAN_EVENT_ON_CHILD`: in a directory's mask, the events of the
        /// files in it are told too.
        const EVENT_ON_CHILD = libc::FAN_EVENT_ON_CHILD;
    }
}

/// `fanotify_init(2)`: a notification group, the descriptor its events are
/// read from. `opened` is how a file an event would open is opened; an
/// event that reports identifiers opens none.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for flags only
/// `CAP_SYS_ADMIN` may ask.
pub fn init(flags: InitFlags, opened: OFlags) -> Result<OwnedFd, Errno> {
    raw::fs::fanotify_init(flags.bits(), opened.bits())
}

/// `fanotify_mark(2)`: the file `target` is open on -- or, with
/// [`MarkFlags::FILESYSTEM`], its whole file system -- marked for `events`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for a file system's mark
/// without `CAP_SYS_ADMIN`, [`Errno::INVAL`] for events the group's report
/// flags cannot tell.
pub fn mark(
    fanotify: impl AsFd,
    flags: MarkFlags,
    events: EventFlags,
    target: impl AsFd,
) -> Result<(), Errno> {
    raw::fs::fanotify_mark(
        fanotify.as_fd(),
        flags.bits(),
        events.bits(),
        target.as_fd(),
    )
}

/// What an information record identifies, `FAN_EVENT_INFO_TYPE_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Identified {
    /// `FAN_EVENT_INFO_TYPE_FID`: the file itself.
    File,
    /// `FAN_EVENT_INFO_TYPE_DFID`: the directory the file is in.
    Directory,
    /// `FAN_EVENT_INFO_TYPE_DFID_NAME`: the directory the file is in, and
    /// its name there.
    Entry,
    /// `FAN_EVENT_INFO_TYPE_OLD_DFID_NAME`: of a rename, the directory and
    /// the name it had.
    OldEntry,
    /// `FAN_EVENT_INFO_TYPE_NEW_DFID_NAME`: of a rename, the directory and
    /// the name it has.
    NewEntry,
}

/// An information record that identifies a file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Identifier {
    /// What it identifies.
    pub identified: Identified,
    /// The file system's identifier (`fsid`), as statfs(2) says it.
    pub filesystem: [i32; 2],
    /// The handle of the file or the directory.
    pub handle: FileHandle,
    /// The name in the directory, for an entry: its bytes without the
    /// NUL.
    pub name: Option<Vec<u8>>,
}

/// One event: what happened, and the records that identify where.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Event {
    /// What happened.
    pub mask: EventFlags,
    /// The process that did it, where the group may learn it: none where
    /// the kernel withheld it -- a group made without `CAP_SYS_ADMIN` learns
    /// its own process's acts alone -- or it was cleared
    /// ([`without_pids`]).
    pub process: Option<Pid>,
    /// The records that identify files, in the order the kernel wrote
    /// them; a record of another kind is passed over.
    pub identifiers: Vec<Identifier>,
}

/// Bytes that are no events as the kernel writes them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// An event is cut off before its end.
    #[error("an event at byte {at} is cut off: it says {said} bytes and {left} are left")]
    Cut {
        /// Where the event starts.
        at: usize,
        /// The length it says.
        said: usize,
        /// The bytes left from where it starts.
        left: usize,
    },
    /// An event's metadata is not the version this reader reads.
    #[error(
        "an event at byte {at} is of metadata version {version}, and version {expected} is read"
    )]
    Version {
        /// Where the event starts.
        at: usize,
        /// The version it says.
        version: u8,
        /// The version read, `FANOTIFY_METADATA_VERSION`.
        expected: u8,
    },
    /// An information record's length runs past its event, or is shorter
    /// than its header or than what it holds says.
    #[error(
        "an information record at byte {at} is {length} bytes long, which its event or its content does not allow"
    )]
    Record {
        /// Where the record starts.
        at: usize,
        /// The length it says.
        length: usize,
    },
}

/// `FANOTIFY_METADATA_VERSION`.
const VERSION: u8 = 3;

/// `struct fanotify_event_metadata`: its length, where its fields are.
const METADATA: usize = 24;
const VERSION_AT: usize = 4;
const METADATA_LENGTH_AT: usize = 6;
const MASK_AT: usize = 8;
const PID_AT: usize = 20;

/// `struct fanotify_event_info_fid` before the handle's bytes: the header
/// of four bytes, `fsid` of eight, and `struct file_handle`'s
/// `handle_bytes` and `handle_type` of four each.
const IDENTIFIER: usize = 20;

/// The bytes of a native-endian integer at `at`, which the caller has
/// checked lie in `bytes`.
fn native<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut read = [0; N];
    read.copy_from_slice(&bytes[at..at + N]);
    read
}

/// `bytes`, events as a read of a fanotify descriptor returns them, with
/// each event's process cleared to 0: what a group made with privilege
/// tells of who did a thing, which whoever it passes the events on to may
/// not learn -- as the kernel tells a group made without it of others'
/// acts.
///
/// # Errors
///
/// [`Malformed::Cut`] where an event is cut off; the events before it are
/// cleared.
pub fn without_pids(bytes: &mut [u8]) -> Result<(), Malformed> {
    let mut at = 0;
    while at < bytes.len() {
        let left = bytes.len() - at;
        let said = if left >= METADATA {
            usize::try_from(u32::from_ne_bytes(native(bytes, at))).unwrap_or(usize::MAX)
        } else {
            left + 1
        };
        if said > left || said < METADATA {
            return Err(Malformed::Cut { at, said, left });
        }
        bytes[at + PID_AT..at + PID_AT + 4].fill(0);
        at += said;
    }
    Ok(())
}

/// The events in `bytes`, as a read of a fanotify descriptor returns them:
/// whole events, one after another.
///
/// # Errors
///
/// [`Malformed`] where an event is cut off, of another metadata version,
/// or holds a record that runs past it.
pub fn read(bytes: &[u8]) -> Result<Vec<Event>, Malformed> {
    let mut events = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let left = bytes.len() - at;
        let said = if left >= METADATA {
            usize::try_from(u32::from_ne_bytes(native(bytes, at))).unwrap_or(usize::MAX)
        } else {
            left + 1
        };
        let metadata = if left >= METADATA {
            usize::from(u16::from_ne_bytes(native(bytes, at + METADATA_LENGTH_AT)))
        } else {
            METADATA
        };
        if said > left || said < METADATA || metadata < METADATA || metadata > said {
            return Err(Malformed::Cut { at, said, left });
        }
        let version = bytes[at + VERSION_AT];
        if version != VERSION {
            return Err(Malformed::Version {
                at,
                version,
                expected: VERSION,
            });
        }
        let mask = EventFlags::from_bits_retain(u64::from_ne_bytes(native(bytes, at + MASK_AT)));
        let process = Pid::from_raw(i32::from_ne_bytes(native(bytes, at + PID_AT)));
        let identifiers = identifiers(bytes, at + metadata, at + said)?;
        events.push(Event {
            mask,
            process,
            identifiers,
        });
        at += said;
    }
    Ok(events)
}

/// The identifying records between `start` and `end` of `bytes`.
fn identifiers(bytes: &[u8], start: usize, end: usize) -> Result<Vec<Identifier>, Malformed> {
    let mut identifiers = Vec::new();
    let mut at = start;
    while at < end {
        let length = if end - at >= 4 {
            usize::from(u16::from_ne_bytes(native(bytes, at + 2)))
        } else {
            0
        };
        if length < 4 || length > end - at {
            return Err(Malformed::Record { at, length });
        }
        let record = &bytes[at..at + length];
        let identified = match record[0] {
            libc::FAN_EVENT_INFO_TYPE_FID => Some(Identified::File),
            libc::FAN_EVENT_INFO_TYPE_DFID => Some(Identified::Directory),
            libc::FAN_EVENT_INFO_TYPE_DFID_NAME => Some(Identified::Entry),
            libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME => Some(Identified::OldEntry),
            libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME => Some(Identified::NewEntry),
            _ => None,
        };
        if let Some(identified) = identified {
            identifiers
                .push(identifier(record, identified).ok_or(Malformed::Record { at, length })?);
        }
        at += length;
    }
    Ok(identifiers)
}

/// The identifier a record of a known kind holds; none where it is shorter
/// than what it says, or a name has no NUL.
fn identifier(record: &[u8], identified: Identified) -> Option<Identifier> {
    if record.len() < IDENTIFIER {
        return None;
    }
    let filesystem = [
        i32::from_ne_bytes(native(record, 4)),
        i32::from_ne_bytes(native(record, 8)),
    ];
    let handle_length = usize::try_from(u32::from_ne_bytes(native(record, 12))).ok()?;
    let kind = i32::from_ne_bytes(native(record, 16));
    let handle_end = IDENTIFIER.checked_add(handle_length)?;
    let handle = FileHandle::new(kind, record.get(IDENTIFIER..handle_end)?)?;
    let name = match identified {
        Identified::File | Identified::Directory => None,
        Identified::Entry | Identified::OldEntry | Identified::NewEntry => {
            let rest = &record[handle_end..];
            let end = rest.iter().position(|&byte| byte == 0)?;
            Some(rest[..end].to_vec())
        }
    };
    Some(Identifier {
        identified,
        filesystem,
        handle,
        name,
    })
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Pid;
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    use proptest::prelude::{any, prop, proptest};

    use super::{
        Event, EventFlags, Identified, InitFlags, METADATA, Malformed, MarkFlags, PID_AT, VERSION,
    };
    use crate::fs::{FileHandle, Mode, OFlags};

    /// The directory at `path`, opened as a mark and a handle take it.
    fn opened(path: &std::path::Path) -> OwnedFd {
        crate::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("opened")
    }

    /// An identifying record as the kernel writes one, padded to four
    /// bytes.
    fn record(kind: u8, handle: &[u8], name: Option<&[u8]>) -> Vec<u8> {
        let mut record = vec![kind, 0, 0, 0];
        record.extend(7_i32.to_ne_bytes());
        record.extend(9_i32.to_ne_bytes());
        record.extend(u32::try_from(handle.len()).expect("short").to_ne_bytes());
        record.extend(1_i32.to_ne_bytes());
        record.extend(handle);
        if let Some(name) = name {
            record.extend(name);
            record.push(0);
        }
        while record.len() % 4 != 0 {
            record.push(0);
        }
        let length = u16::try_from(record.len()).expect("short").to_ne_bytes();
        record[2..4].copy_from_slice(&length);
        record
    }

    /// An event as the kernel writes one: its metadata, then `records`.
    fn event(mask: EventFlags, records: &[Vec<u8>]) -> Vec<u8> {
        let length = METADATA + records.iter().map(Vec::len).sum::<usize>();
        let mut event = Vec::new();
        event.extend(u32::try_from(length).expect("short").to_ne_bytes());
        event.push(VERSION);
        event.push(0);
        event.extend(u16::try_from(METADATA).expect("short").to_ne_bytes());
        event.extend(mask.bits().to_ne_bytes());
        event.extend((-1_i32).to_ne_bytes());
        event.extend(0_i32.to_ne_bytes());
        for record in records {
            event.extend(record);
        }
        event
    }

    /// An event as a test compares it: its mask, and each record's kind
    /// and name.
    type Told = (EventFlags, Vec<(Identified, Option<Vec<u8>>)>);

    #[test]
    fn a_marked_directory_tells_a_name_made_renamed_and_removed_by_its_handle() {
        let directory = tempfile::tempdir().expect("a directory");
        let fanotify = super::init(
            InitFlags::CLOEXEC
                | InitFlags::NONBLOCK
                | InitFlags::REPORT_DIR_FID
                | InitFlags::REPORT_NAME,
            OFlags::RDONLY | OFlags::CLOEXEC,
        )
        .expect("a group, unprivileged");
        let marked = opened(directory.path());
        super::mark(
            &fanotify,
            MarkFlags::ADD,
            EventFlags::CREATE
                | EventFlags::DELETE
                | EventFlags::RENAME
                | EventFlags::ONDIR
                | EventFlags::EVENT_ON_CHILD,
            &marked,
        )
        .expect("marked");
        let mut buffer = vec![0_u8; 4096];
        assert_eq!(crate::io::read(&fanotify, &mut buffer), Err(Errno::AGAIN));
        std::fs::write(directory.path().join("made"), b"").expect("made");
        std::fs::create_dir(directory.path().join("inner")).expect("made");
        moved(
            Name::path(&directory.path().join("made")),
            Name::path(&directory.path().join("renamed")),
            Existing::Refused,
        )
        .expect("renamed");
        std::fs::remove_file(directory.path().join("renamed")).expect("removed");
        let length = crate::io::read(&fanotify, &mut buffer).expect("told");
        let events = super::read(&buffer[..length]).expect("events");
        let (handle, _) = FileHandle::of(&marked).expect("a handle");
        // The file system is named as statfs(2) names it.
        let filesystem = crate::fs::fstatfs(&marked).expect("its file system").f_fsid;
        assert_ne!(filesystem, [0, 0]);
        let told: Vec<Told> = events
            .iter()
            .map(|event| {
                for identifier in &event.identifiers {
                    assert_eq!(identifier.handle, handle);
                    assert_eq!(identifier.filesystem, filesystem);
                }
                (
                    event.mask,
                    event
                        .identifiers
                        .iter()
                        .map(|identifier| (identifier.identified, identifier.name.clone()))
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            told,
            [
                (
                    EventFlags::CREATE,
                    vec![(Identified::Entry, Some(b"made".to_vec()))]
                ),
                (
                    EventFlags::CREATE | EventFlags::ONDIR,
                    vec![(Identified::Entry, Some(b"inner".to_vec()))]
                ),
                (
                    EventFlags::RENAME,
                    vec![
                        (Identified::OldEntry, Some(b"made".to_vec())),
                        (Identified::NewEntry, Some(b"renamed".to_vec())),
                    ]
                ),
                (
                    EventFlags::DELETE,
                    vec![(Identified::Entry, Some(b"renamed".to_vec()))]
                ),
            ]
        );
    }

    /// Verifies: REQ-SYSCALL-107. Technique: scenario. Oracle: specification.
    /// A marked file's opening and reading are told with the process that
    /// did them, to a group made without privilege where that process is
    /// its own (the kernel tells such a group of others' acts with no
    /// process).
    #[test]
    fn a_marked_file_s_opening_and_reading_are_told_with_this_process() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("read");
        std::fs::write(&file, b"x").expect("written");
        let fanotify = super::init(
            InitFlags::CLOEXEC | InitFlags::NONBLOCK | InitFlags::REPORT_FID,
            OFlags::RDONLY | OFlags::CLOEXEC,
        )
        .expect("a group, unprivileged");
        let marked = crate::fs::open(&file, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
            .expect("opened");
        super::mark(
            &fanotify,
            MarkFlags::ADD,
            EventFlags::ACCESS | EventFlags::OPEN,
            &marked,
        )
        .expect("marked");
        let mut buffer = vec![0_u8; 4096];
        assert_eq!(crate::io::read(&fanotify, &mut buffer), Err(Errno::AGAIN));
        assert_eq!(std::fs::read(&file).expect("read"), b"x");
        let length = crate::io::read(&fanotify, &mut buffer).expect("told");
        let this = crate::process::getpid().ok();
        let told: Vec<(EventFlags, Option<Pid>, Vec<Identified>)> = super::read(&buffer[..length])
            .expect("events")
            .into_iter()
            .map(|event| {
                (
                    event.mask,
                    event.process,
                    event
                        .identifiers
                        .iter()
                        .map(|identifier| identifier.identified)
                        .collect(),
                )
            })
            .collect();
        // The kernel merges a process's events on one file while they wait
        // to be read: the opening and the reading come as one event or two.
        let masks = told
            .iter()
            .fold(EventFlags::empty(), |masks, (mask, ..)| masks | *mask);
        assert_eq!(masks, EventFlags::OPEN | EventFlags::ACCESS, "{told:?}");
        assert!(
            told.iter()
                .all(|(_, process, identified)| *process == this
                    && *identified == [Identified::File]),
            "{told:?}"
        );
    }

    #[test]
    fn a_file_system_s_mark_is_refused_without_the_capability() {
        let directory = tempfile::tempdir().expect("a directory");
        let fanotify = super::init(
            InitFlags::CLOEXEC | InitFlags::REPORT_DIR_FID | InitFlags::REPORT_NAME,
            OFlags::RDONLY | OFlags::CLOEXEC,
        )
        .expect("a group");
        let refused = super::mark(
            &fanotify,
            MarkFlags::ADD | MarkFlags::FILESYSTEM,
            EventFlags::CREATE,
            opened(directory.path()),
        );
        // A test run as root marks it; one run by a person may not.
        let root = crate::process::geteuid().is_root();
        assert_eq!(refused, if root { Ok(()) } else { Err(Errno::PERM) });
    }

    #[test]
    fn every_flag_is_the_kernel_s_bit_for_it() {
        // linux-raw-sys generates no fanotify(7) constants, so the C
        // library's are held to the numbers of the kernel's own header,
        // include/uapi/linux/fanotify.h of Linux 6.12.
        for (ours, theirs) in [
            (InitFlags::CLOEXEC.bits(), 0x0000_0001),
            (InitFlags::NONBLOCK.bits(), 0x0000_0002),
            (InitFlags::REPORT_FID.bits(), 0x0000_0200),
            (InitFlags::REPORT_DIR_FID.bits(), 0x0000_0400),
            (InitFlags::REPORT_NAME.bits(), 0x0000_0800),
            (InitFlags::REPORT_TARGET_FID.bits(), 0x0000_1000),
            (MarkFlags::ADD.bits(), 0x0000_0001),
            (MarkFlags::REMOVE.bits(), 0x0000_0002),
            (MarkFlags::FILESYSTEM.bits(), 0x0000_0100),
        ] {
            assert_eq!(ours, theirs);
        }
        for (ours, theirs) in [
            (EventFlags::ACCESS, 0x0000_0001),
            (EventFlags::OPEN, 0x0000_0020),
            (EventFlags::MODIFY, 0x0000_0002),
            (EventFlags::ATTRIB, 0x0000_0004),
            (EventFlags::CLOSE_WRITE, 0x0000_0008),
            (EventFlags::MOVED_FROM, 0x0000_0040),
            (EventFlags::MOVED_TO, 0x0000_0080),
            (EventFlags::CREATE, 0x0000_0100),
            (EventFlags::DELETE, 0x0000_0200),
            (EventFlags::DELETE_SELF, 0x0000_0400),
            (EventFlags::MOVE_SELF, 0x0000_0800),
            (EventFlags::Q_OVERFLOW, 0x0000_4000),
            (EventFlags::RENAME, 0x1000_0000),
            (EventFlags::ONDIR, 0x4000_0000),
            (EventFlags::EVENT_ON_CHILD, 0x0800_0000),
        ] {
            assert_eq!(ours.bits(), theirs);
        }
        for (ours, theirs) in [
            (libc::FAN_EVENT_INFO_TYPE_FID, 1),
            (libc::FAN_EVENT_INFO_TYPE_DFID_NAME, 2),
            (libc::FAN_EVENT_INFO_TYPE_DFID, 3),
            (libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, 10),
            (libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, 12),
        ] {
            assert_eq!(ours, theirs);
        }
        assert_eq!(
            METADATA,
            std::mem::size_of::<libc::fanotify_event_metadata>()
        );
        assert_eq!(VERSION, libc::FANOTIFY_METADATA_VERSION);
    }

    #[test]
    fn an_event_s_records_are_read_and_one_of_another_kind_is_passed_over() {
        let mut pidfd = vec![libc::FAN_EVENT_INFO_TYPE_PIDFD, 0, 8, 0];
        pidfd.extend(5_i32.to_ne_bytes());
        let bytes = [
            event(
                EventFlags::RENAME,
                &[
                    record(libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, b"one!", Some(b"a")),
                    pidfd,
                    record(
                        libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME,
                        b"two!",
                        Some(b"bc"),
                    ),
                ],
            ),
            event(EventFlags::Q_OVERFLOW, &[]),
            event(
                EventFlags::CREATE,
                &[
                    record(libc::FAN_EVENT_INFO_TYPE_DFID, b"dir!", None),
                    record(libc::FAN_EVENT_INFO_TYPE_FID, b"file", None),
                ],
            ),
        ]
        .concat();
        let events = super::read(&bytes).expect("read");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].mask, EventFlags::RENAME);
        let renamed = &events[0].identifiers;
        assert_eq!(renamed.len(), 2);
        assert_eq!(renamed[0].identified, Identified::OldEntry);
        assert_eq!(renamed[0].name.as_deref(), Some(&b"a"[..]));
        assert_eq!(renamed[0].handle.bytes(), b"one!");
        assert_eq!(renamed[0].handle.kind(), 1);
        assert_eq!(renamed[0].filesystem, [7, 9]);
        assert_eq!(renamed[1].identified, Identified::NewEntry);
        assert_eq!(renamed[1].name.as_deref(), Some(&b"bc"[..]));
        assert_eq!(events[1].mask, EventFlags::Q_OVERFLOW);
        assert_eq!(events[1].identifiers, Vec::new());
        let created = &events[2].identifiers;
        assert_eq!(created[0].identified, Identified::Directory);
        assert_eq!(created[0].name, None);
        assert_eq!(created[1].identified, Identified::File);
        assert_eq!(super::read(&[]), Ok(Vec::new()));
    }

    #[test]
    fn events_passed_on_say_no_process() {
        let first = event(
            EventFlags::CREATE,
            &[record(libc::FAN_EVENT_INFO_TYPE_FID, b"one!", None)],
        );
        let second = first.len();
        let mut bytes = [first, event(EventFlags::Q_OVERFLOW, &[])].concat();
        for at in [PID_AT, second + PID_AT] {
            bytes[at..at + 4].copy_from_slice(&1234_i32.to_ne_bytes());
        }
        let events = super::read(&bytes).expect("read");
        assert!(
            events
                .iter()
                .all(|event| event.process == Pid::from_raw(1234)),
            "{events:?}"
        );
        super::without_pids(&mut bytes).expect("cleared");
        for at in [PID_AT, second + PID_AT] {
            assert_eq!(bytes[at..at + 4], [0; 4]);
        }
        let unsaid: Vec<Event> = events
            .into_iter()
            .map(|event| Event {
                process: None,
                ..event
            })
            .collect();
        assert_eq!(
            super::read(&bytes).expect("read"),
            unsaid,
            "nothing else changed"
        );
        let whole = bytes.len();
        assert_eq!(
            super::without_pids(&mut bytes[..whole - 1]),
            Err(Malformed::Cut {
                at: second,
                said: METADATA,
                left: METADATA - 1
            })
        );
        assert!(matches!(
            super::without_pids(&mut bytes[..3]),
            Err(Malformed::Cut { at: 0, .. })
        ));
        assert_eq!(super::without_pids(&mut []), Ok(()));
    }

    #[test]
    fn bytes_that_are_no_events_are_refused_where_they_stop_being_one() {
        let whole = event(
            EventFlags::CREATE,
            &[record(
                libc::FAN_EVENT_INFO_TYPE_DFID_NAME,
                b"handle",
                Some(b"name"),
            )],
        );
        // Cut short, by any number of bytes.
        for cut in 1..whole.len() {
            assert!(
                matches!(
                    super::read(&whole[..cut]),
                    Err(Malformed::Cut { at: 0, .. } | Malformed::Record { .. })
                ),
                "{cut}"
            );
        }
        // Another version.
        let mut versioned = whole.clone();
        versioned[4] = 2;
        assert_eq!(
            super::read(&versioned),
            Err(Malformed::Version {
                at: 0,
                version: 2,
                expected: VERSION
            })
        );
        // A metadata length shorter than the metadata, and longer than the
        // event.
        let mut short = whole.clone();
        short[6..8].copy_from_slice(&8_u16.to_ne_bytes());
        assert!(matches!(super::read(&short), Err(Malformed::Cut { .. })));
        let mut long = whole.clone();
        long[6..8].copy_from_slice(&u16::MAX.to_ne_bytes());
        assert!(matches!(super::read(&long), Err(Malformed::Cut { .. })));
        // A record whose length runs past its event, or is under its
        // header.
        let mut past = whole.clone();
        past[METADATA + 2..METADATA + 4].copy_from_slice(&200_u16.to_ne_bytes());
        assert_eq!(
            super::read(&past),
            Err(Malformed::Record {
                at: METADATA,
                length: 200
            })
        );
        // Fewer bytes left in the event than a record's header holds.
        let stub = event(
            EventFlags::CREATE,
            &[vec![libc::FAN_EVENT_INFO_TYPE_FID, 0]],
        );
        assert_eq!(
            super::read(&stub),
            Err(Malformed::Record {
                at: METADATA,
                length: 0
            })
        );
        let mut under = whole.clone();
        under[METADATA + 2..METADATA + 4].copy_from_slice(&2_u16.to_ne_bytes());
        assert!(matches!(super::read(&under), Err(Malformed::Record { .. })));
        // A handle longer than its record, longer than any handle, and a
        // name without its NUL.
        let mut handle_past = whole.clone();
        handle_past[METADATA + 12..METADATA + 16].copy_from_slice(&64_u32.to_ne_bytes());
        assert!(matches!(
            super::read(&handle_past),
            Err(Malformed::Record { .. })
        ));
        let mut unnamed = event(
            EventFlags::CREATE,
            &[record(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, b"handle", None)],
        );
        let end = unnamed.len();
        unnamed[end - 2..].fill(b'x');
        assert!(matches!(
            super::read(&unnamed),
            Err(Malformed::Record { .. })
        ));
        let mut headless = event(
            EventFlags::CREATE,
            &[vec![libc::FAN_EVENT_INFO_TYPE_FID, 0, 8, 0, 0, 0, 0, 0]],
        );
        assert!(matches!(
            super::read(&headless),
            Err(Malformed::Record { .. })
        ));
        headless.clear();
        let longest = record(
            libc::FAN_EVENT_INFO_TYPE_FID,
            &[0; FileHandle::LONGEST + 4],
            None,
        );
        assert!(matches!(
            super::read(&event(EventFlags::CREATE, &[longest])),
            Err(Malformed::Record { .. })
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_are_events_or_refused_without_a_panic(
            bytes in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            if let Ok(events) = super::read(&bytes) {
                for event in events {
                    for identifier in event.identifiers {
                        assert!(identifier.handle.bytes().len() <= FileHandle::LONGEST);
                    }
                }
            }
        }

        #[test]
        fn events_as_the_kernel_writes_them_are_read_back(
            names in prop::collection::vec(prop::collection::vec(1_u8..=255, 1..32), 0..8)
        ) {
            let bytes: Vec<u8> = names
                .iter()
                .flat_map(|name| {
                    event(
                        EventFlags::CREATE,
                        &[record(libc::FAN_EVENT_INFO_TYPE_DFID_NAME, b"handle", Some(name))],
                    )
                })
                .collect();
            let read: Vec<Vec<u8>> = super::read(&bytes)
                .expect("events")
                .into_iter()
                .filter_map(|event| event.identifiers.into_iter().next()?.name)
                .collect();
            assert_eq!(read, names);
        }
    }
}

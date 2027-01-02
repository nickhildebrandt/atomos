// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! fanotify(7): what happens to the files of a file system, told through a
//! descriptor -- by the handle of the file, or of the directory a name is
//! in and the name.
//!
//! A group made here always reports file identifiers (`FAN_REPORT_FID`):
//! its events carry no descriptor (`FAN_NOFD`). The other mode, in which
//! each event carries a descriptor open on its file that the reader must
//! close -- one leaked for every event a reader passes over -- cannot be
//! asked for: [`InitFlags`] has no word for it, and [`init`] adds the flag
//! whatever it is given. The reader ([`read`]) reads such events alone,
//! and refuses one that carries a descriptor.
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
use crate::malformed::{Malformed, field, offset};
use crate::raw;

bitflags! {
    /// `FAN_*` of `fanotify_init(2)`: how the descriptor is made and what an
    /// event reports beside its file's handle. A notification group
    /// (`FAN_CLASS_NOTIF`) is the kernel's nought and needs no flag;
    /// `FAN_REPORT_FID`, an event naming its file by a handle, is no flag
    /// here, as [`init`] always asks it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct InitFlags: u32 {
        /// `FAN_NONBLOCK`: a read waits for nothing.
        const NONBLOCK = libc::FAN_NONBLOCK;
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

/// `fanotify_init(2)`: a notification group that reports file identifiers,
/// the descriptor its events are read from, with `flags` besides; closed when the process executes a program, whatever `flags` say
/// (`FAN_CLOEXEC`).
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for flags only
/// `CAP_SYS_ADMIN` may ask, [`Errno::INVAL`] for a combination it does
/// not take -- [`InitFlags::REPORT_NAME`] without
/// [`InitFlags::REPORT_DIR_FID`].
pub fn init(flags: InitFlags) -> Result<OwnedFd, Errno> {
    raw::fs::fanotify_init(requested(flags), EVENT_FILE_FLAGS)
}

/// The flags `fanotify_init(2)` is called with for `flags`: those
/// [`InitFlags`] names, `FAN_REPORT_FID`, and `FAN_CLOEXEC`.
const fn requested(flags: InitFlags) -> u32 {
    flags.intersection(InitFlags::all()).bits() | libc::FAN_REPORT_FID | libc::FAN_CLOEXEC
}

/// `event_f_flags` of `fanotify_init(2)`: how the file an event carries is
/// opened. A group that reports identifiers opens none; the kernel checks
/// the access mode all the same, and is told read-only.
const EVENT_FILE_FLAGS: u32 = OFlags::RDONLY.bits() | libc::O_CLOEXEC.cast_unsigned();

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
    /// them; a record of another kind is passed over, but for one that
    /// carries a process's descriptor (`FAN_EVENT_INFO_TYPE_PIDFD`), which
    /// is refused.
    pub identifiers: Vec<Identifier>,
}

/// `FANOTIFY_METADATA_VERSION`.
const VERSION: u8 = 3;

/// `struct fanotify_event_metadata`: its length, where its fields are --
/// `event_len`, `vers`, `metadata_len`, `mask`, `fd` and `pid`.
const METADATA: usize = 24;
const EVENT_LENGTH_AT: usize = 0;
const VERSION_AT: usize = 4;
const METADATA_LENGTH_AT: usize = 6;
const MASK_AT: usize = 8;
const FD_AT: usize = 16;
const PID_AT: usize = 20;
const PID_END: usize = PID_AT + 4;

/// `struct fanotify_event_info_header`: its length, where its `info_type`
/// and its `len` are.
const INFO_HEADER: usize = 4;
const INFO_TYPE_AT: usize = 0;
const INFO_LENGTH_AT: usize = 2;

/// `struct fanotify_event_info_fid`: where its `fsid` is, and its `handle`,
/// a `struct file_handle` -- `handle_bytes`, `handle_type`, then the
/// handle's bytes, `f_handle`.
const FSID_AT: usize = 4;
const FSID_SECOND_AT: usize = FSID_AT + 4;
const HANDLE_AT: usize = 12;
const HANDLE_BYTES_AT: usize = HANDLE_AT;
const HANDLE_TYPE_AT: usize = HANDLE_AT + 4;

/// The fixed part of `struct fanotify_event_info_fid`, before the handle's
/// bytes.
const IDENTIFIER: usize = HANDLE_AT + 8;

/// `bytes`, events as a read of a fanotify descriptor returns them, with
/// each event's process cleared to 0: what a group made with privilege
/// tells of who did a thing, which whoever it passes the events on to may
/// not learn -- as the kernel tells a group made without it of others'
/// acts. The bytes are walked as [`read`] walks them, so what it refuses
/// is refused here too.
///
/// # Errors
///
/// [`Malformed`] where [`read`] refuses the bytes; none of their
/// processes is then cleared.
pub fn without_pids(bytes: &mut [u8]) -> Result<(), Malformed> {
    for (at, _) in walked(bytes)? {
        bytes
            .get_mut(at..)
            .and_then(|event| event.get_mut(PID_AT..PID_END))
            .into_iter()
            .for_each(|process| process.fill(0));
    }
    Ok(())
}

/// The events in `bytes`, as a read of a fanotify descriptor returns them:
/// whole events of a group that reports file identifiers, one after
/// another.
///
/// # Errors
///
/// [`Malformed`] where an event is cut off, says a length shorter than its
/// metadata or a metadata length that is none, is of another metadata
/// version, carries a descriptor, or holds a record that runs past it.
pub fn read(bytes: &[u8]) -> Result<Vec<Event>, Malformed> {
    Ok(walked(bytes)?.into_iter().map(|(_, event)| event).collect())
}

/// The events in `bytes`, each with where it starts: the one walk of a
/// read's bytes, which [`read`] and [`without_pids`] take.
fn walked(bytes: &[u8]) -> Result<Vec<(usize, Event)>, Malformed> {
    let mut events = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let at = offset(bytes, rest);
        let left = rest.len();
        let Some(metadata) = rest.first_chunk::<METADATA>() else {
            return Err(Malformed::Header {
                at,
                header: METADATA,
                left,
            });
        };
        let said = usize::try_from(u32::from_ne_bytes(field::<EVENT_LENGTH_AT, 4, METADATA>(
            metadata,
        )))
        .unwrap_or(usize::MAX);
        let Some((event, after)) = rest.split_at_checked(said) else {
            return Err(Malformed::Cut { at, said, left });
        };
        let metadata_length =
            usize::from(u16::from_ne_bytes(
                field::<METADATA_LENGTH_AT, 2, METADATA>(metadata),
            ));
        let records = event
            .get(metadata_length..)
            .filter(|_| said >= METADATA && metadata_length >= METADATA)
            .ok_or(Malformed::Record { at, length: said })?;
        let [version] = field::<VERSION_AT, 1, METADATA>(metadata);
        if version != VERSION {
            return Err(Malformed::Version {
                at,
                version,
                expected: VERSION,
            });
        }
        let descriptor = i32::from_ne_bytes(field::<FD_AT, 4, METADATA>(metadata));
        if descriptor != libc::FAN_NOFD {
            return Err(Malformed::Descriptor { at, descriptor });
        }
        let mask = EventFlags::from_bits_retain(u64::from_ne_bytes(field::<MASK_AT, 8, METADATA>(
            metadata,
        )));
        let process = Pid::from_raw(i32::from_ne_bytes(field::<PID_AT, 4, METADATA>(metadata)));
        let identifiers = identifiers(bytes, records)?;
        events.push((
            at,
            Event {
                mask,
                process,
                identifiers,
            },
        ));
        rest = after;
    }
    Ok(events)
}

/// The identifying records `records`, an event's after its metadata, of
/// the bytes `whole` a read returned.
fn identifiers(whole: &[u8], records: &[u8]) -> Result<Vec<Identifier>, Malformed> {
    let mut identifiers = Vec::new();
    let mut rest = records;
    while !rest.is_empty() {
        let at = offset(whole, rest);
        let left = rest.len();
        let Some(header) = rest.first_chunk::<INFO_HEADER>() else {
            return Err(Malformed::Header {
                at,
                header: INFO_HEADER,
                left,
            });
        };
        let length = usize::from(u16::from_ne_bytes(field::<INFO_LENGTH_AT, 2, INFO_HEADER>(
            header,
        )));
        let (record, after) = rest
            .split_at_checked(length)
            .filter(|_| length >= INFO_HEADER)
            .ok_or(Malformed::Record { at, length })?;
        let [kind] = field::<INFO_TYPE_AT, 1, INFO_HEADER>(header);
        if kind == libc::FAN_EVENT_INFO_TYPE_PIDFD {
            // A process's descriptor the kernel opened for the reader, which
            // no group made here asks for (`FAN_REPORT_PIDFD`): refused as
            // the event's own descriptor is.
            let descriptor = record
                .get(INFO_HEADER..)
                .and_then(<[u8]>::first_chunk::<4>)
                .map(|bytes| i32::from_ne_bytes(*bytes))
                .ok_or(Malformed::Record { at, length })?;
            return Err(Malformed::Descriptor { at, descriptor });
        }
        let identified = match kind {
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
        rest = after;
    }
    Ok(identifiers)
}

/// The identifier a record of a known kind holds; none where it is shorter
/// than what it says, or a name has no NUL.
fn identifier(record: &[u8], identified: Identified) -> Option<Identifier> {
    let (fixed, rest) = record.split_first_chunk::<IDENTIFIER>()?;
    let filesystem = [
        i32::from_ne_bytes(field::<FSID_AT, 4, IDENTIFIER>(fixed)),
        i32::from_ne_bytes(field::<FSID_SECOND_AT, 4, IDENTIFIER>(fixed)),
    ];
    let handle_length = usize::try_from(u32::from_ne_bytes(
        field::<HANDLE_BYTES_AT, 4, IDENTIFIER>(fixed),
    ))
    .ok()?;
    let kind = i32::from_ne_bytes(field::<HANDLE_TYPE_AT, 4, IDENTIFIER>(fixed));
    let (handle, after) = rest.split_at_checked(handle_length)?;
    let handle = FileHandle::new(kind, handle)?;
    let name = match identified {
        Identified::File | Identified::Directory => None,
        Identified::Entry | Identified::OldEntry | Identified::NewEntry => Some(
            after
                .split(|&byte| byte == 0)
                .next()
                .filter(|name| name.len() < after.len())?
                .to_vec(),
        ),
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
        EVENT_LENGTH_AT, Event, EventFlags, FD_AT, FSID_AT, HANDLE_AT, HANDLE_BYTES_AT,
        HANDLE_TYPE_AT, IDENTIFIER, INFO_HEADER, INFO_LENGTH_AT, INFO_TYPE_AT, Identified,
        InitFlags, MASK_AT, METADATA, METADATA_LENGTH_AT, Malformed, MarkFlags, PID_AT, VERSION,
        VERSION_AT,
    };
    use crate::fs::{FileHandle, Mode, OFlags};

    /// The directory at `path`, opened as a mark and a handle take it.
    fn opened(path: &std::path::Path) -> OwnedFd {
        crate::fs::open(path, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).expect("opened")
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

    /// Technique: scenario (a name made, a directory made, a rename, a
    /// removal). Oracle: observation -- the kernel's events of a real
    /// group, each event's `fd` `FAN_NOFD` as fanotify(7) says of a group
    /// that reports identifiers, its handles `name_to_handle_at(2)`'s and
    /// its file system statfs(2)'s.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the call's own tests make its group (ci/owners.tsv)"
    )]
    fn a_marked_directory_tells_a_name_made_renamed_and_removed_by_its_handle() {
        let directory = tempfile::tempdir().expect("a directory");
        let fanotify = crate::fs::fanotify::init(
            InitFlags::NONBLOCK | InitFlags::REPORT_DIR_FID | InitFlags::REPORT_NAME,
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
        // Each event the kernel wrote, walked by its own length, carries no
        // descriptor: the group reports identifiers.
        let mut at = 0;
        while at < length {
            let field = |offset: usize| -> [u8; 4] {
                buffer[at + offset..at + offset + 4]
                    .try_into()
                    .expect("four bytes")
            };
            assert_eq!(i32::from_ne_bytes(field(FD_AT)), libc::FAN_NOFD, "{at}");
            at += usize::try_from(u32::from_ne_bytes(field(0))).expect("small");
        }
        assert_eq!(at, length);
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
    #[expect(
        clippy::disallowed_methods,
        reason = "the call's own tests make its group (ci/owners.tsv)"
    )]
    fn a_marked_file_s_opening_and_reading_are_told_with_this_process() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("read");
        std::fs::write(&file, b"x").expect("written");
        let fanotify =
            crate::fs::fanotify::init(InitFlags::NONBLOCK).expect("a group, unprivileged");
        let marked = crate::fs::open(&file, OFlags::RDONLY, Mode::empty()).expect("opened");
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

    /// Technique: partition (run as root, run by a person). Oracle:
    /// specification -- `fanotify_mark(2)`: `FAN_MARK_FILESYSTEM` needs
    /// `CAP_SYS_ADMIN`, `EPERM` without it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the call's own tests make its group (ci/owners.tsv)"
    )]
    fn a_file_system_s_mark_is_refused_without_the_capability() {
        let directory = tempfile::tempdir().expect("a directory");
        let fanotify =
            crate::fs::fanotify::init(InitFlags::REPORT_DIR_FID | InitFlags::REPORT_NAME)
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

    /// Technique: partition (each flag). Oracle: specification -- the
    /// numbers of include/uapi/linux/fanotify.h of Linux 6.12.
    #[test]
    fn every_flag_is_the_kernel_s_bit_for_it() {
        // linux-raw-sys generates no fanotify(7) constants, so the C
        // library's are held to the numbers of the kernel's own header,
        // include/uapi/linux/fanotify.h of Linux 6.12.
        for (ours, theirs) in [
            (libc::FAN_CLOEXEC, 0x0000_0001),
            (InitFlags::NONBLOCK.bits(), 0x0000_0002),
            (libc::FAN_REPORT_FID, 0x0000_0200),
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
        assert_eq!(VERSION, libc::FANOTIFY_METADATA_VERSION);
        assert_eq!(libc::FAN_NOFD, -1);
    }

    /// Technique: exhaustive (every set of the named flags) and partition
    /// (bits no flag names: all of them, and `FAN_REPORT_PIDFD`, which
    /// would add a descriptor to every event). Oracle: specification --
    /// `fanotify_init(2)`: with `FAN_REPORT_FID` an event names its file by a
    /// handle and its `fd` is `FAN_NOFD`, the mode that carries none; and
    /// `FAN_CLOEXEC`, which no flag of the set can leave out.
    #[test]
    fn every_group_is_asked_to_report_file_identifiers_whatever_it_is_given() {
        let named: Vec<InitFlags> = InitFlags::all().iter().collect();
        assert_eq!(named.len(), 4);
        for set in 0..1_u32 << named.len() {
            let flags = named
                .iter()
                .enumerate()
                .filter(|&(index, _)| set & (1 << index) != 0)
                .fold(InitFlags::empty(), |flags, (_, &flag)| flags | flag);
            assert_eq!(
                super::requested(flags),
                flags.bits() | libc::FAN_REPORT_FID | libc::FAN_CLOEXEC,
                "{flags:?}"
            );
        }
        for unnamed in [u32::MAX, libc::FAN_REPORT_PIDFD] {
            let flags = InitFlags::from_bits_retain(unnamed);
            assert_eq!(
                super::requested(flags),
                (InitFlags::all().bits() & unnamed) | libc::FAN_REPORT_FID | libc::FAN_CLOEXEC,
                "{unnamed:#x}"
            );
        }
    }

    /// Technique: partition (each field the reader reads). Oracle:
    /// reference -- the C library's declarations of `struct
    /// fanotify_event_metadata`, `struct fanotify_event_info_header`,
    /// `struct fanotify_event_info_fid` and `struct file_handle`, and the
    /// offsets of include/uapi/linux/fanotify.h they follow (linux-raw-sys
    /// generates none of fanotify's).
    #[test]
    fn the_offsets_read_are_the_kernel_s_fanotify_structures() {
        use std::mem::{offset_of, size_of};

        use libc::{
            fanotify_event_info_fid, fanotify_event_info_header, fanotify_event_metadata,
            file_handle,
        };

        assert_eq!(size_of::<fanotify_event_metadata>(), METADATA);
        for (ours, theirs, kernel) in [
            (
                EVENT_LENGTH_AT,
                offset_of!(fanotify_event_metadata, event_len),
                0,
            ),
            (VERSION_AT, offset_of!(fanotify_event_metadata, vers), 4),
            (
                VERSION_AT + 1,
                offset_of!(fanotify_event_metadata, reserved),
                5,
            ),
            (
                METADATA_LENGTH_AT,
                offset_of!(fanotify_event_metadata, metadata_len),
                6,
            ),
            (MASK_AT, offset_of!(fanotify_event_metadata, mask), 8),
            (FD_AT, offset_of!(fanotify_event_metadata, fd), 16),
            (PID_AT, offset_of!(fanotify_event_metadata, pid), 20),
            (INFO_HEADER, size_of::<fanotify_event_info_header>(), 4),
            (
                INFO_TYPE_AT,
                offset_of!(fanotify_event_info_header, info_type),
                0,
            ),
            (
                INFO_LENGTH_AT,
                offset_of!(fanotify_event_info_header, len),
                2,
            ),
            (FSID_AT, offset_of!(fanotify_event_info_fid, fsid), 4),
            (HANDLE_AT, offset_of!(fanotify_event_info_fid, handle), 12),
            (
                HANDLE_BYTES_AT - HANDLE_AT,
                offset_of!(file_handle, handle_bytes),
                0,
            ),
            (
                HANDLE_TYPE_AT - HANDLE_AT,
                offset_of!(file_handle, handle_type),
                4,
            ),
            (IDENTIFIER - HANDLE_AT, offset_of!(file_handle, f_handle), 8),
        ] {
            assert_eq!((ours, theirs), (kernel, kernel));
        }
    }

    /// Technique: partition (each kind of identifying record, one of
    /// another kind, one that carries a descriptor, an event without
    /// records, no bytes). Oracle: specification -- fanotify(7)'s
    /// information records, `FAN_EVENT_INFO_TYPE_*`, and
    /// `struct fanotify_event_info_error` and `_pidfd` of the UAPI header.
    #[test]
    fn an_event_s_records_are_read_and_one_of_another_kind_is_passed_over() {
        // `FAN_EVENT_INFO_TYPE_ERROR`: the header, an error and a count.
        let mut error = vec![libc::FAN_EVENT_INFO_TYPE_ERROR, 0, 12, 0];
        error.extend(5_i32.to_ne_bytes());
        error.extend(1_u32.to_ne_bytes());
        let bytes = [
            event(
                EventFlags::RENAME,
                &[
                    record(libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, b"one!", Some(b"a")),
                    error,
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
        assert_eq!(renamed[0].handle.kind, 1);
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
        // A process's descriptor, which no group made here asks for, and
        // one cut before its number.
        let mut pidfd = vec![libc::FAN_EVENT_INFO_TYPE_PIDFD, 0, 8, 0];
        pidfd.extend(5_i32.to_ne_bytes());
        assert_eq!(
            super::read(&event(EventFlags::CREATE, &[pidfd])),
            Err(Malformed::Descriptor {
                at: METADATA,
                descriptor: 5
            })
        );
        let cut = vec![libc::FAN_EVENT_INFO_TYPE_PIDFD, 0, 4, 0];
        assert_eq!(
            super::read(&event(EventFlags::CREATE, &[cut])),
            Err(Malformed::Record {
                at: METADATA,
                length: 4
            })
        );
    }

    /// Technique: metamorphic (clearing the processes changes nothing else
    /// the reader reads) and boundary (cut in the metadata, cut after it).
    /// Oracle: relation, and specification -- fanotify(7)'s
    /// `struct fanotify_event_metadata`, `pid` at its byte 20.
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
            Err(Malformed::Header {
                at: second,
                header: METADATA,
                left: METADATA - 1
            })
        );
        assert_eq!(
            super::without_pids(&mut bytes[..=second]),
            Err(Malformed::Header {
                at: second,
                header: METADATA,
                left: 1
            })
        );
        assert_eq!(
            super::without_pids(&mut bytes[..second - 1]),
            Err(Malformed::Cut {
                at: 0,
                said: second,
                left: second - 1
            })
        );
        assert_eq!(super::without_pids(&mut []), Ok(()));
    }

    /// Technique: partition (each way [`super::read`] refuses an event
    /// that a walk of the lengths alone passed: a metadata length past the
    /// event, another version, an information record of no length).
    /// Oracle: specification -- fanotify(7)'s `struct
    /// fanotify_event_metadata` and `struct fanotify_event_info_header` --
    /// and the relation that processes are cleared in bytes read as events
    /// alone, refused with the reader's own refusal.
    ///
    /// Verifies: REQ-SYSCALL-92
    #[test]
    fn processes_are_cleared_only_in_bytes_read_as_events() {
        let whole = entry_event();
        let mut metadata_past = whole.clone();
        let past = u16::try_from(whole.len() + 1).expect("a short event");
        metadata_past[METADATA_LENGTH_AT..METADATA_LENGTH_AT + 2]
            .copy_from_slice(&past.to_ne_bytes());
        let mut versioned = whole.clone();
        versioned[VERSION_AT] = 2;
        let mut empty_record = whole.clone();
        empty_record[METADATA + INFO_LENGTH_AT..METADATA + INFO_LENGTH_AT + 2]
            .copy_from_slice(&0_u16.to_ne_bytes());
        for mut malformed in [metadata_past, versioned, empty_record] {
            malformed[PID_AT..PID_AT + 4].copy_from_slice(&1234_i32.to_ne_bytes());
            let refused = super::read(&malformed).expect_err("refused");
            let mut cleared = malformed.clone();
            assert_eq!(super::without_pids(&mut cleared), Err(refused));
            assert_eq!(cleared, malformed, "nothing cleared");
        }
    }

    /// An event of one entry's record, as the kernel writes one.
    fn entry_event() -> Vec<u8> {
        event(
            EventFlags::CREATE,
            &[record(
                libc::FAN_EVENT_INFO_TYPE_DFID_NAME,
                b"handle",
                Some(b"name"),
            )],
        )
    }

    /// Technique: partition (every way bytes stop being an event's
    /// metadata) and boundary (every length the event is cut to). Oracle:
    /// specification -- fanotify(7): `event_len` is the length of the
    /// event, metadata and records, `metadata_len` that of the metadata,
    /// `vers` `FANOTIFY_METADATA_VERSION`, and `fd` `FAN_NOFD` in a group
    /// that reports identifiers.
    #[test]
    fn bytes_that_are_no_events_are_refused_where_they_stop_being_one() {
        let whole = entry_event();
        // Cut short, by any number of bytes: in its metadata, or after.
        for cut in 1..whole.len() {
            let expected = if cut < METADATA {
                Malformed::Header {
                    at: 0,
                    header: METADATA,
                    left: cut,
                }
            } else {
                Malformed::Cut {
                    at: 0,
                    said: whole.len(),
                    left: cut,
                }
            };
            assert_eq!(super::read(&whole[..cut]), Err(expected), "{cut}");
        }
        // Another version.
        let mut versioned = whole.clone();
        versioned[VERSION_AT] = 2;
        assert_eq!(
            super::read(&versioned),
            Err(Malformed::Version {
                at: 0,
                version: 2,
                expected: VERSION
            })
        );
        // A descriptor, which an event of a group that reports identifiers
        // never carries.
        let mut opened = whole.clone();
        opened[FD_AT..FD_AT + 4].copy_from_slice(&5_i32.to_ne_bytes());
        assert_eq!(
            super::read(&opened),
            Err(Malformed::Descriptor {
                at: 0,
                descriptor: 5
            })
        );
        // An event length shorter than the metadata, and a metadata length
        // shorter than the metadata and longer than the event.
        let mut under = whole.clone();
        under[EVENT_LENGTH_AT..EVENT_LENGTH_AT + 4]
            .copy_from_slice(&u32::try_from(METADATA - 1).expect("small").to_ne_bytes());
        assert_eq!(
            super::read(&under),
            Err(Malformed::Record {
                at: 0,
                length: METADATA - 1
            })
        );
        for metadata in [8, u16::MAX] {
            let mut said = whole.clone();
            said[METADATA_LENGTH_AT..METADATA_LENGTH_AT + 2]
                .copy_from_slice(&metadata.to_ne_bytes());
            assert_eq!(
                super::read(&said),
                Err(Malformed::Record {
                    at: 0,
                    length: whole.len()
                }),
                "{metadata}"
            );
        }
    }

    /// Technique: partition (every way bytes stop being an identifying
    /// record) and boundary (a record's header cut, a handle one longer
    /// than any). Oracle: specification -- fanotify(7): each information
    /// record's header says its length, `struct fanotify_event_info_fid`
    /// holds a `struct file_handle` of at most `MAX_HANDLE_SZ` bytes, and
    /// an entry's name ends with a NUL.
    #[test]
    fn records_that_are_no_identifiers_are_refused_where_they_stop_being_one() {
        let whole = entry_event();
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
            Err(Malformed::Header {
                at: METADATA,
                header: INFO_HEADER,
                left: 2
            })
        );
        let mut headerless = whole.clone();
        headerless[METADATA + 2..METADATA + 4].copy_from_slice(&2_u16.to_ne_bytes());
        assert_eq!(
            super::read(&headerless),
            Err(Malformed::Record {
                at: METADATA,
                length: 2
            })
        );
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
        /// Technique: property (any bytes). Oracle: invariant -- no panic,
        /// and no handle longer than `MAX_HANDLE_SZ`.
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

        /// Technique: property (any names). Oracle: relation -- events
        /// written as the kernel writes them are read back as the names
        /// written.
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

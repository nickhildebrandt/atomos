// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A control group's `cgroup.events` watched: the file held open, which the
//! kernel marks each time the group empties or fills, freezes or thaws, and
//! read again through the descriptor watched -- the read takes the mark --
//! by atomos-syscall-process's one reader of it, and told whole.
//!
//! The kernel says a change as `POLLPRI` and `POLLERR` together
//! (`kernfs_generic_poll`) until the file is read again through the open
//! file that was told it; the file is always readable, so it is waited for
//! as a [`Generic`] of priority ([`Generic::priority`]), and what it has to
//! read does not wake the loop. A group removed leaves its file marked for
//! good: the read then fails, told to the callback, whose holder takes the
//! watch out of the loop.

use std::convert::Infallible;
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::control_group::group_events::{self, GroupEvents};
use atomos_syscall_process::control_group::{self, Group};

use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Generic, Poll, PostAction, Readiness};

/// The most a `cgroup.events` says: two lines of a key and one digit, with
/// room for the keys a later kernel adds.
const LONGEST: usize = 4096;

/// A control group's `cgroup.events`, watched as a source of the loop: its
/// callback is handed what the file says (or why it could not be read, a
/// change told all the same) each time the kernel marks it changed -- the
/// group emptied or filled, froze or thawed --, as systemd waits for a
/// unit's group to empty.
///
/// Made before the file is first read ([`GroupWatch::now`]), it misses no
/// change: the kernel marks each change since the open file last read it.
#[derive(Debug)]
pub struct GroupWatch {
    /// The group's `cgroup.events`, open, in the loop's epoll set.
    events: Generic<Rc<File>, Infallible>,
    /// The same open file, read where the kernel marked it.
    file: Rc<File>,
    /// Its path, which an error names.
    path: PathBuf,
}

impl GroupWatch {
    /// `group`'s `cgroup.events` watched, from now on.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `open` where the group is gone or is no group
    /// of the unified hierarchy.
    pub fn new(group: &Group) -> Result<Self, Error> {
        let path = group.events_file();
        let file = atomos_syscall::fs::open(&path, OFlags::RDONLY, Mode::empty())
            .map_err(Error::kernel("open"))?;
        let file = Rc::new(File::from(file));
        Ok(Self {
            events: Generic::priority(Rc::clone(&file)),
            file,
            path,
        })
    }

    /// What the file says now, read through the descriptor watched: the
    /// mark a change left on it taken.
    ///
    /// # Errors
    ///
    /// [`control_group::Error::Io`] where it cannot be read -- the group
    /// gone --, [`control_group::Error::GroupEventsUnread`] where it says
    /// nothing the reader takes.
    pub fn now(&self) -> Result<GroupEvents, control_group::Error> {
        read(&self.file, &self.path)
    }
}

/// What `file` says from its start, as a `cgroup.events`; `path` names it
/// in an error.
fn read(file: &File, path: &Path) -> Result<GroupEvents, control_group::Error> {
    let failed = |source| control_group::Error::Io {
        path: path.to_path_buf(),
        what: "read",
        source,
    };
    let mut said = vec![0; LONGEST + 1];
    let mut length = 0;
    loop {
        let more = file
            .read_at(
                said.get_mut(length..).unwrap_or_default(),
                u64::try_from(length).unwrap_or(u64::MAX),
            )
            .map_err(failed)?;
        if more == 0 {
            break;
        }
        length += more;
        if length > LONGEST {
            return Err(failed(std::io::ErrorKind::FileTooLarge.into()));
        }
    }
    said.truncate(length);
    let text = String::from_utf8(said).map_err(|_| control_group::Error::Unread {
        path: path.to_path_buf(),
        why: "it is no UTF-8".to_owned(),
    })?;
    group_events::read(&text).map_err(|source| control_group::Error::GroupEventsUnread {
        path: path.to_path_buf(),
        source,
    })
}

impl EventSource for GroupWatch {
    /// What the file says after a change, or why it could not be read then
    /// -- the group gone, whose holder takes the watch out of the loop.
    type Event = Result<GroupEvents, control_group::Error>;
    type Ret = ();
    type Error = Infallible;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, Infallible>
    where
        C: FnMut(Result<GroupEvents, control_group::Error>),
    {
        let (file, path) = (&self.file, &self.path);
        self.events.process_events(readiness, token, |_| {
            callback(read(file, path));
            Ok(PostAction::Continue)
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.events.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.events.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.events.unregister(poll)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use atomos_syscall_process::control_group::Group;
    use atomos_syscall_process::control_group::group_events::GroupEvents;

    use super::GroupWatch;
    use crate::token::Token;
    use crate::{EventSource as _, PostAction, Readiness};

    /// Verifies: REQ-WATCH-13. Technique: state-transition. Oracle:
    /// observation. A group's file, laid as the kernel writes it, is read
    /// through the descriptor watched, each time anew from its start, and
    /// another's token hands nothing. Whether the kernel wakes it is the
    /// test kit's, whose groups a test releases through it
    /// (`atomos_testkit::run`): a file of a test's own is never marked, and
    /// epoll refuses to watch a regular file.
    #[test]
    fn a_group_s_events_are_read_through_the_descriptor_watched() {
        let group = tempfile::tempdir().expect("a directory");
        let events = group.path().join("cgroup.events");
        std::fs::write(&events, "populated 1\nfrozen 0\n").expect("written");
        let mut watch = GroupWatch::new(&Group::at(group.path())).expect("watched");
        assert!(format!("{watch:?}").starts_with("GroupWatch"));
        assert_eq!(
            watch.now().ok(),
            Some(GroupEvents {
                populated: true,
                frozen: false,
            })
        );
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&events)
            .expect("opened");
        file.write_all_at(b"populated 0\nfrozen 1\n", 0)
            .expect("written");
        assert_eq!(
            watch.now().ok(),
            Some(GroupEvents {
                populated: false,
                frozen: true,
            })
        );
        file.set_len(0).expect("emptied");
        assert!(watch.now().is_err());
        let mut told = 0;
        let others = watch.process_events(Readiness::EMPTY, Token::first(1, 0), |_| told += 1);
        assert_eq!((others.ok(), told), (Some(PostAction::Continue), 0));
    }

    /// Verifies: REQ-WATCH-9. Technique: partition. Oracle: specification.
    /// A group that is not there is refused with the call that refused it.
    #[test]
    fn a_group_that_is_not_there_is_refused_by_its_open() {
        let group = tempfile::tempdir().expect("a directory");
        let refused = GroupWatch::new(&Group::at(group.path().join("gone")));
        assert!(
            refused
                .as_ref()
                .is_err_and(|error| error.to_string().contains("open")),
            "{refused:?}"
        );
    }
}

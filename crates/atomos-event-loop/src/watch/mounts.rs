// SPDX-License-Identifier: Apache-2.0

//! The mount table watched: `proc_pid_mountinfo(5)` held open, which the
//! kernel marks each time a mount of the process's mount namespace comes,
//! goes or changes, and the table read again by atomos-mounts' one reader
//! and told whole.
//!
//! The kernel says a change as `POLLPRI` and `POLLERR` together, once to
//! each open file of the table (`mounts_poll`, since Linux 2.6.15); epoll
//! tells a failure of every descriptor it watches unasked, so the table is
//! waited for as a [`Generic`] that is told its hang-up or failure alone,
//! and what it has to read -- always the table -- does not wake the loop.

use std::convert::Infallible;
use std::os::fd::OwnedFd;

use atomos_mounts::Mount;
use atomos_syscall::fs::{Mode, OFlags};

use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Generic, Poll, PostAction, Readiness};

/// The mount table of the calling process's mount namespace, watched as a
/// source of the loop: its callback is handed the table (or why it could
/// not be read, a change told all the same), whole and as the
/// kernel says it now, each time it changed -- a disk mounted or
/// unmounted, a mount's options changed -- as GLib's `GUnixMountMonitor`
/// told Files' places.
///
/// Made before the table is first read, it misses no change: the kernel
/// counts the changes since the file was opened.
///
/// The table is `/proc/self`'s: of the mount namespace the process's main
/// thread is in, which is every thread's but where one unshared its own
/// (`unshare(CLONE_NEWNS)` on a thread of its own) -- a thread watches its
/// own namespace's by being the main one, or by opening the table of
/// `/proc/thread-self` itself.
#[derive(Debug)]
pub struct MountWatch {
    /// `/proc/self/mountinfo`, open, in the loop's epoll set.
    table: Generic<OwnedFd, Infallible>,
}

impl MountWatch {
    /// The mount table watched, from now on.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `open` where the process has no `/proc` to
    /// open the table in.
    pub fn new() -> Result<Self, Error> {
        let table = atomos_syscall::fs::open(
            atomos_mounts::MOUNTINFO,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(Error::kernel("open"))?;
        Ok(Self {
            table: Generic::hang_up(table),
        })
    }
}

impl EventSource for MountWatch {
    /// The table as the kernel says it after a change, or why it could
    /// not be read then -- the descriptors of the process all taken, a
    /// line atomos-mounts refuses: the change is told either way, and the
    /// loop goes on, as a passing state of the system never ends it.
    type Event = Result<Vec<Mount>, atomos_mounts::Error>;
    type Ret = ();
    type Error = Infallible;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, Infallible>
    where
        C: FnMut(Result<Vec<Mount>, atomos_mounts::Error>),
    {
        self.table.process_events(readiness, token, |_| {
            callback(atomos_mounts::table());
            Ok(PostAction::Continue)
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.table.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.table.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.table.unregister(poll)
    }
}

#[cfg(test)]
mod tests {
    use super::MountWatch;
    use crate::token::Token;
    use crate::{EventSource as _, Poll, PostAction, Readiness, TokenFactory};

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// Verifies: REQ-WATCH-8. Technique: state-transition. Oracle:
    /// observation. The table is registered, renumbered and unregistered
    /// as its descriptor, and another's token hands nothing. Whether it
    /// wakes is the `mounts` test program's, which changes the table in a
    /// mount namespace of its own: the machine's may change at any time.
    #[test]
    fn the_table_is_registered_renumbered_and_unregistered_as_its_descriptor() {
        let mut poll = Poll::new().expect("a poll");
        let mut watch = MountWatch::new().expect("watched");
        assert!(format!("{watch:?}").starts_with("MountWatch"));
        watch
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        watch
            .reregister(&mut poll, &mut tokens(2))
            .expect("renumbered");
        let mut told = 0;
        let others = watch.process_events(Readiness::EMPTY, Token::first(1, 0), |_| told += 1);
        assert_eq!((others.ok(), told), (Some(PostAction::Continue), 0));
        watch.unregister(&mut poll).expect("unregistered");
    }
}

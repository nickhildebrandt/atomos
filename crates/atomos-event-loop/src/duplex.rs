// SPDX-License-Identifier: Apache-2.0
//
// atomos's own: a descriptor read and written by its holder, watched for
// room to write while the holder has something the kernel took no room
// for, and for nothing to read while the holder reads no more. calloop's
// `Generic` registered its interest anew from the source; here the
// holder's end changes it at once, outside a dispatch too.

//! A descriptor both read and written: a connected socket. Its source
//! hands its readiness to the callback; the holder's end, [`Duplex`],
//! reads and writes the descriptor, and says what the loop watches it
//! for: something to read, room to write, or both.

use std::cell::{Cell, RefCell};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::rc::Rc;

use atomos_syscall::event::epoll;

use crate::poll::{Poll, Watch};
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, PostAction};

/// A descriptor as a source, level-triggered: the callback is handed `()`
/// at every dispatch while the descriptor has something to read, while
/// its [`Duplex`] watches reads, or room to write, while it watches
/// writes; and while it hung up or failed, whatever it watches.
/// The callback tries what it waits for and is told the kernel's answer:
/// a read or a write that would wait answers `EAGAIN`.
///
/// Made by [`Duplex::new`], with the holder's end.
#[derive(Debug)]
pub struct DuplexSource {
    shared: Rc<Shared>,
}

/// The holder's end of a descriptor whose source is in a loop: the
/// descriptor, read and written by the holder, and what the loop watches
/// it for. It is not [`Send`]: it is its loop's thread's.
#[derive(Debug, Clone)]
pub struct Duplex {
    shared: Rc<Shared>,
}

/// What the source and the holder's end share.
#[derive(Debug)]
struct Shared {
    file: OwnedFd,
    /// What it is watched for: [`Watch::Read`], [`Watch::ReadWrite`],
    /// [`Watch::Write`], or [`Watch::HangUp`] for neither.
    watch: Cell<Watch>,
    /// The loop it is registered with, while it is.
    registration: RefCell<Option<Registration>>,
}

/// Where a descriptor is registered.
#[derive(Debug)]
struct Registration {
    /// The loop's epoll instance, whose interest in the descriptor the
    /// holder's end changes, and which it leaves as it is dropped.
    epoll: Rc<OwnedFd>,
    token: Token,
}

impl Duplex {
    /// `file` as a source, watched for something to read once it is
    /// registered, and the holder's end of it.
    #[must_use]
    pub fn new(file: OwnedFd) -> (DuplexSource, Self) {
        let shared = Rc::new(Shared {
            file,
            watch: Cell::new(Watch::Read),
            registration: RefCell::new(None),
        });
        (
            DuplexSource {
                shared: Rc::clone(&shared),
            },
            Self { shared },
        )
    }

    /// Watched for something to read where `reads` says, and for room to
    /// write where `writes` says: at once where the source is registered
    /// -- a holder whose write the kernel took no room for asks for room,
    /// and stops asking as it has written all; one that reads no more
    /// until its answer is sent stops asking for reads -- else from its
    /// registration on. A hang-up or a failure is told whatever it
    /// watches.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `epoll_ctl(2)`; the descriptor is then watched
    /// as it was.
    pub fn watch(&self, reads: bool, writes: bool) -> Result<(), Error> {
        let watch = match (reads, writes) {
            (true, false) => Watch::Read,
            (true, true) => Watch::ReadWrite,
            (false, true) => Watch::Write,
            (false, false) => Watch::HangUp,
        };
        if self.shared.watch.get() == watch {
            return Ok(());
        }
        if let Some(registration) = &*self.shared.registration.borrow() {
            epoll::modify(
                &*registration.epoll,
                &self.shared.file,
                Poll::watched(registration.token, watch),
            )
            .map_err(Error::kernel("epoll_ctl"))?;
        }
        self.shared.watch.set(watch);
        Ok(())
    }

    /// Whether it is watched for something to read, and for room to
    /// write.
    #[must_use]
    pub fn watches(&self) -> (bool, bool) {
        match self.shared.watch.get() {
            Watch::Read => (true, false),
            Watch::ReadWrite => (true, true),
            Watch::Write => (false, true),
            // A watch for a hang-up or for the exceptional asks neither
            // what there is to read nor room to write.
            Watch::HangUp | Watch::Priority => (false, false),
        }
    }
}

impl AsFd for Duplex {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.shared.file.as_fd()
    }
}

impl EventSource for DuplexSource {
    type Event = ();
    type Ret = io::Result<PostAction>;

    fn process_events<C>(&mut self, token: Token, mut callback: C) -> Result<PostAction, io::Error>
    where
        C: FnMut(()) -> Result<PostAction, io::Error>,
    {
        let ours = self
            .shared
            .registration
            .borrow()
            .as_ref()
            .is_some_and(|registration| registration.token == token);
        if !ours {
            return Ok(PostAction::Continue);
        }
        callback(())
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let token = tokens.token()?;
        poll.add(&self.shared.file, token, self.shared.watch.get())
            .map_err(Error::kernel("epoll_ctl"))?;
        *self.shared.registration.borrow_mut() = Some(Registration {
            epoll: Rc::clone(poll.epoll()),
            token,
        });
        Ok(())
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let token = tokens.token()?;
        let registered = self.shared.registration.borrow().is_some();
        if registered {
            poll.modify(&self.shared.file, token, self.shared.watch.get())
        } else {
            poll.add(&self.shared.file, token, self.shared.watch.get())
        }
        .map_err(Error::kernel("epoll_ctl"))?;
        *self.shared.registration.borrow_mut() = Some(Registration {
            epoll: Rc::clone(poll.epoll()),
            token,
        });
        Ok(())
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        let registration = self.shared.registration.borrow_mut().take();
        let deleted = registration.map_or(Ok(()), |_| poll.delete(&self.shared.file));
        deleted.map_err(Error::kernel("epoll_ctl"))
    }
}

impl Drop for DuplexSource {
    /// Leaves the epoll set, where it is still in it: the holder's end may
    /// keep the descriptor open, and a level-triggered descriptor would
    /// wake the loop for nobody at every wait.
    fn drop(&mut self) {
        if let Some(registration) = self.shared.registration.borrow_mut().take() {
            // Nothing is left to tell of a failure: the instance itself may
            // be gone with its loop.
            let _ = epoll::delete(&*registration.epoll, &self.shared.file);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::Duplex;
    use crate::token::Token;
    use crate::{EventSource as _, Poll, PostAction, TokenFactory};

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// The tokens one wait of `poll` reports.
    fn ready(poll: &mut Poll) -> Vec<Token> {
        let mut ready = Vec::new();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        ready
    }

    #[test]
    fn a_socket_is_ready_for_what_it_has_to_read_and_for_room_while_writes_are_watched() {
        let mut poll = Poll::new().expect("a poll");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let (mut source, duplex) = Duplex::new(OwnedFd::from(ours));
        // Watched for writes before its registration: from it on.
        duplex.watch(true, true).expect("watched");
        duplex.watch(true, false).expect("unwatched");
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        // Room to write does not wake a socket watched for reads alone.
        assert_eq!(ready(&mut poll), []);
        theirs.write_all(b"x").expect("written");
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        let mut read = [0; 1];
        let mut file = std::fs::File::from(duplex.as_fd_owned());
        assert_eq!(file.read(&mut read).expect("read"), 1);
        assert_eq!(ready(&mut poll), []);
        // Watched for writes, it is ready at once, outside any dispatch.
        duplex.watch(true, true).expect("watched");
        assert_eq!(duplex.watches(), (true, true));
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        let handed = source.process_events(Token::first(1, 0), |()| Ok(PostAction::Remove));
        assert_eq!(handed.ok(), Some(PostAction::Remove));
        let others = source.process_events(Token::first(2, 0), |()| Ok(PostAction::Remove));
        assert_eq!(others.ok(), Some(PostAction::Continue));
        duplex.watch(true, false).expect("unwatched");
        assert_eq!(ready(&mut poll), []);
        // Something to read does not wake it while it reads no more; room
        // to write does, while it is watched for it.
        theirs.write_all(b"y").expect("written");
        duplex.watch(false, false).expect("unwatched");
        assert_eq!(
            (duplex.watches(), ready(&mut poll)),
            ((false, false), vec![])
        );
        duplex.watch(false, true).expect("watched");
        assert_eq!(
            (duplex.watches(), ready(&mut poll)),
            ((false, true), vec![Token::first(1, 0)])
        );
        duplex.watch(true, false).expect("watched");
        assert_eq!(
            (duplex.watches(), ready(&mut poll)),
            ((true, false), vec![Token::first(1, 0)])
        );
        // Registered again, it keeps what it is watched for.
        duplex.watch(true, true).expect("watched");
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("registered again");
        assert_eq!(ready(&mut poll), [Token::first(2, 0)]);
    }

    #[test]
    fn a_dropped_source_leaves_the_set_while_its_holder_keeps_the_socket() {
        let mut poll = Poll::new().expect("a poll");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let (mut source, duplex) = Duplex::new(OwnedFd::from(ours));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        theirs.write_all(b"x").expect("written");
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        drop(source);
        assert_eq!(ready(&mut poll), []);
        // Its holder still has it, and changes nothing the loop watches.
        duplex.watch(true, true).expect("recorded");
        assert_eq!(ready(&mut poll), []);
        let mut file = std::fs::File::from(duplex.as_fd_owned());
        let mut read = [0; 1];
        assert_eq!(file.read(&mut read).expect("read"), 1);
        // Unregistered, then registered anew.
        let (mut source, _duplex) = Duplex::new(OwnedFd::from(theirs));
        source
            .register(&mut poll, &mut tokens(3))
            .expect("registered");
        source.unregister(&mut poll).expect("unregistered");
        source
            .reregister(&mut poll, &mut tokens(4))
            .expect("registered anew");
        assert_eq!(ready(&mut poll), []);
    }

    impl Duplex {
        /// A descriptor of the same file, for a test to read through.
        fn as_fd_owned(&self) -> OwnedFd {
            std::os::fd::AsFd::as_fd(self)
                .try_clone_to_owned()
                .expect("a descriptor of the same file")
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/sources/generic.rs`; an interest in reading,
//! writing or both, or a hang-up alone, level-triggered, a pause that
//! leaves the epoll set rather than registering with no interest, the
//! holder's end that changes the interest at once (atomos-reactor's former
//! `Duplex`), a loop woken alone among the loops that wait on one file, and
//! a descriptor told by its edges.
//!
//! A descriptor as a source: its readiness handed to the callback.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::rc::Rc;

use atomos_syscall::event::epoll;
use atomos_syscall_process::Errno;

use crate::poll::Mode;
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Interest, Poll, PostAction, Readiness};

/// A descriptor waited for until it is ready for what its [`Interest`]
/// says -- something to read, unless it is told otherwise --,
/// level-triggered unless it is told by its edges ([`Generic::edge`]): the
/// callback is handed what it is ready for, a [`Readiness`], at every
/// dispatch while it is, or while it hung up or failed, and reads or
/// writes it from where it holds it. The callback fails with `E`, the
/// source's error, which the loop's dispatch returns. It is the one kind
/// of source a descriptor is (decision 0149, as amended 2026-12-26): a
/// listening socket, a connection, a pipe.
///
/// What it waits for is a descriptor open as long as the source: `F` holds
/// one, which I/O safety keeps open until `F` is dropped, so a closed
/// descriptor cannot be inserted. Two sources over one open descriptor --
/// two clones of one `Rc<OwnedFd>` -- are one too many: the kernel refuses
/// the second's registration (`EEXIST`), and the first stays as it was.
///
/// Made by [`Generic::hang_up`], it is waited for until it hangs up or
/// fails alone ([`Interest::HANG_UP`]): what it has to read does not make
/// it ready -- a descriptor whose other end closing is all it says.
///
/// Its interest can change -- a connection that has something to send
/// waits for room to write too, until it is sent -- and it can be paused:
/// no longer watched at all -- a hang-up included, which epoll would
/// report however little it was asked -- until it is resumed. A change by
/// [`Generic::set_interest`], a pause or a resumption takes effect at the
/// source's next registration: a source made of it returns
/// [`PostAction::Reregister`]. Its holder's end ([`Generic::watching`])
/// changes the interest at once instead, outside a dispatch too -- as a
/// write the kernel had no room for is left over, or a connection reads no
/// more until its answer is sent.
#[derive(Debug)]
pub struct Generic<F: AsFd, E> {
    file: F,
    paused: bool,
    /// What it is watched for, and where it is registered: shared with
    /// its holder's ends.
    watched: Rc<Watched>,
    /// What its callback fails with: no value, so no bound of `E`'s.
    error: PhantomData<fn() -> E>,
}

/// The holder's end of a [`Generic`] in a loop: its descriptor, read and
/// written by the holder, and what the loop watches it for, changed at
/// once. It is not [`Send`]: it is its loop's thread's.
#[derive(Debug, Clone)]
pub struct Watching<F: AsFd> {
    file: F,
    watched: Rc<Watched>,
}

/// What a source and its holder's ends share.
#[derive(Debug)]
struct Watched {
    /// What it is watched for: something to read, room to write, both,
    /// or neither -- its hang-up alone.
    interest: Cell<Interest>,
    /// Whether it is woken alone among the loops that wait on its file,
    /// and whether it is told by its edges.
    mode: Cell<Mode>,
    /// The loop it is registered with, while it is.
    registration: RefCell<Option<Registration>>,
}

/// Where a descriptor is registered.
#[derive(Debug)]
struct Registration {
    /// The loop's epoll instance, which it leaves as it is dropped.
    epoll: Rc<OwnedFd>,
    token: Token,
    /// Whether it is in the epoll set: registered while not paused.
    in_set: bool,
}

impl Watched {
    /// `file` watched for `interest` from now on, where it is in a loop's
    /// set; its interest recorded for its next registration either way.
    fn watch(&self, file: BorrowedFd<'_>, interest: Interest) -> Result<(), Error> {
        if let Some(registration) = &mut *self.registration.borrow_mut()
            && registration.in_set
            && interest != self.interest.get()
        {
            let (epoll, token) = (Rc::clone(&registration.epoll), registration.token);
            let mode = self.mode.get();
            let watched = Poll::watched(token, interest, mode);
            if mode.exclusive {
                // An exclusive watch is never changed, only made anew
                // (epoll_ctl(2): `EINVAL`): out of the set until it is.
                epoll::delete(&epoll, file).map_err(Error::kernel("epoll_ctl"))?;
                registration.in_set = false;
                epoll::add(&epoll, file, watched).map_err(Error::kernel("epoll_ctl"))?;
                registration.in_set = true;
            } else {
                epoll::modify(&epoll, file, watched).map_err(Error::kernel("epoll_ctl"))?;
            }
        }
        self.interest.set(interest);
        Ok(())
    }

    /// Out of its loop's set, where it is registered: its watch taken out.
    fn left_set(&self) {
        let mut registration = self.registration.borrow_mut();
        registration
            .iter_mut()
            .for_each(|registration| registration.in_set = false);
    }

    /// Whether `token` is its own, while it is in a loop's set.
    fn owns(&self, token: Token) -> bool {
        self.registration
            .borrow()
            .as_ref()
            .is_some_and(|registration| registration.in_set && registration.token == token)
    }

    /// Whether it is in a loop's set now.
    fn in_set(&self) -> bool {
        self.registration
            .borrow()
            .as_ref()
            .is_some_and(|registration| registration.in_set)
    }
}

impl<F: AsFd, E> Generic<F, E> {
    /// `file` as a source waited for until it has something to read,
    /// watched once it is registered.
    pub fn new(file: F) -> Self {
        Self::with_interest(file, Interest::READ)
    }

    /// `file` as a source waited for until it is ready for `interest`,
    /// watched once it is registered.
    pub fn with_interest(file: F, interest: Interest) -> Self {
        Self {
            file,
            paused: false,
            watched: Rc::new(Watched {
                interest: Cell::new(interest),
                mode: Cell::new(Mode::default()),
                registration: RefCell::new(None),
            }),
            error: PhantomData,
        }
    }

    /// `file` as a source that is ready only once it hangs up or fails,
    /// watched once it is registered.
    pub fn hang_up(file: F) -> Self {
        Self::with_interest(file, Interest::HANG_UP)
    }

    /// Woken alone among the loops that wait on the same file -- a
    /// listening socket every thread of a server waits on, one of them
    /// woken for each connection rather than all (`EPOLLEXCLUSIVE`) --,
    /// from its next registration on. Its interest is then never changed
    /// in the kernel's set, only made anew.
    #[must_use]
    pub fn exclusive(self) -> Self {
        self.watched.mode.set(Mode {
            exclusive: true,
            ..self.watched.mode.get()
        });
        self
    }

    /// Told by its edges, from its next registration on: once each time it
    /// becomes ready for its interest, rather than at every dispatch while
    /// it is (`EPOLLET`) -- a connection watched for its peer's reading,
    /// whose room to write the kernel tells anew each time the peer reads,
    /// however much room it had before. What it is ready for and was told
    /// is not told again until it becomes ready anew.
    #[must_use]
    pub fn edge(self) -> Self {
        self.watched.mode.set(Mode {
            edge: true,
            ..self.watched.mode.get()
        });
        self
    }

    /// The descriptor.
    pub const fn get_ref(&self) -> &F {
        &self.file
    }

    /// What it is waited for, from its next registration on.
    pub fn interest(&self) -> Interest {
        self.watched.interest.get()
    }

    /// Waited for until it is ready for `interest`, from its next
    /// registration on.
    pub fn set_interest(&mut self, interest: Interest) {
        self.watched.interest.set(interest);
    }

    /// No longer watched, from its next registration on.
    pub const fn pause(&mut self) {
        self.paused = true;
    }

    /// Watched again, from its next registration on.
    pub const fn resume(&mut self) {
        self.paused = false;
    }

    /// `token` made its own in `poll`'s set, or the set left, as its pause
    /// says -- `in_set` where it is in the set now.
    fn place(&self, poll: &Poll, token: Token, in_set: bool) -> Result<(), Errno> {
        let interest = self.watched.interest.get();
        let mode = self.watched.mode.get();
        match (in_set, self.paused, mode.exclusive) {
            (true, false, false) => poll.modify(&self.file, token, interest, mode),
            (true, false, true) => {
                // Out of the set until its exclusive watch is made anew.
                poll.delete(&self.file)?;
                self.watched.left_set();
                poll.add(&self.file, token, interest, mode)
            }
            (true, true, _) => poll.delete(&self.file),
            (false, false, _) => poll.add(&self.file, token, interest, mode),
            (false, true, _) => Ok(()),
        }
    }
}

impl<F: AsFd + Clone, E> Generic<F, E> {
    /// Its holder's end: the descriptor, and what changes what the loop
    /// watches it for at once.
    #[must_use]
    pub fn watching(&self) -> Watching<F> {
        Watching {
            file: self.file.clone(),
            watched: Rc::clone(&self.watched),
        }
    }
}

impl<F: AsFd> Watching<F> {
    /// Watched for `interest` -- at once where its source is in a loop's
    /// set: a holder whose write the kernel took no room for asks for
    /// room, and stops asking as it has written all; one that reads no
    /// more until its answer is sent stops asking for reads --, else from
    /// its next registration on. A hang-up or a failure is told whatever
    /// it watches.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] of `epoll_ctl(2)`; the descriptor is then watched
    /// as it was -- or, an exclusive one whose watch could not be made
    /// anew, watched for nothing until its source is registered again.
    pub fn watch(&self, interest: Interest) -> Result<(), Error> {
        self.watched.watch(self.file.as_fd(), interest)
    }

    /// What it is watched for.
    #[must_use]
    pub fn interest(&self) -> Interest {
        self.watched.interest.get()
    }

    /// The descriptor.
    pub const fn get_ref(&self) -> &F {
        &self.file
    }
}

impl<F: AsFd> AsFd for Watching<F> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl<F, E> EventSource for Generic<F, E>
where
    F: AsFd,
    E: std::error::Error + Send + Sync + 'static,
{
    /// What the descriptor was ready for.
    type Event = Readiness;
    type Ret = Result<PostAction, E>;
    type Error = E;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, E>
    where
        C: FnMut(Readiness) -> Result<PostAction, E>,
    {
        if !self.watched.owns(token) {
            return Ok(PostAction::Continue);
        }
        callback(readiness)
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let token = tokens.token()?;
        self.place(poll, token, false)
            .map_err(Error::kernel("epoll_ctl"))?;
        self.registered(poll, token);
        Ok(())
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let token = tokens.token()?;
        self.place(poll, token, self.watched.in_set())
            .map_err(Error::kernel("epoll_ctl"))?;
        self.registered(poll, token);
        Ok(())
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        if self.watched.in_set() {
            poll.delete(&self.file)
                .map_err(Error::kernel("epoll_ctl"))?;
        }
        *self.watched.registration.borrow_mut() = None;
        Ok(())
    }
}

impl<F: AsFd, E> Generic<F, E> {
    /// Registered with `poll` as `token`: in its set unless paused.
    fn registered(&self, poll: &Poll, token: Token) {
        *self.watched.registration.borrow_mut() = Some(Registration {
            epoll: Rc::clone(poll.epoll()),
            token,
            in_set: !self.paused,
        });
    }
}

impl<F: AsFd, E> Drop for Generic<F, E> {
    /// Leaves the epoll set, where it is still in it: the descriptor may
    /// be one of several open of its file -- its holder's ends may keep it
    /// open --, and epoll keeps watching a file until its last descriptor
    /// closes: a level-triggered one would wake the loop for nobody at
    /// every wait. Its holder's ends then change nothing the loop watches.
    fn drop(&mut self) {
        if let Some(registration) = self.watched.registration.borrow_mut().take()
            && registration.in_set
        {
            // Nothing is left to tell of a failure: the instance itself may
            // be gone with its loop.
            let _ = epoll::delete(&*registration.epoll, &self.file);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::time::Duration;

    use super::Generic;
    use crate::token::Token;
    use crate::{Error, EventSource as _, Interest, Poll, PostAction, Readiness, TokenFactory};

    /// A descriptor whose callback fails as a reader does.
    type Readable<F> = Generic<F, std::io::Error>;

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// The tokens one wait of `poll` reports.
    fn ready(poll: &mut Poll) -> Vec<Token> {
        told(poll).into_iter().map(|(token, _)| token).collect()
    }

    /// The tokens one wait of `poll` reports, and what each was ready for.
    fn told(poll: &mut Poll) -> Vec<(Token, Readiness)> {
        let mut ready = Vec::new();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        ready
    }

    /// What a descriptor with something to read is told.
    const READABLE: Readiness = Readiness {
        readable: true,
        writable: false,
        hung_up: false,
    };

    #[test]
    fn a_descriptor_watched_for_its_hang_up_is_ready_only_once_it_hangs_up() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let mut source = Readable::hang_up(OwnedFd::from(reader));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        // Something to read is no hang-up.
        writer.write_all(b"x").expect("written");
        assert_eq!(ready(&mut poll), []);
        // Registered again, it is still watched for the hang-up alone.
        source
            .reregister(&mut poll, &mut tokens(1))
            .expect("registered again");
        assert_eq!(ready(&mut poll), []);
        drop(writer);
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        let ours = source.process_events(READABLE, Token::first(1, 0), |_| Ok(PostAction::Remove));
        assert_eq!(ours.ok(), Some(PostAction::Remove));
    }

    #[test]
    fn a_readable_descriptor_is_handed_to_the_callback_for_its_own_token() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let mut source = Readable::new(OwnedFd::from(reader));
        assert!(format!("{source:?}").starts_with("Generic"));
        // Not registered: no event is its own.
        let handed =
            source.process_events(READABLE, Token::first(1, 0), |_| Ok(PostAction::Remove));
        assert_eq!(handed.ok(), Some(PostAction::Continue));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(ready(&mut poll), []);
        writer.write_all(b"x").expect("written");
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        let others =
            source.process_events(READABLE, Token::first(2, 0), |_| Ok(PostAction::Remove));
        assert_eq!(others.ok(), Some(PostAction::Continue));
        let ours = source.process_events(READABLE, Token::first(1, 0), |_| Ok(PostAction::Remove));
        assert_eq!(ours.ok(), Some(PostAction::Remove));
        assert!(source.get_ref().try_clone().is_ok());
    }

    /// Verifies: REQ-SERVING-1. Technique: state-transition. Oracle: specification.
    ///
    /// A connection waits for room to write only while its interest says
    /// so: told writable with both asked, not with read alone; its
    /// readiness handed to its callback as epoll's flags say (epoll(7):
    /// `EPOLLOUT`, and `EPOLLHUP` reported unasked).
    #[test]
    fn a_descriptor_is_told_writable_only_while_its_interest_asks_for_it() {
        let mut poll = Poll::new().expect("a poll");
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a socket pair");
        let mut source = Readable::with_interest(ours, Interest::BOTH);
        assert_eq!(source.interest(), Interest::BOTH);
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        let writable = Readiness {
            readable: false,
            writable: true,
            hung_up: false,
        };
        assert_eq!(told(&mut poll), [(Token::first(1, 0), writable)]);
        let mut handed = None;
        let ours = source.process_events(writable, Token::first(1, 0), |readiness| {
            handed = Some(readiness);
            Ok(PostAction::Reregister)
        });
        assert_eq!(ours.ok(), Some(PostAction::Reregister));
        assert_eq!(handed, Some(writable));
        // Read alone: room to write is no event.
        source.set_interest(Interest::READ);
        source
            .reregister(&mut poll, &mut tokens(1))
            .expect("registered again");
        assert_eq!(told(&mut poll), []);
        (&theirs).write_all(b"x").expect("written");
        assert_eq!(told(&mut poll), [(Token::first(1, 0), READABLE)]);
        // Its peer gone: a read and a write each answer at once.
        drop(theirs);
        let ended = Readiness {
            readable: true,
            writable: true,
            hung_up: true,
        };
        assert_eq!(told(&mut poll), [(Token::first(1, 0), ended)]);
        // Neither asked: the hang-up alone, told as both.
        source.set_interest(Interest::HANG_UP);
        source
            .reregister(&mut poll, &mut tokens(1))
            .expect("registered again");
        assert_eq!(told(&mut poll), [(Token::first(1, 0), ended)]);
    }

    #[test]
    fn a_paused_descriptor_leaves_the_set_hang_up_and_all_until_resumed() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let mut source = Readable::new(reader);
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        // A hang-up wakes a watched descriptor.
        drop(writer);
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        source.pause();
        source
            .reregister(&mut poll, &mut tokens(1))
            .expect("paused");
        assert_eq!(ready(&mut poll), []);
        // Paused, its token is no longer its own.
        let handed =
            source.process_events(READABLE, Token::first(1, 0), |_| Ok(PostAction::Remove));
        assert_eq!(handed.ok(), Some(PostAction::Continue));
        // Reregistered while paused, it stays out.
        source
            .reregister(&mut poll, &mut tokens(1))
            .expect("still paused");
        assert_eq!(ready(&mut poll), []);
        source.resume();
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("resumed");
        assert_eq!(ready(&mut poll), [Token::first(2, 0)]);
        // Renumbered while watched.
        source
            .reregister(&mut poll, &mut tokens(3))
            .expect("renumbered");
        assert_eq!(ready(&mut poll), [Token::first(3, 0)]);
        source.unregister(&mut poll).expect("unregistered");
        assert_eq!(ready(&mut poll), []);
        // Unregistered twice, or paused first, it asks the kernel nothing.
        source.unregister(&mut poll).expect("unregistered again");
        source.pause();
        source
            .register(&mut poll, &mut tokens(4))
            .expect("registered paused");
        assert_eq!(ready(&mut poll), []);
        source.unregister(&mut poll).expect("unregistered paused");
    }

    #[test]
    fn a_source_dropped_in_the_set_leaves_it_though_its_file_stays_open() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let other = reader.try_clone().expect("a second descriptor of the file");
        let mut source = Readable::new(reader);
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        drop(writer);
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        drop(source);
        // The file is still open by `other`; epoll would still watch it.
        assert_eq!(ready(&mut poll), []);
        drop(other);
        // Dropped paused or never registered, it asks the kernel nothing.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let mut paused = Readable::new(reader);
        paused.pause();
        paused
            .register(&mut poll, &mut tokens(2))
            .expect("registered");
        drop(paused);
    }

    #[test]
    fn what_the_kernel_refuses_is_said_with_the_call() {
        let mut poll = Poll::new().expect("a poll");
        let directory = tempfile::tempdir().expect("a directory");
        let file = std::fs::File::create(directory.path().join("file")).expect("a file");
        // epoll watches no regular file.
        let mut source = Readable::new(file);
        let refused = source.register(&mut poll, &mut tokens(1));
        assert!(matches!(
            refused,
            Err(Error::Kernel {
                call: "epoll_ctl",
                ..
            })
        ));
        let refused = source.reregister(&mut poll, &mut tokens(1));
        assert!(matches!(refused, Err(Error::Kernel { .. })));
        // Watched by another loop's instance alone: this one knows it not.
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let mut source = Readable::new(reader);
        let mut other = Poll::new().expect("a poll");
        source
            .register(&mut other, &mut tokens(1))
            .expect("registered");
        assert!(source.unregister(&mut poll).is_err());
        let mut exhausted = tokens(2);
        while exhausted.token().is_ok() {}
        assert!(source.register(&mut poll, &mut exhausted).is_err());
        assert!(source.reregister(&mut poll, &mut exhausted).is_err());
    }

    /// What a descriptor with room to write and nothing to read is told.
    const WRITABLE: Readiness = Readiness {
        readable: false,
        writable: true,
        hung_up: false,
    };

    /// Verifies: REQ-SERVING-1. Technique: state-transition. Oracle:
    /// specification (epoll(7): `EPOLL_CTL_MOD` takes effect at once).
    ///
    /// The holder's end changes what the loop watches at once, outside any
    /// dispatch and with no registration again: room to write wakes a
    /// socket only while its holder asks for it, and something to read only
    /// while it reads.
    #[test]
    fn the_holder_s_end_changes_what_is_watched_at_once() {
        let mut poll = Poll::new().expect("a poll");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let mut source = Readable::new(Rc::new(OwnedFd::from(ours)));
        let holder = source.watching();
        // Changed before its registration: from it on.
        holder.watch(Interest::BOTH).expect("recorded");
        holder.watch(Interest::READ).expect("recorded");
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(told(&mut poll), []);
        theirs.write_all(b"x").expect("written");
        assert_eq!(told(&mut poll), [(Token::first(1, 0), READABLE)]);
        let mut read = [0; 1];
        let mut file = std::fs::File::from(
            holder
                .as_fd()
                .try_clone_to_owned()
                .expect("a descriptor of the same file"),
        );
        assert_eq!(file.read(&mut read).expect("read"), 1);
        assert_eq!(told(&mut poll), []);
        // Asked for room, it is ready at once.
        holder.watch(Interest::BOTH).expect("watched");
        assert_eq!(
            (holder.interest(), told(&mut poll)),
            (Interest::BOTH, vec![(Token::first(1, 0), WRITABLE)])
        );
        // Something to read does not wake it while it reads no more.
        theirs.write_all(b"y").expect("written");
        holder.watch(Interest::HANG_UP).expect("unwatched");
        assert_eq!(told(&mut poll), []);
        holder.watch(Interest::WRITE).expect("watched");
        assert_eq!(told(&mut poll), [(Token::first(1, 0), WRITABLE)]);
        holder.watch(Interest::READ).expect("watched");
        assert_eq!(told(&mut poll), [(Token::first(1, 0), READABLE)]);
        // The same interest again asks the kernel nothing, and a
        // registration again keeps what the holder asked.
        holder.watch(Interest::READ).expect("unchanged");
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("registered again");
        assert_eq!(source.interest(), Interest::READ);
        assert_eq!(told(&mut poll), [(Token::first(2, 0), READABLE)]);
        assert!(Rc::ptr_eq(holder.get_ref(), source.get_ref()));
    }

    /// Verifies: REQ-SERVING-1. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A source paused or dropped leaves the set though its holder keeps
    /// the socket open: the holder's changes are recorded for its next
    /// registration, and ask the kernel nothing meanwhile.
    #[test]
    fn a_holder_changes_nothing_the_loop_watches_while_its_source_is_out_of_the_set() {
        let mut poll = Poll::new().expect("a poll");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let mut source = Readable::new(Rc::new(OwnedFd::from(ours)));
        let holder = source.watching();
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        theirs.write_all(b"x").expect("written");
        source.pause();
        source
            .reregister(&mut poll, &mut tokens(1))
            .expect("paused");
        holder.watch(Interest::BOTH).expect("recorded");
        assert_eq!(told(&mut poll), []);
        source.resume();
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("resumed");
        let both = Readiness {
            readable: true,
            writable: true,
            hung_up: false,
        };
        assert_eq!(told(&mut poll), [(Token::first(2, 0), both)]);
        drop(source);
        assert_eq!(told(&mut poll), []);
        holder.watch(Interest::READ).expect("recorded");
        assert_eq!(told(&mut poll), []);
    }

    /// What `poll`'s epoll instance watches `file` for, as the kernel
    /// records it (proc(5), `/proc/<pid>/fdinfo` of an epoll descriptor:
    /// `tfd: <n> events: <hex>`): `None` where it does not watch it.
    fn recorded(poll: &Poll, file: &impl std::os::fd::AsRawFd) -> Option<u32> {
        use std::os::fd::AsRawFd as _;

        let epoll = poll.epoll().as_raw_fd();
        let info =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{epoll}")).expect("its fdinfo");
        let target = format!("tfd: {:>8}", file.as_raw_fd());
        info.lines().find_map(|line| {
            let rest = line.strip_prefix(&target)?;
            let events = rest.split_whitespace().nth(1)?;
            u32::from_str_radix(events, 16).ok()
        })
    }

    /// `EPOLLEXCLUSIVE`, as epoll's record of a watch shows it.
    const EXCLUSIVE: u32 = 1 << 28;

    /// `EPOLLIN`, and `EPOLLERR` and `EPOLLHUP`, which `epoll_ctl(2)` adds
    /// to every watch: a watch for something to read, as epoll records it.
    const READS: u32 = 0x1 | 0x8 | 0x10;

    /// `EPOLLOUT`: room to write.
    const WRITES: u32 = 0x4;

    /// Verifies: REQ-SERVING-11. Technique: state-transition. Oracle:
    /// specification (`epoll_ctl(2)`: `EPOLLEXCLUSIVE`; `proc(5)`'s fdinfo).
    ///
    /// A source made exclusive is watched exclusively, as the kernel
    /// records it -- so that of the loops blocked on its file one is woken
    /// --, and stays so as its interest changes, by a registration again
    /// or by its holder's end, which the kernel lets no change carry: the
    /// watch is made anew. One not made so is not.
    #[test]
    fn a_source_made_exclusive_is_watched_exclusively_however_its_interest_changes() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let reader = Rc::new(OwnedFd::from(reader));
        let mut source = Readable::new(Rc::clone(&reader)).exclusive();
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(recorded(&poll, &*reader), Some(EXCLUSIVE | READS));
        source.set_interest(Interest::BOTH);
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("registered again");
        assert_eq!(recorded(&poll, &*reader), Some(EXCLUSIVE | READS | WRITES));
        let holder = source.watching();
        holder.watch(Interest::READ).expect("watched anew");
        assert_eq!(recorded(&poll, &*reader), Some(EXCLUSIVE | READS));
        // Paused, it leaves the set; resumed, it comes back exclusive.
        source.pause();
        source
            .reregister(&mut poll, &mut tokens(3))
            .expect("paused");
        assert_eq!(recorded(&poll, &*reader), None);
        source.resume();
        source
            .reregister(&mut poll, &mut tokens(4))
            .expect("resumed");
        assert_eq!(recorded(&poll, &*reader), Some(EXCLUSIVE | READS));
        // Its first registration paused, it is added exclusive once
        // resumed.
        let (other, _its_writer) = std::io::pipe().expect("a pipe");
        let mut paused = Readable::new(other).exclusive();
        paused.pause();
        paused
            .register(&mut poll, &mut tokens(5))
            .expect("registered paused");
        assert_eq!(recorded(&poll, paused.get_ref()), None);
        // Not made exclusive: watched for what it asks alone.
        let (plain, _plain_writer) = std::io::pipe().expect("a pipe");
        let mut plain = Readable::new(plain);
        plain
            .register(&mut poll, &mut tokens(6))
            .expect("registered");
        assert_eq!(recorded(&poll, plain.get_ref()), Some(READS));
    }

    /// `EPOLLET`, as epoll's record of a watch shows it.
    const EDGE: u32 = 1 << 31;

    /// `EPOLLOUT`, and `EPOLLERR` and `EPOLLHUP`, which `epoll_ctl(2)`
    /// adds to every watch: a watch for room to write, as epoll records it.
    const ROOM: u32 = WRITES | 0x8 | 0x10;

    /// Verifies: REQ-SERVING-1. Technique: state-transition. Oracle:
    /// specification (epoll(7): an edge-triggered watch is told as its
    /// file becomes ready; unix(7)'s writer is woken for room as its peer
    /// reads; `proc(5)`'s fdinfo).
    ///
    /// A source told by its edges is told its room once, then not again
    /// while nothing changes, and once more each time its peer reads what
    /// it was sent -- as the kernel records it, `EPOLLET` with its
    /// interest, kept as its holder changes that and beside an exclusive
    /// watch. One not told so is told at every wait.
    #[test]
    fn a_source_told_by_its_edges_is_told_once_each_time_its_peer_reads() {
        let mut poll = Poll::new().expect("a poll");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let mut writer = ours.try_clone().expect("a second descriptor of ours");
        let ours = Rc::new(OwnedFd::from(ours));
        let mut source = Readable::with_interest(Rc::clone(&ours), Interest::WRITE).edge();
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(recorded(&poll, &*ours), Some(EDGE | ROOM));
        assert_eq!(told(&mut poll), [(Token::first(1, 0), WRITABLE)]);
        assert_eq!(told(&mut poll), []);
        // Written to, and read by its peer: told again, once.
        writer.write_all(b"x").expect("written");
        assert_eq!(told(&mut poll), []);
        let mut read = [0; 1];
        assert_eq!(theirs.read(&mut read).expect("read"), 1);
        assert_eq!(told(&mut poll), [(Token::first(1, 0), WRITABLE)]);
        assert_eq!(told(&mut poll), []);
        // Its holder's change keeps its edges; the change itself tells what
        // it is ready for, once.
        let holder = source.watching();
        holder.watch(Interest::BOTH).expect("watched");
        assert_eq!(recorded(&poll, &*ours), Some(EDGE | READS | WRITES));
        assert_eq!(told(&mut poll), [(Token::first(1, 0), WRITABLE)]);
        assert_eq!(told(&mut poll), []);
        // Exclusive as well: both, as recorded.
        let (other, _other_writer) = std::io::pipe().expect("a pipe");
        let other = Rc::new(OwnedFd::from(other));
        let mut both = Readable::new(Rc::clone(&other)).exclusive().edge();
        both.register(&mut poll, &mut tokens(2))
            .expect("registered");
        assert_eq!(recorded(&poll, &*other), Some(EXCLUSIVE | EDGE | READS));
        // Level-triggered, the same room is told at every wait.
        let (plain, _plain_peer) = UnixStream::pair().expect("a pair");
        let mut plain = Readable::with_interest(plain, Interest::WRITE);
        plain
            .register(&mut poll, &mut tokens(3))
            .expect("registered");
        for _ in 0..2 {
            assert_eq!(told(&mut poll), [(Token::first(3, 0), WRITABLE)]);
        }
    }
}

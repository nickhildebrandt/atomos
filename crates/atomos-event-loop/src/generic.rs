// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `sources::generic` by Elinor Berger and the calloop
// contributors, under the MIT licence (ATTRIBUTION.md); read interest or a
// hang-up alone, level-triggered, and a pause that leaves the epoll set
// rather than registering with no interest, are atomos's own.

//! A descriptor as a source: its readiness to be read handed to the
//! callback.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::rc::Rc;

use crate::poll::Watch;
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction};

/// A descriptor waited for until it has something to read, level-triggered:
/// the callback is handed `()` at every dispatch while it has, or while it
/// hung up or failed, and reads it from where it holds it.
///
/// Made by [`Generic::hang_up`], it is waited for until it hangs up or
/// fails alone: what it has to read does not make it ready -- a descriptor
/// whose other end closing is all it says.
///
/// It can be paused: no longer watched at all -- a hang-up included, which
/// epoll would report however little it was asked -- until it is resumed.
/// A pause or a resumption takes effect at the source's next registration:
/// a source made of it returns [`PostAction::Reregister`].
#[derive(Debug)]
pub struct Generic<F: AsFd> {
    file: F,
    /// What it is watched for.
    watch: Watch,
    paused: bool,
    /// The loop it is registered with, while it is.
    registration: Option<Registration>,
}

/// Where a descriptor is registered.
#[derive(Debug)]
struct Registration {
    /// The loop's epoll instance, which it leaves as it is dropped.
    epoll: Rc<OwnedFd>,
    token: Token,
    /// Whether it is in the epoll set: registered while not paused.
    watched: bool,
}

impl<F: AsFd> Generic<F> {
    /// `file` as a source, watched once it is registered.
    pub const fn new(file: F) -> Self {
        Self {
            file,
            watch: Watch::Read,
            paused: false,
            registration: None,
        }
    }

    /// `file` as a source that is ready only once it hangs up or fails,
    /// watched once it is registered.
    pub const fn hang_up(file: F) -> Self {
        Self {
            file,
            watch: Watch::HangUp,
            paused: false,
            registration: None,
        }
    }

    /// `file` as a source that is ready when the kernel says something
    /// exceptional of it (`EPOLLPRI`) -- a pressure trigger that fired, a
    /// file of the kernel's that changed since it was last read, as
    /// `cgroup.events` -- or once it hangs up or fails, watched once it is
    /// registered: what it has to read does not make it ready, as such a
    /// file is always readable.
    pub const fn priority(file: F) -> Self {
        Self {
            file,
            watch: Watch::Priority,
            paused: false,
            registration: None,
        }
    }

    /// The descriptor.
    pub const fn get_ref(&self) -> &F {
        &self.file
    }

    /// No longer watched, from its next registration on.
    pub const fn pause(&mut self) {
        self.paused = true;
    }

    /// Watched again, from its next registration on.
    pub const fn resume(&mut self) {
        self.paused = false;
    }

    /// Whether it is in the epoll set now.
    fn watched(&self) -> bool {
        self.registration
            .as_ref()
            .is_some_and(|registration| registration.watched)
    }
}

impl<F: AsFd> EventSource for Generic<F> {
    type Event = ();
    type Ret = io::Result<PostAction>;

    fn process_events<C>(&mut self, token: Token, mut callback: C) -> Result<PostAction, io::Error>
    where
        C: FnMut(()) -> Result<PostAction, io::Error>,
    {
        let ours = self
            .registration
            .as_ref()
            .is_some_and(|registration| registration.watched && registration.token == token);
        if !ours {
            return Ok(PostAction::Continue);
        }
        callback(())
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let token = tokens.token()?;
        if !self.paused {
            poll.add(&self.file, token, self.watch)
                .map_err(Error::kernel("epoll_ctl"))?;
        }
        self.registration = Some(Registration {
            epoll: Rc::clone(poll.epoll()),
            token,
            watched: !self.paused,
        });
        Ok(())
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let token = tokens.token()?;
        match (self.watched(), self.paused) {
            (true, false) => poll.modify(&self.file, token, self.watch),
            (true, true) => poll.delete(&self.file),
            (false, false) => poll.add(&self.file, token, self.watch),
            (false, true) => Ok(()),
        }
        .map_err(Error::kernel("epoll_ctl"))?;
        self.registration = Some(Registration {
            epoll: Rc::clone(poll.epoll()),
            token,
            watched: !self.paused,
        });
        Ok(())
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        if self.watched() {
            poll.delete(&self.file)
                .map_err(Error::kernel("epoll_ctl"))?;
        }
        self.registration = None;
        Ok(())
    }
}

impl<F: AsFd> Drop for Generic<F> {
    /// Leaves the epoll set, where it is still in it: the descriptor may
    /// be one of several open of its file, and epoll keeps watching a file
    /// until its last descriptor closes -- a level-triggered one would wake
    /// the loop for nobody at every wait.
    fn drop(&mut self) {
        if let Some(registration) = self.registration.take()
            && registration.watched
        {
            // Nothing is left to tell of a failure: the instance itself may
            // be gone with its loop.
            let _ = atomos_syscall::event::epoll::delete(&*registration.epoll, &self.file);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use super::Generic;
    use crate::token::Token;
    use crate::{Error, EventSource as _, Poll, PostAction, TokenFactory};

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
    fn a_descriptor_watched_for_its_hang_up_is_ready_only_once_it_hangs_up() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let mut source = Generic::hang_up(OwnedFd::from(reader));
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
        let ours = source.process_events(Token::first(1, 0), |()| Ok(PostAction::Remove));
        assert_eq!(ours.ok(), Some(PostAction::Remove));
    }

    #[test]
    fn a_descriptor_watched_for_the_exceptional_is_not_ready_for_what_it_has_to_read() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let mut source = Generic::priority(OwnedFd::from(reader));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        // Something to read is nothing exceptional.
        writer.write_all(b"x").expect("written");
        assert_eq!(ready(&mut poll), []);
        // A hang-up is told however little it was asked.
        drop(writer);
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
    }

    #[test]
    fn a_readable_descriptor_is_handed_to_the_callback_for_its_own_token() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        let mut source = Generic::new(OwnedFd::from(reader));
        assert!(format!("{source:?}").starts_with("Generic"));
        // Not registered: no event is its own.
        let handed = source.process_events(Token::first(1, 0), |()| Ok(PostAction::Remove));
        assert_eq!(handed.ok(), Some(PostAction::Continue));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(ready(&mut poll), []);
        writer.write_all(b"x").expect("written");
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        let others = source.process_events(Token::first(2, 0), |()| Ok(PostAction::Remove));
        assert_eq!(others.ok(), Some(PostAction::Continue));
        let ours = source.process_events(Token::first(1, 0), |()| Ok(PostAction::Remove));
        assert_eq!(ours.ok(), Some(PostAction::Remove));
        assert!(source.get_ref().try_clone().is_ok());
    }

    #[test]
    fn a_paused_descriptor_leaves_the_set_hang_up_and_all_until_resumed() {
        let mut poll = Poll::new().expect("a poll");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let mut source = Generic::new(reader);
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
        let handed = source.process_events(Token::first(1, 0), |()| Ok(PostAction::Remove));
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
        let mut source = Generic::new(reader);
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
        let mut paused = Generic::new(reader);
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
        let mut source = Generic::new(file);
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
        let mut source = Generic::new(reader);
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
}

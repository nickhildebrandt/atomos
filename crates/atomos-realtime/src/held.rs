// SPDX-License-Identifier: Apache-2.0

//! How many threads a person holds at realtime: each asker no more than it
//! uses ([`Threads`]) -- a person's sound server [`SOUND_SERVER`], what
//! PipeWire holds on the desktop as measured (measurement 0188), and their
//! compositor [`COMPOSITOR`], its KMS thread. The rate of calls
//! ([`crate::rate`]) bounds how fast a person is granted; this bounds how
//! much: without it, threads granted one window after another would add up
//! to every processor, each at the bounded priority, and starve every
//! thread of ordinary scheduling, other people's and the system's among
//! them, past what `RLIMIT_RTTIME` stops -- a thread that blocks now and
//! then is never sent its signal. RealtimeKit's bound, 25 a person, is that
//! many processors; this is the two a sound server runs on.
//!
//! A grant is held by the thread's pidfd ([`crate::grant::grant`] hands it
//! back) and let go once the pidfd says the thread ended; a thread granted
//! again while it runs is held once. While a thread runs its number is its
//! own, so that a number held by a running thread's pidfd is that thread.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

/// The most threads a person's sound server holds at realtime at once:
/// one data loop of `pipewire` and one of `pipewire-pulse`, all PipeWire
/// asks for on the desktop (measurement 0188).
pub const SOUND_SERVER: usize = 2;

/// The most threads a person's compositor holds at realtime at once: its
/// KMS thread (R22.47).
pub const COMPOSITOR: usize = 1;

/// The most threads each asker of a person holds at realtime at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Threads {
    /// The sound server's.
    pub sound_server: usize,
    /// The compositor's.
    pub compositor: usize,
}

impl Default for Threads {
    /// [`SOUND_SERVER`] and [`COMPOSITOR`].
    fn default() -> Self {
        Self {
            sound_server: SOUND_SERVER,
            compositor: COMPOSITOR,
        }
    }
}

atomos_error::error! {
    /// A person who holds as many threads as they may.
    #[error("user {uid} holds {most} threads at realtime already")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Full {
        /// The person's user.
        pub uid: u32,
        /// The most they may.
        pub most: usize,
    }
}

/// The threads each person holds at realtime, of one asker: each one's
/// number and pidfd.
#[derive(Debug)]
pub struct Held {
    most: usize,
    by_user: BTreeMap<u32, Vec<(u32, OwnedFd)>>,
}

impl Held {
    /// At most `most` threads a person.
    #[must_use]
    pub const fn new(most: usize) -> Self {
        Self {
            most,
            by_user: BTreeMap::new(),
        }
    }

    /// Whether `uid` may be granted `thread`: it is held already, or `uid`
    /// holds fewer than the most threads that run. The threads that ended
    /// are let go first.
    ///
    /// # Errors
    ///
    /// [`Full`] for a person who holds the most other threads that run.
    pub fn admits(&mut self, uid: u32, thread: u32) -> Result<(), Full> {
        self.let_go_ended();
        let threads = self.by_user.get(&uid).map_or(&[][..], Vec::as_slice);
        if threads.len() < self.most || threads.iter().any(|(held, _)| *held == thread) {
            Ok(())
        } else {
            Err(Full {
                uid,
                most: self.most,
            })
        }
    }

    /// `thread` of `uid`, granted, held by its pidfd `pidfd`: once, if it
    /// is held already.
    pub fn keep(&mut self, uid: u32, thread: u32, pidfd: OwnedFd) {
        let threads = self.by_user.entry(uid).or_default();
        threads.retain(|(held, _)| *held != thread);
        threads.push((thread, pidfd));
    }

    /// How many threads `uid` holds, those that ended among them until the
    /// next [`Held::admits`] or [`Held::holds`] lets them go.
    #[must_use]
    pub fn of(&self, uid: u32) -> usize {
        self.by_user.get(&uid).map_or(0, Vec::len)
    }

    /// Whether any thread held still runs: those that ended are let go
    /// first, as their pidfds say.
    pub fn holds(&mut self) -> bool {
        self.let_go_ended();
        !self.by_user.is_empty()
    }

    /// Every thread held, let go: each one's user, number and pidfd, by
    /// user and in the order granted.
    pub fn taken(&mut self) -> Vec<(u32, u32, OwnedFd)> {
        std::mem::take(&mut self.by_user)
            .into_iter()
            .flat_map(|(uid, threads)| {
                threads
                    .into_iter()
                    .map(move |(thread, pidfd)| (uid, thread, pidfd))
            })
            .collect()
    }

    /// Every thread that ended let go, and every person left holding none.
    /// A pidfd the kernel will not say of is held on: the bound errs to the
    /// side of granting less.
    fn let_go_ended(&mut self) {
        for threads in self.by_user.values_mut() {
            threads.retain(|(_, pidfd)| atomos_syscall::process::pidfd_ended(pidfd) != Ok(true));
        }
        self.by_user.retain(|_, threads| !threads.is_empty());
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What the search's integration tests share: the shell's terms as the
//! bus carries them, a file of the test's own,
//! opened as the descriptor the index and the feed are handed, and a feed
//! relayed as the feed's service relays one -- from a group that marks the
//! test's directories one by one, which any user may make, where the
//! service's marks the home's whole file system.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_search_feed::client::Feed;
use atomos_search_feed::{EVENTS, Error, REPORTS};
use atomos_syscall::fs::OFlags;
use atomos_syscall::fs::fanotify::{self, InitFlags, MarkFlags};

/// An `as` of `texts`, as the shell passes its terms.
pub(crate) fn strings(texts: &[&str]) -> Value {
    Value::Array(
        Array::new(
            Type::String,
            texts.iter().map(|&text| text.into()).collect(),
        )
        .expect("an as"),
    )
}

/// The file or directory at `path`, opened for reading.
pub(crate) fn opened(path: &Path) -> OwnedFd {
    OwnedFd::from(fs::File::open(path).expect("the file"))
}

/// A feed relayed on a thread of its own, from a group as the service's.
pub(crate) struct Relayed {
    /// The feed, as the person's service reads it.
    pub(crate) feed: Feed,
    relay: JoinHandle<Result<(), Error>>,
}

/// A group as the service's that marks `directories`, not yet relayed: what
/// happens in them is queued in the kernel alone.
pub(crate) fn group(directories: &[&Path]) -> Arc<OwnedFd> {
    let group = fanotify::init(
        InitFlags::CLOEXEC | InitFlags::NONBLOCK | REPORTS,
        OFlags::RDONLY | OFlags::CLOEXEC,
    )
    .expect("a group");
    for directory in directories {
        fanotify::mark(&group, MarkFlags::ADD, EVENTS, opened(directory)).expect("marked");
    }
    Arc::new(group)
}

impl Relayed {
    /// A group that marks `directories`, relayed.
    pub(crate) fn new(directories: &[&Path]) -> Self {
        Self::relaying(group(directories))
    }

    /// The events of `group` relayed.
    pub(crate) fn relaying(group: Arc<OwnedFd>) -> Self {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let relay =
            std::thread::spawn(move || atomos_search_feed::service::relay(&*group, &theirs, &[]));
        Self {
            feed: Feed::new(ours),
            relay,
        }
    }

    /// The feed ended, and what the relay made of it.
    pub(crate) fn end(self) -> Result<(), Error> {
        drop(self.feed);
        self.relay.join().expect("the relay ran")
    }
}

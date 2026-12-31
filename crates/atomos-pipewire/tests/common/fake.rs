// SPDX-License-Identifier: Apache-2.0

//! A daemon of the test's own making, listening in a directory of its own:
//! the crate's scripted daemon ([`atomos_pipewire::scripted`], which every
//! crate's tests share), its one connection handed to the test's script,
//! and a client of it opened as the client opens PipeWire's daemon.

use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixListener;
use std::time::Duration;

use atomos_pipewire::connection::Connection;
use atomos_pipewire::message::Message;
use atomos_pipewire::properties::Properties;
use atomos_pipewire::scripted::{OWN_CLIENT, Peer, Served, global};
use atomos_testkit::timeout::Timeout;

/// The globals a small graph has: the core, the client's own client,
/// another client and a node.
pub(crate) fn graph() -> Vec<Message> {
    vec![
        global(0, "PipeWire:Interface:Core", &[]),
        global(OWN_CLIENT, "PipeWire:Interface:Client", &[]),
        global(
            36,
            "PipeWire:Interface:Client",
            &[("application.name", "another")],
        ),
        global(
            31,
            "PipeWire:Interface:Node",
            &[("media.class", "Video/Source")],
        ),
    ]
}

/// A fake daemon: where its socket is, and what its script ended with.
pub(crate) struct Fake {
    /// The directory of its socket, held open.
    directory: File,
    /// The script at work.
    served: Served,
    _directory: atomos_testkit::shallow::Directory,
}

/// The name of the fake daemon's socket.
pub(crate) const SOCKET: &str = "pipewire-0";

impl Fake {
    /// A fake daemon, listening once this returns, that hands the one
    /// connection it accepts to `script`, on a thread of its own.
    pub(crate) fn serve(script: impl FnOnce(&mut Peer) + Send + 'static) -> Self {
        // A shallow directory (§5d rule 31): the listener binds its socket
        // by its path, which deep in a checkout's build directory is longer
        // than a socket's address holds. The client reaches it through the
        // directory's descriptor, as it reaches the daemon's.
        let directory = atomos_testkit::shallow::directory("pipewire-fake")
            .expect("a directory of the test's own");
        let listener = UnixListener::bind(directory.path().join(SOCKET)).expect("listening");
        let opened = File::open(directory.path()).expect("the directory, open");
        Self {
            directory: opened,
            served: Served::serve(listener, script),
            _directory: directory,
        }
    }

    /// The directory of its socket.
    pub(crate) fn directory(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }

    /// A client of the fake, its handshake answered by the script.
    pub(crate) fn opened(&self) -> Connection {
        Connection::open(self.directory(), SOCKET, &Properties::new(), ANSWER)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Waits for the script's end, and fails the test where it failed.
    pub(crate) fn ended(self) {
        self.served.ended(Timeout::Answer.duration());
    }
}

/// How long the client is given where the fake answers within its own
/// script: an answer's timeout.
pub(crate) const ANSWER: Duration = Timeout::Answer.duration();

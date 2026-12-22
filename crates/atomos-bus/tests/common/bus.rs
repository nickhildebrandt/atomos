// SPDX-License-Identifier: Apache-2.0

//! The broker's event loop on a thread of the test's own, listening on a
//! socket in a directory of its own, and stopped when the test is done
//! with it.

use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_bus::broker::{
    Broker, Ending, Limits, Monitoring, Options, Ownership, PeerId, Unlisted,
};
use atomos_bus::event_loop::{self, EventLoop};
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::Connection;
use atomos_testkit::timeout::Timeout;

/// How long an answer is waited for.
pub(crate) const PATIENCE: Duration = Timeout::Answer.duration();

/// The bus's GUID in the tests.
pub(crate) const GUID: Guid = Guid::new([0x5a; 16]);

/// The options of a bus that lets `monitoring` monitor it.
pub(crate) fn options(monitoring: Monitoring) -> Options {
    Options {
        guid: GUID,
        machine_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        monitoring,
        ownership: Ownership {
            unlisted: Unlisted::Permitted,
            grants: std::collections::BTreeMap::new(),
        },
        limits: Limits::default(),
        own_uid: atomos_syscall::process::getuid().as_raw(),
        own_pid: std::process::id(),
    }
}

/// A bus of the test's own, its loop on a thread, stopped when it is
/// dropped.
pub(crate) struct Bus {
    /// Where it is, as a connection is told.
    pub(crate) address: String,
    /// The socket's path.
    pub(crate) path: std::path::PathBuf,
    stop: Option<UnixStream>,
    ended: Option<JoinHandle<Result<(), event_loop::Error>>>,
    /// Each connection the bus ended, with why, as the loop hands it on.
    endings: mpsc::Receiver<(PeerId, Ending)>,
    _directory: tempfile::TempDir,
}

impl Bus {
    /// A bus listening once this returns, letting nobody monitor it.
    pub(crate) fn start() -> Self {
        Self::start_with(Monitoring::Refused)
    }

    /// A bus listening once this returns, letting `monitoring` monitor it.
    pub(crate) fn start_with(monitoring: Monitoring) -> Self {
        let (directory, listener) = listening();
        Self::serve(directory, listener.into(), options(monitoring))
    }

    /// The bus on `listener`, in `directory`, made with `options`.
    pub(crate) fn serve(directory: tempfile::TempDir, listener: OwnedFd, options: Options) -> Self {
        let (stop, stopped) = UnixStream::pair().expect("a pair");
        let (said, endings) = mpsc::channel();
        let ended = std::thread::spawn(move || {
            let mut event_loop = EventLoop::new(listener, Broker::new(options))?;
            event_loop.run(stopped.as_fd(), &mut |peer, why| {
                let _ = said.send((peer, why.clone()));
            })
        });
        let path = directory.path().join("bus");
        Self {
            address: format!("unix:path={}", path.display()),
            path,
            stop: Some(stop),
            ended: Some(ended),
            endings,
            _directory: directory,
        }
    }

    /// A connection to it, greeted.
    pub(crate) fn connect(&self) -> Connection {
        Connection::open(&self.address, PATIENCE)
            .unwrap_or_else(|error| panic!("a connection: {}", atomos_journal::said(&error)))
    }

    /// The next connection the bus ended, with why.
    pub(crate) fn ending(&self) -> (PeerId, Ending) {
        self.endings
            .recv_timeout(PATIENCE)
            .expect("a connection ended in time")
    }

    /// A socket connected to it, nothing said.
    pub(crate) fn socket(&self) -> UnixStream {
        UnixStream::connect(&self.path).expect("connected")
    }

    /// The loop stopped: how it ended.
    pub(crate) fn stop(mut self) -> Result<(), event_loop::Error> {
        self.end()
    }

    /// The loop stopped and joined.
    fn end(&mut self) -> Result<(), event_loop::Error> {
        drop(self.stop.take());
        let Some(ended) = self.ended.take() else {
            return Ok(());
        };
        let (sender, received) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(ended.join());
        });
        match received
            .recv_timeout(Timeout::Answer.duration())
            .expect("the loop ends when told to")
        {
            Ok(ended) => ended,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.end().expect("the loop ended well");
        }
    }
}

/// A directory of the test's own and a socket listening in it, bound
/// through the directory's descriptor (§5d rule 31): the client reaches it
/// by its path, which deep in a checkout is longer than a socket's address
/// holds, so the directory is under the system's temporary one.
pub(crate) fn listening() -> (tempfile::TempDir, UnixListener) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-bus-")
        .tempdir()
        .expect("a directory of the test's own");
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let listener =
        UnixListener::bind(format!("/proc/self/fd/{}/bus", held.as_raw_fd())).expect("listening");
    (directory, listener)
}

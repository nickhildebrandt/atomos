// SPDX-License-Identifier: Apache-2.0

//! The service and the relay run on threads of a test's own: the test's
//! announcements and stop, a journal the test reads from another thread,
//! and the places of a machine laid in the test's directory.

use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;

use atomos_hotplug::kernel;
use atomos_hotplug::presence::interface;
use atomos_hotplug::program::{self, Announcements, Ended, Listener, Places, Relayed, Stop};
use atomos_hotplug::relay;
use atomos_testkit::timeout::Timeout;

use super::Machine;

/// A test's announcements: a socket the test writes a byte to.
pub(crate) struct Told(pub(crate) UnixStream);

impl AsFd for Told {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Announcements for Told {
    /// A byte read is a round due; the test's end of the socket closed ends
    /// the run, as a socket the kernel no longer serves would.
    fn drained(&self) -> Result<bool, kernel::Error> {
        let mut byte = [0_u8; 1];
        // Woken by the relay alone, nothing waits here: read without waiting.
        self.0.set_nonblocking(true).map_err(|_| closed())?;
        match std::io::Read::read(&mut &self.0, &mut byte) {
            Ok(0) => Err(closed()),
            // `n`: an announcement of a device of another bus.
            Ok(_) => Ok(byte != *b"n"),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(_) => Err(closed()),
        }
    }
}

/// A test's stop: a socket the test writes a byte to, asking the run to
/// end.
pub(crate) struct Asked(pub(crate) UnixStream);

impl AsFd for Asked {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Stop for Asked {
    fn asked(&self) -> bool {
        let mut byte = [0_u8; 1];
        std::io::Read::read(&mut &self.0, &mut byte).is_ok_and(|read| read == 1)
    }
}

/// The test's end of the socket closed, as the run is told it.
pub(crate) fn closed() -> kernel::Error {
    kernel::Error::Read(atomos_syscall_process::Errno::PIPE)
}

/// A journal a test reads from another thread, sent a line at a time --
/// whole, as the journal reads each line of a program's: the service's and
/// the relay's lines never run into each other.
pub(crate) struct Journal {
    said: mpsc::Sender<Vec<u8>>,
    line: Vec<u8>,
}

impl Journal {
    /// A journal whose lines go to `said`.
    pub(crate) fn new(said: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            said,
            line: Vec::new(),
        }
    }
}

impl std::io::Write for Journal {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        for byte in bytes {
            self.line.push(*byte);
            if *byte == b'\n' {
                let _ = self.said.send(std::mem::take(&mut self.line));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Reads `heard` into `journal` until it contains `wanted`, or the test's
/// patience is spent: whether it does.
pub(crate) fn heard_until(
    heard: &mpsc::Receiver<Vec<u8>>,
    journal: &mut String,
    wanted: &str,
) -> bool {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while !journal.contains(wanted) {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match heard.recv_timeout(left) {
            Ok(bytes) => journal.push_str(&String::from_utf8_lossy(&bytes)),
            Err(_) => return false,
        }
    }
    true
}

/// Everything `heard` holds now, as text.
pub(crate) fn heard_now(heard: &mpsc::Receiver<Vec<u8>>) -> String {
    heard
        .try_iter()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect()
}

/// Waits until the interface `name` on `port` is switched to `wanted`.
pub(crate) fn switched(machine: &Machine, port: &str, name: &str, wanted: &str) -> bool {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    while std::time::Instant::now() < deadline {
        if machine.switch(port, name) == wanted {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

/// The places of `machine`, a machine with no local session.
pub(crate) fn places(machine: &Machine) -> Places {
    Places {
        sys: machine.sys(),
        runtime: machine.runtime(),
        modules: machine.modules(),
        relayed: None,
    }
}

/// The relay's socket on `machine`, in the service's runtime directory as
/// on a machine.
pub(crate) fn socket(machine: &Machine) -> PathBuf {
    let below = interface::SOCKET
        .strip_prefix("atomos-hotplug/")
        .expect("in the runtime directory");
    machine.runtime().join(below)
}

/// The test's own group, the effective one, which the relay's thread runs
/// in and the kernel tells the service of each connection it makes.
pub(crate) fn own_group() -> u32 {
    atomos_syscall::process::getegid().as_raw()
}

/// The places of `machine` with the seat `seat0`, the relay's group
/// `group`.
pub(crate) fn seated(machine: &Machine, group: Option<u32>) -> Places {
    Places {
        relayed: Some(Relayed {
            seat: "seat0".to_owned(),
            socket: socket(machine),
            group,
        }),
        ..places(machine)
    }
}

/// A run of the service on a thread: the test's end of its announcements,
/// and the thread, which ends once that end is closed.
pub(crate) struct Serving {
    pub(crate) wake: UnixStream,
    pub(crate) thread: JoinHandle<Ended>,
}

impl Serving {
    /// An announcement made, a round due.
    pub(crate) fn announce(&mut self) {
        self.wake.write_all(b"x").expect("announced");
    }

    /// Ended, as by announcements no longer heard.
    pub(crate) fn end(self) -> Ended {
        drop(self.wake);
        self.thread.join().expect("ended")
    }
}

/// A run of the service at `places` on a thread, once it said it is ready,
/// saying its lines to `said`; the relay's socket bound first where a
/// person sits at the machine, as its unit's start binds it.
pub(crate) fn serving(places: Places, said: mpsc::Sender<Vec<u8>>) -> Serving {
    let listener = places
        .relayed
        .as_ref()
        .map(|relayed| Listener::bound(&relayed.socket).expect("the relay's socket"));
    started(places, listener, said)
}

/// [`serving`] on the relay's socket `listener`, bound by the test.
pub(crate) fn serving_on(
    places: Places,
    listener: Listener,
    said: mpsc::Sender<Vec<u8>>,
) -> Serving {
    started(places, Some(listener), said)
}

/// A run of the service at `places` on a thread, listening on `listener`,
/// once it said it is ready.
fn started(places: Places, listener: Option<Listener>, said: mpsc::Sender<Vec<u8>>) -> Serving {
    let (wake, told) = UnixStream::pair().expect("a pair");
    let (ready, readied) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let mut journal = Journal::new(said);
        let (_ask, stop) = UnixStream::pair().expect("a pair");
        program::serve(
            &places,
            listener,
            &Told(told),
            &Asked(stop),
            None,
            &mut || ready.send(()).expect("told"),
            &mut journal,
        )
    });
    readied
        .recv_timeout(Timeout::Answer.duration())
        .expect("ready");
    Serving { wake, thread }
}

/// logind's sessions' directory on `machine`, as the relay watches it.
pub(crate) fn sessions(machine: &Machine) -> PathBuf {
    let sessions = machine.directory.path().join("sessions");
    std::fs::create_dir_all(&sessions).expect("logind's sessions");
    sessions
}

/// A relay on a thread: the test's end of its stop, and the thread.
pub(crate) struct Relaying {
    ask: UnixStream,
    pub(crate) thread: JoinHandle<relay::Ended>,
}

impl Relaying {
    /// Asked to stop, and ended: how.
    pub(crate) fn stop(mut self) -> relay::Ended {
        self.ask.write_all(b"s").expect("asked");
        self.thread.join().expect("ended")
    }
}

/// The relay for `seat0` of `machine` on a thread, hearing logind on the
/// bus at `bus`, saying its lines to `said`.
pub(crate) fn relaying(machine: &Machine, bus: &str, said: mpsc::Sender<Vec<u8>>) -> Relaying {
    let places = relay::Places {
        bus: bus.to_owned(),
        sessions: sessions(machine),
        socket: socket(machine),
    };
    std::fs::create_dir_all(places.socket.parent().expect("its directory"))
        .expect("the socket's directory");
    let (ask, stop) = UnixStream::pair().expect("a pair");
    let thread = std::thread::spawn(move || {
        let mut journal = Journal::new(said);
        relay::relay(&places, "seat0", &Asked(stop), &mut journal)
    });
    Relaying { ask, thread }
}

// SPDX-License-Identifier: Apache-2.0

//! The bus out of descriptors, held to go on: a connection whose process
//! descriptor cannot be had is refused alone, and said, naming its user
//! (REQ-PERM-282), the listening socket rests
//! while the bus has none to accept with, and accepting starts again once
//! a connection leaves -- where `dbus-broker`'s CVE-2026-16730 ended the
//! bus.
//!
//! A test binary of its own: the limit of descriptors is the process's,
//! and no other test may run beside it while it is lowered.

mod common;

use std::io::{Read as _, Write as _};
use std::ops::ControlFlow;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_bus::broker::{Broker, Ending, Monitoring, PeerId, Unadmitted};
use atomos_bus::event_loop::{self, Departure, EventLoop, Local, Supervisor};
use atomos_cryptography::tls::Uninterrupted;
use atomos_dbus::authentication::GREETING;
use atomos_dbus::connection::Connection;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::waited;

use common::bus::{PATIENCE, listening, options};

/// The test's bus's supervisor: each connection judged, and the bus
/// stopped, as the test's bus of atomos-testkit does ([`Local`]), and each
/// connection refused as it was accepted handed to the test.
struct Telling<'a> {
    local: Local<'a>,
    refused: mpsc::Sender<Unadmitted>,
}

impl Supervisor for Telling<'_> {
    fn descriptor(&self) -> BorrowedFd<'_> {
        self.local.descriptor()
    }

    fn pending(&self) -> bool {
        self.local.pending()
    }

    fn readable(&mut self, broker: &mut Broker) -> ControlFlow<()> {
        self.local.readable(broker)
    }

    fn connected(&mut self, broker: &mut Broker, peer: PeerId) {
        self.local.connected(broker, peer);
    }

    fn refused(&mut self, peer: PeerId, why: &str) {
        self.local.refused(peer, why);
    }

    fn ended(&mut self, peer: PeerId, why: &Ending) {
        self.local.ended(peer, why);
    }

    fn left(&mut self, peer: PeerId, how: &Departure) {
        self.local.left(peer, how);
    }

    fn unadmitted(&mut self, why: &Unadmitted) {
        let _ = self.refused.send(why.clone());
    }

    fn handled(&mut self, broker: &mut Broker, now: Instant) -> ControlFlow<(), Option<Duration>> {
        self.local.handled(broker, now)
    }
}

/// The test's bus on a thread of its own, run by [`Telling`].
struct Told {
    path: PathBuf,
    stop: UnixStream,
    refused: mpsc::Receiver<Unadmitted>,
    serving: JoinHandle<Result<(), event_loop::Error>>,
    _directory: tempfile::TempDir,
}

impl Told {
    /// The bus listening once this returns, letting nobody monitor it.
    fn started() -> Self {
        let (directory, listener) = listening("exhausted");
        listener.set_nonblocking(true).expect("not blocking");
        let path = directory.path().join("bus");
        let (stop, stopped) = UnixStream::pair().expect("a pair");
        let (refusing, refused) = mpsc::channel();
        let serving = std::thread::spawn(move || {
            let broker = Broker::new(
                options(Monitoring::Refused),
                atomos_bus::program::descriptor_limit(),
            );
            let mut ended = |_: PeerId, _: &Ending| {};
            let mut telling = Telling {
                local: Local::new(stopped.as_fd(), &mut ended),
                refused: refusing,
            };
            EventLoop::new(OwnedFd::from(listener), broker).run(&mut telling)
        });
        Self {
            path,
            stop,
            refused,
            serving,
            _directory: directory,
        }
    }

    /// A socket connected to the bus, nothing said.
    fn socket(&self) -> UnixStream {
        UnixStream::connect(&self.path).expect("connected")
    }

    /// A connection to the bus, greeted.
    fn connect(&self) -> Connection {
        Connection::open(&format!("unix:path={}", self.path.display()), PATIENCE)
            .expect("a connection")
    }

    /// The bus stopped, and how its loop ended.
    fn stopped(self) -> Result<(), event_loop::Error> {
        drop(self.stop);
        self.serving.join().expect("the bus's thread")
    }
}

/// The lowest descriptor number free with every number below it in use:
/// the gaps below the highest open one filled with copies, kept in
/// `fillers`, so that the next descriptors are numbered from it on.
fn first_free(fillers: &mut Vec<OwnedFd>) -> u64 {
    let highest = std::fs::read_dir("/proc/self/fd")
        .expect("the descriptors")
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
        .max()
        .expect("some");
    loop {
        let copy = atomos_syscall::io::dup(std::io::stdin()).expect("a copy");
        let number = u64::try_from(copy.as_raw_fd()).expect("positive");
        if number >= highest {
            // The listing's own descriptor was the highest; this one is
            // past every gap.
            return number;
        }
        fillers.push(copy);
    }
}

/// The process's descriptors limited to numbers below `to`, at most
/// `maximum`.
fn limit(to: u64, maximum: Option<u64>) {
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(to),
            maximum,
        },
    )
    .expect("limited");
}

/// Verifies: REQ-PERM-114. Technique: fault-injection. Oracle: observation (the client's
/// socket closed by the bus, read at the client's end).
#[test]
fn the_bus_out_of_descriptors_refuses_one_connection_and_goes_on() {
    let before = getrlimit(Resource::Nofile).expect("the limit");
    let bus = Told::started();
    let mut first = bus.connect();
    let mut fillers = Vec::new();
    let free = first_free(&mut fillers);
    // Room for a client's socket and the bus's end of it, and not for the
    // process descriptor the bus asks of it: refused, and closed.
    limit(free + 2, before.maximum);
    let mut refused = Uninterrupted::new(bus.socket(), PATIENCE);
    let mut said = Vec::new();
    refused.read_to_end(&mut said).expect("closed by the bus");
    assert_eq!(said, b"");
    drop(refused);
    // And said, naming its user.
    assert_eq!(
        waited::received(&bus.refused, Timeout::Answer),
        Ok(Unadmitted::ProcessDescriptor {
            user: atomos_syscall::process::getuid().as_raw(),
            errno: atomos_syscall_process::Errno::MFILE,
        })
    );
    // Room for a client's socket alone: the bus cannot accept, and waits.
    limit(free + 1, before.maximum);
    let mut waiting = Uninterrupted::new(bus.socket(), PATIENCE);
    assert!(first.name_owner(":1.1", PATIENCE).expect("asked").is_some());
    // Room again -- the socket, the bus's end, the process descriptor, and
    // the one file at a time judging the process reads under /proc -- and
    // no connection gone to say so: the bus tries again on its own, and
    // accepts once more.
    limit(free + 4, before.maximum);
    waiting.write_all(GREETING).expect("greeted");
    let mut answer = [0_u8; 6];
    waiting.read_exact(&mut answer).expect("answered");
    assert_eq!(&answer, b"DATA\r\n");
    setrlimit(Resource::Nofile, before).expect("restored");
    drop(fillers);
    drop(waiting);
    drop(first);
    let mut last = bus.connect();
    assert!(last.name_owner(":1.1", PATIENCE).expect("asked").is_none());
    drop(last);
    assert_eq!(bus.stopped(), Ok(()));
}

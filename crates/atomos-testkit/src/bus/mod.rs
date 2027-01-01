// SPDX-License-Identifier: Apache-2.0

//! A D-Bus bus of a test's own: atomos's own broker, `atomos-bus` -- the
//! broker the images run in place of `dbus-daemon` (roadmap M22.39), so
//! that a test meets the bus atomos ships and finds its errors (the owner,
//! 2026-12-22) -- its event loop on a thread of the test's process, on a
//! socket in a [`shallow`](crate::shallow) directory of its own.
//!
//! **What it is configured as.** A [`Configuration`] says which bus it
//! stands for: a person's [`Configuration::session`] bus, where every
//! connection may own every name and send every message, or the machine's
//! [`Configuration::system`] bus, which `dbus-daemon`'s `system.conf`
//! locks down -- nobody owns a name, nor calls a method, that a policy
//! does not allow ([`atomos_bus_policy`]) -- where a stand-in for logind,
//! NetworkManager or polkit is given its name and its callers by
//! [`Configuration::owning`], as the service's package's policy file gives
//! them, or by the file itself ([`Configuration::policy`]), compiled by the
//! compiler the launcher compiles an image's files with. Each is made by
//! the constructor the bus's launcher makes an image's bus with
//! (`atomos_bus::broker::Options::of`, roadmap M22.37), so that it has the
//! limits of its kind (`Limits::session`,
//! `Limits::system`) and its monitoring as the coordinator's P2 says:
//! watching every message (`BecomeMonitor`) is nobody's on a session bus
//! and the superuser's alone on the system bus, unless the test asks for
//! it ([`Configuration::monitored`]), as a test image's buses allow it.
//! Each connection is judged as the launcher judges it, by its process's
//! unit (`atomos_bus::identity::judged`), before its `Hello` is answered.
//! The bus reads nothing of the machine's but its connections' control
//! groups: no service directory,
//! so that it activates nothing and a name nobody owns is refused at once
//! (`org.freedesktop.DBus.Error.ServiceUnknown`), no policy file, and no
//! machine ID -- `Peer.GetMachineId` says [`MACHINE_ID`].
//!
//! **Listening once it is made.** The socket is bound and listening before
//! [`Bus::start`] returns, so that a client connects at once: the kernel
//! queues a connection until the loop accepts it. No line is waited for and
//! no file looked at.
//!
//! **Gone with its test, however the test ends.** The bus is a thread of
//! the test's process: a test killed -- its binary's timeout, a person's
//! `Ctrl-C`, `SIGKILL` -- takes it along, its socket refusing from then on,
//! and no program is left behind. The bus is stopped, and its directory
//! removed, when the [`Bus`] is dropped; [`Bus::stop`] ends it earlier,
//! under every connection to it.
//!
//! **And no test reaches the machine's buses** (CONTRIBUTING §7): every
//! program the testkit starts ([`crate::run::command`]) is given both
//! buses at [`CLOSED`], an address no socket can ever be at, unless the
//! test names one of its own there -- or the test is itself a program the
//! testkit started, whose buses are the ones the testkit gave it
//! ([`GIVEN`]), and are passed on: the headless display's tests start a
//! second instance of their app on the display's bus.
//!
//! **Late, where the flakes stage asks.** A program given a seed in
//! [`DELAYS`] lets each connection in to each of its buses after a delay
//! drawn from it, up to [`LONGEST`] ([`delay`]): the flakes stage's row
//! that varies the order connections meet the bus in.
//!
//! **And what stands on it.** A service the test stands in for -- logind,
//! a notification server, the bus of a portal -- is one [`Service`]: a
//! connection that owns its names, answers by the test's [`Answerer`] and
//! keeps every [`Call`]; logind's own is [`crate::logind`]'s. A client's
//! refusals of what no bus would send are reached on a [`Scripted`] bus
//! instead, whose every byte the test writes.

mod delayed;
mod scripted;
mod service;

use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, mpsc};

use atomos_bus::broker::{Broker, Ending, Instance, Options, PeerId};
use atomos_bus::event_loop::{self, Local};
use atomos_bus_policy::{self as policy, Accounts, Policy, Scope};
use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::Connection;

use crate::timeout::Timeout;

pub use delayed::{DELAYS, LONGEST, delay};
pub use scripted::{Client, Scripted};
pub use service::{Answerer, Call, Outbox, Record, Service, answer, refusal};

/// The variable a D-Bus client -- libdbus, sd-bus, GIO -- finds the
/// machine's system bus by.
pub const SYSTEM_BUS: &str = "DBUS_SYSTEM_BUS_ADDRESS";

/// The variable a D-Bus client finds the person's session bus by.
pub const SESSION_BUS: &str = "DBUS_SESSION_BUS_ADDRESS";

/// The address a program the testkit starts is given for both buses where
/// its test names none: a path under `/dev/null`, a character device, under
/// which no file can ever be made -- by root neither -- so that a client is
/// refused at once (`ENOTDIR`), never reaching the machine's systemd,
/// polkit or session services, and never one that a later program put
/// there.
pub const CLOSED: &str = "unix:path=/dev/null/atomos-tests-are-given-no-bus";

/// The machine ID the bus says (`org.freedesktop.DBus.Peer.GetMachineId`):
/// none of a real machine's, so that a test's answer is the same on every
/// machine.
pub const MACHINE_ID: &str = "a7b0c5e5f0dd5e5b0d1e5a7b0c5e5f0d";

/// The variable the environment of every program the testkit starts is
/// marked with: its two buses are ones the testkit gave it -- [`CLOSED`],
/// or a bus of its test's own the test named -- and so is its state
/// directory ([`crate::run::NO_STATE`], or one its test named), and a
/// program it starts in turn is given the same. A test that a shell or
/// cargo started has no mark, and its buses and its state may be the
/// machine's and its person's.
pub const GIVEN: &str = "ATOMOS_TESTKIT_GIVEN";

/// Which bus a test's bus stands for, and who may do what on it.
#[derive(Debug, Clone)]
pub struct Configuration {
    /// What the broker is made with.
    options: Options,
}

impl Configuration {
    /// A person's session bus: every connection may own every name, with a
    /// session bus's limits.
    ///
    /// # Panics
    ///
    /// Where the kernel gives no randomness for the bus's GUID.
    #[must_use]
    pub fn session() -> Self {
        Self::of(Scope::Session)
    }

    /// The machine's system bus: a name is owned, and a method called, only
    /// where the policy allows it ([`Configuration::owning`],
    /// [`Configuration::policy`]), every other request refused
    /// (`AccessDenied`), with a system bus's limits.
    ///
    /// # Panics
    ///
    /// Where the kernel gives no randomness for the bus's GUID.
    #[must_use]
    pub fn system() -> Self {
        Self::of(Scope::System)
    }

    /// `name` owned by the test's own user, whom every connection of the
    /// test is, and called by every connection: a service the test stands
    /// in for, as its package's policy file gives its user the name and
    /// lets anybody call it (`<allow own=.../>` in a `<policy user=...>`,
    /// `<allow send_destination=.../>` in the default context).
    ///
    /// # Panics
    ///
    /// Where `name` is no well-known name: the test's own fault.
    #[must_use]
    pub fn owning(self, name: &str) -> Self {
        let uid = self.options.own_uid;
        self.policy(&format!(
            "<busconfig>\n  <policy user=\"{uid}\">\n    <allow own=\"{name}\"/>\n  </policy>\n  \
             <policy context=\"default\">\n    <allow send_destination=\"{name}\"/>\n  \
             </policy>\n</busconfig>\n"
        ))
    }

    /// `text`, a policy file as a package ships it, compiled after what the
    /// bus's policy holds, as a file of the machine's is. It names users
    /// and groups by number -- the test's own user is its process's uid -- since
    /// the test's bus reads no account database: a user or group named
    /// otherwise is set aside, as `dbus-daemon` sets aside one it does not
    /// know.
    ///
    /// # Panics
    ///
    /// Where the file does not compile, saying why: the test's own fault.
    #[must_use]
    pub fn policy(mut self, text: &str) -> Self {
        let accounts = Accounts::default();
        let compiled = policy::compile_text(
            std::mem::take(&mut self.options.policy),
            "<the test's policy>",
            text,
            &accounts,
        )
        .unwrap_or_else(|error| panic!("the test's policy: {}", atomos_error::said(&error)));
        self.options.policy = compiled.policy;
        self
    }

    /// Every connection may watch every message (`BecomeMonitor`), as on
    /// a test image's buses.
    #[must_use]
    pub fn monitored(mut self) -> Self {
        self.options = self.options.monitored();
        self
    }

    /// `bytes` may wait for each connection (`Limits::outbox_bytes`),
    /// instead of the budget of the bus's kind: for a test of what a client
    /// does with more than it keeps, which the images' budget spares it --
    /// a lone sender may fill a quarter of it, and what it sends past that
    /// is not delivered (decision 0240).
    #[must_use]
    pub const fn outbox_budget(mut self, bytes: usize) -> Self {
        self.options.limits.outbox_bytes = bytes;
        self
    }

    /// The configuration of the bus `scope` names, compiled as the
    /// launcher compiles it (`Options::of`).
    fn of(scope: Scope) -> Self {
        // Drawn at random, as a broker draws its own: the specification's
        // GUID tells one server from every other.
        let mut guid = [0; 16];
        atomos_syscall_process::random::fill(&mut guid).expect("the kernel's randomness");
        Self {
            options: Options::of(
                scope,
                Instance {
                    guid: Guid::new(guid),
                    machine_id: Some(MACHINE_ID.to_owned()),
                    own_uid: atomos_syscall::process::getuid().as_raw(),
                    own_pid: std::process::id(),
                },
                Policy::of(scope),
            ),
        }
    }
}

/// The broker's own options, whole: for the broker's own tests, which
/// hold it to a GUID of their own and limits the images do not have.
impl From<Options> for Configuration {
    fn from(options: Options) -> Self {
        Self { options }
    }
}

/// A bus of a test's own, listening.
///
/// The fields are dropped in their order: the loop is ended before its
/// directory is removed. A bus is shared between a test's threads
/// (`Sync`): a stand-in started on one while another holds the bus too, as
/// when a test starts a service again while the last one lets its name go.
#[derive(Debug)]
pub struct Bus {
    /// The end of a pair whose closing stops the loop.
    stop: Option<UnixStream>,
    /// How the loop ended, once it has: its thread says it here, and a
    /// thread that panicked says nothing.
    ended: Option<Mutex<mpsc::Receiver<Result<(), event_loop::Error>>>>,
    /// Each connection the bus ended, with why.
    endings: Mutex<mpsc::Receiver<(PeerId, Ending)>>,
    /// The directory of its own its socket is in, removed with it; none
    /// for a socket in a directory its caller keeps ([`Bus::at`]).
    _directory: Option<crate::shallow::Directory>,
    /// Its socket.
    path: PathBuf,
    /// Where it is, as a connection is told.
    address: String,
}

impl Bus {
    /// A session bus ([`Configuration::session`]), listening, in a shallow
    /// directory named after `topic`.
    ///
    /// # Panics
    ///
    /// Where its directory or socket cannot be made: a test without its
    /// bus cannot run.
    #[must_use]
    pub fn start(topic: &str) -> Self {
        Self::configured(topic, Configuration::session())
    }

    /// A bus as `configuration` says, listening, in a shallow directory
    /// named after `topic`.
    ///
    /// # Panics
    ///
    /// Where its directory or socket cannot be made.
    #[must_use]
    pub fn configured(topic: &str, configuration: Configuration) -> Self {
        let (directory, listener) = listening(topic);
        Self::serving(directory, listener.into(), configuration)
    }

    /// The bus on `listener`, a socket listening in `directory` as `bus`
    /// ([`listening`]), which a test may have connected to before: for the
    /// broker's own tests, which hold it to what comes before its loop.
    ///
    /// # Panics
    ///
    /// Where its thread cannot be started.
    #[must_use]
    pub fn serving(
        directory: crate::shallow::Directory,
        listener: OwnedFd,
        configuration: Configuration,
    ) -> Self {
        let path = directory.path().join(SOCKET);
        Self::run(Some(directory), path, listener, configuration)
    }

    /// A bus as `configuration` says, listening at `socket`, in a
    /// directory its caller keeps and removes: a machine's, whose QEMU
    /// joins the bus by the socket's name there. `socket` is the address
    /// this process binds, reached through the directory's descriptor
    /// where its path is too long for one (`atomos_qemu::directory`), and
    /// is the bus's address for as long as that is held.
    ///
    /// # Panics
    ///
    /// Where its socket cannot be made, or its thread started.
    #[must_use]
    pub fn at(socket: &Path, configuration: Configuration) -> Self {
        let listener = UnixListener::bind(socket).expect("the bus's socket, listening");
        Self::run(None, socket.to_owned(), listener.into(), configuration)
    }

    /// The bus on `listener`, listening at `path`, its loop started, its
    /// connections let in late where the program was given a seed
    /// ([`DELAYS`]).
    fn run(
        directory: Option<crate::shallow::Directory>,
        path: PathBuf,
        listener: OwnedFd,
        configuration: Configuration,
    ) -> Self {
        let delays = delayed::seed(std::env::var_os(DELAYS));
        Self::run_delayed(directory, (path, listener), configuration, delays)
    }

    /// [`Bus::run`], its connections let in late by the delays `delays`
    /// draws, where it is a seed.
    fn run_delayed(
        directory: Option<crate::shallow::Directory>,
        (path, listener): (PathBuf, OwnedFd),
        configuration: Configuration,
        delays: Option<String>,
    ) -> Self {
        // Not blocking, as the broker's loop takes it from its launcher.
        let listener = UnixListener::from(listener);
        listener
            .set_nonblocking(true)
            .expect("the bus's socket, not blocking");
        let listener = OwnedFd::from(listener);
        // The bus admits its connections by this process's limit of open
        // descriptors, which its caller started it with: room for a
        // connection's whole read first.
        crate::descriptors::room_for(atomos_bus::broker::CONNECTION_DESCRIPTORS);
        let (stop, stopped) = UnixStream::pair().expect("a pair of sockets");
        let (said, endings) = mpsc::channel();
        let (done, ended) = mpsc::channel();
        std::thread::Builder::new()
            .name("atomos-bus".to_owned())
            .spawn(move || {
                let mut ended = |peer: PeerId, why: &Ending| {
                    let _ = said.send((peer, why.clone()));
                };
                let served = event_loop::Bus::new(
                    listener,
                    Broker::new(
                        configuration.options,
                        atomos_bus::program::descriptor_limit(),
                    ),
                )
                .and_then(|mut served| {
                    let mut local = Local::new(OwnedFd::from(stopped), &mut ended);
                    match delays {
                        Some(seed) => served.run(&mut delayed::Delayed::new(local, seed)),
                        None => served.run(&mut local),
                    }
                });
                let _ = done.send(served);
            })
            .expect("the bus's thread");
        Self {
            stop: Some(stop),
            ended: Some(Mutex::new(ended)),
            endings: Mutex::new(endings),
            _directory: directory,
            address: atomos_dbus::address::Address::of_socket(&path).to_string(),
            path,
        }
    }

    /// Where it is, as a connection is told: `unix:path=...`.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Its socket's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A connection to it, authenticated and greeted (`Hello`).
    ///
    /// # Panics
    ///
    /// Where it cannot be made within [`Timeout::Answer`].
    #[must_use]
    pub fn connect(&self) -> Connection {
        Connection::open(&self.address, Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
    }

    /// The next connection the bus ended, with why, where it ends one
    /// within [`Timeout::Answer`].
    #[must_use]
    pub fn ending(&self) -> Option<(PeerId, Ending)> {
        self.endings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(Timeout::Answer.duration())
            .ok()
    }

    /// Ends the bus, under every connection to it: they see their socket
    /// closed, and a new one is refused.
    ///
    /// # Panics
    ///
    /// Where its loop failed, panicked or did not end within
    /// [`Timeout::Answer`]: the bus atomos ships failed under the test.
    pub fn stop(&mut self) {
        // Its path first: a connection asked for after this finds no
        // socket, though a program another thread of the test is starting
        // holds the listening one until its exec (§5d rule 42). Gone
        // already, where it was stopped before.
        let _ = std::fs::remove_file(&self.path);
        drop(self.stop.take());
        let Some(ended) = self.ended.take() else {
            return;
        };
        let ended = ended.into_inner().unwrap_or_else(PoisonError::into_inner);
        match ended.recv_timeout(Timeout::Answer.duration()) {
            Ok(Ok(())) => {}
            failed => panic!(
                "the bus's loop failed, or did not end within {:?} when told to: {failed:?}",
                Timeout::Answer.duration()
            ),
        }
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        if std::thread::panicking() {
            // Ended without its verdict: the test has failed already.
            drop(self.stop.take());
        } else {
            self.stop();
        }
    }
}

/// The name of a bus's socket in its directory.
const SOCKET: &str = "bus";

/// A shallow directory named after `topic`, and a socket listening in it
/// as `bus`: a client reaches it by its path, which deep in a checkout
/// would be longer than a socket's address holds.
///
/// # Panics
///
/// Where either cannot be made.
#[must_use]
pub fn listening(topic: &str) -> (crate::shallow::Directory, UnixListener) {
    let directory = crate::shallow::directory(topic).expect("a directory of the test's own");
    let listener =
        UnixListener::bind(directory.path().join(SOCKET)).expect("the bus's socket, listening");
    (directory, listener)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    use atomos_dbus::address::Address;
    use atomos_dbus::connection::Error;
    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{BUS, MONITORING, PEER};
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::ReverseDomainName;
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Bus, CLOSED, Configuration, MACHINE_ID};
    use crate::timeout::Timeout;

    /// Verifies: REQ-CI-655. Technique: scenario, a bus given a seed.
    /// Oracle: the delayed module's promise -- each connection let in, its
    /// `Hello` answered and its calls served, no sooner than the delay its
    /// number draws from the seed, and the bus stopped as any other.
    #[test]
    fn a_bus_given_a_seed_lets_each_connection_in_after_its_drawn_delay() {
        let seed = "breaker/11.1/atomos-testkit lib/atomos_testkit";
        let (directory, listener) = super::listening("delayed");
        let path = directory.path().join(super::SOCKET);
        let mut bus = Bus::run_delayed(
            Some(directory),
            (path, listener.into()),
            Configuration::session(),
            Some(seed.to_owned()),
        );
        for number in 0..3 {
            let began = std::time::Instant::now();
            let connection = bus.connect();
            assert!(
                began.elapsed() >= super::delay(seed, number),
                "connection {number} let in after {:?}, before its delay {:?}",
                began.elapsed(),
                super::delay(seed, number)
            );
            drop(connection);
        }
        assert!(asked(&bus, BUS, "GetId", Vec::new()).is_ok());
        bus.stop();
    }

    /// The `Hello` handshake's first bytes on a connection: the `EXTERNAL`
    /// authentication of this process's user, as the specification spells
    /// it -- a nul byte, then `AUTH EXTERNAL` and the user id in hex.
    fn authenticated(stream: &mut UnixStream) -> String {
        let uid = atomos_syscall::process::getuid().as_raw();
        let hex = atomos_hexadecimal::encode(uid.to_string());
        stream
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())
            .expect("sent");
        // The answer whole, to its line's end: one read is no message.
        let mut answer = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(stream), &mut answer)
            .expect("answered");
        answer
    }

    /// `member` of the bus's `interface` called with `body` on `bus`: its
    /// answer, or the name of the error it was refused with.
    fn asked(
        bus: &Bus,
        interface: ReverseDomainName,
        member: &str,
        body: Vec<Value>,
    ) -> Result<Vec<Value>, String> {
        let call = Message::method_call(atomos_dbus::specified::BUS_PATH, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        match bus.connect().call(&call, Timeout::Answer.duration()) {
            Ok(answer) => Ok(answer.body().expect("its body").to_vec()),
            Err(Error::Refused { name, .. }) => Err(name),
            Err(other) => panic!("{member}: {}", atomos_error::said(&other)),
        }
    }

    /// `name` requested on `bus`: `RequestName`'s answer, or its refusal.
    fn requested(bus: &Bus, name: &str) -> Result<Vec<Value>, String> {
        asked(
            bus,
            BUS,
            "RequestName",
            vec![Value::from(name), Value::Uint32(0)],
        )
    }

    #[test]
    fn a_bus_accepts_a_connection_as_soon_as_it_is_started() {
        // At once, with no wait between: the bus listens when `start`
        // returns, and authenticates its user.
        for round in 0..20 {
            let bus = Bus::start("bus-test");
            let mut stream = UnixStream::connect(bus.path())
                .unwrap_or_else(|error| panic!("round {round}: {}", atomos_error::said(&error)));
            assert!(
                authenticated(&mut stream).starts_with("OK "),
                "round {round}"
            );
        }
    }

    #[test]
    fn a_bus_is_shared_between_a_test_s_threads() {
        // A connection made on another thread while this one holds the bus
        // and makes its own: two clients of the one bus.
        let bus = Bus::start("bus-test");
        let (here, there) = std::thread::scope(|scope| {
            let there = scope.spawn(|| bus.connect().unique_name().to_string());
            let here = bus.connect().unique_name().to_string();
            (here, there.join().expect("the other thread's connection"))
        });
        assert!(
            here.starts_with(':') && there.starts_with(':'),
            "{here} {there}"
        );
        assert_ne!(here, there);
    }

    #[test]
    fn a_bus_is_named_by_its_socket_s_path() {
        let bus = Bus::start("bus-test");
        assert_eq!(bus.address(), Address::of_socket(bus.path()).to_string());
        assert!(bus.path().ends_with("bus"), "{}", bus.path().display());
    }

    #[test]
    fn a_bus_at_a_socket_of_its_caller_s_is_reached_there_and_leaves_the_directory() {
        // Requirement: a bus served in a directory its caller keeps -- a
        // machine's, whose QEMU joins it -- is at that socket, and leaves
        // the directory to its caller once stopped. Technique: state
        // transition (served, stopped). Oracle: a client greeted there;
        // the socket gone and the directory left.
        // Shallow (§5d rule 31): the bus binds the socket by its path.
        let directory =
            crate::shallow::directory("bus-test").expect("a directory of the test's own");
        let socket = directory.path().join("display.bus");
        let mut bus = Bus::at(&socket, Configuration::session());
        assert_eq!(bus.address(), Address::of_socket(&socket).to_string());
        assert!(bus.connect().unique_name().to_string().starts_with(':'));
        bus.stop();
        assert!(!socket.exists() && directory.path().is_dir());
    }

    #[test]
    fn a_stopped_bus_refuses() {
        let mut bus = Bus::start("bus-test");
        let path = bus.path().to_owned();
        let mut connected = bus.connect();
        bus.stop();
        let refused = UnixStream::connect(&path).expect_err("refused");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::NotFound,
            "{}",
            path.display()
        );
        // Its connections see their socket closed, after what the bus sent
        // them before it ended: `Hello`'s `NameAcquired`.
        loop {
            match connected.receive(Timeout::Answer.duration()) {
                Ok(Some(_)) => {}
                Ok(None) => panic!("a connection outlived its bus"),
                Err(_) => break,
            }
        }
        // Stopped twice is stopped.
        bus.stop();
        // Where its directory lies, read while it is held: its path names
        // nothing once the bus is dropped.
        let place = std::fs::canonicalize(path.parent().expect("its directory"))
            .expect("where its directory lies");
        drop(bus);
        assert!(!place.exists(), "its directory is removed with it");
    }

    #[test]
    #[should_panic(expected = "the bus's loop failed")]
    fn a_loop_that_fails_is_said_when_the_bus_stops() {
        // A connected socket given as the listener: readable, and accepting
        // on it fails, which ends the loop.
        let (listener, mut other) = UnixStream::pair().expect("a pair");
        other.write_all(b"x").expect("written");
        let directory = crate::shallow::directory("bus-test").expect("a directory");
        let mut bus = Bus::serving(directory, listener.into(), Configuration::session());
        // The loop ended by itself: its end of the pair closed, which the
        // other end is told -- before the bus is told to stop.
        let answer = Timeout::Answer.duration();
        let bound = atomos_syscall::time::Timespec {
            tv_sec: i64::try_from(answer.as_secs()).expect("seconds"),
            tv_nsec: i64::from(answer.subsec_nanos()),
        };
        let mut drained = [0_u8; 1];
        loop {
            let ready = atomos_syscall::event::poll(
                &mut [atomos_syscall::event::PollFd::new(
                    &other,
                    atomos_syscall::event::PollFlags::IN,
                )],
                Some(&bound),
            )
            .expect("polled");
            assert_eq!(ready, 1, "the loop did not end by itself");
            // Closed: the end of its stream, or reset, its byte unread.
            if !matches!(std::io::Read::read(&mut other, &mut drained), Ok(1)) {
                break;
            }
        }
        bus.stop();
    }

    #[test]
    #[should_panic(expected = "a connection: ")]
    fn a_connection_to_a_stopped_bus_fails_the_test_saying_why() {
        let mut bus = Bus::start("bus-test");
        bus.stop();
        let _ = bus.connect();
    }

    /// Verifies: M22.37. Technique: error guessing, a policy the compiler refuses. Oracle: the panic's text.
    /// A test's policy that does not compile fails the test, saying why.
    #[test]
    #[should_panic(expected = "the test's policy: <the test's policy>, line 1")]
    fn a_test_s_policy_that_does_not_compile_fails_the_test_saying_why() {
        let _ =
            Configuration::system().policy("<busconfig><policy at_console=\"true\"/></busconfig>");
    }

    #[test]
    #[should_panic(expected = "the test fails")]
    fn a_bus_a_failing_test_drops_ends_without_a_verdict_of_its_own() {
        let _bus = Bus::start("bus-test");
        panic!("the test fails");
    }

    #[test]
    fn a_session_bus_lets_every_connection_own_every_name() {
        let bus = Bus::start("bus-test");
        assert_eq!(
            requested(&bus, "de.ts13.atomos.Anything"),
            Ok(vec![Value::Uint32(1)]),
            "the primary owner"
        );
    }

    #[test]
    fn a_system_bus_lets_a_name_be_owned_only_where_its_configuration_lists_it() {
        let bus = Bus::configured(
            "bus-test",
            Configuration::system().owning("org.freedesktop.login1"),
        );
        assert_eq!(
            requested(&bus, "org.freedesktop.login1"),
            Ok(vec![Value::Uint32(1)])
        );
        assert_eq!(
            requested(&bus, "org.freedesktop.NetworkManager"),
            Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
        );
    }

    #[test]
    fn a_bus_is_watched_only_where_its_configuration_says_so() {
        let become_monitor = |bus: &Bus| {
            asked(
                bus,
                MONITORING,
                "BecomeMonitor",
                vec![
                    Value::Array(Array::new(Type::String, Vec::new()).expect("no rules")),
                    Value::Uint32(0),
                ],
            )
        };
        assert_eq!(
            become_monitor(&Bus::start("bus-test")),
            Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
        );
        assert_eq!(
            become_monitor(&Bus::configured(
                "bus-test",
                Configuration::session().monitored()
            )),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_bus_says_no_machine_s_id_and_activates_nothing() {
        let bus = Bus::start("bus-test");
        assert_eq!(
            asked(&bus, PEER, "GetMachineId", Vec::new()),
            Ok(vec![Value::from(MACHINE_ID)])
        );
        assert_eq!(
            asked(&bus, BUS, "ListActivatableNames", Vec::new()),
            Ok(vec![Value::Array(
                Array::new(Type::String, vec![Value::from("org.freedesktop.DBus")]).expect("names")
            )])
        );
    }

    #[test]
    fn two_buses_are_two_servers() {
        // Each says a GUID of its own when a client authenticates.
        let guid = |bus: &Bus| {
            let mut stream = UnixStream::connect(bus.path()).expect("connected");
            authenticated(&mut stream).trim().to_owned()
        };
        assert_ne!(guid(&Bus::start("bus-test")), guid(&Bus::start("bus-test")));
    }

    #[test]
    fn a_connection_the_bus_ends_is_said_with_why() {
        let bus = Bus::start("bus-test");
        let mut stream = UnixStream::connect(bus.path()).expect("connected");
        assert!(authenticated(&mut stream).starts_with("OK "));
        // A message whose header says it is in an endianness no message is.
        stream
            .write_all(b"BEGIN\r\nX\x01\x00\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00")
            .expect("sent");
        let (_, why) = bus.ending().expect("the connection ended");
        assert_eq!(why.to_string(), "it broke the protocol");
    }

    #[test]
    fn the_address_a_test_names_no_bus_at_can_never_be_listened_at() {
        let path = CLOSED.strip_prefix("unix:path=").expect("a path's address");
        let refused = UnixStream::connect(path).expect_err("refused");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::NotADirectory,
            "{}",
            atomos_error::said(&refused)
        );
        // Not by root either: nothing can be made under a device.
        assert!(std::fs::create_dir_all(path).is_err());
    }

    /// The variable that makes the test below a program the testkit
    /// started, which says where its buses are and whether each answers;
    /// its value, the test's part.
    const GUARDED: &str = "ATOMOS_TESTKIT_BUS_GUARDED";

    /// The test below, by its name.
    const GUARD_TEST: &str =
        "bus::tests::a_program_the_testkit_starts_reaches_no_bus_of_its_test_s_environment";

    /// This test binary run for [`GUARD_TEST`] alone, as `part`, by the
    /// testkit's [`Run`](crate::run::Run): what it said.
    fn guard_part(part: &str, run: impl FnOnce(crate::run::Run) -> crate::run::Run) -> String {
        let ran = run(
            crate::run::Run::new(std::env::current_exe().expect("this test"))
                .args(["--exact", GUARD_TEST, "--test-threads=1", "--nocapture"])
                .env(GUARDED, part),
        )
        .output()
        .unwrap_or_else(|error| panic!("{part}: {}", atomos_error::said(&error)));
        let said = String::from_utf8_lossy(&ran.stdout).into_owned();
        assert!(ran.status.success(), "{part}: {}\n{said}", ran.status);
        said
    }

    #[test]
    fn a_program_the_testkit_starts_reaches_no_bus_of_its_test_s_environment() {
        use super::{GIVEN, SESSION_BUS, SYSTEM_BUS};
        match std::env::var(GUARDED).as_deref() {
            // The program a test started: each bus it was given, and
            // whether a client -- as libdbus, sd-bus and GIO read the
            // variables -- reaches it.
            Ok("client") => {
                for variable in [SYSTEM_BUS, SESSION_BUS] {
                    let address = std::env::var(variable).unwrap_or_default();
                    let reached = atomos_dbus::connection::Connection::open(
                        &address,
                        Timeout::Answer.duration(),
                    )
                    .is_ok();
                    println!("bus: {variable} {address} reached={reached}");
                }
                return;
            }
            // The test: the buses its environment names, and what the
            // program it starts reaches.
            Ok("test") => {
                for variable in [SYSTEM_BUS, SESSION_BUS] {
                    let given = std::env::var(variable).unwrap_or_default();
                    println!("given: {variable} {given}");
                }
                print!("{}", guard_part("client", |run| run));
                return;
            }
            _ => {}
        }
        // A bus that answers, stood in for the machine's: never the
        // machine's own, which the test is to reach in no case.
        let machine = Bus::start("bus-machine");
        let address = machine.address();
        // A test a shell started, as cargo is: its environment names the
        // machine's buses, unmarked ...
        let said = guard_part("test", |run| {
            run.env_remove(GIVEN)
                .env(SYSTEM_BUS, address)
                .env(SESSION_BUS, address)
        });
        for variable in [SYSTEM_BUS, SESSION_BUS] {
            assert!(
                said.contains(&format!("given: {variable} {address}\n")),
                "{said}"
            );
            // ... and the program it starts is given neither, and is
            // refused at once.
            assert!(
                said.contains(&format!("bus: {variable} {CLOSED} reached=false\n")),
                "{said}"
            );
        }
        // A test the testkit started on a session bus of its test's own,
        // as the headless display starts its tests: the program it starts
        // is given that bus, and no system bus.
        let passed = guard_part("test", |run| run.env(SESSION_BUS, address));
        assert!(
            passed.contains(&format!("bus: {SESSION_BUS} {address} reached=true\n")),
            "{passed}"
        );
        assert!(
            passed.contains(&format!("bus: {SYSTEM_BUS} {CLOSED} reached=false\n")),
            "{passed}"
        );
    }

    /// The variable that makes the test below the process that is killed:
    /// it names the file the bus's socket's path is written to.
    const KILLED: &str = "ATOMOS_TESTKIT_BUS_KILLED";

    #[test]
    fn a_bus_ends_with_the_test_that_started_it_though_the_test_is_killed() {
        if let Some(told) = std::env::var_os(KILLED) {
            // The test that is killed: its bus started, its socket named,
            // and held until the kill, which no `Drop` outlives -- never for
            // a while, which a slow parent could outwait (§5d rule 44).
            let bus = Bus::start("bus-killed");
            let partial = std::path::PathBuf::from(&told).with_extension("partial");
            std::fs::write(&partial, bus.path().as_os_str().as_encoded_bytes()).expect("written");
            moved(Name::path(&partial), Name::path(&told), Existing::Refused).expect("told");
            loop {
                std::thread::park();
            }
        }
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let told = directory.path().join("socket");
        let mut killed = crate::run::test_started(
            "bus::tests::a_bus_ends_with_the_test_that_started_it_though_the_test_is_killed",
            KILLED,
            &told,
        )
        .expect("the test to kill started");
        // Named by a rename, so that a name there is a whole path.
        let until = std::time::Instant::now() + Timeout::Start.duration();
        while !told.exists() {
            assert!(
                std::time::Instant::now() < until,
                "the killed test named no socket"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a poll for the file the killed test names its daemon in; the event is the test's line on its standard output"
            )]
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let socket = std::path::PathBuf::from(std::fs::read_to_string(&told).expect("read"));
        assert!(UnixStream::connect(&socket).is_ok(), "the bus listened");
        killed.kill().expect("killed");
        killed.wait().expect("reaped");
        // Its socket refuses at once: no process of the test's is left to
        // listen on it.
        let refused = UnixStream::connect(&socket).expect_err("refused");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::ConnectionRefused,
            "{}",
            atomos_error::said(&refused)
        );
        // What a killed test runs no `Drop` for: its directory and the
        // kit's link to it, taken away here.
        let link = socket.parent().expect("its directory");
        std::fs::remove_dir_all(std::fs::canonicalize(link).expect("where it lies"))
            .expect("removed");
        std::fs::remove_file(link).expect("its link removed");
    }
}

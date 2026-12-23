// SPDX-License-Identifier: Apache-2.0

//! A D-Bus bus of a test's own: Debian's `dbus-daemon`, started on a socket
//! in a [`shallow`](crate::shallow) directory of its own, with a
//! configuration written there that reads nothing of the machine's -- no
//! service directory, so that it activates nothing, `EXTERNAL`
//! authentication alone, and every connection allowed to own every name and
//! to send to every other, as a session bus lets one.
//!
//! **Listening once [`Bus::start`] returns.** `dbus-daemon` makes its
//! socket's file at `bind(2)` and accepts connections only after
//! `listen(2)`: a client that connects between the two is refused
//! (`ECONNREFUSED`). A bus taken for ready once its socket's file exists
//! was refused so under load (atomos-keyring's `networkmanager` tests,
//! 2026-12-21; measurement 0170). The daemon says its address
//! (`--print-address`) only once it listens, so the bus is ready when that
//! line is read -- an event of the daemon's, not a look at the file system
//! and no pause. The line is waited for within [`Timeout::Start`].
//!
//! The bus is stopped, and its directory removed, when the [`Bus`] is
//! dropped; [`Bus::stop`] ends it earlier, under every connection to it.
//!
//! **Gone with its test, however the test ends.** A test killed -- its
//! binary's timeout, a person's `Ctrl-C`, `SIGKILL` -- runs no `Drop`, and
//! a daemon it started lived on, holding an inotify instance each: 125 of
//! them on a build machine ran it out of instances (2026-12-21). So the
//! daemon is started as a [`Kept`] program, under `setpriv --pdeathsig
//! KILL` ([`crate::run::orphanless`]): the kernel kills it when the thread
//! that started it ends. This module names the program and its arguments;
//! [`crate::run`] starts it (§3).

use std::io::{BufRead as _, BufReader};
use std::sync::mpsc;

use crate::run::Kept;
use crate::timeout::Timeout;

/// The daemon.
const DAEMON: &str = "dbus-daemon";

/// The bus's configuration. dbus-daemon needs a `<listen>` to start; the
/// command line puts the address of the test's own in its place. Its limits
/// are a session bus's, as Debian's `session.conf` states them, so that a
/// test's flood meets the bus it meets on a desktop and not dbus-daemon's
/// lower built-in ones.
const CONFIGURATION: &str = r#"<busconfig>
  <type>session</type>
  <listen>unix:path=/nonexistent/the-test-names-its-own</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
  <limit name="max_incoming_bytes">1000000000</limit>
  <limit name="max_incoming_unix_fds">250000000</limit>
  <limit name="max_outgoing_bytes">1000000000</limit>
  <limit name="max_outgoing_unix_fds">250000000</limit>
  <limit name="max_message_size">1000000000</limit>
  <limit name="service_start_timeout">120000</limit>
  <limit name="auth_timeout">240000</limit>
  <limit name="pending_fd_timeout">150000</limit>
  <limit name="max_completed_connections">100000</limit>
  <limit name="max_incomplete_connections">10000</limit>
  <limit name="max_connections_per_user">100000</limit>
  <limit name="max_pending_service_starts">10000</limit>
  <limit name="max_names_per_connection">50000</limit>
  <limit name="max_match_rules_per_connection">50000</limit>
  <limit name="max_replies_per_connection">50000</limit>
</busconfig>
"#;

/// A bus of a test's own, listening.
#[derive(Debug)]
pub struct Bus {
    /// The daemon, ended before its directory is removed: the fields are
    /// dropped in their order.
    daemon: Kept,
    /// The directory its socket and configuration are in, removed with it.
    _directory: tempfile::TempDir,
    /// Where it is, as a connection is told.
    address: String,
}

impl Bus {
    /// A bus, listening, in a shallow directory named after `topic`.
    ///
    /// # Panics
    ///
    /// Where its directory cannot be made, `dbus-daemon` cannot be started,
    /// or it does not say where it listens within [`Timeout::Start`]: a
    /// test without its bus cannot run.
    #[must_use]
    pub fn start(topic: &str) -> Self {
        Self::started(DAEMON, topic)
    }

    /// Where it is, as a connection is told: `unix:path=...`.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Ends the bus, under every connection to it: they see their socket
    /// closed.
    pub fn stop(&mut self) {
        self.daemon.stop();
    }

    /// [`Bus::start`], the daemon being `program`.
    fn started(program: &str, topic: &str) -> Self {
        let directory = crate::shallow::directory(topic).expect("a directory of the test's own");
        let configuration = directory.path().join("bus.conf");
        std::fs::write(&configuration, CONFIGURATION).expect("the bus's configuration, written");
        let mut daemon = Kept::started(
            program,
            [
                format!("--config-file={}", configuration.display()),
                "--nofork".to_owned(),
                "--nopidfile".to_owned(),
                "--print-address=1".to_owned(),
                format!(
                    "--address=unix:path={}",
                    directory.path().join("bus").display()
                ),
            ],
        )
        .expect("setpriv starts: util-linux is installed");
        // Read on a thread of its own, so that the wait is bounded: a daemon
        // that says nothing and does not end is ended below, which ends the
        // thread's read.
        let said = daemon.said().expect("its output, asked for the first time");
        let (sender, received) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(said).read_line(&mut line);
            let _ = sender.send(line);
        });
        let address = received
            .recv_timeout(Timeout::Start.duration())
            .unwrap_or_default()
            .trim()
            .to_owned();
        let mut bus = Self {
            daemon,
            _directory: directory,
            address,
        };
        if !bus.address.starts_with("unix:path=") {
            bus.stop();
            panic!(
                "{program} did not say where it listens within {:?}: {:?}",
                Timeout::Start.duration(),
                bus.address
            );
        }
        bus
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    use super::Bus;

    /// The path of `bus`'s socket: its address less the server's GUID
    /// dbus-daemon says after it (`unix:path=...,guid=...`).
    fn path(bus: &Bus) -> String {
        let address = bus
            .address()
            .strip_prefix("unix:path=")
            .expect("a path's address");
        address.split(',').next().unwrap_or(address).to_owned()
    }

    /// The `Hello` handshake's first bytes on a connection: the `EXTERNAL`
    /// authentication of this process's user, as the specification spells
    /// it -- a nul byte, then `AUTH EXTERNAL` and the user id in hex.
    fn authenticated(stream: &mut UnixStream) -> String {
        let uid = std::fs::metadata("/proc/self")
            .map(|own| std::os::unix::fs::MetadataExt::uid(&own))
            .expect("this process's user");
        let hex = hex::encode(uid.to_string());
        stream
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())
            .expect("sent");
        // The answer whole, to its line's end: one read is no message.
        let mut answer = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(stream), &mut answer)
            .expect("answered");
        answer
    }

    #[test]
    fn a_bus_accepts_a_connection_as_soon_as_it_is_started() {
        // At once, with no wait between: the bus listens when `start`
        // returns, and authenticates its user.
        for round in 0..20 {
            let bus = Bus::start("bus-test");
            let mut stream = UnixStream::connect(path(&bus))
                .unwrap_or_else(|error| panic!("round {round}: {}", atomos_error::said(&error)));
            assert!(
                authenticated(&mut stream).starts_with("OK "),
                "round {round}"
            );
        }
    }

    #[test]
    fn a_stopped_bus_refuses() {
        let mut bus = Bus::start("bus-test");
        let path = path(&bus);
        bus.stop();
        assert!(UnixStream::connect(&path).is_err(), "{path}");
        drop(bus);
        assert!(
            !std::path::Path::new(&path).exists(),
            "its directory is removed with it"
        );
    }

    #[test]
    #[should_panic(expected = "did not say where it listens")]
    fn a_daemon_that_ends_without_its_address_is_said() {
        // `true` takes every argument and ends at once, saying nothing.
        drop(Bus::started("true", "bus-test"));
    }

    #[test]
    #[should_panic(expected = "/nonexistent/dbus-daemon did not say where it listens")]
    fn a_daemon_that_cannot_be_started_is_said() {
        drop(Bus::started("/nonexistent/dbus-daemon", "bus-test"));
    }

    /// The variable that makes the test below the process that is killed:
    /// it names the file the bus's daemon's process ID is written to.
    const KILLED: &str = "ATOMOS_TESTKIT_BUS_KILLED";

    #[test]
    fn a_bus_ends_with_the_test_that_started_it_though_the_test_is_killed() {
        if let Some(told) = std::env::var_os(KILLED) {
            // The test that is killed: its bus started, its daemon named,
            // and held until the kill, which no `Drop` outlives -- never for
            // a while, which a slow parent could outwait (§5d rule 44).
            let bus = Bus::start("bus-killed");
            let partial = std::path::PathBuf::from(&told).with_extension("partial");
            std::fs::write(&partial, bus.daemon.id().to_string()).expect("written");
            std::fs::rename(&partial, &told).expect("told");
            loop {
                std::thread::park();
            }
        }
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let told = directory.path().join("daemon");
        let mut killed = crate::run::test_started(
            "bus::tests::a_bus_ends_with_the_test_that_started_it_though_the_test_is_killed",
            KILLED,
            &told,
        )
        .expect("the test to kill started");
        // Named by a rename, so that a name there is a whole number.
        let until = std::time::Instant::now() + crate::timeout::Timeout::Start.duration();
        while !told.exists() {
            assert!(
                std::time::Instant::now() < until,
                "the killed test named no daemon"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): a poll for the file the killed test names its daemon in; the event is the test's line on its standard output"
            )]
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let pid: i32 = std::fs::read_to_string(&told)
            .expect("read")
            .parse()
            .expect("a process ID");
        let daemon = atomos_syscall::process::pidfd_open(
            atomos_syscall_process::process::Pid::from_raw(pid).expect("a process ID"),
            atomos_syscall::process::PidfdFlags::empty(),
        )
        .expect("the daemon's descriptor");
        killed.kill().expect("killed");
        killed.wait().expect("reaped");
        // Its end, as the kernel tells it on its descriptor, within an
        // answer's bound.
        let answer = crate::timeout::Timeout::Answer.duration();
        let bound = atomos_syscall::time::Timespec {
            tv_sec: i64::try_from(answer.as_secs()).expect("seconds"),
            tv_nsec: i64::from(answer.subsec_nanos()),
        };
        let ready = atomos_syscall::event::poll(
            &mut [atomos_syscall::event::PollFd::new(
                &daemon,
                atomos_syscall::event::PollFlags::IN,
            )],
            Some(&bound),
        )
        .expect("polled");
        assert_eq!(ready, 1, "the daemon {pid} outlived its killed test");
    }
}

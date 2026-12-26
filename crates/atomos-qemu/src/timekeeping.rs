// SPDX-License-Identifier: Apache-2.0

//! The world's clock kept to a machine's (decision 0132, measurement 0120).
//! On the virtual clock a machine's time leaps to its next timer whenever it
//! idles and runs at its instructions' pace while it works: no clock outside
//! it keeps pace, and a claim judged against one is judged by the moment it
//! is asked (measurement 0108). So the world the prober stands for keeps the
//! machine's time: the host's wall clock, less how far the machine's clock
//! is behind the host's as QEMU accounts for it ([`monitor::behind`]) -- the
//! host's time when the machine started, and the machine's own since. Until
//! it starts, the host's.
//!
//! Read and answered here, once, for the two sides that keep it: `atomos
//! test`, which answers the prober's port with it, and an acceptance test
//! that stands the prober beside a machine of its own on the virtual clock
//! (measurement 0401) -- each connecting to the port its own way, and
//! answering it by [`answer`]. Each reading is of the moment it is read:
//! QEMU states the drift last, after walking every block it translated, so
//! its account is of the moment it answers, and the host's clock is read
//! after that answer, never before it or at its midpoint (measurement 0120,
//! round 3).

use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::SystemTime;

use crate::directory::{Directory, Unaddressed};
use crate::monitor;

/// Why the world's time was not read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The machine's hypervisor's socket has no address from here.
    #[error(transparent)]
    Unaddressed(#[from] Unaddressed),
    /// The machine's hypervisor answered once and no longer does: the
    /// machine ended.
    #[error("the machine's hypervisor at {} no longer answers: {why}", monitor.display())]
    Ended {
        /// Its socket.
        monitor: PathBuf,
        /// What the system said.
        why: std::io::Error,
    },
    /// QEMU could not be asked, or refused.
    #[error(transparent)]
    Unasked(#[from] monitor::Error),
    /// QEMU keeps no account of the machine's clock: it runs on KVM.
    #[error(
        "QEMU keeps no account of how far the machine's clock is behind the host's: its \
         processors are not emulated on the virtual clock"
    )]
    Unaccounted,
    /// The host's clock reads before the Unix epoch.
    #[error("the host's clock is before 1970")]
    HostBeforeTheEpoch,
    /// The machine's clock, so far behind the host's, reads before the
    /// Unix epoch.
    #[error("the machine's clock, {behind} ns behind the host's, is before 1970")]
    MachineBeforeTheEpoch {
        /// How far behind, in nanoseconds.
        behind: i128,
    },
}

/// The world's clock of one machine: its hypervisor's socket, reached
/// through the directory the machine was started in, and whether it ever
/// answered.
#[derive(Debug)]
pub struct WorldClock {
    /// The directory the machine's sockets are named in.
    directory: Directory,
    /// Its hypervisor's socket, below `directory`.
    monitor: PathBuf,
    /// Whether its hypervisor ever answered: until it has, the machine has
    /// not started, and the world's time is the host's.
    started: bool,
}

impl WorldClock {
    /// The world's clock of the machine whose hypervisor's socket is
    /// `monitor`, below `directory`, where it was started.
    #[must_use]
    pub const fn of(directory: Directory, monitor: PathBuf) -> Self {
        Self {
            directory,
            monitor,
            started: false,
        }
    }

    /// The world's time now, in nanoseconds since the Unix epoch: the
    /// host's while the machine's hypervisor has not answered yet, and the
    /// machine's once it has -- one connection a reading, which QEMU's
    /// monitor serves one at a time, asked when a time is wanted and never
    /// in a loop of its own ([`monitor::behind`]).
    ///
    /// # Errors
    ///
    /// The hypervisor's socket has no address from here; the hypervisor,
    /// once it answered, no longer does, or refuses; the machine runs on
    /// KVM; or the time is before 1970.
    pub fn now(&mut self) -> Result<u128, Unread> {
        let address = self.directory.address(&self.monitor)?;
        let behind = match UnixStream::connect(&address) {
            Ok(stream) => {
                self.started = true;
                monitor::behind(stream)?
            }
            Err(_) if !self.started => Some(0),
            Err(why) => {
                return Err(Unread::Ended {
                    monitor: self.monitor.clone(),
                    why,
                });
            }
        };
        world(SystemTime::now(), behind)
    }
}

/// The prober's clock port, connected as `port`, answered by `clock` for as
/// long as the prober asks, in the line `atomos_test_world::clock` writes
/// for both sides: each question with the world's time, or with why there
/// is none, said whole (§5d rule 39).
///
/// # Errors
///
/// The port cannot be read or written.
pub fn answer(port: UnixStream, mut clock: WorldClock) -> Result<(), std::io::Error> {
    let reading = port.try_clone()?;
    atomos_test_world::clock::serve(BufReader::new(reading), port, || {
        clock.now().map_err(|error| atomos_error::said(&error))
    })
}

/// The world's time at `host`, the host's wall clock, for a machine whose
/// clock is `behind` milliseconds behind the host's, in nanoseconds since
/// the Unix epoch -- or why there is none: QEMU keeps no account of the
/// machine's clock, or a time before the epoch.
fn world(host: SystemTime, behind: Option<i64>) -> Result<u128, Unread> {
    let behind = behind.ok_or(Unread::Unaccounted)?;
    let host = host
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Unread::HostBeforeTheEpoch)?
        .as_nanos();
    let behind = i128::from(behind) * 1_000_000;
    i128::try_from(host)
        .ok()
        .and_then(|host| u128::try_from(host - behind).ok())
        .ok_or(Unread::MachineBeforeTheEpoch { behind })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};

    use super::{Unread, WorldClock, answer, world};
    use crate::directory::Directory;

    #[test]
    fn the_world_s_time_is_the_host_s_less_how_far_the_machine_is_behind() {
        let host = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        // Ahead of the host's by 841 s, as a machine that idled is.
        assert_eq!(
            world(host, Some(-841_385)).ok(),
            Some(1_800_000_841_385_000_000)
        );
        assert_eq!(
            world(host, Some(1_000)).ok(),
            Some(1_799_999_999_000_000_000)
        );
        assert_eq!(world(host, Some(0)).ok(), Some(1_800_000_000_000_000_000));
        let unaccounted = world(host, None).expect_err("a machine on the host's clock");
        let why = atomos_error::said(&unaccounted);
        assert!(
            matches!(unaccounted, Unread::Unaccounted)
                && why.starts_with("QEMU keeps no account of how far"),
            "{why}"
        );
        assert_eq!(
            world(SystemTime::UNIX_EPOCH - Duration::from_secs(1), Some(0))
                .expect_err("before the epoch")
                .to_string(),
            "the host's clock is before 1970"
        );
        assert_eq!(
            world(SystemTime::UNIX_EPOCH, Some(1))
                .expect_err("before the epoch")
                .to_string(),
            "the machine's clock, 1000000 ns behind the host's, is before 1970"
        );
    }

    /// The host's clock now, in nanoseconds since the Unix epoch.
    fn host() -> u128 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_nanos()
    }

    #[test]
    fn the_world_keeps_the_host_s_time_until_the_machine_runs_and_its_own_after() {
        // Requirement: decision 0132 -- the host's time until the machine's
        // hypervisor first answers, the machine's own while it does, and
        // never the host's again once it has gone. Technique: a played
        // hypervisor, its states in order. Oracle: the host's clock read
        // around each reading.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let monitor = directory.path().join("image.qmp.sock");
        let mut clock = WorldClock::of(
            Directory::open(directory.path()).expect("opened"),
            monitor.clone(),
        );
        // Nothing answers at the machine's hypervisor: the host's time.
        let before = host();
        let unstarted = clock.now().expect("a time");
        assert!(before <= unstarted && unstarted <= host(), "{unstarted}");
        // Its hypervisor, played: 5 s ahead of the host's clock, then
        // refusing, as QEMU on KVM does. Each answer is a connection of its
        // own, and the only one.
        let hypervisor = UnixListener::bind(&monitor).expect("bound");
        let qemu = std::thread::spawn(move || {
            for answer in [
                r#"{"return": {"human-readable-text": "Host - Guest clock  -5000 ms\n"}}"#,
                r#"{"error": {"class": "GenericError"}}"#,
            ] {
                let (stream, _) = hypervisor.accept().expect("connected");
                let mut writer = stream.try_clone().expect("cloned");
                let mut reader = BufReader::new(stream);
                writer
                    .write_all(b"{\"QMP\": {\"version\": {}}}\n")
                    .expect("greeted");
                for said in ["{\"return\": {}}", answer] {
                    let mut line = String::new();
                    reader.read_line(&mut line).expect("heard");
                    writer
                        .write_all(format!("{said}\n").as_bytes())
                        .expect("said");
                }
            }
        });
        let before = host();
        let ahead = clock.now().expect("a time");
        let five = 5_000_000_000;
        assert!(
            before + five <= ahead && ahead <= host() + five,
            "{ahead} is not five seconds ahead of {before}"
        );
        let refused = clock.now().expect_err("refused");
        let why = atomos_error::said(&refused);
        assert!(
            matches!(refused, Unread::Unasked(_))
                && why.starts_with("QMP refused {\"execute\":\"x-query-jit\"}"),
            "{why}"
        );
        qemu.join().expect("the hypervisor's side");
        // Its hypervisor gone, as the machine ended: why, and never the
        // host's time again.
        std::fs::remove_file(&monitor).expect("gone");
        let ended = clock.now().expect_err("ended");
        let why = atomos_error::said(&ended);
        assert!(
            matches!(ended, Unread::Ended { .. })
                && why.starts_with(&format!(
                    "the machine's hypervisor at {} no longer answers: ",
                    monitor.display()
                )),
            "{why}"
        );
        // A hypervisor's socket outside the machine's directory: why.
        let mut elsewhere = WorldClock::of(
            Directory::open(directory.path()).expect("opened"),
            PathBuf::from("/elsewhere/image.qmp.sock"),
        );
        let outside = elsewhere.now().expect_err("outside the directory");
        let why = atomos_error::said(&outside);
        assert!(
            matches!(outside, Unread::Unaddressed(_))
                && why.starts_with("the socket /elsewhere/image.qmp.sock"),
            "{why}"
        );
    }

    #[test]
    fn the_prober_s_port_is_answered_with_the_world_s_time_and_why_there_is_none() {
        // Requirement: `answer` answers each question of the prober's port
        // with the world's time `WorldClock` reads, and one it cannot read
        // with why, said whole, until the prober closes it (decision 0132).
        // Technique: a socket pair standing for the port, a question of
        // each kind. Oracle: the line `atomos_test_world::clock` reads.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let ask = |monitor: PathBuf| {
            let (prober, port) = UnixStream::pair().expect("a pair");
            let clock = WorldClock::of(Directory::open(directory.path()).expect("opened"), monitor);
            let answering = std::thread::spawn(move || answer(port, clock));
            (&prober)
                .write_all(atomos_test_world::clock::question(7).as_bytes())
                .expect("asked");
            let mut line = String::new();
            BufReader::new(&prober)
                .read_line(&mut line)
                .expect("answered");
            drop(prober);
            answering
                .join()
                .expect("the answering thread")
                .expect("answered until the prober closed the port");
            let answer = atomos_test_world::clock::read(&line).expect("an answer");
            assert_eq!(answer.number, 7);
            answer.time.map_err(|why| why.0)
        };
        // A machine not started yet: the host's time.
        let before = host();
        let unstarted = ask(directory.path().join("qmp.sock")).expect("a time");
        assert!(before <= unstarted && unstarted <= host(), "{unstarted}");
        // A hypervisor's socket outside the directory: why, said whole.
        let why = ask(PathBuf::from("/elsewhere/qmp.sock")).expect_err("no time");
        assert!(why.starts_with("the socket /elsewhere/qmp.sock"), "{why}");
    }
}

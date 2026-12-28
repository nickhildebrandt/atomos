// SPDX-License-Identifier: Apache-2.0

//! `atomos-node observe-isolation`: the machine's networks kept apart
//! watched for a device that reaches it directly, for as long as the
//! machine runs (research network-isolation §6.1, roadmap M5.74).
//!
//! It starts from its settings, [`settings::FILE`]: the networks this
//! machine is a client of whose provider keeps their clients apart, and
//! the provider's addresses there. It joins the kernel's announcements of
//! the neighbour table first, then reads the table, and reads it again
//! after each change the kernel announces -- no sooner than [`SPACING`]
//! after the round before, so that a network that changes its neighbours
//! all the time costs one dump a second at most -- and says each finding
//! raised and each cleared ([`evidence::Findings`]). Nothing is kept
//! between runs: a finding still open when the program starts again is
//! raised again, which says it once more, never less.
//!
//! It tells systemd it is ready after its first round (`READY=1`), and
//! keeps systemd's watch ([`Watch`]): alive while it works, at rest once
//! half the watchdog's time has passed with no change announced, and
//! watched again before the round a change brings. It holds no capability
//! and writes nothing but its journal: what it reads, any process may
//! read.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_hardware_address::HardwareAddress;
use atomos_interface_name::InterfaceName;
use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal};
use atomos_journal::message::node::{ISOLATION_LEAK, ISOLATION_LEAK_CLEARED};
use atomos_journal::message::{NETWORK, PEER_ADDRESS, PEER_HARDWARE_ADDRESS};
use atomos_journal::notify::{Supervisor, Systemd, Watch};
use atomos_syscall_process::Errno;

use super::evidence::{self, Change, Findings};
use super::kernel::{self, Announcements};
use super::settings::{self, Kept, Settings};
use crate::program::{BEAT, say, waited};

/// The least time between two rounds: a burst of announcements is one
/// round, and a network whose neighbours change all the time is read once
/// a second at most.
pub const SPACING: Duration = Duration::from_secs(1);

/// The field naming the hardware addresses the provider answers with,
/// space apart.
pub const PROVIDER_HARDWARE_ADDRESSES: FieldName =
    FieldName::new("ATOMOS_PROVIDER_HARDWARE_ADDRESSES");

/// The neighbour table and the interfaces, as the observer reads them:
/// the kernel's, or a test's.
pub trait Kernel {
    /// Every entry of the neighbour table now.
    ///
    /// # Errors
    ///
    /// Where it could not be read.
    fn neighbours(&mut self) -> Result<Vec<atomos_netlink::route::KernelNeighbour>, kernel::Error>;

    /// The index of the interface `name` now, none where it is not there.
    ///
    /// # Errors
    ///
    /// Where it could not be asked.
    fn link(&mut self, name: &InterfaceName) -> Result<Option<u32>, kernel::Error>;

    /// Until the table changes, or `longest` passes: whether it changed.
    ///
    /// # Errors
    ///
    /// Where the waiting itself failed.
    fn waited(&mut self, longest: Option<Duration>) -> Result<bool, kernel::Error>;

    /// The moment now, on the clock the waits are measured by.
    fn now(&self) -> Instant;
}

/// The machine's own kernel, its announcements joined.
#[derive(Debug)]
pub struct Machine {
    announcements: Announcements,
}

impl Machine {
    /// The kernel, its announcements joined before anything is read.
    ///
    /// # Errors
    ///
    /// Where they cannot be joined.
    pub fn joined() -> Result<Self, kernel::Error> {
        Ok(Self {
            announcements: Announcements::joined()?,
        })
    }
}

impl Kernel for Machine {
    fn neighbours(&mut self) -> Result<Vec<atomos_netlink::route::KernelNeighbour>, kernel::Error> {
        kernel::neighbours()
    }

    fn link(&mut self, name: &InterfaceName) -> Result<Option<u32>, kernel::Error> {
        kernel::link(name)
    }

    fn waited(&mut self, longest: Option<Duration>) -> Result<bool, kernel::Error> {
        self.announcements.waited(longest)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// The observer: its networks, and the findings open.
#[derive(Debug)]
pub struct Observer {
    settings: Settings,
    machine: String,
    findings: Findings,
}

impl Observer {
    /// An observer of the networks `settings` names, on the machine
    /// `machine` names, with no finding open.
    #[must_use]
    pub fn new(settings: Settings, machine: String) -> Self {
        Self {
            settings,
            machine,
            findings: Findings::default(),
        }
    }

    /// The networks whose finding is open.
    pub fn open(&self) -> impl Iterator<Item = &str> {
        self.findings.open()
    }

    /// One round: the interfaces' indices and the table read, the findings
    /// moved, and each change said to `out`.
    ///
    /// # Errors
    ///
    /// Where the kernel could not be read: the findings stay as they were.
    pub fn round(
        &mut self,
        kernel: &mut dyn Kernel,
        out: &mut dyn atomos_journal::Journal,
    ) -> Result<(), kernel::Error> {
        let mut links: Vec<(&Kept, Option<u32>)> = Vec::with_capacity(self.settings.networks.len());
        for kept in &self.settings.networks {
            links.push((kept, kernel.link(&kept.network)?));
        }
        let neighbours = kernel.neighbours()?;
        for change in self.findings.moved(evidence::leaks(&links, &neighbours)) {
            said_of(&change, &self.machine, out);
        }
        Ok(())
    }
}

/// `change` said to `out`, as the catalogue's entry it is an instance of.
fn said_of(change: &Change, machine: &str, out: &mut dyn atomos_journal::Journal) {
    match change {
        Change::Raised { network, leak } => {
            let peer = leak.peer.to_string();
            let hardware = leak.hardware.to_string();
            let provider = leak
                .provider
                .iter()
                .map(HardwareAddress::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            let others = match leak.peers {
                0 | 1 => String::new(),
                2 => ", and one other neighbour as well".to_owned(),
                more => format!(", and {} other neighbours as well", more - 1),
            };
            // The text says the finding and the network's role alone: the
            // peer, its hardware address, the network and the provider are
            // the record's `Personal` fields, which alone are pseudonymised
            // where an entry leaves the machine (decision 0160; the
            // coordinator's ruling of 2026-12-31 on coretech-r107 E-3).
            let text = format!(
                "atomos-node: isolation-leak: a neighbour reaches {machine} directly on a \
                 network kept apart, past its provider{others}: the switch or access point \
                 between them does not keep its ports apart"
            );
            let fields = [
                Field::new(NETWORK, &Personal(network.as_str())),
                Field::new(PEER_ADDRESS, &Personal(peer.as_str())),
                Field::new(PEER_HARDWARE_ADDRESS, &Personal(hardware.as_str())),
                Field::new(PROVIDER_HARDWARE_ADDRESSES, &Personal(provider.as_str())),
            ];
            out.record(&Entry::new(Priority::Warning, &ISOLATION_LEAK, &text).with(&fields));
        }
        Change::Cleared { network } => {
            let text = format!(
                "atomos-node: isolation-leak cleared: no neighbour on the network kept apart \
                 reaches {machine} directly any more"
            );
            let fields = [Field::new(NETWORK, &Personal(network.as_str()))];
            out.record(&Entry::new(Priority::Notice, &ISOLATION_LEAK_CLEARED, &text).with(&fields));
        }
    }
}

/// `observer`'s rounds over `kernel`, for ever -- or for `rounds`, a
/// test's: each after the kernel announced a change, or a beat after a
/// wait for one failed, and no sooner than `spacing` after the one before;
/// systemd's watch kept by the waits (`paced`).
pub fn serve(
    observer: &mut Observer,
    kernel: &mut dyn Kernel,
    supervisor: &mut dyn Supervisor,
    (out, spacing): (&mut dyn atomos_journal::Journal, Duration),
    rounds: Option<u64>,
) {
    paced(
        &mut Observing { observer, kernel },
        supervisor,
        (out, spacing),
        rounds,
        &Unread {
            round: "the neighbour table was not read, and is read again at the next change",
            wait: |seconds| {
                format!(
                    "the neighbours' announcements cannot be waited for, and the table is read \
                     again in {seconds} seconds"
                )
            },
        },
    );
}

/// The isolation observer over its kernel, as [`paced`] drives it.
struct Observing<'a> {
    /// The observer.
    observer: &'a mut Observer,
    /// The kernel it reads.
    kernel: &'a mut dyn Kernel,
}

impl Rounds for Observing<'_> {
    fn round(&mut self, out: &mut dyn atomos_journal::Journal) -> Result<(), kernel::Error> {
        self.observer.round(self.kernel, out)
    }

    fn waited(&mut self, longest: Option<Duration>) -> Result<bool, kernel::Error> {
        self.kernel.waited(longest)
    }

    fn now(&self) -> Instant {
        self.kernel.now()
    }
}

/// An observer of the kernel as [`paced`] drives it: this module's of the
/// neighbour table, and the overlap observer's of the addresses
/// (`crate::overlap::program`), each over the kernel's announcements.
pub(crate) trait Rounds {
    /// One round, each change it finds said to `out`.
    ///
    /// # Errors
    ///
    /// Where the kernel could not be read.
    fn round(&mut self, out: &mut dyn atomos_journal::Journal) -> Result<(), kernel::Error>;

    /// Whether the kernel announced a change within `longest`, or ever
    /// where it is none.
    ///
    /// # Errors
    ///
    /// Where its announcements cannot be waited for.
    fn waited(&mut self, longest: Option<Duration>) -> Result<bool, kernel::Error>;

    /// The moment now, on the clock the waits are measured by.
    fn now(&self) -> Instant;
}

/// What an observer says where a round could not read the kernel, and
/// where its announcements cannot be waited for -- the latter of the
/// seconds until it reads again -- each followed by why.
pub(crate) struct Unread {
    /// Where a round could not read the kernel.
    pub(crate) round: &'static str,
    /// Where its announcements cannot be waited for, of the seconds a
    /// beat lasts.
    pub(crate) wait: fn(u64) -> String,
}

/// `observing`'s rounds, for ever -- or for `rounds`, a test's: each after
/// the kernel announced a change, or a beat after a wait for one failed,
/// and no sooner than `spacing` after the one before; systemd's watch kept
/// by the waits ([`Watch`]), and what could not be read said in `unread`'s
/// words.
pub(crate) fn paced(
    observing: &mut dyn Rounds,
    supervisor: &mut dyn Supervisor,
    (out, spacing): (&mut dyn atomos_journal::Journal, Duration),
    rounds: Option<u64>,
    unread: &Unread,
) {
    // The pause after a wait that failed: half the watchdog's time, a beat
    // where systemd watches not -- told alive in it, at each half since
    // systemd last heard, as the round after it may take a half too.
    let beat = supervisor.watchdog().map_or(BEAT, |watchdog| watchdog / 2);
    let mut watched = Watch::of(supervisor, observing.now());
    let mut round = 0;
    loop {
        let began = Instant::now();
        if let Err(error) = observing.round(out) {
            say(
                out,
                Priority::Warning,
                format_args!("{}: {}", unread.round, said(&error)),
            );
        }
        round += 1;
        if round == 1 {
            supervisor.tell("READY=1");
        }
        if rounds.is_some_and(|rounds| round >= rounds) {
            return;
        }
        // Until the kernel announces a change: a wait that ends with none
        // brings no round, and may begin a rest.
        loop {
            let now = observing.now();
            let longest = watched
                .until(supervisor, now, None)
                .map(|until| until.saturating_duration_since(now));
            let announced = observing.waited(longest);
            watched.woken(supervisor, observing.now(), !matches!(announced, Ok(false)));
            match announced {
                Ok(true) => break,
                Ok(false) => {}
                Err(error) => {
                    say(
                        out,
                        Priority::Warning,
                        format_args!("{}: {}", (unread.wait)(beat.as_secs()), said(&error)),
                    );
                    waited(supervisor, &mut watched, beat);
                    break;
                }
            }
        }
        if let Some(left) = spacing.checked_sub(began.elapsed()) {
            paused(left);
        }
    }
}

/// `pause` waited out.
fn paused(pause: Duration) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the observer's pace: the least time between two rounds, a time chosen, which \
                  no event ends"
    )]
    std::thread::sleep(pause);
}

/// `atomos-node observe-isolation`, as its unit runs it: what it exits
/// with, which is a failure only where it could not start -- once it has,
/// it observes for as long as the machine runs, or for `rounds`, a test's.
pub fn observe_isolation(
    path: &Path,
    out: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
) -> ExitCode {
    let started = Started {
        settings: std::fs::read(path),
        machine: atomos_syscall::system::nodename(),
        kernel: Machine::joined(),
    };
    let mut systemd = Systemd::of_the_process();
    observed(path, started, (&mut systemd, out), rounds)
}

/// What the program starts from, each as the system answered it: its
/// settings' file, the machine's name and the kernel, its announcements
/// joined.
struct Started<K> {
    settings: std::io::Result<Vec<u8>>,
    machine: Result<Vec<u8>, Errno>,
    kernel: Result<K, kernel::Error>,
}

/// The program over `started`: a failure, said, where any of it failed,
/// the settings at `path` among them; otherwise its rounds.
fn observed<K: Kernel>(
    path: &Path,
    started: Started<K>,
    (supervisor, out): (&mut dyn Supervisor, &mut dyn atomos_journal::Journal),
    rounds: Option<u64>,
) -> ExitCode {
    let settings = match started.settings {
        Ok(text) => Settings::read(&String::from_utf8_lossy(&text)).map_err(|error| said(&error)),
        Err(error) => Err(said(&error)),
    };
    let begun = settings
        .map_err(|why| format!("{} cannot be read: {why}", path.display()))
        .and_then(|settings| {
            let machine = started.machine.map_err(|errno| {
                format!(
                    "the kernel does not say the machine's name: {}",
                    said(&errno)
                )
            })?;
            let kernel = started.kernel.map_err(|error| said(&error))?;
            Ok((
                settings,
                String::from_utf8_lossy(&machine).into_owned(),
                kernel,
            ))
        });
    match begun {
        Ok((settings, machine, mut kernel)) => {
            serve(
                &mut Observer::new(settings, machine),
                &mut kernel,
                supervisor,
                (out, SPACING),
                rounds,
            );
            ExitCode::SUCCESS
        }
        Err(why) => {
            say(out, Priority::Error, why);
            ExitCode::FAILURE
        }
    }
}

/// Where the program finds its settings, as the unit runs it.
#[must_use]
pub fn settings_file() -> &'static Path {
    Path::new(settings::FILE)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use atomos_hardware_address::HardwareAddress;
    use atomos_interface_name::InterfaceName;
    use atomos_journal::notify::{ALIVE, RESTING, Told};
    use atomos_netlink::route::KernelNeighbour;
    use atomos_netlink::route::NeighbourState;
    use atomos_syscall_process::Errno;

    use super::{
        BEAT, Kernel, Machine, Observer, Started, observe_isolation, observed, said_of, serve,
    };
    use crate::isolation::evidence::{Change, Leak};
    use crate::isolation::kernel;
    use crate::isolation::settings::{Kept, Settings};

    /// A kernel that answers each round with the next table of a script,
    /// and each wait with the next answer at once, on the machine's clock
    /// moved on by the whole of every wait answered with no change, as a
    /// wait that ran out.
    #[derive(Debug, Default)]
    struct Scripted {
        tables: VecDeque<Result<Vec<KernelNeighbour>, kernel::Error>>,
        link: Option<u32>,
        waits: VecDeque<Result<bool, kernel::Error>>,
        /// How far its clock is ahead of the machine's.
        moved: Duration,
    }

    impl Kernel for Scripted {
        fn neighbours(&mut self) -> Result<Vec<KernelNeighbour>, kernel::Error> {
            self.tables.pop_front().unwrap_or_else(|| Ok(Vec::new()))
        }

        fn link(&mut self, _name: &InterfaceName) -> Result<Option<u32>, kernel::Error> {
            Ok(self.link)
        }

        fn waited(&mut self, longest: Option<Duration>) -> Result<bool, kernel::Error> {
            let waited = self.waits.pop_front().unwrap_or(Ok(true));
            if matches!(waited, Ok(false)) {
                self.moved += longest.expect("a wait that runs out");
            }
            waited
        }

        fn now(&self) -> Instant {
            Instant::now() + self.moved
        }
    }

    /// systemd, as a test plays it: watching with a watchdog of two
    /// milliseconds, so that a beat after a failed wait is one millisecond.
    fn watching() -> Told {
        Told::watched(Duration::from_millis(2))
    }

    fn neighbour(last: u8, hardware: u8, state: NeighbourState) -> KernelNeighbour {
        KernelNeighbour {
            link: 3,
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 10, last)),
            link_layer: Some(vec![2, 0, 0, 0, 0, hardware]),
            state,
        }
    }

    fn observer() -> Observer {
        Observer::new(
            Settings {
                networks: vec![Kept {
                    network: InterfaceName::new("lan"),
                    answers: Vec::new(),
                    providers: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1))],
                }],
            },
            "files".to_owned(),
        )
    }

    /// Verifies: a leak is said once as the catalogue's `isolation-leak`,
    /// naming the network, the machine and the peer by its addresses, and
    /// its end once as `isolation-leak-cleared`; systemd is told the
    /// observer is ready after its first round, that it rests once a wait
    /// ran out its half with no change, and that it is watched again as the
    /// next change comes.
    /// Technique: state transition over three rounds. Oracle: §6.1's raise
    /// and clear, decision 0256's catalogue (the entry's name in brackets on
    /// the stream).
    #[test]
    fn a_leak_is_said_raised_then_cleared_as_the_catalogue_s_entries() {
        let provider = neighbour(1, 1, NeighbourState::Reachable);
        let mut kernel = Scripted {
            tables: VecDeque::from([
                Ok(vec![
                    provider.clone(),
                    neighbour(23, 23, NeighbourState::Stale),
                ]),
                Ok(vec![
                    provider.clone(),
                    neighbour(23, 23, NeighbourState::Reachable),
                ]),
                Ok(vec![provider]),
            ]),
            link: Some(3),
            waits: VecDeque::from([Ok(false), Ok(true), Ok(true)]),
            ..Scripted::default()
        };
        let mut told = Told::watched(BEAT);
        let mut out: Vec<u8> = Vec::new();
        let mut observer = observer();
        serve(
            &mut observer,
            &mut kernel,
            &mut told,
            (&mut out, Duration::ZERO),
            Some(3),
        );
        let said = String::from_utf8(out).expect("text");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(
            lines,
            [
                "<4>[isolation-leak] atomos-node: isolation-leak: a neighbour reaches files \
                 directly on a network kept apart, past its provider: the switch or access point \
                 between them does not keep its ports apart",
                "<5>[isolation-leak-cleared] atomos-node: isolation-leak cleared: no neighbour on \
                 the network kept apart reaches files directly any more",
            ]
        );
        assert_eq!(
            told.states(),
            ["READY=1", RESTING, "WATCHDOG_USEC=60000000"]
        );
        assert_eq!(observer.open().count(), 0);
    }

    /// Verifies: a leak proved by several neighbours says how many, and a
    /// table that cannot be read is said and changes no finding.
    /// Technique: error guessing over a round that fails between two that
    /// leak. Oracle: Q-338 (one finding per cause) and the program's
    /// contract (a failed round keeps the findings).
    #[test]
    fn a_round_that_cannot_read_the_table_is_said_and_keeps_the_findings() {
        let provider = neighbour(1, 1, NeighbourState::Reachable);
        let mut kernel = Scripted {
            tables: VecDeque::from([
                Ok(vec![
                    provider.clone(),
                    neighbour(23, 23, NeighbourState::Stale),
                    neighbour(24, 24, NeighbourState::Delay),
                ]),
                Err(kernel::Error::Unended),
                Ok(vec![provider, neighbour(24, 24, NeighbourState::Probe)]),
            ]),
            link: Some(3),
            waits: VecDeque::from([Err(kernel::Error::Unended), Ok(true)]),
            ..Scripted::default()
        };
        let mut out: Vec<u8> = Vec::new();
        let mut observer = observer();
        serve(
            &mut observer,
            &mut kernel,
            &mut watching(),
            (&mut out, Duration::ZERO),
            Some(3),
        );
        let said = String::from_utf8(out).expect("text");
        assert_eq!(said.matches("[isolation-leak]").count(), 1, "{said}");
        assert!(
            said.contains(", and one other neighbour as well:"),
            "{said}"
        );
        assert_eq!(
            said.matches("the neighbour table was not read").count(),
            1,
            "{said}"
        );
        assert_eq!(
            said.matches("the neighbours' announcements cannot be waited for")
                .count(),
            1,
            "{said}"
        );
        assert!(!said.contains("cleared"), "{said}");
        assert_eq!(observer.open().collect::<Vec<_>>(), ["lan"]);
    }

    /// Verifies: REQ-OBSERVE-392. Technique: error guessing. Oracle:
    /// systemd's watchdog, half its time between two words at the most.
    ///
    /// A wait for the kernel that fails just after systemd last heard is
    /// followed by a pause of half the watchdog's time, in which the
    /// observer says it lives as that half ends: the round after the pause
    /// may take a half of its own. Paused untold, the observer would leave
    /// systemd a half's word short. (Under a load that holds the first
    /// round and the wait past the half, it says so at the wake as well.)
    #[test]
    fn a_pause_after_a_failed_wait_says_the_observer_lives_at_its_half() {
        let mut kernel = Scripted {
            link: Some(3),
            waits: VecDeque::from([Err(kernel::Error::Unended)]),
            ..Scripted::default()
        };
        let mut told = Told::watched(Duration::from_millis(50) * 4);
        serve(
            &mut observer(),
            &mut kernel,
            &mut told,
            (&mut Vec::new(), Duration::ZERO),
            Some(2),
        );
        let states = told.states();
        assert_eq!(states.first().map(String::as_str), Some("READY=1"));
        assert!(
            states.len() >= 2 && states[1..].iter().all(|state| state == ALIVE),
            "{states:?}"
        );
    }

    /// Verifies: the program does not start without its settings, and
    /// says why. Technique: error guessing (no file; a file that is none).
    /// Oracle: the unit's contract -- a failure only where it cannot start.
    #[test]
    fn the_program_does_not_start_without_its_settings() {
        let temporary = tempfile::tempdir().expect("a directory");
        let absent = temporary.path().join("isolation");
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            observe_isolation(&absent, &mut out, Some(1)),
            std::process::ExitCode::FAILURE
        );
        assert!(String::from_utf8_lossy(&out).starts_with("<3>atomos-node: "));
        std::fs::write(&absent, "network lan\n").expect("written");
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            observe_isolation(&absent, &mut out, Some(1)),
            std::process::ExitCode::FAILURE
        );
        assert!(
            String::from_utf8_lossy(&out).contains("a network without its provider's address"),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    /// Verifies: with its settings, the program runs its rounds over the
    /// machine's own kernel without privilege and ends well. Technique:
    /// scenario on the test's own network. Oracle: the unit's contract.
    #[test]
    fn the_program_observes_the_machine_s_own_kernel_without_privilege() {
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("isolation");
        std::fs::write(&file, "network lo 127.0.0.1\n").expect("written");
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            observe_isolation(&file, &mut out, Some(1)),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(String::from_utf8_lossy(&out), "");
    }

    /// Verifies: the program does not start where the kernel does not say
    /// the machine's name, or its announcements cannot be joined, and says
    /// which. Technique: error guessing with each answer injected. Oracle:
    /// the unit's contract -- a failure only where it cannot start, said.
    #[test]
    fn the_program_does_not_start_where_the_kernel_fails_it() {
        let path = std::path::Path::new("/etc/atomos/isolation");
        let cases: [(Started<Scripted>, &str); 2] = [
            (
                Started {
                    settings: Ok(b"network lan 192.168.10.1\n".to_vec()),
                    machine: Err(Errno::INVAL),
                    kernel: Ok(Scripted::default()),
                },
                "the kernel does not say the machine's name",
            ),
            (
                Started {
                    settings: Ok(b"network lan 192.168.10.1\n".to_vec()),
                    machine: Ok(b"files".to_vec()),
                    kernel: Err(kernel::Error::Unended),
                },
                "stopped before its end",
            ),
        ];
        for (started, why) in cases {
            let mut out: Vec<u8> = Vec::new();
            let mut told = watching();
            assert_eq!(
                observed(path, started, (&mut told, &mut out), Some(1)),
                std::process::ExitCode::FAILURE
            );
            let said = String::from_utf8_lossy(&out);
            assert!(
                said.starts_with("<3>atomos-node: ") && said.contains(why),
                "{said}"
            );
            assert!(told.states().is_empty(), "{:?}", told.states());
        }
    }

    /// Verifies: the machine's own kernel is waited on through the same
    /// contract the rounds use: a wait of no time ends at once. Technique:
    /// scenario on the test's own network. Oracle: the `Kernel` contract.
    #[test]
    fn the_machine_s_kernel_is_waited_on_without_privilege() {
        let mut machine = Machine::joined().expect("joined");
        machine.waited(Some(Duration::ZERO)).expect("waited");
    }

    /// Verifies: a leak proved by more neighbours than one counts the others
    /// in its message, one and several alike. Technique: boundary (two
    /// proving, three). Oracle: Q-338 -- one finding, its extent said.
    #[test]
    fn a_leak_counts_the_other_neighbours_that_prove_it() {
        for (peers, counted) in [
            (2, ", and one other neighbour as well:"),
            (3, ", and 2 other neighbours as well:"),
        ] {
            let change = Change::Raised {
                network: InterfaceName::new("lan"),
                leak: Leak {
                    peer: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 23)),
                    hardware: HardwareAddress([2, 0, 0, 0, 0, 23]),
                    provider: [HardwareAddress([2, 0, 0, 0, 0, 1])].into(),
                    peers,
                },
            };
            let mut out: Vec<u8> = Vec::new();
            said_of(&change, "files", &mut out);
            let said = String::from_utf8_lossy(&out);
            assert!(said.contains(counted), "{said}");
            // The text names none of the values its `Personal` fields carry:
            // only fields are pseudonymised where an entry leaves.
            for personal in [
                "192.168.10.23",
                "02:00:00:00:00:23",
                "02:00:00:00:00:01",
                "/lan",
            ] {
                assert!(!said.contains(personal), "{said}");
            }
        }
    }

    /// Verifies: the observer keeps its pace between rounds however soon
    /// the kernel announces a change, and is told alive before each wait
    /// past the watchdog's half -- 50 ms between rounds, a half of 1 ms:
    /// the waits after the second and the third round, the first's maybe
    /// sooner -- and never resting, as each wait ends with a change. Technique:
    /// scenario (a kernel that announces at once, rounds paced). Oracle:
    /// the module's pace, `SPACING` in the unit, and the watchdog's beat.
    #[test]
    fn rounds_keep_the_pace_and_are_each_told_alive() {
        let mut kernel = Scripted {
            link: Some(3),
            ..Scripted::default()
        };
        let mut told = watching();
        let mut out: Vec<u8> = Vec::new();
        serve(
            &mut observer(),
            &mut kernel,
            &mut told,
            (&mut out, Duration::from_millis(50)),
            Some(4),
        );
        let states = told.states();
        assert_eq!(states.first().map(String::as_str), Some("READY=1"));
        assert!(
            states.len() >= 3 && states[1..].iter().all(|state| state == ALIVE),
            "{states:?}"
        );
    }
}

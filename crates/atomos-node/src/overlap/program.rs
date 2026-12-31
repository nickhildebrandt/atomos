// SPDX-License-Identifier: Apache-2.0

//! `atomos-node observe-overlap`: the machine's ways out whose address a
//! lease hands them watched for a network that overlaps what a tunnel of
//! the project carries, for as long as the machine runs (attack-r7-1).
//!
//! It starts from its settings, [`settings::FILE`]: the ways out and every
//! prefix each tunnel carries. It joins the kernel's announcements of the
//! IPv4 addresses first, then reads them, and reads them again after each
//! change the kernel announces -- no sooner than [`SPACING`] after the
//! round before -- and says each overlap raised and each cleared
//! ([`evidence::Findings`]). Nothing is kept between runs: an overlap
//! still there when the program starts again is raised again, which says
//! it once more, never less. Nothing is changed: the tunnel keeps its
//! prefixes first, and the finding names what to change.
//!
//! It tells systemd it is ready after its first round (`READY=1`), and
//! keeps systemd's watch as the isolation observer does
//! (`atomos_journal::notify::Watch`): alive while it works, at rest once
//! half the watchdog's time has passed with no change announced, and
//! watched again before the round a change brings. It holds no capability
//! and writes nothing but its journal: what it reads, any process may
//! read.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_interface_name::InterfaceName;
use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal};
use atomos_journal::message::node::{TUNNEL_OVERLAP, TUNNEL_OVERLAP_CLEARED};
use atomos_journal::notify::{Supervisor, Systemd};
use atomos_netlink::route::KernelAddress;
use atomos_syscall_process::Errno;

use super::evidence::{self, Change, Findings, Overlap};
use super::kernel::ADDRESS_CHANGES;
use super::settings::{self, Settings};
use crate::isolation::kernel::{self, Announcements};
use crate::isolation::program::{Rounds, Unread, paced};
use crate::program::say;

/// The least time between two rounds: a burst of announcements -- a lease
/// taken, its address and routes written at once -- is one round.
pub const SPACING: Duration = Duration::from_secs(1);

/// The field naming the way out an overlap is of.
pub const WAY_OUT: FieldName = FieldName::new("ATOMOS_WAY_OUT");

/// The field naming its network, as the lease numbers it.
pub const WAY_OUT_NETWORK: FieldName = FieldName::new("ATOMOS_WAY_OUT_NETWORK");

/// The field naming the tunnel.
pub const TUNNEL: FieldName = FieldName::new("ATOMOS_TUNNEL");

/// The field naming the prefix the tunnel carries.
pub const CARRIED: FieldName = FieldName::new("ATOMOS_CARRIED");

/// The addresses and the interfaces, as the observer reads them: the
/// kernel's, or a test's.
pub trait Kernel {
    /// Every IPv4 address now.
    ///
    /// # Errors
    ///
    /// Where they could not be read.
    fn addresses(&mut self) -> Result<Vec<KernelAddress>, kernel::Error>;

    /// The index of the interface `name` now, none where it is not there.
    ///
    /// # Errors
    ///
    /// Where it could not be asked.
    fn link(&mut self, name: &InterfaceName) -> Result<Option<u32>, kernel::Error>;

    /// Until an address changes, or `longest` passes where it is one:
    /// whether one changed.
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
            announcements: Announcements::of(ADDRESS_CHANGES)?,
        })
    }
}

impl Kernel for Machine {
    fn addresses(&mut self) -> Result<Vec<KernelAddress>, kernel::Error> {
        super::kernel::addresses()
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

/// The observer: its ways out and what the tunnels carry, and the findings
/// open.
#[derive(Debug)]
pub struct Observer {
    settings: Settings,
    machine: String,
    findings: Findings,
}

impl Observer {
    /// An observer of what `settings` names, on the machine `machine`
    /// names, with no finding open.
    #[must_use]
    pub fn new(settings: Settings, machine: String) -> Self {
        Self {
            settings,
            machine,
            findings: Findings::default(),
        }
    }

    /// The overlaps whose finding is open.
    pub fn open(&self) -> impl Iterator<Item = &Overlap> {
        self.findings.open()
    }

    /// One round: the ways out's indices and the addresses read, the
    /// findings moved, and each change said to `out`.
    ///
    /// # Errors
    ///
    /// Where the kernel could not be read: the findings stay as they were.
    pub fn round(
        &mut self,
        kernel: &mut dyn Kernel,
        out: &mut dyn atomos_journal::Journal,
    ) -> Result<(), kernel::Error> {
        let mut ways: Vec<(&InterfaceName, Option<u32>)> =
            Vec::with_capacity(self.settings.ways.len());
        for way in &self.settings.ways {
            ways.push((way, kernel.link(way)?));
        }
        let addresses = kernel.addresses()?;
        let carried: Vec<_> = self.settings.carried().collect();
        let now = evidence::overlaps(&ways, &addresses, &carried);
        for change in self.findings.moved(now) {
            said_of(&change, &self.machine, out);
        }
        Ok(())
    }
}

/// `change` said to `out`, as the catalogue's entry it is an instance of.
fn said_of(change: &Change, machine: &str, out: &mut dyn atomos_journal::Journal) {
    let (Change::Raised(overlap) | Change::Cleared(overlap)) = change;
    let Overlap {
        way,
        network,
        tunnel,
        carried,
    } = overlap;
    let (network, carried) = (network.to_string(), carried.to_string());
    let fields = [
        Field::new(WAY_OUT, &Personal(way.as_str())),
        Field::new(WAY_OUT_NETWORK, &Personal(network.as_str())),
        Field::new(TUNNEL, &Personal(tunnel.as_str())),
        Field::new(CARRIED, &Personal(carried.as_str())),
    ];
    match change {
        Change::Raised(_) => {
            let text = format!(
                "atomos-node: tunnel-overlap/{way}/{tunnel}: {machine}'s way out {way} is \
                 numbered {network}, which overlaps {carried} that the tunnel {tunnel} carries: \
                 that part of {way}'s network is reached through {tunnel}, or not at all while \
                 it is down; number the project's network {carried} apart from what the \
                 provider hands out on {way}"
            );
            out.record(&Entry::new(Priority::Warning, &TUNNEL_OVERLAP, &text).with(&fields));
        }
        Change::Cleared(_) => {
            let text = format!(
                "atomos-node: tunnel-overlap/{way}/{tunnel} cleared: {machine}'s way out {way} \
                 is no longer numbered {network}, which overlapped {carried} that the tunnel \
                 {tunnel} carries"
            );
            out.record(&Entry::new(Priority::Notice, &TUNNEL_OVERLAP_CLEARED, &text).with(&fields));
        }
    }
}

/// `observer`'s rounds over `kernel`, for ever -- or for `rounds`, a
/// test's: each after the kernel announced a change, or a beat after a
/// wait for one failed, and no sooner than `spacing` after the one before;
/// systemd's watch kept by the waits -- paced as the isolation observer's
/// are (`paced`).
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
            round: "the addresses were not read, and are read again at the next change",
            wait: |seconds| {
                format!(
                    "the addresses' announcements cannot be waited for, and the addresses are \
                     read again in {seconds} seconds"
                )
            },
        },
    );
}

/// The overlap observer over its kernel, as [`paced`] drives it.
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

/// `atomos-node observe-overlap`, as its unit runs it: what it exits with,
/// which is a failure only where it could not start -- once it has, it
/// observes for as long as the machine runs, or for `rounds`, a test's.
pub fn observe_overlap(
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
    use std::time::{Duration, Instant};

    use atomos_interface_name::InterfaceName;
    use atomos_journal::notify::{RESTING, Told};
    use atomos_netlink::route::KernelAddress;
    use atomos_syscall_process::Errno;

    use super::{Kernel, Machine, Observer, Started, observe_overlap, observed, serve};
    use crate::isolation::kernel;
    use crate::overlap::settings::Settings;
    use crate::program::BEAT;

    /// The way out's interface.
    const UPLINK: u32 = 2;

    /// A kernel that answers each round with the next addresses of a
    /// script, and each wait with the next answer at once, on the
    /// machine's clock moved on by the whole of every wait answered with no
    /// change, as a wait that ran out.
    #[derive(Debug, Default)]
    struct Scripted {
        rounds: VecDeque<Result<Vec<KernelAddress>, kernel::Error>>,
        link: Option<u32>,
        waits: VecDeque<Result<bool, kernel::Error>>,
        /// How far its clock is ahead of the machine's.
        moved: Duration,
    }

    impl Kernel for Scripted {
        fn addresses(&mut self) -> Result<Vec<KernelAddress>, kernel::Error> {
            self.rounds.pop_front().unwrap_or_else(|| Ok(Vec::new()))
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

    fn leased(text: &str) -> KernelAddress {
        KernelAddress {
            link: UPLINK,
            local: text.parse().expect("a prefix"),
            protocol: 0,
            failed: false,
        }
    }

    fn observer() -> Observer {
        Observer::new(
            Settings::read("way uplink\ncarried ber-ham 192.168.39.0/24\n").expect("settings"),
            "gw-berlin".to_owned(),
        )
    }

    /// Verifies: REQ-NET-848 -- an overlap is said once as the catalogue's
    /// `tunnel-overlap`, naming the way out, its network, the tunnel, the
    /// prefix and what to change -- not again while the lease is renewed
    /// --, and its end once as `tunnel-overlap-cleared`; systemd is told
    /// the observer is ready after its first round, that it rests once a
    /// wait ran out its half with no change, and that it is watched again
    /// as the next change comes.
    /// Technique: state transition over four rounds. Oracle: the
    /// coordinator's ruling of finding 7 (once per change, both networks
    /// and what to change named), decision 0256's catalogue.
    #[test]
    fn an_overlap_is_said_raised_then_cleared_as_the_catalogue_s_entries() {
        let mut kernel = Scripted {
            rounds: VecDeque::from([
                Ok(vec![leased("192.168.39.10/24")]),
                Ok(vec![leased("192.168.39.10/24")]),
                Ok(vec![leased("198.18.0.10/24")]),
                Ok(vec![leased("198.18.0.10/24")]),
            ]),
            link: Some(UPLINK),
            waits: VecDeque::from([Ok(false), Ok(true), Ok(true), Ok(true)]),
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
            Some(4),
        );
        let said = String::from_utf8(out).expect("text");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(
            lines,
            [
                "<4>[tunnel-overlap] atomos-node: tunnel-overlap/uplink/ber-ham: gw-berlin's way \
                 out uplink is numbered 192.168.39.0/24, which overlaps 192.168.39.0/24 that the \
                 tunnel ber-ham carries: that part of uplink's network is reached through \
                 ber-ham, or not at all while it is down; number the project's network \
                 192.168.39.0/24 apart from what the provider hands out on uplink",
                "<5>[tunnel-overlap-cleared] atomos-node: tunnel-overlap/uplink/ber-ham cleared: \
                 gw-berlin's way out uplink is no longer numbered 192.168.39.0/24, which \
                 overlapped 192.168.39.0/24 that the tunnel ber-ham carries",
            ]
        );
        assert_eq!(
            told.states(),
            ["READY=1", RESTING, "WATCHDOG_USEC=60000000"]
        );
        assert_eq!(observer.open().count(), 0);
    }

    /// Verifies: a round that cannot read the addresses, and a wait that
    /// fails, are each said and change no finding. Technique: error
    /// guessing over a round that fails between two that overlap. Oracle:
    /// the program's contract (a failed round keeps the findings).
    #[test]
    fn a_round_that_cannot_read_the_addresses_is_said_and_keeps_the_findings() {
        let mut kernel = Scripted {
            rounds: VecDeque::from([
                Ok(vec![leased("192.168.39.10/25")]),
                Err(kernel::Error::Unended),
                Ok(vec![leased("192.168.39.10/25")]),
            ]),
            link: Some(UPLINK),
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
        assert_eq!(said.matches("[tunnel-overlap]").count(), 1, "{said}");
        assert_eq!(
            said.matches("the addresses were not read").count(),
            1,
            "{said}"
        );
        assert_eq!(
            said.matches("the addresses' announcements cannot be waited for")
                .count(),
            1,
            "{said}"
        );
        assert!(!said.contains("cleared"), "{said}");
        assert_eq!(observer.open().count(), 1);
    }

    /// Verifies: the program does not start without its settings, and
    /// says why. Technique: error guessing (no file; a file that is none).
    /// Oracle: the unit's contract -- a failure only where it cannot start.
    #[test]
    fn the_program_does_not_start_without_its_settings() {
        let temporary = tempfile::tempdir().expect("a directory");
        let absent = temporary.path().join("overlap");
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            observe_overlap(&absent, &mut out, Some(1)),
            std::process::ExitCode::FAILURE
        );
        assert!(String::from_utf8_lossy(&out).starts_with("<3>atomos-node: "));
        std::fs::write(&absent, "way uplink\n").expect("written");
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            observe_overlap(&absent, &mut out, Some(1)),
            std::process::ExitCode::FAILURE
        );
        assert!(
            String::from_utf8_lossy(&out).contains("no way out and no prefix carried"),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    /// Verifies: with its settings, the program runs its rounds over the
    /// machine's own kernel without privilege and ends well, saying
    /// nothing where nothing overlaps. Technique: scenario on the test's
    /// own network. Oracle: the unit's contract.
    #[test]
    fn the_program_observes_the_machine_s_own_kernel_without_privilege() {
        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("overlap");
        std::fs::write(&file, "way lo\ncarried atomos-none 192.0.2.0/24\n").expect("written");
        let mut out: Vec<u8> = Vec::new();
        assert_eq!(
            observe_overlap(&file, &mut out, Some(1)),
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
        let path = std::path::Path::new("/etc/atomos/overlap");
        let settings = b"way uplink\ncarried ber-ham 192.168.39.0/24\n";
        let cases: [(Started<Scripted>, &str); 2] = [
            (
                Started {
                    settings: Ok(settings.to_vec()),
                    machine: Err(Errno::INVAL),
                    kernel: Ok(Scripted::default()),
                },
                "the kernel does not say the machine's name",
            ),
            (
                Started {
                    settings: Ok(settings.to_vec()),
                    machine: Ok(b"gw-berlin".to_vec()),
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
        assert!(machine.now() <= Instant::now());
        assert!(
            machine
                .link(&InterfaceName::LOOPBACK)
                .expect("the loopback's link asked")
                .is_some()
        );
        assert!(
            machine
                .addresses()
                .expect("read")
                .iter()
                .any(|address| address.local.to_string() == "127.0.0.1/8")
        );
    }
}

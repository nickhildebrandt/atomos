// SPDX-License-Identifier: Apache-2.0

//! A PPPoE line as the Network Manager carries it (decision 0145, as
//! amended 2026-12-30; roadmap M21.9), on a kernel that has PPP -- a build
//! machine's cloud kernel has none -- against the provider's simulated
//! access concentrator (`atomos-provider-simulator`), which answers the
//! guest's one card from the host over QEMU's datagram network.
//!
//! The guest's first process is this very test, run again there, as in
//! [`super::radios`]: as root it loads PPP's modules and its card's, and
//! hosts the line as the reconciler does -- `atomos_network_manager::
//! hosting::Engines` on a host of its own whose line is the reconciler's
//! own kernel side (`hosting::line::Carried` on `hosting::line::Machine`),
//! whose sockets are the reconciler's (`hosting::Machine`), and whose
//! engines are the shipped `atomos-network-manager engine`, each handed its
//! connection by systemd's protocol through a shell that becomes it, and
//! confined as it confines itself -- the first traced
//! (`atomos_confinement::trace`). The engine runs as root there, where its
//! unit starts it with no capability: its confinement is its own, the same
//! either way. What the line did is the guest's verdict on its console;
//! what the concentrator saw is the host's to hold.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_confinement::launch::{Helper, Program};
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace::{self, Traced};
use atomos_error::said;
use atomos_initramfs::{Content as Entry, Initramfs};
use atomos_netlink::route::{KernelKind, KernelLink, Observed, OperationalState};
use atomos_network_manager::engine::confinement::{LINE_SYSTEM_CALLS, SYSTEM_CALLS};
use atomos_network_manager::engine::slot::Slot;
use atomos_network_manager::hosting::line::{self as carried, Carried, Line, Step};
use atomos_network_manager::hosting::{self, Engines, Heard, Host};
use atomos_network_plan::{
    Authentication, InterfaceName, Renewal, SecretReference, Session, WATCH_INTERVAL,
};
use atomos_network_pppoe::{Established, Fact, Failure};
use atomos_pppoe::ppp::Method;
use atomos_provider_simulator::{Concentrator, Proof, Refusal, Terms};
use atomos_qemu::machine;
use atomos_syscall::event::{PollFd, poll};
use atomos_syscall::mount::{MountFlags, mount};
use atomos_syscall::net::{self, AddressFamily, SendFlags, SocketType};
use atomos_syscall::ppp::NetworkProtocolMode;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall::system::{ModuleFlags, finit_module};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice::{
    InterfaceFlags, interface_flags, interface_mtu, name_to_index, set_interface_flags,
};
use atomos_testkit::elf::with_their_libraries;
use atomos_testkit::qemu::{Machine, Machines, booted_from, declared, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::drivers::measured_script;
use super::ppp::FOR_PPP;
use super::radios::{guest, name_of};
use super::{Parts, SMALL_GUEST_MEMORY, firmware, uki_of, vm_disk};

/// The modules of the guest's card, a virtio network card as QEMU makes
/// every card, below the kernel's `kernel/` directory, in the order each
/// needs the ones before (Debian 13's `modules.dep`).
pub(super) const FOR_CARD: [&str; 3] = [
    "net/core/failover.ko.xz",
    "drivers/net/net_failover.ko.xz",
    "drivers/net/virtio_net.ko.xz",
];

/// Set in the guest's environment, by the kernel's command line: the test
/// runs there as the guest's part.
const GUEST: &str = "ATOMOS_TESTKIT_PPPOE_LINE_GUEST";

/// What the guest's verdict follows on its console.
const SAID: &str = "@@pppoe-line ";

/// What the guest says once its line is up and waits for the
/// concentrator to end its session.
const HANG_UP: &str = "@@pppoe-line-up: hang up now";

/// Where the guest keeps the modules.
const MODULES: &str = "modules";

/// Where the guest keeps busybox, whose shell starts each engine.
const BUSYBOX: &str = "bin/busybox";

/// Where the guest keeps the shipped Network Manager.
const PROGRAM: &str = "usr/bin/atomos-network-manager";

/// The vault entry the line's password is in, as the plan names it: the
/// keyring answers the reconciler's request for the line's network by it.
const ENTRY: &str = "pppoe_password";

/// The account the concentrator lets in.
const ACCOUNT: &str = "atomos";

/// Its password: the test's own, what the guest's keyring answers the
/// reconciler's request for the line's secret with, and what the
/// concentrator checks.
const PASSWORD: &str = "the line lab's password";

/// The guest's card's hardware address.
const CARD: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];

/// The card's name in the guest, as its kernel names the first card with
/// no udev to rename it.
const CARD_NAME: &str = "eth0";

/// The network the line is.
const NETWORK: &str = "wan";

/// The line's unit's name: the first unit the guest's kernel makes, and
/// the only one.
const UNIT: &str = "ppp0";

/// The shell's script that becomes the engine with the connection at
/// descriptor 3, handed by systemd's protocol for its own process (`$$`,
/// which `exec` keeps): the program is the script's `$0`.
const BECOMES_THE_ENGINE: &str = "LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES=connection; \
     export LISTEN_PID LISTEN_FDS LISTEN_FDNAMES; exec \"$0\" engine";

/// Verifies: REQ-NET-167, REQ-NET-168, REQ-NET-170, REQ-NET-179.
/// Technique: scenario. Oracle: specification (decision 0145, items 2, 3
/// and 8).
/// A line over the guest's card, dialled by a confined engine handed its
/// three slots: it is discovered, its link opened, authenticated by CHAP
/// and carries IPv4, the reconciler's steps refusing nothing; the unit's
/// network card takes the session's MTU, and its IPv4 passes. The first
/// engine, traced while it dials and watches the line for two of the
/// watch's intervals, made no call once confined beyond its two lists
/// (`data/engine-system-calls` and `data/engine-line-system-calls`), and
/// every call of the line's list.
#[test]
fn a_line_comes_up_through_its_confined_engine_and_its_unit_takes_the_session_s_mtu() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    if std::env::var_os(GUEST).is_some() {
        guest(SAID, came_up_in_the_guest);
    }
    let (verdict, seen) = line_lab(
        "pppoe_line::a_line_comes_up_through_its_confined_engine_and_its_unit_takes_the_session_s_mtu",
        Proof::Chap,
        false,
    );
    assert!(verdict.starts_with("agreed"), "{verdict}\nseen: {seen:?}");
    assert_eq!(times(&seen, "PADI"), 1, "{seen:?}");
    assert!(seen.contains(&"CHAP accepted".to_owned()), "{seen:?}");
}

/// Verifies: REQ-VAULT-138. Technique: state transition. Oracle:
/// specification (decision 0032 as amended 2026-12-31: a line is dialled
/// once its password is answered and not before).
/// A line whose password the keyring holds -- its vault not open yet --
/// is not dialled: the reconciler asked once, for the line's network, and
/// started no engine, and the concentrator sees no PADI; once the keyring
/// answers, the line comes up with the password answered, by CHAP, after
/// one PADI.
#[test]
fn a_line_is_not_dialled_until_the_keyring_answers_its_password() {
    if std::env::var_os(GUEST).is_some() {
        guest(SAID, held_in_the_guest);
    }
    let (verdict, seen) = line_lab(
        "pppoe_line::a_line_is_not_dialled_until_the_keyring_answers_its_password",
        Proof::Chap,
        false,
    );
    assert!(verdict.starts_with("agreed"), "{verdict}\nseen: {seen:?}");
    assert_eq!(times(&seen, "PADI"), 1, "{seen:?}");
    assert!(seen.contains(&"CHAP accepted".to_owned()), "{seen:?}");
}

/// Verifies: REQ-NET-169, REQ-NET-170. Technique: state transition.
/// Oracle: specification (decision 0145, item 5: an engine's end leaves
/// the session as the kernel carries it).
/// A line that is up, its engine killed by `SIGKILL`: the next engine
/// resumes the session the kernel still carries -- the concentrator sees
/// no PADT and no second PADI -- and IPv4 is carried again on the same
/// unit, under the same index, no other unit made.
#[test]
fn a_line_whose_engine_was_killed_is_resumed_by_the_next_without_a_dial() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    if std::env::var_os(GUEST).is_some() {
        guest(SAID, resumed_in_the_guest);
    }
    let (verdict, seen) = line_lab(
        "pppoe_line::a_line_whose_engine_was_killed_is_resumed_by_the_next_without_a_dial",
        Proof::Chap,
        false,
    );
    assert!(verdict.starts_with("agreed"), "{verdict}\nseen: {seen:?}");
    assert_eq!(times(&seen, "PADI"), 1, "{seen:?}");
    assert_eq!(times(&seen, "PADT"), 0, "{seen:?}");
}

/// Verifies: REQ-NET-169, REQ-NET-170. Technique: state transition.
/// Oracle: specification (decision 0145, items 3 and 5).
/// A line that is up, its session ended by the concentrator -- its LCP
/// Terminate-Request and its PADT: the session's end drops IPv4, and the
/// line dials anew on the same unit, under the same index, carrying IPv4
/// again.
#[test]
fn a_session_its_concentrator_ended_is_dialled_anew_on_the_same_unit() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    if std::env::var_os(GUEST).is_some() {
        guest(SAID, dialled_anew_in_the_guest);
    }
    let (verdict, seen) = line_lab(
        "pppoe_line::a_session_its_concentrator_ended_is_dialled_anew_on_the_same_unit",
        Proof::Chap,
        true,
    );
    assert!(verdict.starts_with("agreed"), "{verdict}\nseen: {seen:?}");
    assert_eq!(times(&seen, "PADI"), 2, "{seen:?}");
    assert!(
        seen.iter().any(|line| line.starts_with("hung up session")),
        "{seen:?}"
    );
}

/// Verifies: REQ-NET-145. Technique: decision table. Oracle:
/// specification (A-7, Q-547's answer).
/// A concentrator that insists on PAP, answering a refusal of it with
/// nothing: a line of CHAP alone is refused, its attempt's end naming PAP;
/// a line that admits PAP -- what a network
/// writing `pap` with its acknowledgement is planned as
/// (`Authentication::ChapAndPap`) -- comes up by PAP and carries IPv4.
#[test]
fn a_concentrator_insisting_on_pap_is_had_only_where_pap_is_admitted() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    if std::env::var_os(GUEST).is_some() {
        guest(SAID, pap_admitted_in_the_guest);
    }
    let (verdict, seen) = line_lab(
        "pppoe_line::a_concentrator_insisting_on_pap_is_had_only_where_pap_is_admitted",
        Proof::PapAlone(Refusal::Unanswered),
        false,
    );
    assert!(verdict.starts_with("agreed"), "{verdict}\nseen: {seen:?}");
    assert!(seen.contains(&"PAP accepted".to_owned()), "{seen:?}");
}

/// How many of what the concentrator `seen` are `what`.
fn times(seen: &[String], what: &str) -> usize {
    seen.iter().filter(|line| *line == what).count()
}

/// The guest booted to run `test`, its card on a concentrator asking
/// `proof` first -- which ends the guest's session when the guest says
/// it is up, where `hang_up` -- : the guest's verdict, with its console
/// where it did not agree, and what the concentrator saw.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn line_lab(test: &str, proof: Proof, hang_up: bool) -> (String, Vec<String>) {
    let at = workspace();
    let parts = Parts::fetched();
    let concentrator = Concentrator::start(
        &at.directory("provider"),
        Terms {
            account: ACCOUNT.to_owned(),
            password: atomos_secret::SecretBox::new(Box::from(PASSWORD.as_bytes())),
            proof,
            beyond: false,
        },
    )
    .unwrap_or_else(|why| panic!("the provider: {why}"));
    let disk = vm_disk(&at, &line_guest_image(&parts, test), Vec::new());
    let mut lab = Machine::start(
        &firmware(&at),
        &at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            reboot: machine::Reboot::Ends,
            disks: vec![booted_from(&disk)],
            cards: vec![machine::Card {
                address: atomos_hardware_address::HardwareAddress(CARD),
                slot: None,
                network: concentrator.card().clone(),
                capture: None,
            }],
            ..described(&at)
        },
    );
    if hang_up {
        let _up = lab.until_any(&[HANG_UP], Timeout::Boot.duration());
        concentrator.hang_up();
    }
    let console = plain(&lab.finished(Timeout::Boot.duration()));
    drop(lab);
    let seen = concentrator.seen();
    let verdict = console
        .lines()
        .find_map(|line| line.split_once(SAID).map(|(_, verdict)| verdict.to_owned()))
        .unwrap_or_else(|| panic!("the guest said no verdict:\n{console}\nseen: {seen:?}"));
    println!("the guest: {verdict}");
    println!("the concentrator saw: {seen:?}");
    if verdict.starts_with("agreed") {
        (verdict, seen)
    } else {
        (format!("{verdict}\n{console}"), seen)
    }
}

/// The guest's UKI: the test as its first process and the shipped
/// Network Manager, each with the libraries it needs; busybox, whose shell
/// starts each engine; and PPP's modules and the card's. Its line names
/// `test`, which the kernel hands the first process as its arguments, and
/// sets [`GUEST`] in its environment.
fn line_guest_image(parts: &Parts, test: &str) -> Vec<u8> {
    let me = std::fs::read(std::env::current_exe().expect("the test's own binary"))
        .expect("the test's own binary is readable");
    let program = std::fs::read(atomos_testkit::measured::program("atomos-network-manager"))
        .expect("atomos-network-manager is readable");
    let mut fs = Initramfs::new();
    for (path, bytes) in
        with_their_libraries(Path::new("/"), vec![("init", me), (PROGRAM, program)])
    {
        fs.add(&path, 0o755, Entry::File(bytes)).unwrap();
    }
    fs.add("lib", 0o777, Entry::Symlink("usr/lib".to_owned()))
        .unwrap();
    fs.add(BUSYBOX, 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    for module in FOR_PPP.iter().chain(&FOR_CARD) {
        fs.add(
            &format!("{MODULES}/{}", name_of(module)),
            0o644,
            Entry::File(parts.module(module)),
        )
        .unwrap();
    }
    // A name without `=` the kernel does not know is the first process's
    // argument, one with it a variable of its environment.
    let line = measured_script(
        parts,
        &mut fs,
        &format!("console=ttyS0 panic=1 {GUEST}=1 RUST_TEST_THREADS=1 --exact {test} --nocapture"),
    );
    uki_of(parts, &fs, b"ID=atomos\n", line.as_bytes())
}

/// What the guest's line did, as its host and its kernel side saw it.
#[derive(Debug, Default)]
struct Lab {
    /// Each fact a line's engine told, as the reconciler carried it out.
    facts: Vec<Fact>,
    /// Each step the kernel refused.
    refused: Vec<String>,
    /// What the unit does with IPv4's packets, as last set.
    ipv4: Option<NetworkProtocolMode>,
    /// What the engines' host said.
    said: Vec<String>,
    /// The engines started, the first traced where the lab traces it.
    engines: Vec<Started>,
    /// Whether the guest's keyring holds each request for the line's
    /// password until the guest answers it ([`password_answered`]), as a
    /// keyring whose vault is not open yet holds it; answered at once
    /// otherwise.
    held: bool,
    /// The keyring's ends of each request the reconciler made, in order.
    keyrings: Vec<UnixStream>,
}

/// The lab, shared by its host, its line and the guest's steps.
type Shared = Rc<RefCell<Lab>>;

/// An engine started.
#[derive(Debug)]
enum Started {
    /// Traced from its start.
    Traced(Traced),
    /// Started as a helper is.
    Plain(Helper),
}

impl Started {
    /// Its helper.
    fn helper(&mut self) -> &mut Helper {
        match self {
            Self::Traced(traced) => traced.helper(),
            Self::Plain(helper) => helper,
        }
    }
}

/// The reconciler's host in the guest: its sockets the reconciler's, its
/// lines the reconciler's kernel side, watched; its engines the shipped
/// program's, each on a connection of a pair -- no socket of systemd's --,
/// the first traced where `traced`.
struct LabHost {
    shared: Shared,
    traced: bool,
    sockets: hosting::Machine,
}

impl Host for LabHost {
    /// The guest's keyring, the test's own end of a pair: it answers the
    /// line's password ([`password_answered`]) at once, or holds the
    /// request where the lab says so, as the keyring answers the
    /// reconciler's request (roadmap M21.25).
    fn keyring(&mut self) -> Result<UnixStream, std::io::Error> {
        let (ours, theirs) = UnixStream::pair()?;
        if !self.shared.borrow().held {
            password_answered(&theirs)?;
        }
        self.shared.borrow_mut().keyrings.push(theirs);
        Ok(ours)
    }

    fn keyring_watched(
        &mut self,
    ) -> Result<Box<dyn hosting::secret::Watch>, hosting::secret::Unwatched> {
        // The keyring above is always there: nothing is waited for.
        self.sockets.keyring_watched()
    }

    fn connect(&mut self) -> Result<UnixStream, std::io::Error> {
        let (ours, theirs) = UnixStream::pair()?;
        let first = self.shared.borrow().engines.is_empty();
        let started = engine_started(theirs.as_fd(), first && self.traced)?;
        self.shared.borrow_mut().engines.push(started);
        Ok(ours)
    }

    fn socket(&mut self, slot: Slot, index: u32) -> Result<OwnedFd, Errno> {
        self.sockets.socket(slot, index)
    }

    fn line(&mut self, card: &str) -> Result<Box<dyn Line>, Errno> {
        let line = Carried::new(carried::Machine, card)?;
        Ok(Box::new(Watched {
            line,
            shared: Rc::clone(&self.shared),
        }))
    }

    fn kept_line(
        &mut self,
        card: &str,
        unit: OwnedFd,
        session: Option<(Established, OwnedFd)>,
    ) -> Result<Box<dyn Line>, Errno> {
        let line = Carried::taken_up(carried::Machine, card, unit, session)?;
        Ok(Box::new(Watched {
            line,
            shared: Rc::clone(&self.shared),
        }))
    }

    fn keep(&mut self, _: &str, _: Option<BorrowedFd<'_>>) -> Result<(), std::io::Error> {
        // No systemd keeps anything in the guest: the reconciler is never
        // restarted there.
        Ok(())
    }
}

/// The line's password answered on `keyring`, the keyring's end of a
/// request: in a sealed memory file beside a reply that says it is one.
fn password_answered(keyring: &UnixStream) -> Result<(), std::io::Error> {
    let memory = atomos_syscall::fs::memfd_sealed(c"the line's secret", PASSWORD.as_bytes())?;
    let answer = b"{\"parameters\":{\"secret\":\"password\"}}\0";
    let sent = net::sendmsg(keyring, answer, &[memory.as_fd()], SendFlags::NOSIGNAL)?;
    if sent == answer.len() {
        Ok(())
    } else {
        Err(std::io::Error::other(
            "the keyring's answer was not sent whole",
        ))
    }
}

/// The shipped engine started on `connection`, at descriptor 3 by
/// systemd's protocol, its standard error the guest's console; traced
/// where `traced`.
#[expect(
    clippy::disallowed_methods,
    reason = "the test starts the shipped PPPoE engine, at descriptor 3 by systemd's protocol, by the launcher itself with descriptors of its choosing: no desktop helper and no channel, which the one start of a helper is for (decision 0350)"
)]
fn engine_started(connection: BorrowedFd<'_>, traced: bool) -> Result<Started, std::io::Error> {
    let nothing = std::fs::File::open("/dev/null")?;
    let console = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/console")?;
    let descriptors = [
        (nothing.as_fd(), 0),
        (console.as_fd(), 1),
        (console.as_fd(), 2),
        (connection, 3),
    ];
    let program = Path::new("/").join(PROGRAM);
    let arguments = [
        OsStr::new("sh"),
        OsStr::new("-c"),
        OsStr::new(BECOMES_THE_ENGINE),
        program.as_os_str(),
    ];
    // Where a measurement of coverage counts the engine, where it counts
    // it.
    let profile = std::env::var_os("LLVM_PROFILE_FILE").map(|file| {
        let mut variable = OsString::from("LLVM_PROFILE_FILE=");
        variable.push(file);
        variable
    });
    let environment: Vec<&OsStr> = profile.as_deref().into_iter().collect();
    let busybox = Path::new("/").join(BUSYBOX);
    let program = Program {
        path: &busybox,
        arguments: &arguments,
        descriptors: &descriptors,
        environment: &environment,
    };
    if traced {
        trace::traced(&program)
            .map(Started::Traced)
            .map_err(|error| std::io::Error::other(said(&error)))
    } else {
        Helper::start(&program)
            .map(Started::Plain)
            .map_err(|error| std::io::Error::other(said(&error)))
    }
}

/// The reconciler's kernel side of a line, every fact it carries out
/// noted in the lab.
struct Watched {
    line: Carried<carried::Machine>,
    shared: Shared,
}

impl std::fmt::Debug for Watched {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Watched")
            .field("line", &self.line)
            .finish_non_exhaustive()
    }
}

impl Line for Watched {
    fn apply(&mut self, fact: &Fact) -> Vec<(Step, Errno)> {
        let refused = self.line.apply(fact);
        let mut lab = self.shared.borrow_mut();
        lab.facts.push(fact.clone());
        lab.refused.extend(
            refused
                .iter()
                .map(|(step, errno)| format!("{step:?}: {}", said(errno))),
        );
        lab.ipv4 = Some(self.line.ipv4());
        refused
    }

    fn check(&mut self) -> Result<(), Errno> {
        self.line.check()
    }

    fn lost(&mut self) -> Vec<(Step, Errno)> {
        let refused = self.line.lost();
        self.shared.borrow_mut().ipv4 = Some(self.line.ipv4());
        refused
    }

    fn session(&self) -> Option<&Established> {
        self.line.session()
    }

    fn session_socket(&self) -> Option<BorrowedFd<'_>> {
        self.line.session_socket()
    }

    fn ipv4(&self) -> NetworkProtocolMode {
        self.line.ipv4()
    }

    fn unit(&self) -> BorrowedFd<'_> {
        self.line.unit()
    }
}

/// The guest's line, hosted: its engines, the kernel's card as the
/// reconciler observes it, and what it did.
struct Hosted {
    engines: Engines,
    observed: Observed,
    shared: Shared,
}

impl Hosted {
    /// The line `authentication` dials over the guest's card, its engines
    /// on [`LabHost`], the first traced where `traced`; none started yet.
    fn new(card: u32, authentication: Authentication, traced: bool) -> Result<Self, String> {
        let shared = Shared::default();
        let name =
            |word: &str| InterfaceName::try_from(word.to_owned()).map_err(|error| said(&error));
        let session = Session {
            network: name(NETWORK)?,
            over: name(CARD_NAME)?,
            username: ACCOUNT.to_owned(),
            authentication,
            password: SecretReference::try_from(ENTRY.to_owned()).map_err(|error| said(&error))?,
            renewal: Renewal::Never,
        };
        let host = LabHost {
            shared: Rc::clone(&shared),
            traced,
            sockets: hosting::Machine {
                socket: PathBuf::new(),
                keyring: PathBuf::new(),
                notify: None,
            },
        };
        let observed = Observed {
            links: vec![KernelLink {
                index: card,
                name: CARD_NAME.to_owned(),
                hardware: Some(CARD),
                kind: KernelKind::Device,
                master: None,
                parent: None,
                up: true,
                carrier: true,
                state: OperationalState::Up,
                multicast: true,
                inet: None,
                port: None,
                address: Some(CARD.to_vec()),
                permanent_address: None,
                bond_address: None,
                medium: atomos_netlink::route::Medium::Shared,
            }],
            ..Observed::default()
        };
        Ok(Self {
            engines: Engines::new(Box::new(host), Vec::<InterfaceName>::new(), [session]),
            observed,
            shared,
        })
    }

    /// The engines steered and read until `done` holds of what the line
    /// did, `within` at most.
    fn steered(&mut self, within: Duration, done: impl Fn(&Lab) -> bool) -> Result<(), String> {
        if self.steered_until(Instant::now() + within, done)? {
            Ok(())
        } else {
            Err(format!("not within {within:?}: {}", self.told()))
        }
    }

    /// The engines steered and read -- waiting on their connections and
    /// their next deadline, never on a time of the guest's own -- until
    /// `done` holds of what the line did, or until `deadline`: whether
    /// `done` held.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn steered_until(
        &mut self,
        deadline: Instant,
        done: impl Fn(&Lab) -> bool,
    ) -> Result<bool, String> {
        loop {
            let heard = self.engines.steer(&self.observed, Instant::now());
            self.noted(heard);
            if done(&self.shared.borrow()) {
                return Ok(true);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(false);
            }
            let until = self.engines.due().map_or(deadline, |due| due.min(deadline));
            let wait = if self.engines.ready() {
                Duration::ZERO
            } else {
                until.saturating_duration_since(now)
            };
            {
                let watched = self.engines.watched();
                let mut asked: Vec<PollFd<'_>> = watched
                    .iter()
                    .map(|(descriptor, flags)| PollFd::new(descriptor, *flags))
                    .collect();
                poll(&mut asked, Some(&Timespec::from(wait)))
                    .map_err(|errno| format!("the wait: {}", said(&errno)))?;
            }
            let heard = self.engines.read(Instant::now());
            self.noted(heard);
            if done(&self.shared.borrow()) {
                return Ok(true);
            }
        }
    }

    /// What the engines' host said, noted.
    fn noted(&self, heard: Heard) {
        self.shared
            .borrow_mut()
            .said
            .extend(heard.said.into_iter().map(|((.., line), _)| line));
    }

    /// What the line did, said.
    fn told(&self) -> String {
        let lab = self.shared.borrow();
        format!(
            "facts {:?}; refused {:?}; IPv4 {:?}; said {:?}",
            lab.facts.iter().map(kind).collect::<Vec<_>>(),
            lab.refused,
            lab.ipv4,
            lab.said
        )
    }
}

/// A fact's kind, as the guest says it.
fn kind(fact: &Fact) -> String {
    match fact {
        Fact::Discovered(_) => "Discovered".to_owned(),
        Fact::Link { mru, mtu } => format!("Link({mru}, {mtu})"),
        Fact::Authenticated { method, .. } => format!("Authenticated({method:?})"),
        Fact::Ipv4(_) => "Ipv4".to_owned(),
        Fact::Withdrawn => "Withdrawn".to_owned(),
        Fact::Noted(notice) => format!("Noted({notice:?})"),
        Fact::Ended { failure, .. } => format!("Ended({failure:?})"),
    }
}

/// How many of the line's facts are IPv4 carried.
fn carried_ipv4(lab: &Lab) -> usize {
    lab.facts
        .iter()
        .filter(|fact| matches!(fact, Fact::Ipv4(_)))
        .count()
}

/// Whether the line carries IPv4 for the `count`th time, its unit passing
/// it.
fn carries_ipv4(lab: &Lab, count: usize) -> bool {
    carried_ipv4(lab) >= count && lab.ipv4 == Some(NetworkProtocolMode::Pass)
}

/// The guest made ready for a line: the kernel's devices, processes and
/// devices' tree mounted; PPP's modules and the card's loaded; the card
/// up. Its index.
fn line_ready() -> Result<u32, String> {
    for (source, place, kind) in [
        ("devtmpfs", "/dev", "devtmpfs"),
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
    ] {
        std::fs::create_dir_all(place).map_err(|error| format!("{place}: {}", said(&error)))?;
        mount(source, place, kind, MountFlags::empty(), "")
            .map_err(|error| format!("{place} not mounted: {}", said(&error)))?;
    }
    for module in FOR_PPP.iter().chain(&FOR_CARD) {
        let name = name_of(module);
        let file = std::fs::File::open(Path::new("/").join(MODULES).join(name))
            .map_err(|error| format!("{name}: {}", said(&error)))?;
        finit_module(&file, c"", ModuleFlags::COMPRESSED_FILE)
            .map_err(|error| format!("{name} not loaded: {}", said(&error)))?;
    }
    let asked = asking_socket()?;
    let card = card_named(CARD_NAME)?;
    let flags = interface_flags(&asked, &card)
        .map_err(|errno| format!("{CARD_NAME}'s flags: {}", said(&errno)))?;
    set_interface_flags(&asked, &card, flags | InterfaceFlags::UP)
        .map_err(|errno| format!("{CARD_NAME} not up: {}", said(&errno)))?;
    name_to_index(&asked, &card).map_err(|errno| format!("{CARD_NAME}: {}", said(&errno)))
}

/// `name` as the one reader of a network card's name reads it.
fn card_named(name: &str) -> Result<atomos_interface_name::InterfaceName, String> {
    atomos_interface_name::InterfaceName::read(name.as_bytes())
        .map_err(|error| format!("{name}: {}", said(&error)))
}

/// A socket the kernel's cards are asked through.
fn asking_socket() -> Result<OwnedFd, String> {
    net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|errno| format!("a socket: {}", said(&errno)))
}

/// The unit's index, and that it is the only unit: no second was made.
fn the_one_unit() -> Result<u32, String> {
    let asked = asking_socket()?;
    let index = name_to_index(&asked, &card_named(UNIT)?)
        .map_err(|errno| format!("{UNIT}: {}", said(&errno)))?;
    match name_to_index(&asked, &card_named("ppp1")?) {
        Err(errno) if errno == Errno::NODEV => Ok(index),
        other => Err(format!("a second unit: {other:?}")),
    }
}

/// The line `authentication` dials up: its engine's facts until IPv4 is
/// carried and passed, the kernel refusing no step.
fn line_up(card: u32, authentication: Authentication, traced: bool) -> Result<Hosted, String> {
    let mut hosted = Hosted::new(card, authentication, traced)?;
    hosted.steered(Timeout::Start.duration(), |lab| carries_ipv4(lab, 1))?;
    let lab = hosted.shared.borrow();
    if !lab.refused.is_empty() {
        return Err(format!("the kernel refused: {}", hosted.told()));
    }
    drop(lab);
    Ok(hosted)
}

/// How long the guest's keyring holds the line's password before it
/// answers: two of the engines' first waits, within which an engine that
/// did not wait for its password would long have been started.
const HELD: Duration = hosting::FIRST_RESTART.saturating_mul(2);

/// What the guest found: no engine started while the keyring held the
/// line's password -- asked once, for the line's network -- and the line
/// up once it answered.
fn held_in_the_guest() -> Result<String, String> {
    let card = line_ready()?;
    let mut hosted = Hosted::new(card, Authentication::Chap, false)?;
    hosted.shared.borrow_mut().held = true;
    if hosted.steered_until(Instant::now() + HELD, |lab| !lab.engines.is_empty())? {
        return Err(format!(
            "an engine started before its password: {}",
            hosted.told()
        ));
    }
    let asked = hosted.shared.borrow().keyrings.len();
    if asked != 1 {
        return Err(format!("the keyring was asked {asked} times while it held"));
    }
    let keyring = hosted.shared.borrow_mut().keyrings.remove(0);
    let mut call = [0; 512];
    let read = std::io::Read::read(&mut &keyring, &mut call)
        .map_err(|error| format!("the request: {}", said(&error)))?;
    let call = String::from_utf8_lossy(&call[..read]).into_owned();
    if !call.contains("de.ts13.atomos.Keyring.NetworkSecret")
        || !call.contains(&format!("\"{NETWORK}\""))
    {
        return Err(format!("the reconciler asked {call:?}"));
    }
    password_answered(&keyring).map_err(|error| format!("the answer: {}", said(&error)))?;
    hosted.steered(Timeout::Start.duration(), |lab| carries_ipv4(lab, 1))?;
    drop(keyring);
    Ok("agreed: no engine while the password was held, and the line up once answered".to_owned())
}

/// What the guest found: a line up by CHAP, in order, its unit's MTU the
/// session's, and the first engine's trace held to its lists.
fn came_up_in_the_guest() -> Result<String, String> {
    let card = line_ready()?;
    let mut hosted = line_up(card, Authentication::Chap, true)?;
    let kinds: Vec<String> = hosted.shared.borrow().facts.iter().map(kind).collect();
    let order: Vec<&str> = kinds
        .iter()
        .map(|told| told.split('(').next().unwrap_or(told))
        .filter(|told| ["Discovered", "Link", "Authenticated", "Ipv4"].contains(told))
        .collect();
    if order != ["Discovered", "Link", "Authenticated", "Ipv4"] {
        return Err(format!("the line came up as {kinds:?}"));
    }
    let mtu = hosted
        .shared
        .borrow()
        .facts
        .iter()
        .find_map(|fact| match fact {
            Fact::Link { mtu, .. } => Some(*mtu),
            _ => None,
        })
        .ok_or("no Link")?;
    let unit_mtu = interface_mtu(asking_socket()?, &card_named(UNIT)?)
        .map_err(|errno| format!("{UNIT}'s MTU: {}", said(&errno)))?;
    if unit_mtu != u32::from(mtu) {
        return Err(format!("{UNIT}'s MTU is {unit_mtu}, the session's {mtu}"));
    }
    if !matches!(
        hosted
            .shared
            .borrow()
            .facts
            .iter()
            .find_map(|fact| match fact {
                Fact::Authenticated { method, .. } => Some(*method),
                _ => None,
            }),
        Some(Some(Method::ChapMd5))
    ) {
        return Err(format!("not authenticated by CHAP: {kinds:?}"));
    }
    let index = the_one_unit()?;
    // The line watched for two of the watch's intervals: its echoes sent,
    // and its unit asked how long it received nothing.
    hosted.steered_until(Instant::now() + WATCH_INTERVAL * 2, |_| false)?;
    let engine = hosted.shared.borrow_mut().engines.remove(0);
    let Started::Traced(traced) = engine else {
        return Err("the first engine was not traced".to_owned());
    };
    // Its connection ended with its line: the engine ends.
    drop(hosted);
    let trace = traced
        .finish(Timeout::Answer.duration())
        .map_err(|error| format!("the trace: {}", said(&error)))?;
    let made: BTreeSet<SystemCall> = trace
        .after_confinement()
        .map_err(|error| format!("the confined calls: {}", said(&error)))?
        .into_iter()
        .collect();
    let Held {
        beyond,
        unmade,
        lined,
    } = held_to_the_lists(&made)?;
    let words = |calls: &BTreeSet<SystemCall>| {
        calls
            .iter()
            .map(|call| call.word())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let traced = format!(
        "made once confined: {}; beyond the engine's list: {}",
        words(&made),
        words(&lined)
    );
    if !beyond.is_empty() || !unmade.is_empty() {
        return Err(format!(
            "the trace: beyond both lists {}; the line's list's unmade {}; {traced}",
            words(&beyond),
            words(&unmade)
        ));
    }
    Ok(format!(
        "{kinds:?}; {UNIT} under index {index} with MTU {unit_mtu}, IPv4 passed; {traced}"
    ))
}

/// A trace held to the engine's two lists.
struct Held {
    /// The calls made that neither list holds.
    beyond: BTreeSet<SystemCall>,
    /// The line's list's calls not made.
    unmade: BTreeSet<SystemCall>,
    /// The calls made beyond the engine's own list: the line's.
    lined: BTreeSet<SystemCall>,
}

/// `made`, a line engine's calls once confined, held to the engine's list
/// and the line's.
fn held_to_the_lists(made: &BTreeSet<SystemCall>) -> Result<Held, String> {
    let calls = |text: &str| {
        AllowList::read(text)
            .map(|list| {
                list.entries()
                    .iter()
                    .map(|entry| entry.call)
                    .collect::<BTreeSet<SystemCall>>()
            })
            .map_err(|error| said(&error))
    };
    let base = calls(SYSTEM_CALLS)?;
    let line = calls(LINE_SYSTEM_CALLS)?;
    let listed: BTreeSet<SystemCall> = base.union(&line).copied().collect();
    Ok(Held {
        beyond: made.difference(&listed).copied().collect(),
        unmade: line.difference(made).copied().collect(),
        lined: made.difference(&base).copied().collect(),
    })
}

/// What the guest found: a line up, its engine killed, and the next
/// resuming its session on the same unit.
fn resumed_in_the_guest() -> Result<String, String> {
    let card = line_ready()?;
    let mut hosted = line_up(card, Authentication::Chap, false)?;
    let index = the_one_unit()?;
    let ended = hosted
        .shared
        .borrow_mut()
        .engines
        .first_mut()
        .ok_or("no engine")?
        .helper()
        .end()
        .map_err(|error| format!("the engine not killed: {}", said(&error)))?;
    let before = hosted.shared.borrow().facts.len();
    hosted.steered(Timeout::Start.duration(), |lab| {
        lab.engines.len() > 1 && carries_ipv4(lab, 2)
    })?;
    let after: Vec<String> = hosted
        .shared
        .borrow()
        .facts
        .iter()
        .skip(before)
        .map(kind)
        .collect();
    let again = the_one_unit()?;
    if again != index {
        return Err(format!("{UNIT}'s index was {index}, and is {again}"));
    }
    if !hosted.shared.borrow().refused.is_empty() {
        return Err(format!("the kernel refused: {}", hosted.told()));
    }
    Ok(format!(
        "the engine ended ({ended:?}); the next told {after:?}; {UNIT} under index {index} still"
    ))
}

/// What the guest found: a line up, its session ended by the
/// concentrator, and the line dialled anew on the same unit.
#[expect(
    clippy::print_stdout,
    reason = "the guest's word to the test outside that its line is up, on the console the kernel gave its first process: no tool's output (CONTRIBUTING.md §6b)"
)]
fn dialled_anew_in_the_guest() -> Result<String, String> {
    let card = line_ready()?;
    let mut hosted = line_up(card, Authentication::Chap, false)?;
    let index = the_one_unit()?;
    let before = hosted.shared.borrow().facts.len();
    println!("\n{HANG_UP}");
    hosted.steered(Timeout::Start.duration(), |lab| {
        lab.facts
            .iter()
            .skip(before)
            .skip_while(|fact| !matches!(fact, Fact::Ended { .. }))
            .any(|fact| matches!(fact, Fact::Ipv4(_)))
            && lab.ipv4 == Some(NetworkProtocolMode::Pass)
    })?;
    let after: Vec<String> = hosted
        .shared
        .borrow()
        .facts
        .iter()
        .skip(before)
        .map(kind)
        .collect();
    let again = the_one_unit()?;
    if again != index {
        return Err(format!("{UNIT}'s index was {index}, and is {again}"));
    }
    if !hosted.shared.borrow().refused.is_empty() {
        return Err(format!("the kernel refused: {}", hosted.told()));
    }
    Ok(format!(
        "after the concentrator's end {after:?}; {UNIT} under index {index} still"
    ))
}

/// What the guest found: a line of CHAP alone refused PAP by name, and a
/// line that admits PAP up by it.
fn pap_admitted_in_the_guest() -> Result<String, String> {
    let card = line_ready()?;
    let mut refused = Hosted::new(card, Authentication::Chap, false)?;
    refused.steered(Timeout::Start.duration(), |lab| {
        lab.facts.iter().any(|fact| {
            matches!(
                fact,
                Fact::Ended {
                    failure: Failure::MethodRefused {
                        method: Method::Pap
                    },
                    ..
                }
            )
        })
    })?;
    let first = refused.told();
    if carried_ipv4(&refused.shared.borrow()) > 0 {
        return Err(format!("a line of CHAP alone carried IPv4: {first}"));
    }
    drop(refused);
    let admitted = line_up(card, Authentication::ChapAndPap, false)?;
    let by = admitted
        .shared
        .borrow()
        .facts
        .iter()
        .find_map(|fact| match fact {
            Fact::Authenticated { method, .. } => Some(*method),
            _ => None,
        });
    if by != Some(Some(Method::Pap)) {
        return Err(format!("authenticated by {by:?}: {}", admitted.told()));
    }
    Ok(format!(
        "CHAP alone: {first}; PAP admitted: {}",
        admitted.told()
    ))
}

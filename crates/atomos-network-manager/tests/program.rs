// SPDX-License-Identifier: Apache-2.0

//! The service's loop against the tests' own kernel, waiting, systemd and
//! keeper, its socket a real one: ready once the kernel holds the plan,
//! and told so once; alive at every half of the watchdog's time, with no
//! look at the kernel for it; a pass that did not converge made again after
//! a second, then after twice as long, a minute at most; a card not there
//! said once by whether a served network is on it, and made, and its
//! coming said, when an announcement brings it; udev's events of a card a
//! reason to look again; each state said once, when it starts; an unreadable answer
//! counted; a call answered with the generation that carried it, refused
//! with why, or held until the firewall's writer acknowledges; the model
//! kept for a restart where a kept layer changed; and a plan that cannot be
//! read, a socket that cannot be bound, or announcements that cannot be
//! waited for, the end of the service.

mod common;

use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use atomos_netlink::route::{KernelKind, Observed};
use atomos_network_manager::control::REFUSED;
use atomos_network_manager::enumeration::{Controller, Enumeration};
use atomos_network_manager::kernel::{Action as Write, Kernel};
use atomos_network_manager::model::Model;
use atomos_network_manager::netlink::Error;
use atomos_network_manager::program::{
    CardEvents, Hardware, Keeper, NET, Places, Surroundings, is_card_change, run, serve,
};
use atomos_network_manager::scope::Scope;
use atomos_network_manager::server::Server;
use atomos_network_manager::snapshot::{self, Store, layers};
use atomos_network_manager::transaction::{BARRIER, Layers, Transactions};
use atomos_syscall::net::RecvFlags;
use atomos_syscall::net::netlink::udev::{self, Event, Refusal};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;
use serde_json::{Value, json};

use common::{
    CARDS, EVERYTHING, Enumerated, Fake, Heard, Keeping, Told, call, gateway, lineage, name, server,
};

/// What a test runs the loop with, besides the kernel.
struct Around {
    heard: Heard,
    told: Told,
    server: Server,
    keeping: Keeping,
    model: Model,
    transactions: Transactions,
    hardware: Enumerated,
    _directory: tempfile::TempDir,
    socket: std::path::PathBuf,
}

impl Around {
    /// Everything at its start, the test's account holding `scope`.
    fn of(scope: Scope) -> Self {
        // Shallow (§5d rule 31): the service binds its socket by its path.
        let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
        let (server, socket) = server(directory.path(), scope);
        Self {
            heard: Heard::default(),
            told: Told::default(),
            server,
            keeping: Keeping::default(),
            model: Model {
                lineage: lineage(100),
                ..Model::default()
            },
            transactions: Transactions::new(gateway(), false, Layers::default()),
            hardware: Enumerated::default(),
            _directory: directory,
            socket,
        }
    }

    /// `rounds` of the loop on `kernel`, and what was said.
    fn ran(&mut self, kernel: &mut dyn Kernel, rounds: u64) -> (u8, String) {
        let mut journal = Vec::new();
        let mut around = Surroundings {
            kernel,
            waiting: &mut self.heard,
            supervisor: &mut self.told,
            server: &mut self.server,
            keeper: &mut self.keeping,
            hardware: &mut self.hardware,
        };
        assert_eq!(format!("{around:?}"), "Surroundings { .. }");
        let code = run(
            &mut self.transactions,
            &mut self.model,
            &mut around,
            &mut journal,
            Some(rounds),
        );
        (code, String::from_utf8(journal).expect("words"))
    }

    /// A client of the socket.
    fn client(&self) -> Client {
        Client::connect(&self.socket, 1 << 20).expect("a client")
    }
}

impl Default for Around {
    fn default() -> Self {
        Self::of(EVERYTHING)
    }
}

/// `rounds` of the loop on `fake`, with `heard` and `told`, and what was
/// said.
fn ran(fake: &mut Fake, heard: &mut Heard, told: &mut Told, rounds: u64) -> (u8, String) {
    let mut around = Around::default();
    std::mem::swap(&mut around.heard, heard);
    std::mem::swap(&mut around.told, told);
    let ran = around.ran(fake, rounds);
    std::mem::swap(&mut around.heard, heard);
    std::mem::swap(&mut around.told, told);
    ran
}

#[test]
fn the_service_is_ready_once_and_alive_at_every_half_of_its_watchdog() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut heard = Heard::default();
    let mut told = Told::watched(Duration::from_secs(10));
    let (code, journal) = ran(&mut fake, &mut heard, &mut told, 3);
    assert_eq!(code, 0);
    assert_eq!(
        told.states,
        [
            "READY=1\nSTATUS=the kernel holds the network plan",
            "WATCHDOG=1",
            "WATCHDOG=1",
        ]
    );
    // Converged, the loop waits for an announcement or the watchdog alone.
    assert_eq!(heard.longest, [Some(Duration::from_secs(5)); 2]);
    assert!(
        journal.starts_with("<6>atomos-network-manager: making the bond lan\n"),
        "{journal}"
    );
}

/// The tests' kernel, refusing the gateway's rule: a pass never converges.
fn refusing() -> Fake {
    let mut fake = Fake::with_cards(&CARDS);
    fake.refusing
        .insert("adding the rule of priority 1001".to_owned());
    fake
}

#[test]
fn a_pass_that_does_not_converge_is_made_again_ever_later() {
    let mut fake = refusing();
    let mut around = Around {
        heard: Heard::quiet(),
        ..Around::default()
    };
    let (code, _) = around.ran(&mut fake, 9);
    assert_eq!(code, 0);
    assert_eq!(
        around.heard.longest,
        [1, 2, 4, 8, 16, 32, 60, 60].map(|seconds| Some(Duration::from_secs(seconds)))
    );
    // Never whole: never ready, and the state said once.
    assert_eq!(
        around.told.states,
        ["STATUS=1 writes refused, 0 conflicts, 0 waiting"]
    );
    // Taken at last: whole, ready, and waiting for an announcement alone.
    fake.refusing.clear();
    around.ran(&mut fake, 2);
    assert_eq!(
        around.told.states[1],
        "READY=1\nSTATUS=the kernel holds the network plan"
    );
    assert_eq!(
        around.heard.longest[8], None,
        "converged, it waits for an announcement"
    );
}

#[test]
fn an_announcement_makes_the_pass_again_without_waiting_longer() {
    let mut fake = refusing();
    let mut heard = Heard::default();
    let mut told = Told::default();
    ran(&mut fake, &mut heard, &mut told, 4);
    // The kernel's announcements, not the retries, start the passes: the
    // retry's wait is not doubled for them.
    assert_eq!(heard.longest, [Some(Duration::from_secs(1)); 3]);
}

#[test]
fn a_card_not_there_is_said_and_keeps_nothing_else_from_being_ready() {
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let mut heard = Heard::default();
    let mut told = Told::default();
    let (code, journal) = ran(&mut fake, &mut heard, &mut told, 3);
    assert_eq!(code, 0);
    assert_eq!(
        told.states,
        ["READY=1\nSTATUS=the kernel holds the network plan but for 1 things not there"]
    );
    // The lab, a network the machine serves, is on it: the hardware's
    // fault, said at `crit` (Q-517).
    assert_eq!(
        journal
            .matches(
                "<2>atomos-network-manager: the card lab_port is not there, and a network the \
                 machine serves is on it: the hardware enumerated no card 52:54:00:00:00:04\n"
            )
            .count(),
        1,
        "{journal}"
    );
}

#[test]
fn a_card_no_served_network_is_on_is_said_at_notice() {
    let mut fake = Fake::with_cards(&["lan_a", "lan_b", "lab_port"]);
    let (_, journal) = ran(&mut fake, &mut Heard::default(), &mut Told::default(), 2);
    assert!(
        journal.contains(
            "<5>atomos-network-manager: not there: the card uplink: the hardware enumerated no \
             card 52:54:00:00:00:03\n"
        ),
        "{journal}"
    );
    assert!(!journal.contains("<2>"), "{journal}");
}

#[test]
fn a_card_the_hardware_enumerated_is_coming_not_absent_and_said_once_at_notice() {
    // Requirement: decision 0338 item 4 (netcardevents' decision 1) -- a
    // card's absence is judged by the hardware's enumeration, never by the
    // first look: a controller whose driver has made no link yet may be
    // the card known by its address. Technique: state transition -- coming,
    // then judged again unchanged over passes. Oracle: the decision's words
    // and Q-517's priorities.
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let mut around = Around::default();
    around.hardware.enumeration = Enumeration {
        controllers: vec![Controller {
            slot: "0000:00:05.0".to_owned(),
            linked: false,
            driver: None,
        }],
    };
    let (code, journal) = around.ran(&mut fake, 3);
    assert_eq!(code, 0);
    assert_eq!(
        around.told.states,
        ["READY=1\nSTATUS=the kernel holds the network plan but for 1 things not there"]
    );
    assert_eq!(
        journal
            .matches(
                "<5>atomos-network-manager: the card lab_port is not there yet: its bus \
                 enumerated a network controller at 0000:00:05.0 whose driver has made no link \
                 yet, which may be it\n"
            )
            .count(),
        1,
        "{journal}"
    );
    assert!(!journal.contains("<2>"), "nothing at crit: {journal}");
    assert!(around.hardware.asked >= 1);
}

#[test]
fn a_controller_handed_to_a_virtual_machine_keeps_no_card_coming() {
    // Requirement: the coordinator's ruling of 2026-12-24 on decision 0338
    // item 4, option (a) -- a controller bound to a driver that makes no
    // network device (vfio-pci) is no card coming, so a served card's
    // absence is said at crit (Q-517), never waited for at notice forever.
    // Technique: partition beside the coming test above, the same tree with
    // the controller held. Oracle: the ruling's words and Q-517's
    // priorities.
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let mut around = Around::default();
    around.hardware.enumeration = Enumeration {
        controllers: vec![Controller {
            slot: "0000:00:05.0".to_owned(),
            linked: false,
            driver: Some("vfio-pci".to_owned()),
        }],
    };
    let (_, journal) = around.ran(&mut fake, 2);
    assert_eq!(
        journal
            .matches(
                "<2>atomos-network-manager: the card lab_port is not there, and a network the \
                 machine serves is on it: the hardware enumerated no card 52:54:00:00:00:04\n"
            )
            .count(),
        1,
        "{journal}"
    );
}

#[test]
fn a_card_the_kernel_has_under_another_name_is_coming_until_udev_names_it() {
    // Requirement: decision 0338 item 4 -- a card udev renames after the
    // first look is coming, judged by its permanent address. Technique:
    // scenario. Oracle: the decision's words.
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let index = fake.add("eth9", KernelKind::Device, None);
    fake.link_mut(index).expect("the card").permanent = Some([0x52, 0x54, 0, 0, 0, 4]);
    let mut around = Around::default();
    let (_, journal) = around.ran(&mut fake, 2);
    assert!(
        journal.contains(
            "<5>atomos-network-manager: the card lab_port is not there yet: the kernel has it \
             as eth9, which udev has not named yet\n"
        ),
        "{journal}"
    );
    assert!(!journal.contains("<2>"), "nothing at crit: {journal}");
}

/// The tests' hardware, whose controller's driver makes its link once it
/// was asked `after` times, and whose card then turns out to be another.
struct DriverLoaded {
    asked: usize,
    after: usize,
}

impl Hardware for DriverLoaded {
    fn enumerated(&mut self) -> Result<Enumeration, std::io::Error> {
        self.asked += 1;
        Ok(Enumeration {
            controllers: vec![Controller {
                slot: "0000:00:05.0".to_owned(),
                linked: self.asked > self.after,
                driver: Some("virtio-pci".to_owned()),
            }],
        })
    }
}

#[test]
fn a_coming_card_judged_absent_once_every_controller_has_its_link_is_said_at_crit_then() {
    // Requirement: decision 0338 item 4 and Q-517 -- judged at every pass,
    // said where the judgement changed. Technique: state transition,
    // coming to absent. Oracle: the decision's words.
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let mut hardware = DriverLoaded { asked: 0, after: 1 };
    let mut around = Around::default();
    let mut journal = Vec::new();
    let code = run(
        &mut around.transactions,
        &mut around.model,
        &mut Surroundings {
            kernel: &mut fake,
            waiting: &mut around.heard,
            supervisor: &mut around.told,
            server: &mut around.server,
            keeper: &mut around.keeping,
            hardware: &mut hardware,
        },
        &mut journal,
        Some(4),
    );
    assert_eq!(code, 0);
    let journal = String::from_utf8(journal).expect("words");
    let coming = journal
        .find("<5>atomos-network-manager: the card lab_port is not there yet")
        .unwrap_or_else(|| panic!("{journal}"));
    let absent = journal
        .find(
            "<2>atomos-network-manager: the card lab_port is not there, and a network the \
             machine serves is on it: the hardware enumerated no card 52:54:00:00:00:04\n",
        )
        .unwrap_or_else(|| panic!("{journal}"));
    assert!(coming < absent, "{journal}");
    assert_eq!(
        journal.matches("lab_port is not there").count(),
        2,
        "{journal}"
    );
}

/// The tests' hardware, whose enumeration cannot be read.
struct Unreadable;

impl Hardware for Unreadable {
    fn enumerated(&mut self) -> Result<Enumeration, std::io::Error> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
}

#[test]
fn a_card_is_judged_absent_where_the_hardware_s_enumeration_cannot_be_read() {
    // Requirement: decision 0338 item 4 -- where the enumeration cannot be
    // read, no card is taken to be coming: the failure is said at error,
    // and the card judged absent. Technique: error guessing. Oracle: the
    // decision's words and Q-517's priorities.
    let mut fake = Fake::with_cards(&CARDS[..3]);
    let mut around = Around::default();
    let mut journal = Vec::new();
    let code = run(
        &mut around.transactions,
        &mut around.model,
        &mut Surroundings {
            kernel: &mut fake,
            waiting: &mut around.heard,
            supervisor: &mut around.told,
            server: &mut around.server,
            keeper: &mut around.keeping,
            hardware: &mut Unreadable,
        },
        &mut journal,
        Some(2),
    );
    assert_eq!(code, 0);
    let journal = String::from_utf8(journal).expect("words");
    assert!(
        journal.contains(
            "<3>atomos-network-manager: what the hardware enumerated cannot be read: permission \
             denied; a card not there is judged absent\n"
        ),
        "{journal}"
    );
    assert!(
        journal.contains(
            "<2>atomos-network-manager: the card lab_port is not there, and a network the \
             machine serves is on it: the hardware enumerated no card 52:54:00:00:00:04\n"
        ),
        "{journal}"
    );
}

#[test]
fn a_machine_without_a_pci_bus_enumerates_nothing() {
    // Technique: boundary -- a root with no PCI bus. Oracle: the
    // enumeration's own contract (none where the machine has no PCI bus).
    let enumerated = atomos_network_manager::program::Bus(std::path::Path::new("/nonexistent"))
        .enumerated()
        .expect("no bus is nothing enumerated");
    assert_eq!(enumerated, Enumeration::default());
}

/// The tests' kernel, which brings `card` once it was looked at `after`
/// times: a card plugged in once the service is ready.
struct CardArriving {
    fake: Fake,
    card: &'static str,
    after: usize,
}

impl Kernel for CardArriving {
    fn observe(&mut self) -> Result<Observed, Error> {
        if self.fake.looks == self.after {
            self.fake.add(self.card, KernelKind::Device, None);
        }
        self.fake.observe()
    }

    fn apply(&mut self, action: &Write) -> Result<(), Error> {
        self.fake.apply(action)
    }
}

#[test]
fn a_card_that_comes_after_the_service_is_ready_is_made_and_its_coming_said() {
    // The looks the first round makes.
    let mut once = Fake::with_cards(&CARDS[..3]);
    Around::default().ran(&mut once, 1);
    let mut arriving = CardArriving {
        fake: Fake::with_cards(&CARDS[..3]),
        card: "lab_port",
        after: once.looks,
    };
    let mut around = Around::default();
    let (_, journal) = around.ran(&mut arriving, 3);
    // Not there at the first look: said at once, no wait for it, and ready
    // all the same; there at the next, which an announcement started: made
    // as the plan says, and whole.
    assert_eq!(
        around.told.states,
        [
            "READY=1\nSTATUS=the kernel holds the network plan but for 1 things not there",
            "STATUS=the kernel holds the network plan",
        ]
    );
    let critical = journal
        .find("<2>atomos-network-manager: the card lab_port is not there")
        .unwrap_or_else(|| panic!("{journal}"));
    let came = journal
        .find("<5>atomos-network-manager: the card lab_port came\n")
        .unwrap_or_else(|| panic!("{journal}"));
    let made = journal
        .find("<6>atomos-network-manager: making lab_port a member of lab\n")
        .unwrap_or_else(|| panic!("{journal}"));
    assert!(critical < made && critical < came, "{journal}");
    assert_eq!(journal.matches("lab_port is not there").count(), 1);
    assert_eq!(journal.matches("lab_port came").count(), 1);
}

/// An event of udev's of a device of `subsystem`, `action`, as udev sends
/// it.
fn event(subsystem: &str, action: &str) -> Vec<u8> {
    let action = format!("ACTION={action}");
    let devpath = format!("DEVPATH=/devices/virtual/{subsystem}/lab_port");
    let subsystem_field = format!("SUBSYSTEM={subsystem}");
    atomos_testkit::udev::event(
        subsystem,
        &[
            action.as_bytes(),
            devpath.as_bytes(),
            subsystem_field.as_bytes(),
            b"INTERFACE=lab_port",
            b"SEQNUM=7",
        ],
    )
}

#[test]
fn a_card_added_renamed_or_removed_is_a_reason_to_look_again() {
    for (action, changed) in [
        ("add", true),
        ("move", true),
        ("remove", true),
        ("change", false),
        ("bind", false),
    ] {
        let bytes = event(NET, action);
        let heard = udev::Heard::Event(Event::read(&bytes).expect("an event"));
        assert_eq!(is_card_change(&heard), changed, "{action}");
    }
    // Another subsystem's event, whose hash the filter let through.
    let bytes = event("drm", "add");
    let heard = udev::Heard::Event(Event::read(&bytes).expect("an event"));
    assert!(!is_card_change(&heard));
    // Events lost, or a message of root's that cannot be read, may have
    // been a card's; another user's is not.
    assert!(is_card_change(&udev::Heard::Lost));
    assert!(is_card_change(&udev::Heard::Refused(Refusal::Magic)));
    assert!(!is_card_change(&udev::Heard::Foreign(Some(1000))));
}

#[test]
fn each_refusal_of_a_message_of_root_s_is_noted_once_and_looked_again_for() {
    let mut heard = CardEvents::default();
    let repeated = udev::Heard::Refused(Refusal::Repeated { index: 4 });
    assert!(heard.heard(&repeated));
    assert!(heard.heard(&repeated));
    assert!(heard.heard(&udev::Heard::Refused(Refusal::Magic)));
    assert!(!heard.heard(&udev::Heard::Foreign(None)));
    assert_eq!(
        heard.notes(),
        [
            "a message of udev's of the cards cannot be read, so the links are read again: \
             field 4 of an event gives a key again",
            "a message of udev's of the cards cannot be read, so the links are read again: an \
             event of libudev's name carries another magic",
        ]
    );
    assert_eq!(heard.notes(), Vec::<String>::new(), "taken, and said once");
    assert!(heard.heard(&repeated));
    assert_eq!(
        heard.notes(),
        Vec::<String>::new(),
        "a refusal noted before"
    );
}

#[test]
fn what_a_wait_found_to_warn_of_is_said_at_warning() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut heard = Heard {
        notes: vec!["udev said something odd".to_owned()],
        ..Heard::default()
    };
    let (_, journal) = ran(&mut fake, &mut heard, &mut Told::default(), 2);
    assert_eq!(
        journal
            .matches("<4>atomos-network-manager: udev said something odd\n")
            .count(),
        1,
        "{journal}"
    );
}

#[test]
fn every_event_queued_is_read_and_only_root_s_card_is_taken() {
    let directory = tempfile::tempdir().expect("a directory");
    let reader = UnixDatagram::bind(directory.path().join("udev")).expect("bound");
    // Given udev's filter for the cards, as the service's socket is.
    udev::restrict(&reader, NET).expect("restricted");
    let writer = UnixDatagram::unbound().expect("a socket");
    writer
        .connect(directory.path().join("udev"))
        .expect("connected");
    // Nothing queued: no card changed.
    let mut heard = CardEvents::default();
    assert!(!heard.read(&reader).expect("read"));
    for _ in 0..3 {
        writer.send(&event("power_supply", "change")).expect("sent");
        writer.send(&event(NET, "add")).expect("sent");
    }
    // Ours is no root: heard, and not believed; the queue read whole.
    let root = atomos_syscall::process::getuid().as_raw() == 0;
    assert_eq!(heard.read(&reader).expect("read"), root);
    let mut left = 0;
    udev::for_each_queued(&reader, |_| left += 1).expect("read");
    assert_eq!(left, 0, "every event read");
    // A descriptor that is no socket: udev's group cannot be read.
    let file = tempfile::tempfile().expect("a file");
    let error = heard.read(&file).expect_err("no socket");
    assert!(
        matches!(error, Error::Cards(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "udev's socket of the cards' events failed: Socket operation on non-socket (os error 88)"
    );
}

#[test]
fn the_watchdog_s_time_passing_makes_no_pass() {
    let mut once = Fake::with_cards(&CARDS);
    ran(&mut once, &mut Heard::default(), &mut Told::default(), 1);
    let mut fake = Fake::with_cards(&CARDS);
    let mut told = Told::watched(Duration::from_secs(10));
    ran(&mut fake, &mut Heard::quiet(), &mut told, 4);
    assert_eq!(
        told.states,
        [
            "READY=1\nSTATUS=the kernel holds the network plan",
            "WATCHDOG=1",
            "WATCHDOG=1",
            "WATCHDOG=1",
        ]
    );
    assert_eq!(fake.looks, once.looks, "converged, only systemd is told");
    // An announcement is looked at again.
    let mut again = Fake::with_cards(&CARDS);
    let mut told = Told::watched(Duration::from_secs(10));
    ran(&mut again, &mut Heard::default(), &mut told, 2);
    assert!(again.looks > once.looks);
}

#[test]
fn an_unreadable_answer_refuses_the_look_and_is_counted() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.undecodable = true;
    let mut told = Told::default();
    let (code, journal) = ran(&mut fake, &mut Heard::default(), &mut told, 2);
    assert_eq!(code, 0);
    for count in 1..=2 {
        assert!(
            journal.contains(&format!(
                "<3>atomos-network-manager: the kernel could not be read (unreadable answers \
                 since the start: {count}): the kernel's answer cannot be read as route netlink \
                 messages\n"
            )),
            "{journal}"
        );
    }
    assert!(told.states.iter().all(|state| !state.contains("READY")));
}

#[test]
fn a_watched_service_that_does_not_converge_waits_the_shorter_time() {
    let mut fake = refusing();
    let mut heard = Heard::quiet();
    ran(
        &mut fake,
        &mut heard,
        &mut Told::watched(Duration::from_secs(6)),
        4,
    );
    assert_eq!(
        heard.longest,
        [1, 2, 3].map(|seconds| Some(Duration::from_secs(seconds)))
    );
}

#[test]
fn a_refusal_and_a_conflict_are_said_once_each() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.add("iot", atomos_netlink::route::KernelKind::Dummy, None);
    fake.refusing
        .insert("adding the rule of priority 1001".to_owned());
    let mut told = Told::default();
    let (_, journal) = ran(&mut fake, &mut Heard::default(), &mut told, 3);
    assert_eq!(
        journal
            .matches(
                "<3>atomos-network-manager: the kernel refused adding the rule of priority \
                 1001: Input/output error (os error 5)\n"
            )
            .count(),
        1,
        "{journal}"
    );
    assert_eq!(
        journal
            .matches("<4>atomos-network-manager: the link iot is declared")
            .count(),
        1,
        "{journal}"
    );
    assert_eq!(
        told.states,
        ["STATUS=1 writes refused, 1 conflicts, 1 waiting"]
    );
}

#[test]
fn an_unreadable_kernel_is_said_and_looked_at_again_ever_later() {
    let mut fake = Fake::with_cards(&CARDS);
    fake.unreadable = true;
    let mut heard = Heard::quiet();
    let (code, journal) = ran(&mut fake, &mut heard, &mut Told::default(), 3);
    assert_eq!(code, 0);
    assert_eq!(
        journal,
        "<3>atomos-network-manager: the kernel could not be read: the route netlink socket \
         failed: Input/output error (os error 5)\n"
            .repeat(3)
    );
    assert_eq!(
        heard.longest,
        [Some(Duration::from_secs(1)), Some(Duration::from_secs(2))]
    );
}

#[test]
fn announcements_that_cannot_be_waited_for_end_the_service() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut heard = Heard {
        failing: true,
        ..Heard::default()
    };
    let (code, journal) = ran(&mut fake, &mut heard, &mut Told::default(), 5);
    assert_eq!(code, 1);
    assert!(
        journal.ends_with(
            "<3>atomos-network-manager: the kernel's announcements cannot be waited for, and \
             the network is no longer kept: the route netlink socket failed: Bad file \
             descriptor (os error 9)\n"
        ),
        "{journal}"
    );
}

/// A served lease of the lan's, as `Ingest` carries it.
fn served_lease(address: &str) -> Value {
    json!({
        "servedLease": {
            "network": "lan",
            "address": address,
            "hardware": "02:00:00:00:00:01",
            "hostname": "printer",
            "expires": common::WALL + 3600,
        }
    })
}

#[test]
fn a_fact_is_answered_with_the_generation_that_carried_it_and_kept() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    around.ran(&mut fake, 1);
    let mut client = around.client();
    client
        .send(
            &call(
                "org.atomos.NetworkManager.Ingest",
                json!({ "facts": [served_lease("192.168.10.50")] }),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    let answer = client
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert_eq!(answer.reply.error, None, "{:?}", answer.reply);
    assert_eq!(
        answer.reply.parameters["generation"],
        json!(around.model.generation)
    );
    let kept = snapshot::read(around.keeping.kept.last().expect("kept")).expect("a snapshot");
    let layers = layers(&kept.model).expect("the layers");
    assert!(
        layers
            .facts
            .served
            .contains_key(&(name("lan"), Ipv4Addr::new(192, 168, 10, 50)))
    );
    assert_eq!(&layers, around.transactions.admitted());
}

#[test]
fn a_fact_refused_at_validation_is_answered_with_why() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    let mut client = around.client();
    client
        .send(
            &call(
                "org.atomos.NetworkManager.Ingest",
                json!({ "facts": [served_lease("192.168.99.50")] }),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    let answer = client
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert_eq!(answer.reply.error.as_deref(), Some(REFUSED));
    assert_eq!(
        answer.reply.parameters["reason"],
        "the served lease of 192.168.99.50 is of no prefix of lan's"
    );
    assert!(around.keeping.kept.is_empty(), "nothing changed");
    // One-way, a refusal has nobody to tell.
    client
        .send(
            &Call {
                oneway: true,
                ..call(
                    "org.atomos.NetworkManager.Ingest",
                    json!({ "facts": [served_lease("192.168.99.51")] }),
                )
            },
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    assert!(client.receive(Duration::from_millis(50)).is_err());
}

#[test]
fn a_tightening_committed_before_the_kernel_stopped_the_round_is_kept_and_told() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    let mut firewall = around.client();
    firewall
        .send(
            &Call {
                more: true,
                ..call(
                    "org.atomos.NetworkManager.Subscribe",
                    json!({ "kinds": ["enforcement"] }),
                )
            },
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    let mut client = around.client();
    client
        .send(
            &call(
                "org.atomos.NetworkManager.Enforce",
                json!({ "elements": [{
                    "set": "respond.quarantined",
                    "element": "192.168.10.66/32",
                    "cause": "a scan",
                }] }),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    // The first round looks at the kernel, which cannot be read: the
    // tightening it committed first is kept and told all the same.
    fake.unreadable = true;
    let (_, journal) = around.ran(&mut fake, 1);
    assert!(
        journal.contains("the kernel could not be read"),
        "{journal}"
    );
    let snapshot = firewall
        .receive(Timeout::Answer.duration())
        .expect("the snapshot");
    assert_eq!(snapshot.reply.parameters["objects"], json!([]));
    let told = firewall
        .receive(Timeout::Answer.duration())
        .expect("the tightening");
    assert_eq!(
        told.reply.parameters["objects"][0]["key"],
        json!("respond.quarantined/192.168.10.66/32")
    );
    assert_eq!(around.keeping.kept.len(), 1);
}

#[test]
fn a_model_that_cannot_be_kept_is_said_and_its_lineage_ends() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    around.ran(&mut fake, 1);
    let mut subscriber = around.client();
    subscriber
        .send(
            &Call {
                more: true,
                ..call(
                    "org.atomos.NetworkManager.Subscribe",
                    json!({ "kinds": ["servedLease"] }),
                )
            },
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    let snapshot = subscriber
        .receive(Timeout::Answer.duration())
        .expect("the snapshot");
    assert_eq!(snapshot.reply.parameters["lineage"], json!(lineage(100)));
    around.keeping.failing = true;
    let mut client = around.client();
    let ingest = |address: &str| {
        call(
            "org.atomos.NetworkManager.Ingest",
            json!({ "facts": [served_lease(address)] }),
        )
    };
    client
        .send(
            &ingest("192.168.10.50"),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    let (_, journal) = around.ran(&mut fake, 1);
    assert!(
        journal.contains(&format!(
            "<4>atomos-network-manager: the model of generation {} could not be kept for a \
             restart: No space left on device (os error 28)\n",
            around.model.generation
        )),
        "{journal}"
    );
    // Still answered: what a restart takes up is the model kept before --
    // behind what the subscriber was told, so the lineage it follows ends
    // with the change it is told of.
    let answer = client
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert_eq!(answer.reply.error, None);
    let told = subscriber
        .receive(Timeout::Answer.duration())
        .expect("the change");
    assert_eq!(told.reply.parameters["lineage"], json!(lineage(1)));
    assert_eq!(around.model.lineage, lineage(1));
    // Where no new lineage can be drawn, that is said, and the one
    // numbered after is taken.
    around.keeping.unrandom = true;
    client
        .send(
            &ingest("192.168.10.51"),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    let (_, journal) = around.ran(&mut fake, 1);
    assert!(
        journal.contains(&format!(
            "<3>atomos-network-manager: no new lineage can be drawn, so the one after {} is \
             taken: Function not implemented (os error 38)\n",
            lineage(1)
        )),
        "{journal}"
    );
    assert_eq!(around.model.lineage, lineage(2));
    assert_eq!(
        client
            .receive(Timeout::Answer.duration())
            .expect("an answer")
            .reply
            .error,
        None
    );
}

#[test]
fn an_enforcement_call_waits_for_the_firewall_s_writer() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around {
        heard: Heard::quiet(),
        ..Around::default()
    };
    around.ran(&mut fake, 1);
    // The firewall's writer reads its stream on one connection.
    let mut stream = around.client();
    stream
        .send(
            &Call {
                more: true,
                ..call(
                    "org.atomos.NetworkManager.Subscribe",
                    json!({ "kinds": ["enforcement"] }),
                )
            },
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    let mut client = around.client();
    client
        .send(
            &call(
                "org.atomos.NetworkManager.Enforce",
                json!({ "elements": [{
                    "set": "respond.quarantined",
                    "element": "192.168.10.66/32",
                    "cause": "a test",
                }]}),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    let (_, journal) = around.ran(&mut fake, 2);
    // Published and waited for: no answer, and after the barrier's time
    // the miss said, the wait made again.
    assert!(client.receive(Duration::from_millis(50)).is_err());
    assert_eq!(around.heard.longest.last(), Some(&Some(BARRIER)));
    let (_, journal_after) = around.ran(&mut fake, 2);
    let generation = around.model.generation;
    assert!(
        format!("{journal}{journal_after}").contains(&format!(
            "<4>atomos-network-manager: the firewall's writer has not acknowledged generation \
             {generation} within 5s: nothing is loosened and nothing new goes up until it does\n"
        )),
        "{journal}{journal_after}"
    );
    // The stream carried the tightening.
    let snapshot = stream
        .receive(Timeout::Answer.duration())
        .expect("the snapshot");
    assert_eq!(snapshot.reply.parameters["snapshot"], json!(true));
    let tightened = stream
        .receive(Timeout::Answer.duration())
        .expect("the change");
    assert_eq!(tightened.reply.parameters["generation"], json!(generation));
    // Acknowledged on another connection: answered with the generation
    // that carried it. A generation never sent holds nothing.
    let mut firewall = around.client();
    firewall
        .send(
            &call(
                "org.atomos.NetworkManager.Acknowledge",
                json!({ "generation": generation + 1 }),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    let unsent = firewall
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert_eq!(
        unsent.reply.error.as_deref(),
        Some("org.varlink.service.InvalidParameter")
    );
    firewall
        .send(
            &call(
                "org.atomos.NetworkManager.Acknowledge",
                json!({ "generation": generation }),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    let acknowledged = firewall
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert_eq!(acknowledged.reply.error, None);
    let answer = client
        .receive(Timeout::Answer.duration())
        .expect("an answer");
    assert_eq!(answer.reply.parameters["generation"], json!(generation));
}

#[test]
fn a_plan_that_cannot_be_read_ends_the_service() {
    // Shallow (§5d rule 31): the service binds its socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("network-plan.json");
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        socket: &directory.path().join("socket"),
        passwd: &directory.path().join("passwd"),
        sys: &directory.path().join("sys"),
    };
    let mut journal = Vec::new();
    let mut keeping = Keeping::default();
    assert_eq!(
        serve(
            places,
            (&mut Told::default(), &mut keeping),
            Vec::new(),
            &mut journal,
            Some(1)
        ),
        1
    );
    assert_eq!(
        String::from_utf8(journal).expect("words"),
        format!(
            "<3>atomos-network-manager: the network plan {} cannot be read: No such file or \
             directory (os error 2)\n",
            path.display()
        )
    );
    std::fs::write(&path, "{}\n").expect("a plan");
    let mut journal = Vec::new();
    assert_eq!(
        serve(
            places,
            (&mut Told::default(), &mut keeping),
            Vec::new(),
            &mut journal,
            Some(1)
        ),
        1
    );
    let journal = String::from_utf8(journal).expect("words");
    assert!(
        journal.starts_with(
            "<3>atomos-network-manager: the network plan is not one: it is no JSON of a plan's \
             form: missing field `machine`"
        ),
        "{journal}"
    );
}

#[test]
fn a_socket_that_cannot_be_bound_ends_the_service() {
    // Shallow (§5d rule 31): the service binds its socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("network-plan.json");
    std::fs::write(&path, gateway().json()).expect("the plan");
    let socket = directory.path().join("absent").join("socket");
    // An image built wrong: two accounts of the table on one uid.
    let passwd = directory.path().join("passwd");
    std::fs::write(
        &passwd,
        "atomos-firewall:x:961:961::/:/usr/sbin/nologin\n\
         atomos-respond:x:961:961::/:/usr/sbin/nologin\n",
    )
    .expect("the accounts");
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        socket: &socket,
        passwd: &passwd,
        sys: &directory.path().join("sys"),
    };
    let mut journal = Vec::new();
    assert_eq!(
        serve(
            places,
            (&mut Told::default(), &mut Keeping::default()),
            Vec::new(),
            &mut journal,
            Some(1)
        ),
        1
    );
    assert_eq!(
        String::from_utf8(journal).expect("words"),
        format!(
            "<3>atomos-network-manager: the accounts atomos-firewall, atomos-respond share uid \
             961: none of them is granted its scope\n<3>atomos-network-manager: the model's \
             socket {} cannot be bound: No such file or directory (os error 2)\n",
            socket.display()
        )
    );
}

#[test]
fn a_start_that_can_draw_no_lineage_does_not_serve() {
    // Shallow (§5d rule 31): the service binds its socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("network-plan.json");
    std::fs::write(&path, gateway().json()).expect("the plan");
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        socket: &directory.path().join("socket"),
        passwd: &directory.path().join("passwd"),
        sys: &directory.path().join("sys"),
    };
    let mut journal = Vec::new();
    let mut keeping = Keeping {
        unrandom: true,
        ..Keeping::default()
    };
    assert_eq!(
        serve(
            places,
            (&mut Told::default(), &mut keeping),
            Vec::new(),
            &mut journal,
            Some(1)
        ),
        1
    );
    assert_eq!(
        String::from_utf8(journal).expect("words"),
        "<3>atomos-network-manager: no lineage can be drawn for the model: Function not \
         implemented (os error 38)\n"
    );
}

#[test]
fn systemd_s_store_is_where_the_service_keeps_its_model() {
    // Shallow (§5d rule 31): the store sends to systemd's socket by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("notify");
    let systemd = std::os::unix::net::UnixDatagram::bind(&path).expect("systemd's socket");
    // It handed in model-a, which was taken up: the next is model-b.
    let mut store = Store::at(
        Some(path.to_str().expect("a path").to_owned()),
        Some(&["model-a".to_owned()]),
    );
    Keeper::took(&mut store, "model-a");
    Keeper::keep(&mut store, b"the model").expect("kept");
    let mut buffer = [0; 64];
    let received =
        atomos_syscall::net::recvmsg(&systemd, &mut buffer, RecvFlags::empty()).expect("a message");
    assert_eq!(&buffer[..received.length], b"FDSTORE=1\nFDNAME=model-b");
    assert_eq!(received.descriptors.len(), 1);
    // A new lineage is the kernel's randomness, another each time.
    let drawn = Keeper::lineage(&mut store).expect("drawn");
    assert!(atomos_network_manager::model::is_lineage(&drawn), "{drawn}");
    assert_ne!(Keeper::lineage(&mut store).expect("drawn"), drawn);
}

#[test]
fn what_the_socket_s_connections_did_is_said() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    let mut stream = std::os::unix::net::UnixStream::connect(&around.socket).expect("connected");
    std::io::Write::write_all(&mut stream, b"[]\0").expect("written");
    let (_, journal) = around.ran(&mut fake, 1);
    assert!(
        journal.contains(
            "<5>atomos-network-manager: the connection of tester was ended: a message could not \
             be read: the message is JSON, but no object\n"
        ),
        "{journal}"
    );
}

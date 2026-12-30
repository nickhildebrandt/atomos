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
//! kept for a restart where a kept layer changed; the persons' profiles'
//! directory written as a transaction asks, before its calls are answered,
//! a write that fails said; and a plan that cannot be read, a socket that
//! cannot be bound, or announcements that cannot be waited for, the end of
//! the service.

mod common;

use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use atomos_ip_address::Family;
use atomos_json::{Value, json};
use atomos_netlink::route::{KernelKind, Observed};
use atomos_network_manager::control::REFUSED;
use atomos_network_manager::hosting::{Engines, FIRST_RESTART, PACE};
use atomos_network_manager::kernel::{Action as Write, Kernel};
use atomos_network_manager::model::{self, HISTORY, Model, Object};
use atomos_network_manager::netlink::Error;
use atomos_network_manager::profile::layer::{Change, Layer};
use atomos_network_manager::profile::store::Profiles;
use atomos_network_manager::profile::{Kind, Profile, Wlan};
use atomos_network_manager::program::{
    self as program, CardEvents, Keeper, NET, Places, Surroundings, congestion_controls,
    is_card_change, run, serve,
};
use atomos_network_manager::resolver::{self, Resolver, TOLD};
use atomos_network_manager::scope::{Scope, Scopes};
use atomos_network_manager::server::{Asked, Asking, Server};
use atomos_network_manager::snapshot::{self, Store, layers};
use atomos_network_manager::transaction::{self, BARRIER, Layers, Transactions};
use atomos_network_manager::wifi::security::Proven;
use atomos_network_manager::wifi::station;
use atomos_peer::Rule;
use atomos_syscall::net::RecvFlags;
use atomos_syscall::net::netlink::udev::{self, Event, Refusal};
use atomos_testkit::timeout::Timeout;
use atomos_unbound_control::command::{Command, Servers};
use atomos_unbound_control::reply::Reply;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

use common::persons::wireless_home;
use common::{
    CARDS, EVERYTHING, Fake, Heard, Hosting, Keeping, Told, call, called, engine_reply, gateway,
    lineage, name, server, switch_port,
};

/// What a test runs the loop with, besides the kernel.
struct Around {
    heard: Heard,
    told: Told,
    server: Server,
    keeping: Keeping,
    model: Model,
    transactions: Transactions,
    profiles: Option<Profiles>,
    engines: Engines,
    resolved: Resolved,
    _directory: tempfile::TempDir,
    socket: std::path::PathBuf,
}

/// The resolver as a test makes it: every command it was told, in order;
/// how it answers each, as the test sets it; and, where a test hands it a
/// caller's client, whether that caller had its answer when the first
/// command was told.
#[derive(Default)]
struct Resolved {
    told: Vec<Command>,
    answer: Answering,
    watched: Option<Client>,
    answered_first: Option<bool>,
}

/// How [`Resolved`] answers.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Answering {
    /// Each command done.
    #[default]
    Done,
    /// The flush of failed answers refused, the rest done.
    RefusingNegative,
    /// Not reached at all.
    Unreached,
    /// No resolver on the machine.
    Absent,
}

impl Resolver for Resolved {
    fn tell(&mut self, command: &Command) -> Result<Reply, resolver::Error> {
        if self.answered_first.is_none()
            && let Some(client) = self.watched.as_mut()
        {
            // Read without waiting: what the service sent before this
            // command is there already, or it was not sent.
            self.answered_first = Some(client.receive(Duration::ZERO).is_ok());
        }
        self.told.push(command.clone());
        match self.answer {
            Answering::RefusingNegative if *command == Command::FlushNegative => Ok(
                Reply::Refused("error unknown command 'flush_negative'\n".to_owned()),
            ),
            Answering::Done | Answering::RefusingNegative => Ok(Reply::Done),
            Answering::Unreached => Err(resolver::Error::Unanswered(
                atomos_unbound_control::Error::Unanswered {
                    within: resolver::WITHIN,
                },
            )),
            Answering::Absent => Err(resolver::Error::Absent {
                socket: "/run/unbound/control".into(),
            }),
        }
    }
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
            profiles: None,
            // No link hears neighbours, but where a test says one does.
            engines: Engines::new(Box::new(Hosting::default()), []),
            resolved: Resolved::default(),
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
            profiles: self.profiles.as_ref(),
            engines: &mut self.engines,
            resolver: &mut self.resolved,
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
                 machine serves is on it: the hardware brought no card of that name\n"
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
        journal.contains("<5>atomos-network-manager: not there: the card uplink\n"),
        "{journal}"
    );
    assert!(!journal.contains("<2>"), "{journal}");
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
fn udev_event(subsystem: &str, action: &str) -> Vec<u8> {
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
        let bytes = udev_event(NET, action);
        let heard = udev::Heard::Event(Event::read(&bytes).expect("an event"));
        assert_eq!(is_card_change(&heard), changed, "{action}");
    }
    // Another subsystem's event, whose hash the filter let through.
    let bytes = udev_event("drm", "add");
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
#[expect(
    clippy::disallowed_methods,
    reason = "its test plays udev's monitor through a datagram socket connected to the manager's (ci/datagram-senders.tsv)"
)]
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
        writer
            .send(&udev_event("power_supply", "change"))
            .expect("sent");
        writer.send(&udev_event(NET, "add")).expect("sent");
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
                 since the start: {count}): the kernel's answer cannot be read as netlink messages \
                 of its family\n"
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
        "<3>atomos-network-manager: the kernel could not be read: the netlink socket failed: \
         Input/output error (os error 5)\n"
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
             the network is no longer kept: the netlink socket failed: Bad file \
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
                "de.ts13.atomos.NetworkManager.Ingest",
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
                "de.ts13.atomos.NetworkManager.Ingest",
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
                    "de.ts13.atomos.NetworkManager.Ingest",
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
                    "de.ts13.atomos.NetworkManager.Subscribe",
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
                "de.ts13.atomos.NetworkManager.Enforce",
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
                    "de.ts13.atomos.NetworkManager.Subscribe",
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
            "de.ts13.atomos.NetworkManager.Ingest",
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
                    "de.ts13.atomos.NetworkManager.Subscribe",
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
                "de.ts13.atomos.NetworkManager.Enforce",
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
                "de.ts13.atomos.NetworkManager.Acknowledge",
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
                "de.ts13.atomos.NetworkManager.Acknowledge",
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
    let no_agents = common::no_agents(directory.path());
    let path = directory.path().join("network-plan.json");
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        congestion_controls: &directory.path().join("congestion"),
        socket: &directory.path().join("socket"),
        accounts: no_agents.socket(),
        devices: &directory.path().join("devices"),
        profiles: None,
        engines: &directory.path().join("engines"),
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
    // Two VLAN devices each on the other: refused with every link of the
    // cycle named, none of it made.
    let mut plan = gateway().into_plan();
    for (vlan, parent, id) in [("one", "two", 1), ("two", "one", 2)] {
        plan.links.push(atomos_network_plan::Link {
            name: name(vlan),
            kind: atomos_network_plan::LinkKind::Vlan {
                parent: name(parent),
                id: atomos_network_plan::VlanId::try_from(id).expect("an id"),
            },
            master: None,
        });
    }
    std::fs::write(&path, plan.json()).expect("a plan");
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
    assert_eq!(
        String::from_utf8(journal).expect("words"),
        "<3>atomos-network-manager: the network plan's links go round: one is on two, two is on \
         one. The kernel makes no such link\n"
    );
}

#[test]
fn a_plan_written_the_wrong_way_up_is_served_in_the_order_its_links_are_made_in() {
    // Every member and VLAN device written before the bond, bridge or card
    // it is in or on: the service reads it, puts it in order -- the only
    // plan its transactions take -- and goes on to its model, which this
    // test lets it draw no lineage for, so that it ends there and nowhere
    // before.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("network-plan.json");
    let mut written = gateway().into_plan();
    written.links.reverse();
    assert!(
        written
            .links
            .iter()
            .position(|link| link.name == name("lan"))
            > written
                .links
                .iter()
                .position(|link| link.master == Some(name("lan"))),
        "the plan is written a member before its bond"
    );
    std::fs::write(&path, written.json()).expect("the plan");
    // A user database holding none of the table's accounts.
    let no_agents = common::no_agents(directory.path());
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        congestion_controls: &directory.path().join("congestion"),
        socket: &directory.path().join("socket"),
        accounts: no_agents.socket(),
        devices: &directory.path().join("devices"),
        profiles: None,
        engines: &directory.path().join("engines"),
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
fn an_agent_s_scope_is_its_service_account_s_and_never_a_made_up_one_s() {
    // Shallow (§5d rule 31): the database's socket is reached by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let mut made_up = user("atomos-node", 61_500);
    made_up["disposition"] = "dynamic".into();
    let accounts = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: vec![user("atomos-firewall", 961), made_up],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let mut journal = Vec::new();
    let scopes = program::scopes(
        &Database::at(accounts.socket().to_path_buf(), WITHIN),
        &mut journal,
    );
    assert!(scopes.holds("atomos-firewall"));
    assert!(
        !scopes.holds("atomos-node") && !scopes.rules().contains(&Rule::User(61_500)),
        "a unit's DynamicUser= under an agent's name is granted nothing"
    );
    assert_eq!(journal, b"");
    // A database that does not answer grants nothing, and says so once.
    drop(accounts);
    let socket = directory.path().join("io.systemd.Multiplexer");
    let scopes = program::scopes(&Database::at(socket.clone(), WITHIN), &mut journal);
    assert_eq!(scopes, Scopes::default());
    let said = String::from_utf8(journal).expect("words");
    assert!(
        said.starts_with(&format!(
            "<3>atomos-network-manager: no agent is granted its scope: the user database at {} \
             cannot be reached: ",
            socket.display()
        )) && said.lines().count() == 1,
        "{said}"
    );
}

#[test]
fn an_agent_whose_record_systemd_refuses_is_granted_nothing_and_said() {
    // Shallow (§5d rule 31): the database's socket is reached by its path.
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let mut odd = user("atomos-node", 962);
    odd["homeDirectory"] = "home".into();
    let accounts = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: vec![user("atomos-firewall", 961), odd],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let mut journal = Vec::new();
    let scopes = program::scopes(
        &Database::at(accounts.socket().to_path_buf(), WITHIN),
        &mut journal,
    );
    assert!(scopes.holds("atomos-firewall"), "every other agent stays");
    assert!(!scopes.holds("atomos-node") && !scopes.rules().contains(&Rule::User(962)));
    let said = String::from_utf8(journal).expect("words");
    assert!(
        said.starts_with(
            "<4>atomos-network-manager: 1 account(s) of the user database left out, their \
             records refused by systemd's rules; the first: the record's field homeDirectory"
        ) && said.lines().count() == 1,
        "{said}"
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
    let accounts = Multiplexer::serving(
        &directory.path().join("io.systemd.Multiplexer"),
        Records {
            users: vec![user("atomos-firewall", 961), user("atomos-respond", 961)],
            ..Records::default()
        },
    )
    .expect("the multiplexer serving");
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        congestion_controls: &directory.path().join("congestion"),
        socket: &socket,
        accounts: accounts.socket(),
        devices: &directory.path().join("devices"),
        profiles: None,
        engines: &directory.path().join("engines"),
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
    let no_agents = common::no_agents(directory.path());
    let path = directory.path().join("network-plan.json");
    std::fs::write(&path, gateway().json()).expect("the plan");
    let places = Places {
        plan: &path,
        container: &directory.path().join("container"),
        congestion_controls: &directory.path().join("congestion"),
        socket: &directory.path().join("socket"),
        accounts: no_agents.socket(),
        devices: &directory.path().join("devices"),
        profiles: None,
        engines: &directory.path().join("engines"),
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

#[test]
fn a_change_by_hand_is_said_once_at_warning_its_end_at_notice_and_nothing_is_written_or_retried() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    around.ran(&mut fake, 3);
    assert_eq!(
        around.told.states,
        ["READY=1\nSTATUS=the kernel holds the network plan"]
    );
    // Another sets the bridge down: the kernel takes its route with it.
    let lab = fake.held.link("lab").expect("the bridge").index;
    let down = |fake: &mut Fake, up: bool| {
        for link in &mut fake.held.links {
            if link.index == lab {
                link.up = up;
            }
        }
    };
    down(&mut fake, false);
    let route = fake
        .held
        .routes
        .iter()
        .copied()
        .find(|route| route.link == Some(lab))
        .expect("the bridge's route");
    fake.held.routes.retain(|found| *found != route);
    let asked = fake.asked.len();
    let waits = around.heard.longest.len();
    // Each round heard an announcement and made a pass.
    let (code, journal) = around.ran(&mut fake, 4);
    assert_eq!(code, 0);
    assert_eq!(fake.asked.len(), asked, "{:?}", &fake.asked[asked..]);
    assert_eq!(
        journal,
        "<4>atomos-network-manager: the link lab departs from the plan by another's hand, and is \
         left as it is until the service starts again: the link lab is to be up, and is down; \
         waiting with it: the route to 2001:db8:9::/48 for its link lab\n"
    );
    // Each run of the test's loop begins as a start does, ready at its
    // first pass: the departure keeps nothing from being ready.
    assert_eq!(
        around.told.states[1..],
        [
            "READY=1\nSTATUS=the kernel holds the network plan but for 1 departure by \
             another's hand"
        ]
    );
    // Converged: no retry is due, the loop waits for an announcement.
    assert_eq!(around.heard.longest[waits..], [None; 3]);
    // Set up again and its route added again, by hand: the end is said.
    down(&mut fake, true);
    fake.held.routes.push(route);
    let (_, journal) = around.ran(&mut fake, 1);
    assert_eq!(
        journal,
        "<5>atomos-network-manager: the link lab no longer departs from the plan: the kernel \
         holds it as planned again\n"
    );
    assert_eq!(
        around.told.states[2..],
        ["READY=1\nSTATUS=the kernel holds the network plan"]
    );
    assert_eq!(fake.asked.len(), asked);
}

/// Verifies: the coordinator's ruling of 2026-12-24 on departuresaid (a
/// link's down keyed on the announcements heard). Technique: scenario.
/// Oracle: specification.
#[test]
fn a_link_heard_down_and_found_up_again_gets_what_its_down_took_written_again() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    around.ran(&mut fake, 3);
    // Another takes the rule away, and the LAN's route: two departures.
    fake.held.rules.clear();
    let lan = fake.held.link("lan").expect("the bond").index;
    fake.held
        .routes
        .retain(|route| !(route.link == Some(lan) && route.metric == 10));
    around.ran(&mut fake, 1);
    assert_eq!(
        around.told.states.last().map(String::as_str),
        Some(
            "READY=1\nSTATUS=the kernel holds the network plan but for 2 departures by \
             another's hand"
        )
    );
    // The bridge set down and up again between two looks: the kernel took
    // its routes and its IPv6 address, and announced the down. Heard, what
    // the down took is written again; the two departures stay.
    let lab = fake.held.link("lab").expect("the bridge").index;
    fake.held.routes.retain(|route| route.link != Some(lab));
    fake.held
        .addresses
        .retain(|address| !(address.link == lab && address.local.family() == Family::Ipv6));
    around.heard.downs.insert(lab);
    let asked = fake.asked.len();
    let (code, journal) = around.ran(&mut fake, 1);
    assert_eq!(code, 0);
    assert_eq!(
        fake.asked[asked..]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "adding the address 2001:db8:5::1/64 to lab",
            "adding the route to 2001:db8:9::/48 in table 254 by lab",
        ]
    );
    assert_eq!(
        journal.lines().collect::<Vec<_>>(),
        [
            "<6>atomos-network-manager: adding the address 2001:db8:5::1/64 to lab",
            "<6>atomos-network-manager: adding the route to 2001:db8:9::/48 in table 254 by lab",
        ]
    );
    assert_eq!(
        around.told.states.last().map(String::as_str),
        Some(
            "READY=1\nSTATUS=the kernel holds the network plan but for 2 departures by \
             another's hand"
        )
    );
}

/// The loop on a machine where persons sit, `wireless_home` kept in the profiles'
/// directory `directory`.
fn seated_loop(directory: &std::path::Path) -> Around {
    let profiles = Profiles::new(directory);
    profiles.save(&wireless_home()).expect("home kept");
    Around {
        transactions: Transactions::new(
            gateway(),
            false,
            Layers {
                profiles: Layer::new(true, [wireless_home()]),
                ..Layers::default()
            },
        ),
        profiles: Some(profiles),
        ..Around::default()
    }
}

#[test]
fn what_a_profile_learnt_and_what_a_call_changed_are_written_to_the_directory() {
    // The oracle is the directory itself, read back by its one reader.
    let directory = tempfile::tempdir().expect("a directory");
    let mut around = seated_loop(directory.path());
    let mut fake = Fake::with_cards(&CARDS);
    around.ran(&mut fake, 1);
    let Kind::Wlan(wlan) = &wireless_home().kind else {
        unreachable!("home is a wireless network");
    };
    let joined = station::Profile {
        proven: Proven::Sae,
        frequencies: vec![5180],
        ..wlan.station(None)
    };
    assert!(around.transactions.learn(&wireless_home().key(), &joined));
    let cafe = Profile {
        name: "Cafe".to_owned(),
        ..wireless_home()
    };
    around
        .transactions
        .admit(Asked {
            caller: 7,
            who: "1000".to_owned(),
            uid: 1000,
            asking: Asking::Profiles {
                changes: vec![Change::Keep(cafe.clone())],
                rollback: None,
            },
            oneway: true,
        })
        .expect("admitted");
    let (code, journal) = around.ran(&mut fake, 1);
    assert_eq!(code, 0);
    assert!(!journal.contains("<4>"), "{journal}");
    let kept: Vec<Profile> = around
        .profiles
        .as_ref()
        .expect("a directory")
        .list()
        .expect("listed")
        .into_iter()
        .map(|file| file.profile.expect("a profile"))
        .collect();
    let learnt = Profile {
        kind: Kind::Wlan(Wlan {
            proven: Proven::Sae,
            frequencies: vec![5180],
            ..wlan.clone()
        }),
        ..wireless_home()
    };
    // In the order of their files' names: uid 1000's "Cafe", then "Home".
    assert_eq!(kept, [cafe, learnt]);
}

#[test]
fn a_write_the_directory_refuses_is_said_and_the_profile_held_all_the_same() {
    let directory = tempfile::tempdir().expect("a directory");
    let gone = directory.path().join("profiles");
    std::fs::create_dir(&gone).expect("the directory");
    let mut around = seated_loop(&gone);
    std::fs::remove_dir_all(&gone).expect("the directory taken away");
    let mut fake = Fake::with_cards(&CARDS);
    let cafe = Profile {
        name: "Cafe".to_owned(),
        ..wireless_home()
    };
    around
        .transactions
        .admit(Asked {
            caller: 7,
            who: "1000".to_owned(),
            uid: 1000,
            asking: Asking::Profiles {
                changes: vec![
                    Change::Keep(cafe.clone()),
                    Change::Forget(wireless_home().key()),
                ],
                rollback: None,
            },
            oneway: true,
        })
        .expect("admitted");
    let (code, journal) = around.ran(&mut fake, 1);
    assert_eq!(code, 0);
    assert!(
        journal.contains(&format!(
            "<4>atomos-network-manager: the profile \"Cafe\" of uid 1000 is held, but cannot be \
             kept in its directory past the service's end: the profiles' directory {}",
            gone.display()
        )),
        "{journal}"
    );
    // A profile forgotten whose file is not there is forgotten: no failure.
    assert!(!journal.contains("\"Home\""), "{journal}");
    assert!(
        around
            .transactions
            .admitted()
            .profiles
            .profiles()
            .contains_key(&cafe.key())
    );
}

/// Verifies: REQ-NET-809, REQ-NET-810. Technique: scenario. Oracle: observation.
///
/// The loop hosts an engine for a link that hears neighbours once the
/// kernel has it up, waits on its connection with its other sources, and
/// what the engine tells reaches the model and a subscriber of the
/// neighbours as an object of the link -- caused by the link's engine --;
/// when the engine ends, its end is said, the round waits a pace (the
/// neighbour was handed over at its start) and the next takes the
/// neighbour away, and the wait is bounded by its restart.
#[test]
fn an_engine_s_neighbour_reaches_the_model_and_its_subscribers_and_leaves_with_it() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    let hosting = Hosting::default();
    around.engines = Engines::new(Box::new(hosting.clone()), [name("uplink")]);
    // Its first round makes the plan, the uplink up among it, and starts
    // the uplink's engine; the next sends its call.
    around.ran(&mut fake, 2);
    let mut engine = hosting.engine();
    let (serve, _) = called(&mut engine);
    assert_eq!(serve.parameters["link"], json!("uplink"));
    let mut subscriber = around.client();
    subscriber
        .send(
            &Call {
                more: true,
                ..call(
                    "de.ts13.atomos.NetworkManager.Subscribe",
                    json!({ "kinds": ["neighbour"] }),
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
    assert_eq!(snapshot.reply.parameters["objects"], json!([]));
    engine.send(&engine_reply(&[switch_port(10)]), Vec::new());
    assert!(engine.flush().expect("sent"));
    around.ran(&mut fake, 1);
    let told = subscriber
        .receive(Timeout::Answer.duration())
        .expect("the neighbour");
    let object = &told.reply.parameters["objects"][0];
    assert_eq!(
        object["key"],
        json!("uplink/macAddress/02000000000a/interfaceName/73777037")
    );
    assert_eq!(object["neighbour"]["link"], json!("uplink"));
    assert_eq!(object["neighbour"]["systemName"], json!("core-switch"));
    assert_eq!(
        around
            .model
            .history
            .back()
            .map(|transaction| transaction.cause.to_string()),
        Some("a fact of the engine of uplink".to_owned())
    );
    drop(engine);
    around.heard.longest.clear();
    let (_, journal) = around.ran(&mut fake, 2);
    assert_eq!(around.heard.longest[0], Some(PACE));
    assert!(
        journal.contains(
            "<4>atomos-network-manager: the engine of uplink ended -- its connection ended"
        ),
        "{journal}"
    );
    let gone = subscriber
        .receive(Timeout::Answer.duration())
        .expect("the neighbour gone");
    let object = &gone.reply.parameters["objects"][0];
    assert_eq!(
        object["key"],
        json!("uplink/macAddress/02000000000a/interfaceName/73777037")
    );
    assert_eq!(object.get("neighbour"), None, "{object}");
    // The next wait is bounded by the engine's restart, a second away.
    around.ran(&mut fake, 2);
    assert!(
        around
            .heard
            .longest
            .iter()
            .flatten()
            .all(|longest| *longest <= FIRST_RESTART),
        "{:?}",
        around.heard.longest
    );
}

/// Verifies: REQ-NET-810. Technique: scenario, boundary. Oracle:
/// invariant.
///
/// A flood of a neighbour's changing names -- anyone on a link can send
/// such frames -- reaches the model once a [`PACE`] at most, each
/// hand-over the name last told: over ten seconds of the loop's own clock,
/// an engine telling another name every 10 ms -- as many replies as the
/// model's history holds transactions ([`HISTORY`]) -- makes ten
/// transactions of neighbours, the network's own history stays whole in
/// the model's, and once a pace passes, the last name told is the model's.
#[test]
fn a_flood_of_changing_names_leaves_the_network_s_history_whole() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    let hosting = Hosting::default();
    around.engines = Engines::new(Box::new(hosting.clone()), [name("uplink")]);
    around.ran(&mut fake, 2);
    let mut engine = hosting.engine();
    called(&mut engine);
    let own: Vec<(u64, String)> = around
        .model
        .history
        .iter()
        .map(|transaction| (transaction.generation, transaction.cause.to_string()))
        .collect();
    assert_ne!(own.len(), 0);
    // The kernel announces nothing more: what happens is the engine's.
    around.heard.quiet = true;
    let named = |tick: usize| {
        let mut port = switch_port(10);
        port["neighbour"]["systemName"] = json!(format!("name {tick}"));
        port
    };
    for tick in 0..HISTORY {
        engine.send(&engine_reply(&[named(tick)]), Vec::new());
        assert!(engine.flush().expect("sent"));
        around.ran(&mut fake, 1);
        around.heard.passed += Duration::from_millis(10);
    }
    let causes = |model: &Model| -> usize {
        model
            .history
            .iter()
            .filter(|transaction| transaction.cause.to_string() == "a fact of the engine of uplink")
            .count()
    };
    assert_eq!(causes(&around.model), 10);
    let kept: Vec<(u64, String)> = around
        .model
        .history
        .iter()
        .take(own.len())
        .map(|transaction| (transaction.generation, transaction.cause.to_string()))
        .collect();
    assert_eq!(kept, own);
    let name_of = |model: &Model| -> Option<String> {
        model
            .entries
            .iter()
            .find(|((kind, _), _)| *kind == model::Kind::Neighbour)
            .and_then(|(_, entry)| match &entry.object {
                Object::Neighbour(neighbour) => neighbour.system_name.clone(),
                _ => None,
            })
    };
    assert_eq!(name_of(&around.model).as_deref(), Some("name 900"));
    around.heard.passed += PACE;
    around.ran(&mut fake, 1);
    assert_eq!(
        name_of(&around.model),
        Some(format!("name {}", HISTORY - 1))
    );
    assert_eq!(causes(&around.model), 11);
}

/// Verifies: REQ-NET-809, REQ-NET-810. Technique: state-transition.
/// Oracle: specification.
///
/// A link set down by another's hand ends its engine, and the round that
/// ends it waits no longer than the pace its neighbours are handed over
/// at: the next takes the engine's neighbours from the model and tells a
/// subscriber so, with no announcement of the kernel's to wake it.
#[test]
fn a_link_set_down_takes_its_engine_s_neighbours_from_the_model_at_once() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    let hosting = Hosting::default();
    around.engines = Engines::new(Box::new(hosting.clone()), [name("uplink")]);
    around.ran(&mut fake, 2);
    let mut engine = hosting.engine();
    called(&mut engine);
    let mut subscriber = around.client();
    subscriber
        .send(
            &Call {
                more: true,
                ..call(
                    "de.ts13.atomos.NetworkManager.Subscribe",
                    json!({ "kinds": ["neighbour"] }),
                )
            },
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.ran(&mut fake, 1);
    subscriber
        .receive(Timeout::Answer.duration())
        .expect("the snapshot");
    engine.send(&engine_reply(&[switch_port(10)]), Vec::new());
    assert!(engine.flush().expect("sent"));
    around.ran(&mut fake, 1);
    subscriber
        .receive(Timeout::Answer.duration())
        .expect("the neighbour");
    let uplink = fake.held.link("uplink").expect("the uplink").index;
    for link in &mut fake.held.links {
        if link.index == uplink {
            link.up = false;
        }
    }
    // The kernel announces nothing more.
    around.heard.quiet = true;
    around.heard.longest.clear();
    // The round that ends the engine waits the pace out -- its neighbour
    // was handed over in this instant --; the next takes its neighbour
    // away.
    around.ran(&mut fake, 2);
    assert_eq!(around.heard.longest, [Some(PACE)]);
    let gone = subscriber
        .receive(Timeout::Answer.duration())
        .expect("the neighbour gone");
    let object = &gone.reply.parameters["objects"][0];
    assert_eq!(
        object["key"],
        json!("uplink/macAddress/02000000000a/interfaceName/73777037")
    );
    assert_eq!(object.get("neighbour"), None, "{object}");
    assert!(hosting.engines.borrow().is_empty());
}

/// The kernel's congestion controls read from `listed`, for `plan`, and
/// what the service said of them.
fn read_congestion_controls(
    listed: Option<&str>,
    plan: &atomos_network_plan::Plan,
) -> (Vec<String>, String) {
    let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
    let path = directory.path().join("tcp_available_congestion_control");
    if let Some(listed) = listed {
        std::fs::write(&path, listed).expect("the kernel's word");
    }
    let mut journal = Vec::new();
    let found = congestion_controls(&path, plan, &mut journal)
        .into_iter()
        .map(|congestion| congestion.to_string())
        .collect();
    let said = String::from_utf8(journal)
        .expect("words")
        .replace(&path.display().to_string(), "<path>");
    (found, said)
}

/// Verifies: REQ-NET-811. Technique: partition (the kernel has BBR, has it
/// not, its list cannot be read; the last two with a way out and without). Oracle:
/// specification (the kernel's `tcp_available_congestion_control`, names
/// separated by spaces; a route naming one the kernel has not is refused
/// whole, so the start says where BBR is missing and names none).
#[test]
fn the_kernel_s_congestion_controls_are_read_at_the_start_and_a_missing_bbr_said() {
    let gateway = gateway().into_plan();
    // BBR there, as an image that loaded tcp_bbr has it: nothing said.
    let (found, said) = read_congestion_controls(Some("reno cubic bbr\n"), &gateway);
    assert_eq!(found, ["bbr", "cubic", "reno"]);
    assert_eq!(said, "");
    // Not there, and a way out: said once, naming what the kernel has.
    let (found, said) = read_congestion_controls(Some("reno cubic\n"), &gateway);
    assert_eq!(found, ["cubic", "reno"]);
    assert_eq!(
        said,
        "<4>atomos-network-manager: the kernel has no bbr among its TCP congestion controls \
         (reno cubic): the ways out's default routes keep the kernel's default\n"
    );
    // Not there, and no way out: nothing to name it on, nothing said.
    let mut inward = gateway.clone();
    for network in &mut inward.networks {
        network.way_out = None;
    }
    let (_, said) = read_congestion_controls(Some("reno cubic\n"), &inward);
    assert_eq!(said, "");
    // A word no kernel registers as a name is none of them.
    let (found, _) = read_congestion_controls(Some("reno a-name-sixteen-b bbr\n"), &gateway);
    assert_eq!(found, ["bbr", "reno"]);
    // Unreadable: none, said.
    let (found, said) = read_congestion_controls(None, &gateway);
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(
        said,
        "<4>atomos-network-manager: the kernel's TCP congestion controls <path> cannot be read: \
         No such file or directory (os error 2); no route names one\n"
    );
    // Unreadable with no way out: nothing would name one, nothing said.
    let (found, said) = read_congestion_controls(None, &inward);
    assert_eq!(found, Vec::<String>::new());
    assert_eq!(said, "");
}

/// The uplink's lease, as `Ingest` carries it, or its loss.
fn uplink_lease(there: bool) -> Value {
    if there {
        json!({ "lease": {
            "network": "uplink",
            "address": "203.0.113.7/24",
            "router": "203.0.113.1",
            "routes": [],
        } })
    } else {
        json!({ "leaseGone": { "network": "uplink" } })
    }
}

/// Another network's lease for the uplink, as a laptop that joined it is
/// given one: another address and another router.
fn uplink_lease_elsewhere() -> Value {
    json!({ "lease": {
        "network": "uplink",
        "address": "198.51.100.9/24",
        "router": "198.51.100.1",
        "routes": [],
    } })
}

impl Around {
    /// `fact` told the service and a round run on `fake`: what was said.
    fn learnt(&mut self, fake: &mut Fake, fact: &Value) -> String {
        let mut client = self.client();
        client
            .send(
                &call(
                    "de.ts13.atomos.NetworkManager.Ingest",
                    json!({ "facts": [fact] }),
                ),
                Vec::new(),
                Timeout::Answer.duration(),
            )
            .expect("sent");
        let (code, journal) = self.ran(fake, 1);
        assert_eq!(code, 0, "{journal}");
        let answer = client
            .receive(Timeout::Answer.duration())
            .expect("an answer");
        assert_eq!(answer.reply.error, None, "{:?}", answer.reply);
        journal
    }
}

/// Verifies: REQ-UNBOUND-19. Technique: state transition. Oracle:
/// specification.
///
/// The way out up -- its lease told, its network configured -- tells the
/// resolver the four commands once, in their order, and says so; rounds in
/// which it stays up tell nothing; its lease gone tells nothing; and up
/// again after the hold-down, the resolver is told once more.
#[test]
fn a_way_out_that_comes_up_tells_the_resolver_once_and_again_each_time_it_comes_back() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    around.ran(&mut fake, 1);
    // The fixed networks up are no ways out: nothing told.
    assert_eq!(around.resolved.told, Vec::<Command>::new());
    let journal = around.learnt(&mut fake, &uplink_lease(true));
    assert_eq!(around.resolved.told, TOLD);
    assert!(
        journal.contains(
            "<5>atomos-network-manager: uplink up again; the resolver forgot what it learnt \
             while the way was gone\n"
        ),
        "{journal}"
    );
    around.ran(&mut fake, 3);
    assert_eq!(around.resolved.told, TOLD, "told once while it stays up");
    let journal = around.learnt(&mut fake, &uplink_lease(false));
    assert_eq!(around.resolved.told, TOLD, "nothing told of a way gone");
    assert!(!journal.contains("up again"), "{journal}");
    // Back after the hold-down: told again, the same four.
    around.heard.passed += transaction::HOLD_DOWN;
    around.learnt(&mut fake, &uplink_lease(true));
    around.ran(&mut fake, 2);
    assert_eq!(around.resolved.told, [TOLD, TOLD].concat());
}

/// Verifies: REQ-UNBOUND-19. Technique: partition. Oracle: specification.
///
/// A resolver that refuses one command is told the rest all the same, and
/// the refusal said at warning; one not reached, each command's failure
/// said; a machine with no resolver, that said once at debug and nothing
/// told after it.
#[test]
fn a_resolver_that_refuses_or_is_not_reached_is_said_and_a_machine_without_one_is_told_nothing() {
    // Not reached: said once, and nothing told after it -- the loop waits
    // on a resolver that does not answer once, not once a command.
    let unreached = vec![
        "<4>atomos-network-manager: uplink up again; the resolver could not be told flush_infra \
         all, nor what follows it: Unbound did not answer within 500 ms"
            .to_owned(),
    ];
    for (answer, told, said) in [
        (
            Answering::RefusingNegative,
            TOLD.to_vec(),
            vec![
                "<4>atomos-network-manager: uplink up again; the resolver refused \
                 flush_negative: error unknown command 'flush_negative'"
                    .to_owned(),
            ],
        ),
        (
            Answering::Unreached,
            vec![Command::FlushInfra(Servers::All)],
            unreached,
        ),
        (
            Answering::Absent,
            vec![Command::FlushInfra(Servers::All)],
            vec![
                "<7>atomos-network-manager: uplink up again; no resolver to tell, nothing \
                 listens on /run/unbound/control"
                    .to_owned(),
            ],
        ),
    ] {
        let mut fake = Fake::with_cards(&CARDS);
        let mut around = Around::default();
        around.resolved.answer = answer;
        around.ran(&mut fake, 1);
        let journal = around.learnt(&mut fake, &uplink_lease(true));
        assert_eq!(around.resolved.told, told);
        let lines: Vec<String> = journal
            .lines()
            .filter(|line| line.contains("up again"))
            .map(str::to_owned)
            .collect();
        assert_eq!(lines, said, "{journal}");
    }
}

/// Verifies: REQ-UNBOUND-19. Technique: scenario. Oracle: specification.
///
/// The caller that brought the lease is answered before the resolver is
/// told: the answer is on its socket when the first command is told, so
/// that a resolver that hangs holds no caller.
#[test]
fn the_caller_that_brought_the_way_out_back_is_answered_before_the_resolver_is_told() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    around.ran(&mut fake, 1);
    let mut client = around.client();
    client
        .send(
            &call(
                "de.ts13.atomos.NetworkManager.Ingest",
                json!({ "facts": [uplink_lease(true)] }),
            ),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    around.resolved.watched = Some(client);
    let (code, journal) = around.ran(&mut fake, 1);
    assert_eq!(code, 0, "{journal}");
    assert_eq!(around.resolved.told, TOLD);
    assert_eq!(around.resolved.answered_first, Some(true));
}

/// Verifies: REQ-UNBOUND-19. Technique: state transition. Oracle:
/// specification.
///
/// A laptop's way out: another network's lease in place of the one it
/// held, with no loss of the first said between them, tells the resolver
/// again; the same lease renewed tells nothing; and the uplink's link
/// taken down and brought up again -- a wake -- tells it once it is
/// configured again.
#[test]
fn a_way_out_given_another_network_s_lease_or_its_link_back_tells_the_resolver_again() {
    let mut fake = Fake::with_cards(&CARDS);
    let mut around = Around::default();
    around.ran(&mut fake, 1);
    around.learnt(&mut fake, &uplink_lease(true));
    around.ran(&mut fake, 2);
    assert_eq!(around.resolved.told, TOLD);
    // Renewed as it was: nothing new.
    around.learnt(&mut fake, &uplink_lease(true));
    around.ran(&mut fake, 2);
    assert_eq!(around.resolved.told, TOLD, "a renewal tells nothing");
    // Another network's lease, the first never said gone: told again.
    around.learnt(&mut fake, &uplink_lease_elsewhere());
    around.ran(&mut fake, 2);
    assert_eq!(around.resolved.told, [TOLD, TOLD].concat());
    // The link down, and up again.
    let uplink = fake.held.link("uplink").expect("the uplink").index;
    let set = |fake: &mut Fake, up: bool| {
        for link in &mut fake.held.links {
            if link.index == uplink {
                link.up = up;
            }
        }
    };
    set(&mut fake, false);
    around.ran(&mut fake, 2);
    assert_eq!(
        around.resolved.told,
        [TOLD, TOLD].concat(),
        "nothing told of a way gone"
    );
    set(&mut fake, true);
    around.ran(&mut fake, 2);
    assert_eq!(around.resolved.told, [TOLD, TOLD, TOLD].concat());
}

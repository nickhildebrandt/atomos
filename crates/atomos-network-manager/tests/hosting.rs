// SPDX-License-Identifier: Apache-2.0

//! The reconciler's engines (roadmap M21.6, `hosting`): one started for
//! each link that hears neighbours once the kernel has it up, served its
//! socket beside its one call; its replies read into facts of its link,
//! by the one reader of them, which refuses whatever breaks the engine's
//! interface; an engine that ends said once, everything it told taken
//! away, and another started after waits that double up to their bound; a
//! link gone, down or made again ending its engine at once; and whatever
//! the order of such events, one engine at most for each link, and one for
//! each link that is up once its restart is due.

mod common;

use std::collections::BTreeSet;
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_ENGINE_ENDED, NETWORK_MANAGER_ENGINE_SERVES, NETWORK_MANAGER_LINE_IPV4,
    NETWORK_MANAGER_LINE_LET_GO, NETWORK_MANAGER_LINE_NOT_KEPT, NETWORK_MANAGER_LINE_NOTICE,
    NETWORK_MANAGER_LINE_RECORD_UNREAD, NETWORK_MANAGER_LINE_SECRET_WITHHELD,
    NETWORK_MANAGER_LINE_SESSION, NETWORK_MANAGER_LINE_SESSION_ENDED,
    NETWORK_MANAGER_LINE_STEP_REFUSED, NETWORK_MANAGER_LINE_TAKEN_UP,
    NETWORK_MANAGER_LINE_UNIT_MADE_ANEW,
};
use atomos_json::{Map, Value, json};
use atomos_netlink::route::{KernelKind, KernelLink, Observed, OperationalState};
use atomos_network_manager::control::Fact;
use atomos_network_manager::engine::interface::{REFUSED, SERVE, Serve, read_serve};
use atomos_network_manager::engine::neighbours::MOST;
use atomos_network_manager::engine::sessions;
use atomos_network_manager::engine::slot::Slot;
use atomos_network_manager::hosting::reply::{
    Broken, LONGEST_REASON, LONGEST_SHOWN, MOST_FACTS, Neighbour, NeighbourKey, Told, read,
};
use atomos_network_manager::hosting::{
    Engines, FIRST_RESTART, Heard, LAST_RESTART, LONGEST_REPLY, PACE, kept, lldp_filter, secret,
    session_filter,
};
use atomos_network_plan::{Authentication, InterfaceName, Renewal, SecretReference, Session};
use atomos_network_pppoe::{Established, Fact as LineFact, Failure, Ipv4, LeftBehind};
use atomos_pppoe::session::Id;
use atomos_syscall::event::PollFlags;
use atomos_syscall::net::filter::Filter;
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SocketType};
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::{Call, Message, Reply};
use proptest::prelude::{prop, proptest};

use common::{
    Hosting, Keyring, PASSWORD, called, called_with, engine_reply, name, switch_port,
    switch_port_gone,
};

/// The kernel holding `links`, each by its name, index and whether it is
/// up.
fn kernel(links: &[(&str, u32, bool)]) -> Observed {
    Observed {
        links: links
            .iter()
            .map(|(name, index, up)| KernelLink {
                index: *index,
                name: (*name).to_owned(),
                hardware: None,
                kind: KernelKind::Device,
                master: None,
                parent: None,
                up: *up,
                carrier: *up,
                state: if *up {
                    OperationalState::Up
                } else {
                    OperationalState::Down
                },
                multicast: true,
                medium: atomos_netlink::route::Medium::Shared,
                inet: None,
                port: None,
                address: None,
                permanent_address: None,
                bond_address: None,
            })
            .collect(),
        ..Observed::default()
    }
}

/// Engines of `heard` on a host of the test's own, and the host.
fn engines(heard: &[&str]) -> (Engines, Hosting) {
    let hosting = Hosting::default();
    let engines = Engines::new(
        Box::new(hosting.clone()),
        heard.iter().map(|link| name(link)),
        [],
    );
    (engines, hosting)
}

/// The neighbour of [`switch_port`] as the reader reads it.
fn told_neighbour(chassis: u8) -> Neighbour {
    Neighbour {
        key: switch_port_key(chassis),
        chassis: format!("02:00:00:00:00:{chassis:02x}"),
        port: "swp7".to_owned(),
        time_to_live: 120,
        port_description: None,
        system_name: Some("core-switch".to_owned()),
        system_description: None,
        capabilities: None,
        management_addresses: Vec::new(),
    }
}

/// The key of [`switch_port`].
fn switch_port_key(chassis: u8) -> NeighbourKey {
    NeighbourKey {
        chassis_subtype: "macAddress".to_owned(),
        chassis_identifier: format!("0200000000{chassis:02x}"),
        port_subtype: "interfaceName".to_owned(),
        port_identifier: "73777037".to_owned(),
    }
}

/// What a read of `engines` heard once the engine's end sent `bytes`.
fn sent(engines: &mut Engines, engine: &mut Connection, bytes: &[u8], now: Instant) -> Heard {
    engine.send(bytes, Vec::new());
    assert!(engine.flush().expect("sent"));
    engines.read(now)
}

/// The warning `heard` said, its one line, about the engine of `lan_a`.
fn warned(heard: &Heard) -> &str {
    assert_eq!(heard.said.len(), 1, "{heard:?}");
    let ((priority, message, words), link) = &heard.said[0];
    assert_eq!(*priority, Priority::Warning, "{words}");
    assert_eq!(*message, &NETWORK_MANAGER_ENGINE_ENDED, "{words}");
    assert_eq!(*link, name("lan_a"), "{words}");
    words
}

/// Verifies: REQ-NET-809. Technique: state-transition. Oracle: specification.
///
/// No engine for a link the kernel has not, nor for one that is down; once
/// it is up, one: its connection made, its socket made on the link's card
/// and handed beside the one call, `Serve` of the link and its slot, which
/// wants a stream of replies; and no second while it serves.
#[test]
fn an_engine_is_started_once_its_link_is_up_and_handed_its_socket_beside_its_call() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let now = Instant::now();
    assert_eq!(engines.steer(&kernel(&[]), now), Heard::default());
    assert_eq!(
        engines.steer(&kernel(&[("lan_a", 4, false)]), now),
        Heard::default()
    );
    assert_eq!(engines.serving(), Vec::<&InterfaceName>::new());
    assert!(hosting.engines.borrow().is_empty());
    assert_eq!(
        engines.steer(&kernel(&[("lan_a", 4, true)]), now),
        Heard::default()
    );
    assert_eq!(engines.serving(), [&name("lan_a")]);
    assert_eq!(*hosting.sockets.borrow(), [(Slot::Neighbours, 4)]);
    // Its call waits to be sent: the connection is waited on to be written;
    // once it is sent, to be read alone.
    let events = |engines: &Engines| -> Vec<PollFlags> {
        engines
            .watched()
            .iter()
            .map(|(_, events)| *events)
            .collect()
    };
    assert_eq!(events(&engines), [PollFlags::IN | PollFlags::OUT]);
    assert_eq!(engines.read(now), Heard::default());
    assert_eq!(events(&engines), [PollFlags::IN]);
    let mut engine = hosting.engine();
    let (call, handed) = called(&mut engine);
    assert_eq!(call.method, SERVE);
    assert!(call.more);
    assert_eq!(call.parameters["link"], "lan_a");
    assert_eq!(call.parameters["slots"], json!(["neighbours"]));
    assert_eq!(handed, 1);
    // Up still: no second engine, and nothing waits.
    assert_eq!(
        engines.steer(&kernel(&[("lan_a", 4, true)]), now),
        Heard::default()
    );
    assert!(hosting.engines.borrow().is_empty());
    assert_eq!(engines.due(), None);
}

/// Verifies: REQ-NET-810. Technique: state-transition. Oracle: specification.
///
/// What an engine tells is facts of the link it serves: a neighbour
/// present, gone, present again, each a pace after the last; and when its
/// connection ends, every neighbour it told and did not take back is gone,
/// its end said once at `warning`, and another is started a second later
/// -- not before.
#[test]
fn an_engine_s_facts_are_its_link_s_and_its_end_takes_them_away() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let now = Instant::now();
    let up = kernel(&[("lan_a", 4, true)]);
    engines.steer(&up, now);
    engines.read(now);
    let mut engine = hosting.engine();
    called(&mut engine);
    let first = sent(&mut engines, &mut engine, &engine_reply(&[]), now);
    assert_eq!(first, Heard::default());
    let present = sent(
        &mut engines,
        &mut engine,
        &engine_reply(&[switch_port(10), switch_port(11)]),
        now,
    );
    assert_eq!(
        present.facts,
        [
            Fact::Neighbour {
                link: name("lan_a"),
                neighbour: told_neighbour(10),
            },
            Fact::Neighbour {
                link: name("lan_a"),
                neighbour: told_neighbour(11),
            },
        ]
    );
    let later = now + PACE;
    let gone = sent(
        &mut engines,
        &mut engine,
        &engine_reply(&[switch_port_gone(10)]),
        later,
    );
    assert_eq!(
        gone.facts,
        [Fact::NeighbourGone {
            link: name("lan_a"),
            key: switch_port_key(10),
        }]
    );
    drop(engine);
    let last = later + PACE;
    let ended = engines.read(last);
    assert_eq!(
        ended.facts,
        [Fact::NeighbourGone {
            link: name("lan_a"),
            key: switch_port_key(11),
        }]
    );
    assert!(
        warned(&ended).starts_with("the engine of lan_a ended -- its connection ended -- "),
        "{ended:?}"
    );
    assert_eq!(engines.serving(), Vec::<&InterfaceName>::new());
    assert_eq!(engines.due(), Some(last + FIRST_RESTART));
    let early = last
        + FIRST_RESTART
            .checked_sub(Duration::from_millis(1))
            .expect("a wait of a second");
    assert_eq!(engines.steer(&up, early), Heard::default());
    assert!(hosting.engines.borrow().is_empty());
    engines.steer(&up, last + FIRST_RESTART);
    assert_eq!(engines.serving(), [&name("lan_a")]);
    assert_eq!(hosting.engines.borrow().len(), 1);
}

/// Verifies: REQ-NET-809. Technique: boundary. Oracle: specification.
///
/// An engine that ends again and again is started again after 1, 2, 4, 8
/// and 16 seconds, then every 30 -- [`LAST_RESTART`], the bound --, its
/// ends said once, until one answers, which is said; one that served
/// [`LAST_RESTART`] before it ended starts the waits anew.
#[test]
fn an_engine_that_ends_again_is_started_after_waits_that_double_to_their_bound() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let up = kernel(&[("lan_a", 4, true)]);
    let mut now = Instant::now();
    engines.steer(&up, now);
    let mut waits = Vec::new();
    let mut said = 0;
    for _ in 0..7 {
        drop(hosting.engine());
        let ended = engines.read(now);
        said += ended.said.len();
        let due = engines.due().expect("a restart due");
        waits.push(due - now);
        now = due;
        engines.steer(&up, now);
    }
    assert_eq!(
        waits,
        [1, 2, 4, 8, 16, 30, 30].map(Duration::from_secs),
        "the waits"
    );
    assert_eq!(said, 1, "said once");
    // It answers: said once, and its next end is said again.
    engines.read(now);
    let mut engine = hosting.engine();
    called(&mut engine);
    let serves = sent(&mut engines, &mut engine, &engine_reply(&[]), now);
    assert_eq!(
        serves.said,
        [(
            (
                Priority::Notice,
                &NETWORK_MANAGER_ENGINE_SERVES,
                "the engine of lan_a serves again".to_owned()
            ),
            name("lan_a")
        )]
    );
    assert_eq!(
        sent(&mut engines, &mut engine, &engine_reply(&[]), now),
        Heard::default()
    );
    // Served as long as the bound: the waits begin anew, and double again.
    now += LAST_RESTART;
    drop(engine);
    let ended = engines.read(now);
    warned(&ended);
    assert_eq!(engines.due(), Some(now + FIRST_RESTART));
    now += FIRST_RESTART;
    engines.steer(&up, now);
    drop(hosting.engine());
    engines.read(now);
    assert_eq!(engines.due(), Some(now + 2 * FIRST_RESTART));
}

/// Verifies: REQ-NET-810. Technique: partition. Oracle: specification.
///
/// Whatever breaks the engine's interface ends it, said with why: a call
/// where replies come, its refusal of the call, a reply that ends the
/// stream, a fact the interface does not have, descriptors beside a reply
/// -- the reconciler takes none from an engine --, and a reply longer than
/// the longest it reads.
#[test]
fn a_reply_that_breaks_the_engine_s_interface_ends_it_saying_why() {
    let call = Call::new("de.ts13.atomos.NetworkManager.Engine.Serve", Map::new()).json();
    let mut refused = Map::new();
    refused.insert("reason".to_owned(), json!("no"));
    let refusal = Reply::failed("de.ts13.atomos.NetworkManager.Engine.Refused", refused).json();
    let ending = Reply::new(Map::new()).json();
    let unknown = engine_reply(&[json!({ "lease": {} })]);
    let mut long = engine_reply(&[]);
    long.splice(1..1, vec![b' '; LONGEST_REPLY]);
    for (bytes, descriptors, why) in [
        (call, false, "it sent a call, which no engine sends"),
        (refusal, false, "the engine refused its call: no"),
        (
            ending,
            false,
            "the engine's reply ends the stream of its one call",
        ),
        (
            unknown,
            false,
            "the engine's reply breaks its interface at a fact",
        ),
        (engine_reply(&[]), true, "its connection failed: "),
        (long, false, "its connection failed: "),
    ] {
        let (mut engines, hosting) = engines(&["lan_a"]);
        let now = Instant::now();
        engines.steer(&kernel(&[("lan_a", 4, true)]), now);
        engines.read(now);
        let mut engine = hosting.engine();
        called(&mut engine);
        let beside = if descriptors {
            vec![std::fs::File::open("/dev/null").expect("a file").into()]
        } else {
            Vec::new()
        };
        engine.send(&bytes, beside);
        // The longest is sent in parts, the reconciler reading between.
        let ended = loop {
            let _ = engine.flush();
            let heard = engines.read(now);
            if !heard.said.is_empty() {
                break heard;
            }
        };
        let words = warned(&ended);
        assert!(words.contains(why), "{why}: {words}");
        assert!(engines.serving().is_empty(), "{why}");
    }
}

/// Verifies: REQ-NET-809. Technique: state-transition. Oracle: specification.
///
/// A link that goes down, is gone, or is made again under another index
/// ends its engine at once -- its end of the connection reads the end --,
/// with every neighbour it told gone and nothing said, as no failure; and
/// once the link is up, another is started at once, with no wait.
#[test]
fn a_link_down_gone_or_made_again_ends_its_engine_with_no_wait() {
    for after in [
        kernel(&[("lan_a", 4, false)]),
        kernel(&[]),
        kernel(&[("lan_a", 9, true)]),
    ] {
        let (mut engines, hosting) = engines(&["lan_a"]);
        let now = Instant::now();
        engines.steer(&kernel(&[("lan_a", 4, true)]), now);
        engines.read(now);
        let mut engine = hosting.engine();
        called(&mut engine);
        sent(
            &mut engines,
            &mut engine,
            &engine_reply(&[switch_port(10)]),
            now,
        );
        // A pace after its neighbour was handed over, its going is too.
        let later = now + PACE;
        let steered = engines.steer(&after, later);
        assert_eq!(
            steered.facts,
            [Fact::NeighbourGone {
                link: name("lan_a"),
                key: switch_port_key(10),
            }],
            "{after:?}"
        );
        assert_eq!(steered.said, Vec::new(), "{after:?}");
        // The engine reads its connection's end, and ends.
        while engine.fill().expect("read") == Filled::Read {}
        assert_eq!(engine.fill().expect("read"), Filled::Ended);
        // Made again under another index: served there at once.
        let served = engines.serving().len();
        assert_eq!(
            served,
            usize::from(after.link("lan_a").is_some_and(|link| link.up))
        );
        engines.steer(&kernel(&[("lan_a", 5, true)]), later);
        assert_eq!(engines.serving(), [&name("lan_a")], "{after:?}");
    }
}

/// Verifies: REQ-NET-809. Technique: partition. Oracle: specification.
///
/// An engine that cannot be started -- nothing listens for engines, or the
/// reconciler may not make its socket -- is an engine that ended: said
/// once with why, and tried again after its wait. Its sockets are made
/// before its connection, so that where one cannot be, no engine is
/// started by systemd only to end at once.
#[test]
fn an_engine_that_cannot_be_reached_or_given_its_socket_is_said_and_waited_for() {
    for (unreachable, why) in [
        (true, "no engine could be reached: connection refused"),
        (
            false,
            "its socket could not be made: Operation not permitted",
        ),
    ] {
        let (mut engines, hosting) = engines(&["lan_a"]);
        hosting.unreachable.set(unreachable);
        hosting.unpermitted.set(!unreachable);
        let now = Instant::now();
        let steered = engines.steer(&kernel(&[("lan_a", 4, true)]), now);
        assert!(warned(&steered).contains(why), "{steered:?}");
        assert!(hosting.engines.borrow().is_empty(), "{why}: connected");
        assert_eq!(engines.serving(), Vec::<&InterfaceName>::new());
        assert_eq!(engines.due(), Some(now + FIRST_RESTART));
        hosting.unreachable.set(false);
        hosting.unpermitted.set(false);
        engines.steer(&kernel(&[("lan_a", 4, true)]), now + FIRST_RESTART);
        assert_eq!(engines.serving(), [&name("lan_a")]);
    }
}

/// Verifies: REQ-NET-809. Technique: state-transition. Oracle: specification.
///
/// An engine that could not be started for a link that then goes down
/// leaves no restart waiting -- nothing is due, so the loop waits on its
/// sources alone --, and the link up again is served at once.
#[test]
fn a_link_that_is_not_up_has_no_restart_waiting_and_is_served_once_it_is() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    hosting.unreachable.set(true);
    let now = Instant::now();
    engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    assert_eq!(engines.due(), Some(now + FIRST_RESTART));
    for gone in [kernel(&[("lan_a", 4, false)]), kernel(&[])] {
        assert_eq!(engines.steer(&gone, now), Heard::default());
        assert_eq!(engines.due(), None, "{gone:?}");
    }
    hosting.unreachable.set(false);
    engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    assert_eq!(engines.serving(), [&name("lan_a")]);
}

/// Verifies: REQ-NET-809, REQ-NET-810. Technique: boundary. Oracle:
/// specification -- an engine's table holds 32 neighbours
/// (`engine::neighbours::MOST`).
///
/// An engine may tell as many neighbours present at once as its table
/// holds, and tell one of them again -- unchanged, nothing the model does
/// not hold --; one more ends it as an engine that broke its interface,
/// everything it told gone.
#[test]
fn an_engine_that_tells_more_neighbours_than_its_table_holds_is_ended() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let now = Instant::now();
    engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    // Its call sent on.
    engines.read(now);
    let mut engine = hosting.engine();
    called(&mut engine);
    let table: Vec<Value> = (0..32).map(switch_port).collect();
    let heard = sent(&mut engines, &mut engine, &engine_reply(&table), now);
    assert_eq!(heard.facts.len(), 32);
    assert_eq!(heard.said, Vec::new());
    let heard = sent(
        &mut engines,
        &mut engine,
        &engine_reply(&[switch_port(0)]),
        now + PACE,
    );
    assert_eq!(heard, Heard::default());
    assert_eq!(engines.serving(), [&name("lan_a")]);
    let heard = sent(
        &mut engines,
        &mut engine,
        &engine_reply(&[switch_port(32)]),
        now + PACE,
    );
    assert!(
        warned(&heard).contains("it told more than 32 neighbours at once"),
        "{heard:?}"
    );
    assert_eq!(heard.facts.len(), 32);
    assert!(
        heard
            .facts
            .iter()
            .all(|fact| matches!(fact, Fact::NeighbourGone { .. })),
        "{heard:?}"
    );
    assert_eq!(engines.serving(), Vec::<&InterfaceName>::new());
}

/// Verifies: REQ-NET-809. Technique: state-transition. Oracle:
/// specification.
///
/// A round reads one reply of an engine: one sent behind it waits, read
/// whole, for the next round, which the reconciler's wait does not hold
/// back ([`Engines::ready`]).
#[test]
fn a_round_reads_one_reply_of_an_engine_and_the_next_waits_ready() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let now = Instant::now();
    engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    // Its call sent on.
    engines.read(now);
    let mut engine = hosting.engine();
    called(&mut engine);
    assert!(!engines.ready());
    engine.send(&engine_reply(&[switch_port(1)]), Vec::new());
    engine.send(&engine_reply(&[switch_port(2)]), Vec::new());
    assert!(engine.flush().expect("sent"));
    let first = engines.read(now);
    assert!(
        matches!(&first.facts[..], [Fact::Neighbour { neighbour, .. }] if neighbour.key == switch_port_key(1)),
        "{first:?}"
    );
    assert!(engines.ready());
    let second = engines.read(now + PACE);
    assert!(
        matches!(&second.facts[..], [Fact::Neighbour { neighbour, .. }] if neighbour.key == switch_port_key(2)),
        "{second:?}"
    );
    assert!(!engines.ready());
    assert_eq!(engines.read(now + PACE), Heard::default());
}

/// Verifies: REQ-NET-810. Technique: state-transition, boundary. Oracle:
/// specification.
///
/// What a link's engine tells reaches the model at most once a [`PACE`]:
/// told within it, a neighbour's changes wait for the pace's end and are
/// handed over as its last value alone; a neighbour told present and gone
/// within it brings nothing; the wait is the engines' deadline, and not a
/// moment before it passes is anything handed over.
#[test]
fn a_link_s_neighbours_reach_the_model_once_a_pace_each_as_last_told() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let now = Instant::now();
    engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let mut engine = hosting.engine();
    called(&mut engine);
    let first = sent(
        &mut engines,
        &mut engine,
        &engine_reply(&[switch_port(10)]),
        now,
    );
    assert_eq!(first.facts.len(), 1, "the first at once: {first:?}");
    assert_eq!(engines.due(), None);
    let named = |name: &str| {
        let mut port = switch_port(10);
        port["neighbour"]["systemName"] = json!(name);
        port
    };
    let within = now + PACE / 2;
    for told in [
        vec![named("first")],
        vec![named("second"), switch_port(11)],
        vec![switch_port_gone(11)],
        vec![named("last")],
    ] {
        let heard = sent(&mut engines, &mut engine, &engine_reply(&told), within);
        assert_eq!(heard, Heard::default());
    }
    assert_eq!(engines.due(), Some(now + PACE));
    let early = now
        + PACE
            .checked_sub(Duration::from_millis(1))
            .expect("a pace of a second");
    assert_eq!(engines.read(early), Heard::default());
    let handed = engines.read(now + PACE);
    let mut last = told_neighbour(10);
    last.system_name = Some("last".to_owned());
    assert_eq!(
        handed.facts,
        [Fact::Neighbour {
            link: name("lan_a"),
            neighbour: last,
        }]
    );
    assert_eq!(engines.due(), None);
}

/// Verifies: REQ-NET-810. Technique: boundary. Oracle: specification --
/// an engine's table holds [`MOST`] neighbours.
///
/// The most one hand-over of a link brings is twice [`MOST`] facts: every
/// neighbour the model holds of it gone, and as many others present -- the
/// engine's whole table changed within a pace.
#[test]
fn a_link_s_hand_over_brings_at_most_its_table_gone_and_another_present() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let now = Instant::now();
    engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let mut engine = hosting.engine();
    called(&mut engine);
    // The chassis numbers run to twice the table, less one: both tables
    // are told within a chassis byte.
    let last = u8::try_from(2 * MOST - 1).expect("both tables within a chassis byte's count");
    let most = last / 2 + 1;
    let table: Vec<Value> = (0..most).map(switch_port).collect();
    assert_eq!(
        sent(&mut engines, &mut engine, &engine_reply(&table), now)
            .facts
            .len(),
        MOST
    );
    let gone: Vec<Value> = (0..most).map(switch_port_gone).collect();
    let others: Vec<Value> = (most..=last).map(switch_port).collect();
    sent(&mut engines, &mut engine, &engine_reply(&gone), now);
    sent(&mut engines, &mut engine, &engine_reply(&others), now);
    let handed = engines.read(now + PACE);
    assert_eq!(handed.facts.len(), 2 * MOST);
    assert_eq!(
        handed
            .facts
            .iter()
            .filter(|fact| matches!(fact, Fact::NeighbourGone { .. }))
            .count(),
        MOST
    );
}

/// Verifies: REQ-NET-809. Technique: partition. Oracle: specification.
///
/// Links the plan hears no neighbours on get no engine, whatever the
/// kernel holds; each link that does gets its own.
#[test]
fn only_the_links_that_hear_neighbours_get_an_engine_and_each_its_own() {
    let (mut engines, hosting) = engines(&["lan_a", "lan_b"]);
    let now = Instant::now();
    engines.steer(
        &kernel(&[("lan_a", 4, true), ("lan_b", 5, true), ("uplink", 6, true)]),
        now,
    );
    assert_eq!(engines.serving(), [&name("lan_a"), &name("lan_b")]);
    assert_eq!(
        *hosting.sockets.borrow(),
        [(Slot::Neighbours, 4), (Slot::Neighbours, 5)]
    );
    assert_eq!(format!("{engines:?}").matches("Serving").count(), 2);
}

/// Verifies: REQ-NET-810. Technique: partition, boundary. Oracle: specification.
///
/// A neighbour read whole: every field the interface has, each optional
/// one where it is there and where it is not, identifiers of 1 and 255
/// octets, a text holding a line's end, what a neighbour says of itself of
/// 0 and of 255 bytes (IEEE 802.1AB-2016 clauses 8.5.5 to 8.5.7, an
/// unconfigured port's empty description), a time to live of 1 and of
/// 65,535 seconds, and as many facts as one reply tells.
#[test]
fn a_reply_the_interface_allows_is_read_whole() {
    let mut full = switch_port(10);
    full["neighbour"]["portDescription"] = json!("uplink\tof the rack");
    full["neighbour"]["systemDescription"] = json!("a switch\nof two lines");
    full["neighbour"]["systemName"] = json!("s".repeat(255));
    full["neighbour"]["capabilities"] = json!(["bridge", "router"]);
    full["neighbour"]["managementAddresses"] = json!(["192.0.2.1", "02:00:00:00:00:0a"]);
    full["neighbour"]["timeToLive"] = json!(65_535);
    full["neighbour"]["chassisIdentifier"] = json!("ab".repeat(255));
    full["neighbour"]["chassis"] = json!("ab".repeat(255));
    let mut least = switch_port(11);
    least["neighbour"]["timeToLive"] = json!(1);
    least["neighbour"]["portIdentifier"] = json!("0a");
    least["neighbour"]["portDescription"] = json!("");
    least["neighbour"]
        .as_object_mut()
        .expect("an object")
        .remove("systemName");
    let told = read(&reply_of(&[full, least, switch_port_gone(12)])).expect("read");
    let Told::Present(full) = &told[0] else {
        panic!("{told:?}");
    };
    assert_eq!(full.key.chassis_identifier.len(), LONGEST_SHOWN);
    assert_eq!(full.time_to_live, u16::MAX);
    assert_eq!(
        full.capabilities.as_deref(),
        Some(["bridge".to_owned(), "router".to_owned()].as_slice())
    );
    assert_eq!(
        full.system_description.as_deref(),
        Some("a switch\nof two lines")
    );
    assert_eq!(full.system_name.as_deref().map(str::len), Some(255));
    assert_eq!(full.management_addresses.len(), 2);
    let Told::Present(least) = &told[1] else {
        panic!("{told:?}");
    };
    assert_eq!(
        (
            least.time_to_live,
            least.system_name.as_deref(),
            least.port_description.as_deref()
        ),
        (1, None, Some(""))
    );
    assert_eq!(told[2], Told::Gone(switch_port_key(12)));
    let most: Vec<Value> = (0..MOST_FACTS).map(|_| switch_port_gone(1)).collect();
    assert_eq!(read(&reply_of(&most)).expect("read").len(), MOST_FACTS);
}

/// The reply that tells `facts`.
fn reply_of(facts: &[Value]) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("facts".to_owned(), Value::Array(facts.to_vec()));
    Reply {
        continues: true,
        ..Reply::new(parameters)
    }
}

/// Verifies: REQ-NET-810. Technique: partition, boundary. Oracle: specification.
///
/// A reply of a shape the interface does not have is refused, naming
/// where: a parameter beside the facts, facts that are no list or one more
/// than a reply tells, a fact of no field or of two, a neighbour without a
/// field it has or with one it has not, a neighbour gone with a field
/// beside its key or of no object.
#[test]
fn a_reply_the_interface_does_not_allow_is_refused_naming_where() {
    let present = |field: &str, value: Value| {
        let mut fact = switch_port(10);
        fact["neighbour"][field] = value;
        reply_of(&[fact])
    };
    let mut beside = reply_of(&[]);
    beside.parameters.insert("more".to_owned(), json!(1));
    let mut unlisted = reply_of(&[]);
    unlisted.parameters.insert("facts".to_owned(), json!({}));
    let mut without = switch_port(10);
    without["neighbour"]
        .as_object_mut()
        .expect("an object")
        .remove("port");
    let mut two = switch_port(10);
    two["neighbourGone"] = switch_port_gone(10)["neighbourGone"].clone();
    let mut gone_beyond = switch_port_gone(10);
    gone_beyond["neighbourGone"]["chassis"] = json!("x");
    let too_many: Vec<Value> = (0..=MOST_FACTS).map(|_| switch_port_gone(1)).collect();
    for (reply, broken) in [
        (beside, Broken::Value("its parameters")),
        (unlisted, Broken::Value("facts")),
        (reply_of(&too_many), Broken::Many(MOST_FACTS + 1)),
        (reply_of(&[json!(1)]), Broken::Value("a fact")),
        (reply_of(&[json!({})]), Broken::Value("a fact")),
        (reply_of(&[two]), Broken::Value("a fact")),
        (
            reply_of(&[json!({ "neighbour": 1 })]),
            Broken::Value("a neighbour"),
        ),
        (reply_of(&[without]), Broken::Value("a neighbour")),
        (present("vlan", json!(1)), Broken::Value("a neighbour")),
        (reply_of(&[gone_beyond]), Broken::Value("a neighbour gone")),
        (
            reply_of(&[json!({ "neighbourGone": 1 })]),
            Broken::Value("a neighbour gone"),
        ),
    ] {
        assert_eq!(read(&reply), Err(broken.clone()), "{reply:?}");
        assert_ne!(broken.to_string(), "");
    }
}

/// Verifies: REQ-NET-810. Technique: partition, boundary. Oracle: specification.
///
/// A neighbour's value the interface does not allow refuses the reply,
/// naming it: a subtype that is no word of the interface's, an identifier
/// empty, of an odd length, in upper case or of 256 octets, a time to live
/// of 0 or 65,536, a shown form or a text too long, empty or holding what
/// may not be shown, a capability twice or unknown, too many management
/// addresses.
#[test]
fn a_neighbour_s_value_the_interface_does_not_allow_is_refused_naming_it() {
    let present = |field: &str, value: Value| {
        let mut fact = switch_port(10);
        fact["neighbour"][field] = value;
        reply_of(&[fact])
    };
    for (reply, broken) in [
        (
            present("chassisSubtype", json!("mac")),
            Broken::Value("chassisSubtype"),
        ),
        (
            present("portSubtype", json!(7)),
            Broken::Value("portSubtype"),
        ),
        (
            present("chassisIdentifier", json!("")),
            Broken::Value("chassisIdentifier"),
        ),
        (
            present("chassisIdentifier", json!("abc")),
            Broken::Value("chassisIdentifier"),
        ),
        (
            present("portIdentifier", json!("0A")),
            Broken::Value("portIdentifier"),
        ),
        (
            present("portIdentifier", json!("0g")),
            Broken::Value("portIdentifier"),
        ),
        (
            present("portIdentifier", json!("ab".repeat(256))),
            Broken::Value("portIdentifier"),
        ),
        (present("timeToLive", json!(0)), Broken::Value("timeToLive")),
        (
            present("timeToLive", json!(65_536)),
            Broken::Value("timeToLive"),
        ),
        (
            present("timeToLive", json!("120")),
            Broken::Value("timeToLive"),
        ),
        (present("chassis", json!("")), Broken::Value("chassis")),
        (present("chassis", json!("a\nb")), Broken::Value("chassis")),
        (
            present("port", json!("a".repeat(LONGEST_SHOWN + 1))),
            Broken::Value("port"),
        ),
        (present("port", json!(7)), Broken::Value("port")),
        (
            present("systemName", json!("a".repeat(256))),
            Broken::Value("systemName"),
        ),
        (
            present("systemName", json!("\u{1b}[2J")),
            Broken::Value("systemName"),
        ),
        (
            present("portDescription", json!("\u{202e}evil")),
            Broken::Value("portDescription"),
        ),
        (
            present("systemDescription", json!("s".repeat(256))),
            Broken::Value("systemDescription"),
        ),
        (
            present("capabilities", json!("router")),
            Broken::Value("capabilities"),
        ),
        (
            present("capabilities", json!(["router", "router"])),
            Broken::Value("capabilities"),
        ),
        (
            present("capabilities", json!(["switch"])),
            Broken::Value("capabilities"),
        ),
        (
            present("managementAddresses", json!("x")),
            Broken::Value("managementAddresses"),
        ),
        (
            present("managementAddresses", json!(vec!["x"; 200])),
            Broken::Value("managementAddresses"),
        ),
        (
            present("managementAddresses", json!([""])),
            Broken::Value("managementAddresses"),
        ),
    ] {
        assert_eq!(read(&reply), Err(broken.clone()), "{reply:?}");
        assert_ne!(broken.to_string(), "");
    }
}

/// Verifies: REQ-NET-810. Technique: partition, boundary. Oracle:
/// specification -- the engine's interface has one error, `Refused`, with
/// its `reason`.
///
/// An engine's refusal is read only as the interface's one error with its
/// reason alone, a text that shows only what may be shown, of
/// `LONGEST_REASON` bytes at most; any other is refused naming where.
#[test]
fn a_refusal_is_read_only_as_the_interface_s_one_error_with_its_reason() {
    for (reply, broken) in [
        (
            engine_refusal("Other", &[("reason", json!("no"))]),
            Broken::Value("its error"),
        ),
        (engine_refusal(REFUSED, &[]), Broken::Value("its refusal")),
        (
            engine_refusal(REFUSED, &[("reason", json!("no")), ("more", json!(1))]),
            Broken::Value("its refusal"),
        ),
        (
            engine_refusal(REFUSED, &[("reason", json!(7))]),
            Broken::Value("reason"),
        ),
        (
            engine_refusal(REFUSED, &[("reason", json!("\u{202e}evil"))]),
            Broken::Value("reason"),
        ),
        (
            engine_refusal(
                REFUSED,
                &[("reason", json!("a".repeat(LONGEST_REASON + 1)))],
            ),
            Broken::Value("reason"),
        ),
    ] {
        assert_eq!(read(&reply), Err(broken.clone()), "{reply:?}");
        assert_ne!(broken.to_string(), "");
    }
    // The longest reason is read.
    let longest = "a".repeat(LONGEST_REASON);
    assert_eq!(
        read(&engine_refusal(REFUSED, &[("reason", json!(longest))])),
        Err(Broken::Refused { reason: longest })
    );
}

/// An engine's refusal of its call with `error` and `parameters`.
fn engine_refusal(error: &str, parameters: &[(&str, Value)]) -> Reply {
    Reply::failed(
        error,
        parameters
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect(),
    )
}

/// Verifies: REQ-NET-809. Technique: specification-based. Oracle: the
/// kernel's checker of a classic BPF program, as `Filter::new` holds it
/// (REQ-SYSCALL-2); the kernel's own reading of each group address is
/// `tests/engine.rs`'s.
///
/// The LLDP socket's filter is one the kernel's checker takes: ten
/// instructions, every jump within them, its last an answer -- the first
/// two the refusal of a frame of a VLAN the card does not carry, which the
/// kernel's own reading of is `tests/engine.rs`'s too.
#[test]
fn the_lldp_socket_s_filter_is_a_program_the_kernel_takes() {
    let program = lldp_filter();
    assert_eq!(program.len(), 10);
    assert!(Filter::new(&program).is_ok());
}

/// Verifies: REQ-NET-809, REQ-VAULT-138. Technique: partition -- a socket
/// that listens, and none. Oracle: unix(7), a stream socket connected by
/// its path; inotify(7), a file made in a directory watched.
///
/// The machine's host reaches the engines' socket and the keyring's where
/// they listen, and says why where nothing does; the keyring's socket,
/// watched while nothing listens, is told as it is bound, and as it is
/// bound anew; one whose directory is not there cannot be watched.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_machine_s_host_connects_to_the_engines_socket_where_it_listens() {
    use atomos_network_manager::hosting::{Host as _, Machine};
    let directory = atomos_testkit::shallow::directory("network-hosting")
        .expect("a directory of the test's own");
    let socket = directory.path().join("engine");
    let mut machine = Machine {
        socket: socket.clone(),
        keyring: directory.path().join("keyring"),
        notify: None,
    };
    let refused = machine.connect().expect_err("nothing listens");
    assert_eq!(
        refused.kind(),
        std::io::ErrorKind::NotFound,
        "{}",
        atomos_error::said(&refused)
    );
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
    let connected = machine.connect().expect("connected");
    let (accepted, _) = listener.accept().expect("accepted");
    assert_eq!(
        connected.peer_addr().expect("its peer").as_pathname(),
        Some(socket.as_path())
    );
    drop(accepted);
    // The keyring's socket: not there, its way watched, and the watch told
    // as it is bound, where a connection reaches it.
    let absent = machine.keyring().expect_err("no keyring listens");
    assert!(
        secret::not_listening(&absent),
        "{}",
        atomos_error::said(&absent)
    );
    let mut watch = machine.keyring_watched().expect("its way watched");
    assert!(!watch.told(), "nothing is told before the socket is bound");
    let keyring = std::os::unix::net::UnixListener::bind(&machine.keyring).expect("bound");
    assert!(
        atomos_testkit::peers::readable_now(&watch.as_fd()),
        "the loop's descriptor is ready as the socket is bound"
    );
    assert!(watch.told(), "the watch is told as the socket is bound");
    let asked = machine.keyring().expect("connected to the keyring");
    let (answering, _) = keyring.accept().expect("accepted");
    drop((asked, answering));
    // A keyring started anew: its socket taken away and bound again, which
    // a watch made while the first listened is told.
    let mut anew = machine.keyring_watched().expect("its socket watched");
    assert!(!anew.told(), "nothing is told while the socket stands");
    drop(keyring);
    std::fs::remove_file(&machine.keyring).expect("the socket's file taken away");
    let _again = std::os::unix::net::UnixListener::bind(&machine.keyring).expect("bound anew");
    assert!(anew.told(), "the watch is told as the keyring starts anew");
    // A socket whose directory is not there cannot be watched.
    let unwatched = secret::KeyringWatch::new(&directory.path().join("no-directory/keyring"))
        .expect_err("no directory to watch");
    assert!(
        atomos_error::said(&unwatched).contains("inotify_add_watch"),
        "{}",
        atomos_error::said(&unwatched)
    );
}

/// Verifies: REQ-NET-809. Technique: boundary. Oracle: unix(7) -- a
/// connect to a socket whose queue stays full waits in connect(2) for room
/// -- and D-20261230-1153: the wait is bounded, and timed out there.
///
/// The machine's host waits for a keyring whose queue of connections stays
/// full no longer than [`KEYRING_WITHIN`], and says it timed out -- which
/// is no keyring that does not listen yet, so none is watched for.
#[test]
fn the_machine_s_host_waits_for_a_full_keyring_no_longer_than_its_bound() {
    use atomos_network_manager::hosting::{Host as _, KEYRING_WITHIN, Machine};
    let directory = tempfile::tempdir().expect("a directory");
    let mut machine = Machine {
        socket: directory.path().join("engine"),
        keyring: directory.path().join("keyring"),
        notify: None,
    };
    let (_listener, _queued) = atomos_testkit::listening::full(&machine.keyring);
    let started = Instant::now();
    let full = machine
        .keyring()
        .expect_err("no room in the keyring's queue");
    assert!(
        started.elapsed() >= KEYRING_WITHIN,
        "waited until the bound"
    );
    assert_eq!(
        full.kind(),
        std::io::ErrorKind::TimedOut,
        "{}",
        atomos_error::said(&full)
    );
    assert!(!secret::not_listening(&full));
}

/// Verifies: REQ-NET-168, REQ-NET-325. Technique: fault-injection -- a
/// kernel with no PPP for this process, a descriptor that is no unit, and
/// no systemd listening. Oracle: `ppp_generic`'s ioctls answer a file that
/// is no unit with an error, `/dev/ppp` is root's; `sd_notify(3)`, nothing
/// sent where `NOTIFY_SOCKET` is unset.
///
/// The machine's host makes a line's sockets at their slots as the kernel
/// lets it and never a unit's; where the kernel makes no unit, or what it
/// is handed is none, it holds no line; and where systemd does not listen,
/// keeping is nothing done and no failure.
#[test]
fn the_machine_s_host_holds_no_line_the_kernel_does_not_carry_and_keeps_nothing_unheard() {
    use std::os::fd::AsFd as _;

    use atomos_network_manager::hosting::{Host as _, Machine};
    use atomos_syscall_process::Errno;
    let directory = tempfile::tempdir().expect("a directory");
    let mut machine = Machine {
        socket: directory.path().join("engine"),
        keyring: directory.path().join("keyring"),
        notify: None,
    };
    for slot in [Slot::Discovery, Slot::Session] {
        // Made where this process may open a packet socket, refused for
        // the want of the right where it may not; the loopback is index 1.
        if let Err(refused) = machine.socket(slot, 1) {
            assert!(
                [Errno::PERM, Errno::ACCESS].contains(&refused),
                "{slot:?}: {refused:?}"
            );
        }
    }
    for slot in [Slot::Unit, Slot::Secret] {
        assert_eq!(
            machine.socket(slot, 1).err(),
            Some(Errno::INVAL),
            "{slot:?} is no socket"
        );
    }
    assert!(machine.line("lo").is_err(), "a unit made without the right");
    let file = tempfile::tempfile().expect("a file");
    assert!(
        machine.keep("line.wan.unit", Some(file.as_fd())).is_ok(),
        "kept where nothing listens"
    );
    assert!(machine.keep("line.wan.unit", None).is_ok());
    assert!(
        machine.kept_line("lo", OwnedFd::from(file), None).is_err(),
        "a file taken up as a unit"
    );
}

/// An event a link and its engine can meet.
#[derive(Debug, Clone, Copy)]
enum Event {
    /// The link is up, under this index.
    Up(u32),
    /// The link is down.
    Down,
    /// The link is gone.
    Gone,
    /// Its engine ends.
    Ends,
    /// Time passes, in seconds.
    Passes(u64),
}

/// An event of the link `link`, of two.
fn event() -> impl proptest::strategy::Strategy<Value = (usize, Event)> {
    use proptest::prelude::Strategy as _;
    (
        0..2_usize,
        prop::sample::select(vec![
            Event::Up(1),
            Event::Up(2),
            Event::Down,
            Event::Gone,
            Event::Ends,
            Event::Passes(1),
            Event::Passes(40),
        ]),
    )
        .prop_map(|(link, event)| (link, event))
}

proptest! {
    // Each case is a sequence of up to forty events of two links; two
    // hundred cases reach every pair of a link's states with every event
    // many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(200))]

    /// Verifies: REQ-NET-809. Technique: property. Oracle: invariant.
    ///
    /// Whatever the order of two links' events -- up under one index or
    /// another, down, gone, an engine's end, time passing --, no link that
    /// is not up has an engine or a restart waiting for one, so that a
    /// restart is due only for a link that is up and has none; and once
    /// every restart is due, each link that is up has exactly one, and no
    /// other link has one.
    #[test]
    fn whatever_the_order_of_events_each_link_that_is_up_has_one_engine(
        events in prop::collection::vec(event(), 0..40),
    ) {
        let links = ["lan_a", "lan_b"];
        let (mut engines, hosting) = engines(&links);
        let mut now = Instant::now();
        let mut state: [Option<(u32, bool)>; 2] = [None, None];
        let mut taken: Vec<Connection> = Vec::new();
        for (link, event) in events {
            match event {
                Event::Up(index) => state[link] = Some((index + 10 * u32::try_from(link).expect("small"), true)),
                Event::Down => state[link] = state[link].map(|(index, _)| (index, false)),
                Event::Gone => state[link] = None,
                Event::Passes(seconds) => now += Duration::from_secs(seconds),
                Event::Ends => {
                    // The newest connection of any engine's ends.
                    if let Some(newest) = taken.pop() {
                        drop(newest);
                    }
                }
            }
            let observed = kernel_holding(&links, &state);
            engines.read(now);
            engines.steer(&observed, now);
            let made: Vec<_> = hosting.engines.borrow_mut().drain(..).collect();
            taken.extend(made.into_iter().map(|stream| {
                Connection::new(stream, 1 << 20, atomos_varlink::connection::Descriptors::Taken)
            }));
            let serving: BTreeSet<&str> = engines.serving().into_iter().map(InterfaceName::word).collect();
            let up: BTreeSet<&str> = links
                .iter()
                .zip(&state)
                .filter(|(_, state)| state.is_some_and(|(_, up)| up))
                .map(|(link, _)| *link)
                .collect();
            assert!(serving.is_subset(&up), "{serving:?} of {up:?}");
            if engines.due().is_some() {
                assert!(up.difference(&serving).next().is_some(), "{engines:?}");
            }
        }
        // Every restart due: each link that is up has its engine.
        let observed = kernel_holding(&links, &state);
        engines.read(now);
        now += LAST_RESTART;
        engines.steer(&observed, now);
        let serving: Vec<&str> = engines.serving().into_iter().map(InterfaceName::word).collect();
        let up: Vec<&str> = links
            .iter()
            .zip(&state)
            .filter(|(_, state)| state.is_some_and(|(_, up)| up))
            .map(|(link, _)| *link)
            .collect();
        assert_eq!(serving, up);
        assert_eq!(engines.watched().len(), serving.len());
    }
}

/// The kernel holding each of `links` as `state` says.
fn kernel_holding(links: &[&str], state: &[Option<(u32, bool)>]) -> Observed {
    let held: Vec<(&str, u32, bool)> = links
        .iter()
        .zip(state)
        .filter_map(|(link, state)| state.map(|(index, up)| (*link, index, up)))
        .collect();
    kernel(&held)
}

/// The replies of the seed `name` of `read_engine_reply`, each read.
fn seeded(name: &str) -> Vec<Result<Vec<Told>, Broken>> {
    let path = format!(
        "{}/../../fuzz/corpus/read_engine_reply/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(path)
        .expect("the seed")
        .split(|byte| *byte == 0)
        .filter(|piece| !piece.is_empty())
        .map(|piece| match atomos_varlink::message::read(piece) {
            Ok(Message::Reply(reply)) => read(&reply),
            other => panic!("a reply: {other:?}"),
        })
        .collect()
}

/// Verifies: REQ-NET-810. Technique: scenario. Oracle: specification.
///
/// The fuzz target's seeds are what they stand for: an engine's stream --
/// its first reply of nothing, a neighbour of every field, the neighbour
/// gone --, its refusal of a call, a reply naming an identifier in upper
/// case beside one that ends the stream, and a line's facts.
#[test]
fn the_reply_fuzzer_s_seeds_are_read_as_what_they_stand_for() {
    let stream = seeded("stream.bin");
    assert!(
        matches!(&stream[..], [Ok(first), Ok(present), Ok(gone)]
            if first.is_empty()
                && matches!(&present[..], [Told::Present(neighbour)]
                    if neighbour.capabilities.as_ref().is_some_and(|words| words.len() == 2))
                && matches!(&gone[..], [Told::Gone(_)])),
        "{stream:?}"
    );
    assert!(
        matches!(&seeded("refused.bin")[..], [Err(Broken::Refused { .. })]),
        "refused"
    );
    assert_eq!(
        seeded("broken.bin"),
        [Err(Broken::Value("chassisIdentifier")), Err(Broken::Ended)]
    );
    assert!(
        matches!(&seeded("line.bin")[..], [Ok(told)]
        if matches!(&told[..], [
            Told::Line(LineFact::Discovered(_)),
            Told::Line(LineFact::Link { mru: 1492, mtu: 1492 }),
            Told::Line(LineFact::Ipv4(_)),
            Told::Line(LineFact::Withdrawn),
        ])),
        "line"
    );
}

/// The session `wan` the plan dials over `lan_a`, by CHAP.
fn wan() -> Session {
    Session {
        network: name("wan"),
        over: name("lan_a"),
        username: "ISP-user".to_owned(),
        authentication: Authentication::Chap,
        password: SecretReference::try_from("pppoe_password".to_owned()).expect("an entry"),
        renewal: Renewal::default(),
    }
}

/// Engines of `heard` and of the session [`wan`] on a host of the test's
/// own, and the host.
fn lines(heard: &[&str]) -> (Engines, Hosting) {
    let hosting = Hosting::default();
    let engines = Engines::new(
        Box::new(hosting.clone()),
        heard.iter().map(|link| name(link)),
        [wan()],
    );
    (engines, hosting)
}

/// The card of a line's tests' hardware address.
const CARD: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

/// The kernel holding `links` as [`kernel`] does, each with [`CARD`]'s
/// hardware address.
fn hardwired(links: &[(&str, u32, bool)]) -> Observed {
    let mut observed = kernel(links);
    for link in &mut observed.links {
        link.hardware = Some(CARD);
    }
    observed
}

/// A session a concentrator confirmed: `session`, of `BNG-1`.
fn established(session: u16) -> Established {
    Established {
        session: Id::new(session).expect("a session"),
        concentrator: [0x52, 0x54, 0, 0, 0x0f, 1],
        name: "BNG-1".to_owned(),
        larger_payload: false,
        round_trip: Duration::ZERO,
    }
}

/// An engine's reply telling `facts` of its line.
fn line_reply(facts: &[LineFact]) -> Vec<u8> {
    engine_reply(
        &facts
            .iter()
            .map(|fact| json!({ "line": sessions::write(fact) }))
            .collect::<Vec<_>>(),
    )
}

/// The line's call the next engine is made, read as an engine reads it.
fn line_called(hosting: &Hosting) -> (Connection, Serve) {
    let mut engine = hosting.engine();
    let (call, handed) = called(&mut engine);
    let serve = read_serve(&call, handed).expect("a call an engine serves");
    (engine, serve)
}

/// Verifies: REQ-NET-167, REQ-NET-168, REQ-VAULT-138. Technique: scenario.
/// Oracle: specification (decision 0145, items 1 to 3, as amended
/// 2026-12-30; decision 0032, as amended 2026-12-31).
///
/// A session of the plan is dialled by an engine of its own, beside the
/// engine of the link's neighbours: its unit made once, its two packet
/// sockets made on the card and a copy of the unit handed beside its call,
/// and its password, as the keyring answered it, in a sealed memory file
/// last; the call names the line by the card's address, the account and
/// its methods -- never the password.
#[test]
fn a_line_is_dialled_by_an_engine_of_its_own_handed_its_sockets_and_its_unit() {
    let (mut engines, hosting) = lines(&["lan_a"]);
    let now = Instant::now();
    assert_eq!(
        engines.steer(&hardwired(&[("lan_a", 4, true)]), now),
        Heard::default()
    );
    assert_eq!(engines.serving(), [&name("lan_a")]);
    assert_eq!(engines.dialling(), [&name("wan")]);
    assert_eq!(
        *hosting.sockets.borrow(),
        [
            (Slot::Neighbours, 4),
            (Slot::Discovery, 4),
            (Slot::Session, 4)
        ]
    );
    assert_eq!(*hosting.ppp.borrow(), ["unit on lan_a"]);
    engines.read(now);
    let mut neighbours = hosting.engine();
    assert_eq!(called(&mut neighbours).1, 1);
    let mut engine = hosting.engine();
    let (call, handed) = called_with(&mut engine);
    let serve = read_serve(&call, handed.len()).expect("a call an engine serves");
    assert_eq!(serve.link, name("lan_a"));
    assert_eq!(serve.slots, Slot::LINE);
    let [_, _, _, secret] = <[OwnedFd; 4]>::try_from(handed).expect("four slots");
    let mut password = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(secret), &mut password)
        .expect("the secret read");
    assert_eq!(password, PASSWORD);
    assert!(
        !call
            .json()
            .windows(PASSWORD.len())
            .any(|said| said == PASSWORD),
        "the call never carries the password"
    );
    let line = serve.line.expect("the line");
    assert_eq!(
        (
            line.network,
            line.hardware,
            line.account.as_str(),
            line.authentication,
            line.larger_payload,
            line.preferred,
            line.resumed,
        ),
        (
            name("wan"),
            CARD,
            "ISP-user",
            Authentication::Chap,
            false,
            None,
            None
        )
    );
}

/// The call the reconciler asked the keyring on its `nth` connection, as
/// the keyring reads it.
fn keyring_asked(hosting: &Hosting, nth: usize) -> Call {
    let stream = hosting.keyrings.borrow()[nth]
        .try_clone()
        .expect("a copy of the keyring's end");
    let mut keyring = Connection::new(stream, 1 << 16, Descriptors::Refused);
    let Message::Call(call) = received(&mut keyring) else {
        panic!("a reply came where a call was awaited");
    };
    call
}

/// The one message `connection` reads next.
fn received(connection: &mut Connection) -> Message {
    loop {
        if let Some(received) = connection.received().expect("a message") {
            return received.message;
        }
        assert_eq!(connection.fill().expect("read"), Filled::Read, "a message");
    }
}

/// The password the next line's engine is handed at its slot `secret`,
/// read once `engines` sent its call at `now`: none where no engine was
/// started.
fn handed_password(engines: &mut Engines, hosting: &Hosting, now: Instant) -> Option<Vec<u8>> {
    if hosting.engines.borrow().is_empty() {
        return None;
    }
    engines.read(now);
    let mut engine = hosting.engine();
    let (call, handed) = called_with(&mut engine);
    let serve = read_serve(&call, handed.len()).expect("a call an engine serves");
    assert_eq!(serve.slots, Slot::LINE);
    let [_, _, _, secret] = <[OwnedFd; 4]>::try_from(handed).expect("four slots");
    let mut password = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(secret), &mut password)
        .expect("the secret read");
    Some(password)
}

/// Verifies: REQ-VAULT-138. Technique: state-transition. Oracle:
/// specification (decision 0032 as amended 2026-12-31: the engine dials
/// once its secret is answered and not before).
///
/// A line's secret is asked of the keyring by the line's network, and no
/// engine of the line is started -- no unit made, nothing dialled -- while
/// the keyring holds the call; once it answers, the next round starts the
/// engine handed it.
#[test]
fn a_line_is_not_dialled_until_the_keyring_answers_its_secret() {
    let (mut engines, hosting) = lines(&[]);
    hosting.keyring.set(Keyring::Holds);
    let now = Instant::now();
    let kernel = hardwired(&[("lan_a", 4, true)]);
    assert_eq!(engines.steer(&kernel, now), Heard::default());
    let asked = keyring_asked(&hosting, 0);
    assert_eq!(asked.method, secret::METHOD);
    assert_eq!(asked.parameters.get("network"), Some(&json!("wan")));
    assert_eq!(asked.parameters.len(), 1, "{asked:?}");
    assert!(!engines.ready(), "no answer read whole waits");
    let waiting = engines.watched();
    assert_eq!(waiting.len(), 1, "the keyring's connection is waited on");
    assert_eq!(waiting[0].1, PollFlags::IN);
    for _ in 0..3 {
        assert_eq!(engines.read(now), Heard::default());
        assert_eq!(engines.steer(&kernel, now), Heard::default());
    }
    assert!(hosting.engines.borrow().is_empty(), "nothing dialled");
    assert!(hosting.ppp.borrow().is_empty(), "no unit made");
    let keyring = hosting.keyrings.borrow_mut().remove(0);
    common::answer_secret(keyring, PASSWORD);
    assert_eq!(engines.read(now), Heard::default());
    assert_eq!(engines.steer(&kernel, now), Heard::default());
    assert_eq!(
        handed_password(&mut engines, &hosting, now).as_deref(),
        Some(PASSWORD)
    );
    assert_eq!(*hosting.ppp.borrow(), ["unit on lan_a"]);
}

/// Verifies: REQ-VAULT-138. Technique: state-transition. Oracle:
/// specification (decision 0032 as amended 2026-12-31; decision 0136).
///
/// Where the keyring's socket is not there yet, the line waits on a watch
/// of its way -- no clock, no second try until the watch is told --, and
/// asks once it is told: answered, the engine starts.
#[test]
fn a_line_waits_on_the_keyring_s_way_and_asks_once_it_is_told() {
    let (mut engines, hosting) = lines(&[]);
    hosting.keyring.set(Keyring::Absent);
    let now = Instant::now();
    let kernel = hardwired(&[("lan_a", 4, true)]);
    assert_eq!(engines.steer(&kernel, now), Heard::default());
    assert_eq!(hosting.watches.borrow().len(), 1);
    assert_eq!(engines.watched().len(), 1, "the watch is waited on");
    assert_eq!(engines.due(), None, "no clock");
    hosting.keyring.set(Keyring::Answers);
    assert_eq!(engines.read(now), Heard::default());
    assert_eq!(engines.steer(&kernel, now), Heard::default());
    assert!(
        hosting.keyrings.borrow().is_empty(),
        "not asked again untold"
    );
    assert_eq!(handed_password(&mut engines, &hosting, now), None);
    let told = hosting.watches.borrow_mut().remove(0);
    std::io::Write::write_all(&mut std::fs::File::from(told), b"x").expect("told");
    assert_eq!(engines.read(now), Heard::default());
    assert_eq!(engines.steer(&kernel, now), Heard::default());
    assert_eq!(hosting.keyrings.borrow().len(), 1);
    assert_eq!(
        handed_password(&mut engines, &hosting, now).as_deref(),
        Some(PASSWORD)
    );
}

/// Verifies: REQ-VAULT-138. Technique: partition -- each answer that is no
/// secret of the line's. Oracle: specification (decision 0032 as amended
/// 2026-12-31).
///
/// A secret the keyring refuses, or answers as anything but the line's
/// password in one memory file, ends the line's engine as an engine that
/// ends does -- said once as a warning, the line not dialled -- and is
/// asked again after its wait: a device vault whose pool was not there yet
/// may be open by then.
#[test]
fn a_secret_the_keyring_does_not_answer_is_said_and_asked_again_after_its_wait() {
    let memory = || {
        vec![OwnedFd::from(
            atomos_syscall::fs::memfd_sealed(c"a secret", b"a passphrase").expect("sealed"),
        )]
    };
    for (what, answer, handed, reason) in [
        (
            "the keyring's refusal",
            br#"{"error":"de.ts13.atomos.Keyring.Unheld","parameters":{"network":"wan"}}"#.to_vec(),
            Vec::new(),
            "de.ts13.atomos.Keyring.Unheld: wan",
        ),
        (
            "a refusal without a reason",
            br#"{"error":"de.ts13.atomos.Keyring.Unheld"}"#.to_vec(),
            Vec::new(),
            "de.ts13.atomos.Keyring.Unheld",
        ),
        (
            "another secret",
            br#"{"parameters":{"secret":"passphrase"}}"#.to_vec(),
            memory(),
            "the keyring answered no password in one memory file",
        ),
        (
            "no memory file",
            br#"{"parameters":{"secret":"password"}}"#.to_vec(),
            Vec::new(),
            "the keyring answered no password in one memory file",
        ),
        (
            "two memory files",
            br#"{"parameters":{"secret":"password"}}"#.to_vec(),
            memory().into_iter().chain(memory()).collect(),
            "the keyring answered no password in one memory file",
        ),
        (
            "a call",
            br#"{"method":"de.ts13.atomos.Keyring.NetworkSecret"}"#.to_vec(),
            Vec::new(),
            "the keyring sent a call, where it answers",
        ),
    ] {
        let (mut engines, hosting) = lines(&[]);
        hosting.keyring.set(Keyring::Holds);
        let mut now = Instant::now();
        let kernel = hardwired(&[("lan_a", 4, true)]);
        engines.steer(&kernel, now);
        let mut keyring = Connection::new(
            hosting.keyrings.borrow()[0]
                .try_clone()
                .expect("the keyring's end"),
            1 << 16,
            Descriptors::Refused,
        );
        keyring.send(&answer, handed);
        assert!(keyring.flush().expect("sent"), "{what}");
        let refused = engines.read(now);
        assert_eq!(
            warned(&refused),
            format!(
                "the engine of the line wan ended -- the keyring refused its line's secret: \
                 {reason} -- and another is started after waits from 1s to 30s"
            ),
            "{what}"
        );
        assert!(engines.watched().is_empty(), "{what}: nothing waited on");
        assert_eq!(engines.due(), Some(now + FIRST_RESTART), "{what}");
        assert_eq!(engines.steer(&kernel, now), Heard::default(), "{what}");
        assert_eq!(
            hosting.keyrings.borrow().len(),
            1,
            "{what}: not before its wait"
        );
        now += FIRST_RESTART;
        assert_eq!(
            engines.steer(&kernel, now),
            Heard::default(),
            "{what}: said once"
        );
        assert_eq!(hosting.keyrings.borrow().len(), 2, "{what}: asked again");
        assert_eq!(handed_password(&mut engines, &hosting, now), None, "{what}");
    }
}

/// Verifies: REQ-VAULT-138. Technique: state-transition -- a refusal that
/// stands while the keyring runs. Oracle: specification (decision 0032 as
/// amended 2026-12-31; Q-499: a vault shut stays shut until the keyring's
/// next start; the keyring reads its plan once).
///
/// A secret the keyring withholds -- the plan names none, or its vault is
/// shut -- holds the line: said once, the line not dialled and not asked
/// again on any clock, however long it waits; only a change of the
/// keyring's socket, as a keyring started anew makes, asks again.
#[test]
fn a_secret_withheld_while_the_keyring_runs_holds_the_line_until_it_starts_anew() {
    for (error, reason) in [
        (
            br#"{"error":"de.ts13.atomos.Keyring.VaultShut","parameters":{"cause":"shut"}}"#
                .to_vec(),
            format!("{}: shut", secret::VAULT_SHUT),
        ),
        (
            br#"{"error":"de.ts13.atomos.Keyring.NoSecret","parameters":{"network":"wan"}}"#
                .to_vec(),
            format!("{}: wan", secret::NO_SECRET),
        ),
    ] {
        let (mut engines, hosting) = lines(&[]);
        hosting.keyring.set(Keyring::Holds);
        let mut now = Instant::now();
        let kernel = hardwired(&[("lan_a", 4, true)]);
        engines.steer(&kernel, now);
        let mut keyring = Connection::new(
            hosting.keyrings.borrow()[0]
                .try_clone()
                .expect("the keyring's end"),
            1 << 16,
            Descriptors::Refused,
        );
        keyring.send(&error, Vec::new());
        assert!(keyring.flush().expect("sent"), "{reason}");
        let withheld = engines.read(now);
        assert_eq!(withheld.said.len(), 1, "{withheld:?}");
        let ((priority, message, words), link) = &withheld.said[0];
        assert_eq!(*priority, Priority::Warning, "{words}");
        assert_eq!(*message, &NETWORK_MANAGER_LINE_SECRET_WITHHELD, "{words}");
        assert_eq!(*link, name("lan_a"), "{words}");
        assert_eq!(
            *words,
            format!(
                "the keyring withholds the secret of the line wan for as long as it runs: \
                 {reason} -- the line waits, and asks again once the keyring starts anew"
            )
        );
        assert_eq!(engines.due(), None, "{reason}: no clock");
        assert_eq!(engines.watched().len(), 1, "{reason}: the keyring's way");
        hosting.keyring.set(Keyring::Answers);
        now += LAST_RESTART * 4;
        assert_eq!(engines.steer(&kernel, now), Heard::default(), "{reason}");
        assert_eq!(engines.read(now), Heard::default(), "{reason}: said once");
        assert_eq!(hosting.keyrings.borrow().len(), 1, "{reason}: held");
        assert_eq!(handed_password(&mut engines, &hosting, now), None);
        let told = hosting.watches.borrow_mut().remove(0);
        std::io::Write::write_all(&mut std::fs::File::from(told), b"x").expect("told");
        assert_eq!(engines.read(now), Heard::default());
        assert_eq!(engines.steer(&kernel, now), Heard::default());
        assert_eq!(hosting.keyrings.borrow().len(), 2, "{reason}: asked anew");
        assert_eq!(
            handed_password(&mut engines, &hosting, now).as_deref(),
            Some(PASSWORD),
            "{reason}"
        );
    }
}

/// Verifies: REQ-VAULT-138. Technique: state-transition -- the keyring's
/// socket that cannot be watched, at the first ask (it does not listen
/// yet) and after a secret withheld for as long as the keyring runs.
/// Oracle: specification (decision 0032 as amended 2026-12-31; the
/// coordinator's ruling of 2027-01-02 on ordersheld-r36-7: no clock).
///
/// A line whose keyring's socket cannot be watched is held as a refusal
/// that stands holds it: said once as a warning, with no restart due and
/// never asked again on a clock -- only a reconciler started anew asks.
#[test]
fn a_line_whose_keyring_cannot_be_watched_is_held_with_no_clock() {
    for withheld_first in [false, true] {
        let (mut engines, hosting) = lines(&[]);
        let mut now = Instant::now();
        let kernel = hardwired(&[("lan_a", 4, true)]);
        let heard = if withheld_first {
            hosting.keyring.set(Keyring::Holds);
            engines.steer(&kernel, now);
            hosting.keyring.set(Keyring::Unwatched);
            let mut keyring = Connection::new(
                hosting.keyrings.borrow()[0]
                    .try_clone()
                    .expect("the keyring's end"),
                1 << 16,
                Descriptors::Refused,
            );
            keyring.send(
                br#"{"error":"de.ts13.atomos.Keyring.NoSecret"}"#,
                Vec::new(),
            );
            assert!(keyring.flush().expect("sent"));
            engines.read(now)
        } else {
            hosting.keyring.set(Keyring::Unwatched);
            engines.steer(&kernel, now)
        };
        assert_eq!(heard.said.len(), 1, "{withheld_first}: {heard:?}");
        let ((priority, message, words), link) = &heard.said[0];
        assert_eq!(*priority, Priority::Warning, "{words}");
        assert_eq!(*message, &NETWORK_MANAGER_LINE_SECRET_WITHHELD, "{words}");
        assert_eq!(*link, name("lan_a"), "{words}");
        assert!(
            words.starts_with("the keyring's socket cannot be watched for the line wan: ")
                && words
                    .ends_with("the line waits, and asks again once the reconciler starts anew"),
            "{words}"
        );
        assert_eq!(engines.due(), None, "{withheld_first}: no clock");
        let asked = hosting.keyrings.borrow().len();
        hosting.keyring.set(Keyring::Answers);
        now += LAST_RESTART * 4;
        assert_eq!(
            engines.steer(&kernel, now),
            Heard::default(),
            "{withheld_first}"
        );
        assert_eq!(
            engines.read(now),
            Heard::default(),
            "{withheld_first}: said once"
        );
        assert_eq!(
            hosting.keyrings.borrow().len(),
            asked,
            "{withheld_first}: held"
        );
        assert_eq!(handed_password(&mut engines, &hosting, now), None);
    }
}

/// What the test's keyring does with a request it holds.
enum KeyringHeld {
    /// Nothing: it was never held.
    Nothing,
    /// Its end closed, as a keyring that stopped.
    Stopped,
    /// These bytes written on it.
    Wrote(Vec<u8>),
}

/// Verifies: REQ-VAULT-138. Technique: fault-injection -- the keyring
/// stopped mid-request or before the call, an answer that is no message or
/// longer than any answer, and a keyring that cannot be reached for another reason than its
/// socket not listening, at the first try or the second. Oracle:
/// specification (decision 0032 as amended 2026-12-31).
///
/// A request the keyring ends before its answer, or one that cannot be
/// made, ends the line's engine as an engine that ends does: said once as
/// a warning, and asked again after its wait.
#[test]
fn a_keyring_stopped_mid_request_ends_the_line_s_engine_and_it_is_asked_again() {
    let unanswered =
        "the engine of the line wan ended -- the keyring did not answer its line's secret";
    let unasked =
        "the engine of the line wan ended -- the keyring could not be asked for its line's secret";
    for (what, keyring, then, held, said) in [
        (
            "stopped mid-request",
            Keyring::Holds,
            None,
            KeyringHeld::Stopped,
            unanswered,
        ),
        (
            "stopped before the call",
            Keyring::Closed,
            None,
            KeyringHeld::Nothing,
            unanswered,
        ),
        (
            "an answer that is no message",
            Keyring::Holds,
            None,
            KeyringHeld::Wrote(b"no message\0".to_vec()),
            unanswered,
        ),
        (
            "an answer past any answer's length",
            Keyring::Holds,
            None,
            KeyringHeld::Wrote(vec![b'x'; secret::LONGEST_ANSWER + 1]),
            unanswered,
        ),
        (
            "refused to the reconciler",
            Keyring::Broken,
            None,
            KeyringHeld::Nothing,
            unasked,
        ),
        (
            "refused at the second try",
            Keyring::Absent,
            Some(Keyring::Broken),
            KeyringHeld::Nothing,
            unasked,
        ),
    ] {
        let (mut engines, hosting) = lines(&[]);
        hosting.keyring.set(keyring);
        hosting.then.set(then);
        let mut now = Instant::now();
        let kernel = hardwired(&[("lan_a", 4, true)]);
        let mut heard = engines.steer(&kernel, now);
        match held {
            KeyringHeld::Nothing => {}
            KeyringHeld::Stopped => {
                drop(hosting.keyrings.borrow_mut().remove(0));
                heard = engines.read(now);
            }
            KeyringHeld::Wrote(bytes) => {
                let mut end = hosting.keyrings.borrow()[0]
                    .try_clone()
                    .expect("the keyring's end");
                std::io::Write::write_all(&mut end, &bytes).expect("written");
                heard = engines.read(now);
            }
        }
        assert!(warned(&heard).starts_with(said), "{what}: {heard:?}");
        assert_eq!(engines.due(), Some(now + FIRST_RESTART), "{what}");
        hosting.keyring.set(Keyring::Answers);
        assert_eq!(engines.steer(&kernel, now), Heard::default(), "{what}");
        assert_eq!(
            handed_password(&mut engines, &hosting, now),
            None,
            "{what}: not before its wait"
        );
        now += FIRST_RESTART;
        engines.steer(&kernel, now);
        assert_eq!(
            handed_password(&mut engines, &hosting, now).as_deref(),
            Some(PASSWORD),
            "{what}"
        );
    }
}

/// Verifies: REQ-VAULT-138. Technique: state-transition -- the keyring
/// comes up between the reconciler's first try and its watch. Oracle:
/// specification (decision 0032 as amended 2026-12-28 and 2026-12-31: the
/// watch made before the try that follows it).
///
/// A keyring whose socket listens by the second try, made once the way is
/// watched, is asked then and its answer handed at once: nothing waits on
/// a watch that would never be told.
#[test]
fn a_keyring_that_comes_up_between_two_tries_is_asked_at_the_second() {
    let (mut engines, hosting) = lines(&[]);
    hosting.keyring.set(Keyring::Absent);
    hosting.then.set(Some(Keyring::Answers));
    let kernel = hardwired(&[("lan_a", 4, true)]);
    let now = Instant::now();
    assert_eq!(engines.steer(&kernel, now), Heard::default());
    assert_eq!(hosting.watches.borrow().len(), 1, "its way watched");
    assert_eq!(
        handed_password(&mut engines, &hosting, now).as_deref(),
        Some(PASSWORD)
    );
    assert_eq!(
        engines.watched().len(),
        1,
        "the engine's connection alone waited on"
    );
}

/// Verifies: REQ-NET-169, REQ-NET-170. Technique: state-transition.
/// Oracle: specification (decision 0145, items 3 and 5, as amended
/// 2026-12-30).
///
/// What a line's engine tells is carried out on the line's kernel side --
/// the session connected, the MRU set, IPv4 passed -- and an engine that
/// ends leaves the session to the next, which takes it up with the
/// concentrator that carried IP preferred: the unit is never made again.
#[test]
fn a_line_s_session_and_unit_outlive_its_engine_and_the_next_takes_it_up() {
    let (mut engines, hosting) = lines(&[]);
    let mut now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    let told = sent(
        &mut engines,
        &mut engine,
        &line_reply(&[
            LineFact::Discovered(established(7)),
            LineFact::Link {
                mru: 1492,
                mtu: 1492,
            },
            LineFact::Ipv4(Ipv4 {
                local: "203.0.113.9".parse().expect("an address"),
                peer: None,
                name_servers: Vec::new(),
            }),
        ]),
        now,
    );
    assert_eq!(
        told.said,
        [
            (
                (
                    Priority::Info,
                    &NETWORK_MANAGER_LINE_SESSION,
                    "the line wan has the session 0x0007 of the concentrator \"BNG-1\"".to_owned()
                ),
                name("lan_a")
            ),
            (
                (
                    Priority::Info,
                    &NETWORK_MANAGER_LINE_IPV4,
                    "the line wan carries IPv4".to_owned()
                ),
                name("lan_a")
            ),
        ]
    );
    assert_eq!(told.facts, []);
    assert_eq!(
        *hosting.ppp.borrow(),
        [
            "unit on lan_a",
            "connect 0x7 on lan_a",
            "mru 1492",
            "mtu 1492",
            "ipv4 Pass"
        ]
    );
    // The engine ends: the session stays the kernel's.
    drop(engine);
    let ended = engines.read(now);
    assert!(
        warned(&ended).starts_with("the engine of the line wan ended -- its connection ended"),
        "{ended:?}"
    );
    now += FIRST_RESTART;
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (_engine, serve) = line_called(&hosting);
    let line = serve.line.expect("the line");
    assert_eq!(line.resumed, Some(established(7)));
    assert_eq!(line.left_behind, None, "nothing left behind");
    assert_eq!(line.preferred, Some(established(7).concentrator));
    assert_eq!(hosting.ppp.borrow().len(), 5, "nothing asked anew");
}

/// The session 7 of [`established`], left behind for its PADT.
fn session_7_left_behind() -> LeftBehind {
    let session = established(7);
    LeftBehind {
        session: session.session,
        concentrator: session.concentrator,
    }
}

/// Verifies: REQ-NET-171, REQ-NET-170. Technique: fault injection.
/// Oracle: specification (decision 0145, items 3 and 5; quirk Q-6).
///
/// A session the kernel ended while no engine served it -- its
/// concentrator's PADT during the wait before the next engine -- is not
/// taken up: IPv4 dropped, and the next engine dials anew, handed the
/// session to end with its PADT first.
#[test]
fn a_session_the_kernel_ended_between_engines_is_dialled_anew_with_its_padt() {
    let (mut engines, hosting) = lines(&[]);
    let mut now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Discovered(established(7)), carried_ipv4()]),
        now,
    );
    drop(engine);
    engines.read(now);
    hosting.dropped.set(true);
    now += FIRST_RESTART;
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (_engine, serve) = line_called(&hosting);
    let line = serve.line.expect("the line");
    assert_eq!(
        (line.resumed, line.left_behind),
        (None, Some(session_7_left_behind()))
    );
    assert_eq!(
        *hosting.ppp.borrow(),
        [
            "unit on lan_a",
            "connect 0x7 on lan_a",
            "ipv4 Pass",
            "ipv4 Drop"
        ],
        "IPv4 dropped before the next engine dials"
    );
}

/// Verifies: REQ-NET-171. Technique: state transition. Oracle:
/// specification (decision 0145, item 5; quirk Q-6).
///
/// A card that goes down before its line had a session leaves nothing
/// behind: the next engine dials with no PADT to send, and the unit made
/// once is kept.
#[test]
fn a_card_gone_down_before_a_session_leaves_none_behind() {
    let (mut engines, hosting) = lines(&[]);
    let mut now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (_first, _) = line_called(&hosting);
    engines.steer(&hardwired(&[("lan_a", 4, false)]), now);
    now += FIRST_RESTART;
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (_engine, serve) = line_called(&hosting);
    let line = serve.line.expect("the line");
    assert_eq!((line.resumed, line.left_behind), (None, None));
    assert_eq!(*hosting.ppp.borrow(), ["unit on lan_a"], "one unit");
}

/// Verifies: REQ-NET-169, REQ-NET-170. Technique: state-transition.
/// Oracle: specification (decision 0145, item 3).
///
/// A card that goes down ends its session in the kernel: IPv4 dropped, the
/// unit kept, and the engine started once it is up again dials anew.
#[test]
fn a_card_down_drops_the_line_s_ipv4_and_its_next_engine_dials_anew() {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[
            LineFact::Discovered(established(7)),
            LineFact::Ipv4(Ipv4 {
                local: "203.0.113.9".parse().expect("an address"),
                peer: None,
                name_servers: Vec::new(),
            }),
        ]),
        now,
    );
    assert_eq!(
        engines.steer(&hardwired(&[("lan_a", 4, false)]), now),
        Heard::default()
    );
    assert_eq!(engines.dialling(), Vec::<&InterfaceName>::new());
    engines.steer(&hardwired(&[("lan_a", 4, false)]), now);
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (_engine, serve) = line_called(&hosting);
    let line = serve.line.expect("the line");
    assert_eq!(
        (line.resumed, line.left_behind),
        (None, Some(session_7_left_behind())),
        "dialled anew, the lost session ended by its PADT first"
    );
    assert_eq!(
        *hosting.ppp.borrow(),
        [
            "unit on lan_a",
            "connect 0x7 on lan_a",
            "ipv4 Pass",
            "ipv4 Drop"
        ],
        "IPv4 dropped once, and no unit made again"
    );
}

/// Verifies: REQ-NET-169, REQ-NET-170. Technique: state-transition.
/// Oracle: specification (decision 0145, item 3, as amended 2026-12-30).
///
/// A session its engine tells withdrawn -- its concentrator renegotiating
/// it -- has its IPv4 dropped, on the unit the line keeps.
#[test]
fn a_withdrawn_session_drops_ipv4_on_the_unit_the_line_keeps() {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Discovered(established(7)), carried_ipv4()]),
        now,
    );
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Withdrawn]),
        now,
    );
    assert_eq!(
        *hosting.ppp.borrow(),
        [
            "unit on lan_a",
            "connect 0x7 on lan_a",
            "ipv4 Pass",
            "ipv4 Drop"
        ]
    );
}

/// The IPv4 address of a line's tests.
fn carried_ipv4() -> LineFact {
    LineFact::Ipv4(Ipv4 {
        local: "203.0.113.9".parse().expect("an address"),
        peer: None,
        name_servers: Vec::new(),
    })
}

/// Verifies: REQ-NET-170. Technique: fault injection. Oracle:
/// specification (decision 0145, item 3, as amended 2026-12-30; Linux's
/// `pppoe_device_event`).
///
/// A session the kernel ended while its engine went on -- an MTU changed,
/// a quick down and up -- is found at the reconciler's next look: IPv4
/// dropped, the engine ended and said, and the next dials anew on the
/// unit the line keeps.
#[test]
fn a_session_the_kernel_ended_ends_its_engine_and_the_next_dials_anew() {
    let (mut engines, hosting) = lines(&[]);
    let mut now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Discovered(established(7)), carried_ipv4()]),
        now,
    );
    assert_eq!(
        engines.steer(&hardwired(&[("lan_a", 4, true)]), now),
        Heard::default(),
        "the kernel carries it"
    );
    hosting.dropped.set(true);
    let ended = engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    assert!(
        warned(&ended).contains("the kernel ended its line's session"),
        "{ended:?}"
    );
    assert_eq!(engines.dialling(), Vec::<&InterfaceName>::new());
    hosting.dropped.set(false);
    now += FIRST_RESTART;
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (_engine, serve) = line_called(&hosting);
    let line = serve.line.expect("the line");
    assert_eq!(
        (line.resumed, line.left_behind),
        (None, Some(session_7_left_behind()))
    );
    assert_eq!(
        *hosting.ppp.borrow(),
        [
            "unit on lan_a",
            "connect 0x7 on lan_a",
            "ipv4 Pass",
            "ipv4 Drop"
        ]
    );
}

/// Verifies: REQ-NET-170. Technique: fault injection. Oracle:
/// specification (decision 0145, item 3, as amended 2026-12-30).
///
/// IPv4 is never passed by a session the kernel no longer carries: the
/// step refused is said, and ends the engine.
#[test]
fn a_step_the_kernel_refuses_ends_the_line_s_engine() {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Discovered(established(7))]),
        now,
    );
    hosting.dropped.set(true);
    let refused = sent(
        &mut engines,
        &mut engine,
        &line_reply(&[carried_ipv4()]),
        now,
    );
    assert_eq!(refused.said.len(), 2, "{refused:?}");
    let ((_, message, words), link) = &refused.said[0];
    assert_eq!(*message, &NETWORK_MANAGER_LINE_STEP_REFUSED, "{words}");
    assert_eq!(*link, name("lan_a"), "{words}");
    assert!(
        words.contains("the kernel refused the line wan the step"),
        "{refused:?}"
    );
    let ((_, message, words), _) = &refused.said[1];
    assert_eq!(*message, &NETWORK_MANAGER_ENGINE_ENDED, "{words}");
    assert!(
        words.contains("the kernel refused a step of its line"),
        "{refused:?}"
    );
    assert_eq!(engines.dialling(), Vec::<&InterfaceName>::new());
    assert!(
        !hosting.ppp.borrow().iter().any(|call| call == "ipv4 Pass"),
        "{:?}",
        hosting.ppp.borrow()
    );
}

/// Verifies: REQ-NET-169, REQ-NET-170. Technique: state transition.
/// Oracle: specification (decision 0145, item 3, as amended 2026-12-30).
///
/// A card whose hardware address changed is another to its engine: the
/// session over it is lost, IPv4 dropped, and a new engine is served at
/// once with the new address, dialling anew -- the unit kept.
#[test]
fn a_card_that_changed_its_address_is_dialled_anew_from_it() {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Discovered(established(7)), carried_ipv4()]),
        now,
    );
    let mut changed = hardwired(&[("lan_a", 4, true)]);
    changed.links[0].hardware = Some([0x02, 0, 0, 0, 0, 0x02]);
    assert_eq!(engines.steer(&changed, now), Heard::default());
    engines.read(now);
    let (_engine, serve) = line_called(&hosting);
    let line = serve.line.expect("the line");
    assert_eq!(
        (line.hardware, line.resumed, line.left_behind),
        (
            [0x02, 0, 0, 0, 0, 0x02],
            None,
            Some(session_7_left_behind())
        )
    );
    assert_eq!(
        *hosting.ppp.borrow(),
        [
            "unit on lan_a",
            "connect 0x7 on lan_a",
            "ipv4 Pass",
            "ipv4 Drop"
        ]
    );
}

/// Verifies: REQ-NET-810. Technique: partition. Oracle: specification.
///
/// An engine tells facts of what it serves alone: a line's engine that
/// tells a neighbour, and a link's that tells a line's fact, break the
/// interface and are ended.
#[test]
fn an_engine_that_tells_a_fact_of_what_it_does_not_serve_is_ended() {
    let (mut engines, hosting) = lines(&["lan_a"]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let mut neighbours = hosting.engine();
    called(&mut neighbours);
    let (mut line, _) = line_called(&hosting);
    let strayed = sent(
        &mut engines,
        &mut neighbours,
        &line_reply(&[LineFact::Withdrawn]),
        now,
    );
    assert!(
        warned(&strayed).contains("it told a fact of what it does not serve"),
        "{strayed:?}"
    );
    let strayed = sent(
        &mut engines,
        &mut line,
        &engine_reply(&[switch_port(10)]),
        now,
    );
    assert!(
        warned(&strayed).contains("it told a fact of what it does not serve"),
        "{strayed:?}"
    );
    assert_eq!(engines.serving(), Vec::<&InterfaceName>::new());
    assert_eq!(engines.dialling(), Vec::<&InterfaceName>::new());
}

/// Verifies: REQ-NET-168. Technique: fault-injection. Oracle:
/// specification.
///
/// A line that cannot be dialled -- its card without a hardware address,
/// or a kernel without PPP -- starts no engine and says why, as an engine
/// that ends does.
#[test]
fn a_line_that_cannot_be_dialled_starts_no_engine_and_says_why() {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    let unaddressed = engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    assert!(
        warned(&unaddressed).contains("its card has no hardware address"),
        "{unaddressed:?}"
    );
    assert!(hosting.engines.borrow().is_empty());
    let (mut engines, hosting) = lines(&[]);
    hosting.unlined.set(true);
    let unlined = engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    assert!(
        warned(&unlined).contains("its line's unit could not be made"),
        "{unlined:?}"
    );
    assert!(hosting.engines.borrow().is_empty());
    assert_eq!(engines.dialling(), Vec::<&InterfaceName>::new());
}

/// Verifies: REQ-NET-167. Technique: partition, boundary. Oracle:
/// specification (RFC 1661, section 2; RFC 2516, section 4).
///
/// A line's session socket keeps the PPP control protocols alone: run by
/// the kernel on a socket of the test's own, its filter passes a frame
/// whose PPP protocol, behind the 14 bytes of Ethernet and the 6 of PPPoE,
/// is a network control protocol's (`0x8000`, IPCP's `0x8021`) or LCP's
/// (`0xc021`), and drops one of data -- IPv4's `0x0021`, one of the low
/// volume protocols below `0x8000` (`0x7fff`) -- and one too short to hold
/// a protocol.
#[test]
fn a_line_s_session_socket_passes_the_control_protocols_alone() {
    let (sender, receiver) =
        net::socketpair(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a pair");
    net::filter::attach_and_lock(
        &receiver,
        &Filter::new(&session_filter()).expect("a filter the kernel takes"),
    )
    .expect("attached");
    let frame = |protocol: u16| {
        let mut frame = vec![0; 20];
        frame.extend(protocol.to_be_bytes());
        frame.extend([1, 2, 0, 4]);
        frame
    };
    let mut kept = Vec::new();
    for sent in [
        frame(0x0021),
        frame(0xc021),
        frame(0x7fff),
        frame(0x8000),
        vec![0; 21],
        frame(0x8021),
    ] {
        net::send(&sender, &sent).expect("sent");
        let mut buffer = [0; 64];
        if let Ok((taken, _)) = net::recv(&receiver, &mut buffer, RecvFlags::DONTWAIT) {
            kept.push(u16::from_be_bytes([buffer[20], buffer[21]]));
            assert_eq!(taken, sent.len());
        }
    }
    assert_eq!(kept, [0xc021, 0x8000, 0x8021]);
}

/// A line's engine that told `facts`, its first engine on `lan_a` up: the
/// engines, the host, the engine's end.
fn line_that_told(facts: &[LineFact]) -> (Engines, Hosting, Connection) {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(&mut engines, &mut engine, &line_reply(facts), now);
    (engines, hosting, engine)
}

/// The names `hosting`'s store holds.
fn stored(hosting: &Hosting) -> Vec<String> {
    hosting.store.borrow().keys().cloned().collect()
}

/// Verifies: REQ-NET-171. Technique: state transition. Oracle:
/// specification (decision 0145, item 5).
///
/// What systemd's store holds of a line follows it: its unit and its
/// record once its first engine is made its call, its session's socket
/// while a session is connected, and the record anew as it changes.
#[test]
fn a_line_s_unit_session_and_record_are_kept_as_they_change() {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    assert_eq!(stored(&hosting), ["line.wan.record", "line.wan.unit"]);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Discovered(established(7)), carried_ipv4()]),
        now,
    );
    assert_eq!(
        stored(&hosting),
        ["line.wan.record", "line.wan.session", "line.wan.unit"]
    );
    sent(
        &mut engines,
        &mut engine,
        &line_reply(&[LineFact::Ended {
            failure: Failure::Renewed,
            redial: Some(Duration::ZERO),
            age: None,
        }]),
        now,
    );
    assert_eq!(stored(&hosting), ["line.wan.record", "line.wan.unit"]);
    let record = hosting
        .kept()
        .into_iter()
        .find(|(name, _)| name == "line.wan.record");
    let line = kept::read(record.expect("its record").1).expect("read");
    assert_eq!(
        (line.resumed, line.preferred),
        (None, Some(established(7).concentrator)),
        "no session, the concentrator that carried IP preferred"
    );
}

/// Verifies: REQ-NET-171, REQ-NET-173. Technique: state transition.
/// Oracle: specification (decision 0145, items 5 and 6).
///
/// A restart of the reconciler takes up what the store kept: the unit --
/// none made anew --, its IPv4 dropped until the next engine tells it
/// carried, and the session the kernel still carries, which the next
/// engine resumes with the concentrator preferred and nothing left behind.
#[test]
fn a_restart_takes_up_the_unit_and_resumes_the_session_it_kept() {
    let (_engines, hosting, _engine) =
        line_that_told(&[LineFact::Discovered(established(7)), carried_ipv4()]);
    let (mut restarted, after) = lines(&[]);
    let said = restarted.take_up(hosting.kept());
    assert_eq!(
        said,
        [(
            (
                Priority::Info,
                &NETWORK_MANAGER_LINE_TAKEN_UP,
                "the line wan is taken up as a restart kept it: its unit, and its session 0x0007"
                    .to_owned()
            ),
            Some(name("lan_a"))
        )]
    );
    let now = Instant::now();
    restarted.steer(&hardwired(&[("lan_a", 4, true)]), now);
    restarted.read(now);
    let (_engine, serve) = line_called(&after);
    let line = serve.line.expect("the line");
    assert_eq!(
        (line.resumed, line.preferred, line.left_behind),
        (
            Some(established(7)),
            Some(established(7).concentrator),
            None
        )
    );
    assert_eq!(*after.ppp.borrow(), ["unit handed on lan_a", "ipv4 Drop"]);
}

/// Verifies: REQ-NET-171. Technique: fault injection. Oracle:
/// specification (decision 0145, item 5; quirk Q-6).
///
/// A restart that finds the session it kept ended by the kernel, or kept
/// on a card that has another address now, keeps the unit and has the next
/// engine dial anew, the session left behind for its PADT.
#[test]
fn a_restart_that_finds_its_session_gone_dials_anew_with_its_padt() {
    for changed in [false, true] {
        let (_engines, hosting, _engine) =
            line_that_told(&[LineFact::Discovered(established(7)), carried_ipv4()]);
        let (mut restarted, after) = lines(&[]);
        after.dropped.set(!changed);
        let said = restarted.take_up(hosting.kept());
        assert_eq!(said.len(), 1, "{said:?}");
        let mut observed = hardwired(&[("lan_a", 4, true)]);
        if changed {
            observed.links[0].hardware = Some([0x02, 0, 0, 0, 0, 0x02]);
        }
        let now = Instant::now();
        restarted.steer(&observed, now);
        restarted.read(now);
        let (_engine, serve) = line_called(&after);
        let line = serve.line.expect("the line");
        assert_eq!(
            (line.resumed, line.left_behind),
            (None, Some(session_7_left_behind())),
            "changed: {changed}"
        );
        assert!(
            !after
                .ppp
                .borrow()
                .iter()
                .any(|call| call.starts_with("unit on")),
            "no unit made anew"
        );
    }
}

/// Verifies: REQ-NET-171. Technique: fault injection. Oracle:
/// specification (decision 0145, item 5).
///
/// What a restart was handed that is no line of the plan's is let go and
/// taken out of the store, said; a record that does not read takes the
/// unit up without its session, said; a unit that cannot be taken up is
/// said, and a new one made.
#[test]
fn what_a_restart_kept_that_does_not_serve_is_let_go_and_said() {
    let nothing = || OwnedFd::from(std::io::pipe().expect("a pipe").0);
    let (mut restarted, after) = lines(&[]);
    after
        .store
        .borrow_mut()
        .insert("line.gone.unit".to_owned(), nothing());
    let said = restarted.take_up(vec![
        ("line.gone.unit".to_owned(), nothing()),
        ("line.wan.unit".to_owned(), nothing()),
        ("line.wan.record".to_owned(), nothing()),
    ]);
    assert_eq!(said.len(), 3, "{said:?}");
    let ((priority, message, words), link) = &said[0];
    assert_eq!(
        (*priority, *message, link),
        (
            Priority::Warning,
            &NETWORK_MANAGER_LINE_RECORD_UNREAD,
            &Some(name("lan_a"))
        ),
        "{words}"
    );
    assert!(
        words.starts_with("the line wan is taken up without the session a restart kept"),
        "{said:?}"
    );
    assert_eq!(said[1].0.1, &NETWORK_MANAGER_LINE_TAKEN_UP, "{said:?}");
    assert_eq!(
        said[2],
        (
            (
                Priority::Notice,
                &NETWORK_MANAGER_LINE_LET_GO,
                "line.gone.unit, which a restart kept, is no line of the plan's, and is let go"
                    .to_owned()
            ),
            None
        )
    );
    assert!(stored(&after).is_empty(), "taken out of the store");
    let (mut unmade, hosting) = lines(&[]);
    hosting.unlined.set(true);
    let said = unmade.take_up(vec![("line.wan.unit".to_owned(), nothing())]);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (said[0].0.0, said[0].0.1, &said[0].1),
        (
            Priority::Warning,
            &NETWORK_MANAGER_LINE_UNIT_MADE_ANEW,
            &Some(name("lan_a"))
        ),
        "{said:?}"
    );
    // A line of the plan's with nothing kept, and a stray whose removal
    // systemd's socket does not take: the stray let go and the failure
    // said.
    let (mut stray, hosting) = lines(&[]);
    hosting.unkept.set(true);
    let said = stray.take_up(vec![("line.gone.unit".to_owned(), nothing())]);
    assert_eq!(said.len(), 2, "{said:?}");
    assert_eq!(
        (said[1].0.0, said[1].0.1, &said[1].1),
        (Priority::Warning, &NETWORK_MANAGER_LINE_NOT_KEPT, &None),
        "{said:?}"
    );
}

/// Verifies: REQ-NET-171. Technique: fault-injection -- systemd's
/// notification socket out of reach. Oracle: specification (decision 0145,
/// item 5): what cannot be kept is said, and the line goes on without it.
///
/// A line whose unit, session and record systemd's store does not take
/// warns of each, and keeps nothing.
#[test]
fn what_systemd_s_store_does_not_take_of_a_line_is_said() {
    let (mut engines, hosting) = lines(&[]);
    hosting.unkept.set(true);
    let heard = engines.steer(&hardwired(&[("lan_a", 4, true)]), Instant::now());
    let warned = heard
        .said
        .iter()
        .filter(|((priority, message, said), link)| {
            *priority == Priority::Warning
                && *message == &NETWORK_MANAGER_LINE_NOT_KEPT
                && *link == name("lan_a")
                && said.starts_with("what the line wan keeps across a restart could not be kept")
        })
        .count();
    assert_eq!(warned, 3, "its unit, session and record: {:?}", heard.said);
    assert!(stored(&hosting).is_empty(), "{:?}", stored(&hosting));
}

/// Verifies: REQ-NET-169. Technique: partition -- a notice, and a session
/// ended with no redial. Oracle: specification (decision 0145, item 4).
///
/// What a line's engine notes is said as it is, and a session that ended
/// for good is said not to be dialled again.
#[test]
fn a_line_s_notice_and_a_session_not_dialled_again_are_said() {
    let (mut engines, hosting) = lines(&[]);
    let now = Instant::now();
    engines.steer(&hardwired(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let (mut engine, _) = line_called(&hosting);
    let heard = sent(
        &mut engines,
        &mut engine,
        &line_reply(&[
            LineFact::Discovered(established(7)),
            LineFact::Noted(atomos_network_pppoe::Notice::Ipv6Offered),
            LineFact::Ended {
                failure: Failure::Stopped,
                redial: None,
                age: None,
            },
        ]),
        now,
    );
    for said in [
        (
            Priority::Info,
            &NETWORK_MANAGER_LINE_NOTICE,
            "the line wan: Ipv6Offered",
        ),
        (
            Priority::Notice,
            &NETWORK_MANAGER_LINE_SESSION_ENDED,
            "the line wan's session ended (Stopped); not dialled again",
        ),
    ] {
        assert!(
            heard
                .said
                .contains(&((said.0, said.1, said.2.to_owned()), name("lan_a"))),
            "{said:?} in {:?}",
            heard.said
        );
    }
}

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
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_ENGINE_ENDED, NETWORK_MANAGER_ENGINE_SERVES,
};
use atomos_json::{Map, Value, json};
use atomos_netlink::OperationalState;
use atomos_netlink::route::{KernelKind, KernelLink, Observed};
use atomos_network_manager::control::Fact;
use atomos_network_manager::engine::interface::REFUSED;
use atomos_network_manager::engine::interface::SERVE;
use atomos_network_manager::engine::slot::Slot;
use atomos_network_manager::hosting::reply::{
    Broken, LONGEST_REASON, LONGEST_SHOWN, MOST_FACTS, Neighbour, NeighbourKey, Told, read,
};
use atomos_network_manager::hosting::{
    Engines, FIRST_RESTART, Heard, LAST_RESTART, LONGEST_REPLY, MOST_A_TRANSACTION, PACE,
    lldp_filter,
};
use atomos_network_plan::InterfaceName;
use atomos_syscall::event::PollFlags;
use atomos_syscall::net::filter::Filter;
use atomos_varlink::connection::{Connection, Filled};
use atomos_varlink::message::{Call, Message, Reply};
use proptest::prelude::{prop, proptest};

use common::{Hosting, called, engine_reply, name, switch_port, switch_port_gone};

/// The kernel holding `links`, each by its name, index and whether it is
/// up.
fn kernel(links: &[(&str, u32, bool)]) -> Observed {
    Observed {
        links: links
            .iter()
            .map(|(name, index, up)| KernelLink {
                index: *index,
                name: (*name).to_owned(),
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
                permanent_address: None,
                framing: atomos_netlink::route::Framing::Ethernet,
                xdp: None,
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
    // Served as long as the bound: the waits begin anew.
    now += LAST_RESTART;
    drop(engine);
    let ended = engines.read(now);
    warned(&ended);
    assert_eq!(engines.due(), Some(now + FIRST_RESTART));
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

/// Verifies: REQ-NET-810. Technique: boundary. Oracle: specification.
///
/// The most one hand-over of a link brings is [`MOST_A_TRANSACTION`]:
/// every neighbour the model holds of it gone, and as many others
/// present -- the engine's whole table changed within a pace.
#[test]
fn a_link_s_hand_over_brings_at_most_its_table_gone_and_another_present() {
    let (mut engines, hosting) = engines(&["lan_a"]);
    let now = Instant::now();
    engines.steer(&kernel(&[("lan_a", 4, true)]), now);
    engines.read(now);
    let mut engine = hosting.engine();
    called(&mut engine);
    let table: Vec<Value> = (0..32).map(switch_port).collect();
    assert_eq!(
        sent(&mut engines, &mut engine, &engine_reply(&table), now)
            .facts
            .len(),
        32
    );
    let gone: Vec<Value> = (0..32).map(switch_port_gone).collect();
    let others: Vec<Value> = (32..64).map(switch_port).collect();
    sent(&mut engines, &mut engine, &engine_reply(&gone), now);
    sent(&mut engines, &mut engine, &engine_reply(&others), now);
    let handed = engines.read(now + PACE);
    assert_eq!(handed.facts.len(), MOST_A_TRANSACTION);
    assert_eq!(
        handed
            .facts
            .iter()
            .filter(|fact| matches!(fact, Fact::NeighbourGone { .. }))
            .count(),
        MOST_A_TRANSACTION / 2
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
/// The LLDP socket's filter is one the kernel's checker takes: eight
/// instructions, every jump within them, its last an answer.
#[test]
fn the_lldp_socket_s_filter_is_a_program_the_kernel_takes() {
    let program = lldp_filter();
    assert_eq!(program.len(), 8);
    assert!(Filter::new(&program).is_ok());
}

/// Verifies: REQ-NET-809. Technique: partition -- a socket that listens,
/// and none. Oracle: unix(7), a stream socket connected by its path.
///
/// The machine's host reaches the engines' socket where it listens, and
/// says why where nothing does.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_machine_s_host_connects_to_the_engines_socket_where_it_listens() {
    use atomos_network_manager::hosting::{Host as _, Machine};
    let directory = tempfile::tempdir().expect("a directory");
    let socket = directory.path().join("engine");
    let mut machine = Machine {
        socket: socket.clone(),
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
/// gone --, its refusal of a call, and a reply naming an identifier in
/// upper case beside one that ends the stream.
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
}

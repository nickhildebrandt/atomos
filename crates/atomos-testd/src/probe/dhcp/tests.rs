// SPDX-License-Identifier: Apache-2.0

//! The tests of the prober's DHCP server and of how it hands, defends and
//! names its leases: a module of its own beside `dhcp` so that neither file
//! is longer than the rule's bound (C-LENGTH-1).

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;

use atomos_testkit::timeout::Timeout;

use super::{
    ASKED_EVERY, BOUND, Exchange, HANDED_TO, Lease, NAMED_WITHIN, defended_beside,
    defended_on_the_wire, exchanged, exchanged_within, handed_within, heard, name_kept,
    name_refused, range_of, scripts, server_in, told_apart,
};
use crate::answer::{Answer, output_within, value};

/// Verifies: M0.268 (a passing claim keeps its evidence), `leased` and
/// `not-leased`. Technique: decision table of whether an address should
/// be handed within the range and what was handed -- one inside, one
/// outside, none -- at the range's bounds, and a client that was not
/// asked. Oracle: docs/boot/testd.md ("What it says") -- a held answer
/// carries the address handed, or that none was; a failed one says what
/// was handed and where it stands to the range.
#[test]
fn an_address_handed_is_said_and_held_to_the_range_it_should_be_within() {
    let within = "192.168.10.100-192.168.10.200";
    let inside = range_of(within).expect("a range");
    let at = |handed, should| handed_within("lan", (within, &*inside), handed, should);
    let first = Some(std::net::Ipv4Addr::new(192, 168, 10, 100));
    let past = Some(std::net::Ipv4Addr::new(192, 168, 10, 201));
    assert_eq!(at(Ok(first), true), Answer::Ok(value("192.168.10.100")));
    assert_eq!(at(Ok(past), false), Answer::Ok(value("192.168.10.201")));
    assert_eq!(at(Ok(None), false), Answer::Ok(value("no address handed")));
    assert_eq!(
        at(Ok(past), true),
        Answer::Failed(
            "lan hands a client 192.168.10.201, not within 192.168.10.100-192.168.10.200"
                .to_owned()
        )
    );
    assert_eq!(
        at(Ok(first), false),
        Answer::Failed(
            "lan hands a client 192.168.10.100, within 192.168.10.100-192.168.10.200".to_owned()
        )
    );
    assert_eq!(
        at(Ok(None), true),
        Answer::Failed("nothing hands a client an address on lan".to_owned())
    );
    assert_eq!(
        at(Err("the DHCP client did not end".to_owned()), true),
        Answer::Failed("not asked: the DHCP client did not end".to_owned())
    );
}

/// Verifies: M0.268 (a passing claim keeps its evidence), `apart`.
/// Technique: equivalence partitions of the router's two names -- two
/// apart, the same, one or both none. Oracle: docs/boot/testd.md ("What
/// it says") -- a held answer carries both addresses with their names; a
/// failed one says what the router answered for each.
#[test]
fn two_devices_named_apart_are_said_with_both_names() {
    let target = std::net::Ipv4Addr::new(192, 168, 10, 30);
    let other = std::net::Ipv4Addr::new(192, 168, 10, 31);
    let named = |one: Option<&str>, another: Option<&str>| {
        told_apart(
            (target, other),
            "192.168.10.1",
            (one.map(str::to_owned), another.map(str::to_owned)),
        )
    };
    assert_eq!(
        named(Some("gw01.lan"), Some("gw02.lan")),
        Answer::Ok(value(
            "192.168.10.30 is named gw01.lan, 192.168.10.31 gw02.lan"
        ))
    );
    assert_eq!(
        named(Some("gw01.lan"), Some("gw01.lan")),
        Answer::Failed(
            "192.168.10.1 answers both devices, 192.168.10.30 and 192.168.10.31, as gw01.lan"
                .to_owned()
        )
    );
    assert_eq!(
        named(Some("gw01.lan"), None),
        Answer::Failed(
            "192.168.10.1 answers 192.168.10.30 as gw01.lan and 192.168.10.31 as nothing: a \
                 name is one lease's, and the device that asked for it second is given none"
                .to_owned()
        )
    );
    assert_eq!(
        named(None, None),
        Answer::Failed(
            "192.168.10.1 answers 192.168.10.30 as nothing and 192.168.10.31 as nothing: a \
                 name is one lease's, and the device that asked for it second is given none"
                .to_owned()
        )
    );
}

/// What `dig` prints of an answer of `addresses` for `name` -- none,
/// and the name is nobody's.
fn dug_out(name: &str, addresses: &[&str]) -> String {
    let status = if addresses.is_empty() {
        "NXDOMAIN"
    } else {
        "NOERROR"
    };
    let mut out =
        format!(";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n;; flags: qr rd ra;\n");
    if !addresses.is_empty() {
        out.push_str(";; ANSWER SECTION:\n");
        for address in addresses {
            let _ = writeln!(out, "{name}.\t300\tIN\tA\t{address}");
        }
    }
    out
}

/// A stand-in for what the prober runs, as the router of `192.0.2.0/24`
/// answers it: each client of the prober's handed `.150` and on, the
/// resolver answering by `answers` -- each time asked, what it
/// answers -- and nothing there to take away before a client is made.
/// What it was asked, in order.
struct World {
    asked: std::cell::RefCell<Vec<String>>,
    answers: Vec<Vec<&'static str>>,
    refusing: Option<&'static str>,
}

impl World {
    fn new(answers: Vec<Vec<&'static str>>) -> Self {
        Self {
            asked: std::cell::RefCell::new(Vec::new()),
            answers,
            refusing: None,
        }
    }

    fn run(&self, argv: &[&str]) -> Result<String, String> {
        let line = argv.join(" ");
        self.asked.borrow_mut().push(line.clone());
        if self.refusing.is_some_and(|refused| line.contains(refused)) {
            return Err(format!("{line}: refused"));
        }
        match argv {
            ["ip", "netns", "del", ..] | ["ip", "-n", _, "link", "del", ..] => {
                Err("Cannot find device".to_owned())
            }
            ["ip", "-n", namespace, .., "address", "show", "dev", card] => {
                // The client of hardware address `...:4e:01` -- its
                // namespace named by it -- at .150, and on.
                let last = u8::from_str_radix(&namespace[namespace.len() - 2..], 16).unwrap_or(1);
                let at = 149 + u16::from(last);
                Ok(format!(
                    "5: {card}    inet 192.0.2.{at}/24 brd 192.0.2.255 scope global {card}\n"
                ))
            }
            [.., "dig", _, _, _, name, "A"] => {
                let asked = self
                    .asked
                    .borrow()
                    .iter()
                    .filter(|line| line.contains(" dig "))
                    .count();
                let answered = self
                    .answers
                    .get(asked - 1)
                    .or(self.answers.last())
                    .cloned()
                    .unwrap_or_default();
                Ok(dug_out(name, &answered))
            }
            _ => Ok(String::new()),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.borrow().clone()
    }
}

const FIRST: &str = "02:00:00:00:4e:01";
const SECOND: &str = "02:00:00:00:4e:02";

fn asked_of(world: &World, name: &str, asking: &[&str]) -> (Answer, Vec<std::time::Duration>) {
    let waited = std::cell::RefCell::new(Vec::new());
    let answer = name_refused(
        ("probe1", "192.0.2.1".parse().expect("an address")),
        name,
        asking,
        (&|argv: &[&str]| world.run(argv), &|pause| {
            waited.borrow_mut().push(pause);
        }),
    );
    (answer, waited.into_inner())
}

#[test]
fn a_client_asking_for_a_name_nobody_may_take_is_not_given_it_and_gives_its_lease_back() {
    // Asked from a card of the second address, in a namespace of its
    // own beside the wire, after whatever a run before left is taken
    // away; the name asked of the router after the service that names
    // leases has had its time; the lease given back, the client taken
    // away.
    let world = World::new(vec![vec!["192.0.2.80"]]);
    let (answer, waited) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
    assert_eq!(
        answer,
        Answer::Ok(value("wpad.lan.example.org is answered with 192.0.2.80"))
    );
    assert_eq!(waited, [NAMED_WITHIN]);
    let bound = format!("{}/bound", super::RUN);
    assert_eq!(
        world.asked(),
        [
            "ip -n probe1-ask020000004e02 link del wire".to_owned(),
            "ip netns del probe1-ask020000004e02".to_owned(),
            "ip -n probe1 link del ask020000004e02".to_owned(),
            "ip netns add probe1-ask020000004e02".to_owned(),
            format!(
                "ip -n probe1 link add link wire name ask020000004e02 address {SECOND} type macvlan mode bridge"
            ),
            "ip -n probe1 link set ask020000004e02 netns probe1-ask020000004e02".to_owned(),
            "ip -n probe1-ask020000004e02 link set ask020000004e02 name wire".to_owned(),
            "ip -n probe1-ask020000004e02 link set wire up".to_owned(),
            format!(
                "ip netns exec probe1-ask020000004e02 busybox udhcpc -i wire -n -q -f -a450 -A 10 -t 3 -T 2 -x hostname:wpad -s {bound}"
            ),
            "ip -n probe1-ask020000004e02 -4 -o address show dev wire".to_owned(),
            "ip netns exec probe1 dig +time=2 +tries=2 @192.0.2.1 wpad.lan.example.org A"
                .to_owned(),
            format!(
                "ip netns exec probe1-ask020000004e02 busybox udhcpc -i wire -n -q -f -a450 -A 10 -R -t 3 -T 2 -x hostname:wpad -s {bound}"
            ),
            "ip -n probe1-ask020000004e02 link del wire".to_owned(),
            "ip netns del probe1-ask020000004e02".to_owned(),
            "ip -n probe1 link del ask020000004e02".to_owned(),
        ]
    );
    // Given it after all: said, with the address it was given at.
    let world = World::new(vec![vec!["192.0.2.80", "192.0.2.151"]]);
    let (answer, _) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
    assert_eq!(
        answer,
        Answer::Failed(
            "wpad.lan.example.org is given to a client that asked for it, at 192.0.2.151: \
                 192.0.2.1 answers 192.0.2.80, 192.0.2.151"
                .to_owned()
        )
    );
}

const KEEPING: &str = "02:00:00:00:4e:06";

/// What `name_kept` says of `world`, and the pauses it took.
fn kept_in(world: &World) -> (Answer, Vec<std::time::Duration>) {
    let waited = std::cell::RefCell::new(Vec::new());
    let answer = name_kept(
        ("probe1", "192.0.2.1".parse().expect("an address")),
        "atomos-reloaded.lan.example.org",
        KEEPING,
        (&|argv: &[&str]| world.run(argv), &|pause| {
            waited.borrow_mut().push(pause);
        }),
    );
    (answer, waited.into_inner())
}

#[test]
fn a_name_kept_is_given_to_the_client_that_asked_and_its_lease_is_not_given_back() {
    // Requirement: networks:lease_names_reloaded (decision 0076) -- the
    // prober's half: a client of its own address asks for the label,
    // holds once the router answers the name with its address, and
    // keeps the lease for the machine's reload after.
    // Technique: a stand-in router that names the lease on the second
    // question. Oracle: docs/boot/testd.md, `names-reloaded`.
    let world = World::new(vec![vec![], vec!["192.0.2.155"]]);
    let (answer, waited) = kept_in(&world);
    assert_eq!(
        answer,
        Answer::Measured(
            "atomos-reloaded.lan.example.org is answered with 192.0.2.155, which keeps it"
                .to_owned()
        )
    );
    assert_eq!(waited, [ASKED_EVERY]);
    let bound = format!("{}/bound", super::RUN);
    assert_eq!(
            world.asked(),
            [
                "ip -n probe1-ask020000004e06 link del wire".to_owned(),
                "ip netns del probe1-ask020000004e06".to_owned(),
                "ip -n probe1 link del ask020000004e06".to_owned(),
                "ip netns add probe1-ask020000004e06".to_owned(),
                format!(
                    "ip -n probe1 link add link wire name ask020000004e06 address {KEEPING} type macvlan mode bridge"
                ),
                "ip -n probe1 link set ask020000004e06 netns probe1-ask020000004e06".to_owned(),
                "ip -n probe1-ask020000004e06 link set ask020000004e06 name wire".to_owned(),
                "ip -n probe1-ask020000004e06 link set wire up".to_owned(),
                format!(
                    "ip netns exec probe1-ask020000004e06 busybox udhcpc -i wire -n -q -f -a450 -A 10 -t 3 -T 2 -x hostname:atomos-reloaded -s {bound}"
                ),
                "ip -n probe1-ask020000004e06 -4 -o address show dev wire".to_owned(),
                "ip netns exec probe1 dig +time=2 +tries=2 @192.0.2.1 atomos-reloaded.lan.example.org A"
                    .to_owned(),
                "ip netns exec probe1 dig +time=2 +tries=2 @192.0.2.1 atomos-reloaded.lan.example.org A"
                    .to_owned(),
            ]
        );
}

#[test]
fn a_name_kept_that_is_never_given_or_a_client_not_leased_is_said_so() {
    // Requirement: networks:lease_names_reloaded -- a client the router
    // never names fails the prober's half, and one handed no address is
    // not asked. Technique: stand-ins that never answer the name, and
    // that refuse the DHCP client. Oracle: docs/boot/testd.md.
    let world = World::new(vec![vec!["192.0.2.80"]]);
    let (answer, waited) = kept_in(&world);
    assert_eq!(
        answer,
        Answer::Failed(
            "atomos-reloaded.lan.example.org is not given to the client that asked for it, \
                 at 192.0.2.155, within 15 s: 192.0.2.1 answers 192.0.2.80"
                .to_owned()
        )
    );
    assert_eq!(waited.len(), 15);
    let mut world = World::new(vec![vec![]]);
    world.refusing = Some("udhcpc -i wire");
    let (answer, waited) = kept_in(&world);
    assert!(
        matches!(&answer, Answer::Failed(why) if why.starts_with("not asked: ip netns exec probe1-ask020000004e06")),
        "{answer:?}"
    );
    assert!(waited.is_empty(), "{waited:?}");
}

#[test]
fn a_name_held_is_kept_by_the_first_client_to_ask_and_not_given_to_the_second() {
    // The first client given the name, asked again each second until it
    // is -- then the second asking, and the first keeping it.
    let world = World::new(vec![vec![], vec!["192.0.2.150"], vec!["192.0.2.150"]]);
    let (answer, waited) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
    assert_eq!(
        answer,
        Answer::Ok(value(
            "atomos-prober.example.org is answered with 192.0.2.150"
        ))
    );
    assert_eq!(waited, [ASKED_EVERY, NAMED_WITHIN]);
    let asked = world.asked();
    let given_back: Vec<&String> = asked.iter().filter(|line| line.contains(" -R ")).collect();
    assert_eq!(given_back.len(), 2, "both leases given back: {asked:?}");
    assert!(
        asked
            .iter()
            .any(|line| line.contains(&format!("name ask020000004e01 address {FIRST} ")))
    );

    // Taken by the second: said.
    let world = World::new(vec![vec!["192.0.2.150"], vec!["192.0.2.151"]]);
    let (answer, _) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
    assert_eq!(
        answer,
        Answer::Failed(
            "atomos-prober.example.org is answered with 192.0.2.151, and not with \
                 192.0.2.150 alone: the client that asked for it first keeps it while its lease \
                 lasts, and 192.0.2.151 asked second"
                .to_owned()
        )
    );

    // Never given to the first: said once its time is out.
    let world = World::new(vec![vec![]]);
    let (answer, waited) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
    assert_eq!(
        answer,
        Answer::Failed(
            "atomos-prober.example.org is not given to the first client to ask for it, at \
                 192.0.2.150, within 15 s: 192.0.2.1 answers nothing"
                .to_owned()
        )
    );
    assert_eq!(waited.len(), 15);
}

#[test]
fn a_client_not_made_or_a_resolver_not_answering_is_not_the_router_s_answer() {
    // A namespace not made: not asked, and what was made taken away.
    let mut world = World::new(vec![vec![]]);
    world.refusing = Some("netns add");
    let (answer, _) = asked_of(&world, "wpad.example.org", &[SECOND]);
    assert_eq!(
        answer,
        Answer::Failed("not asked: ip netns add probe1-ask020000004e02: refused".to_owned())
    );
    assert_eq!(
        world.asked().last().map(String::as_str),
        Some("ip -n probe1 link del ask020000004e02")
    );
    // Handed no address, for the first or the second.
    for asking in [&[FIRST, SECOND][..], &[SECOND][..]] {
        let mut world = World::new(vec![vec![]]);
        world.refusing = Some("udhcpc -i wire");
        let (answer, _) = asked_of(&world, "wpad.example.org", asking);
        assert!(
            matches!(&answer, Answer::Failed(why) if why.starts_with("not asked: ip netns exec probe1-ask")),
            "{answer:?}"
        );
    }
    // A card that shows no address.
    let mut world = World::new(vec![vec![]]);
    world.refusing = None;
    let shown = |argv: &[&str]| {
        if argv.ends_with(&["dev", "wire"]) && argv.contains(&"show") {
            return Ok(String::new());
        }
        world.run(argv)
    };
    let answer = name_refused(
        ("probe1", "192.0.2.1".parse().expect("an address")),
        "wpad.example.org",
        &[SECOND],
        (&shown, &|_| {}),
    );
    assert_eq!(
        answer,
        Answer::Failed("not asked: ask020000004e02 was handed no address".to_owned())
    );
    // The resolver not answering, at first or at last.
    for (asking, after) in [
        (&[FIRST, SECOND][..], 0),
        (&[FIRST, SECOND][..], 1),
        (&[SECOND][..], 0),
    ] {
        let calls = std::cell::Cell::new(0);
        let silent = |argv: &[&str]| {
            if argv.contains(&"dig") {
                calls.set(calls.get() + 1);
                if calls.get() > after {
                    return Ok(";; connection timed out; no servers could be reached\n".to_owned());
                }
                return Ok(dug_out("wpad.example.org", &["192.0.2.150"]));
            }
            world.run(argv)
        };
        let answer = name_refused(
            ("probe1", "192.0.2.1".parse().expect("an address")),
            "wpad.example.org",
            asking,
            (&silent, &|_| {}),
        );
        assert_eq!(
            answer,
            Answer::Failed(
                "not asked: the resolver at 192.0.2.1 did not answer wpad.example.org".to_owned()
            ),
            "{asking:?} {after}"
        );
    }
    // Nothing to ask from.
    let world = World::new(vec![vec![]]);
    let (answer, _) = asked_of(&world, "wpad.example.org", &[]);
    assert_eq!(
        answer,
        Answer::Failed("not asked: [] is no hardware address to ask from".to_owned())
    );
    assert_eq!(world.asked(), Vec::<String>::new());
}

/// A stand-in for the kernel's cards beside a wire, as `ip` changes them:
/// each card by its namespace and name, with its hardware address and
/// whether it is up. A card is brought up only where no other card up
/// holds its address (`macvlan_open`, `EADDRINUSE`); a namespace's name
/// removed leaves the cards in it as they were, held by the kernel until
/// its own worker takes them away later (`cleanup_net`), which the
/// stand-in never does -- the moment a client made next meets. A card
/// made with no address is given one of its own, as the kernel gives
/// the defender's; the defender's filter, its settings and its address
/// change nothing here.
#[derive(Default)]
struct Cards {
    held: std::cell::RefCell<Vec<Card>>,
    given: std::cell::Cell<u8>,
}

/// A card of [`Cards`]: its namespace, or none once that namespace's
/// name is gone; its name there; its hardware address; whether it is up.
struct Card {
    namespace: Option<String>,
    name: String,
    hardware: String,
    up: bool,
}

impl Cards {
    fn run(&self, argv: &[&str]) -> Result<String, String> {
        let mut held = self.held.borrow_mut();
        let at = |held: &[Card], namespace: &str, name: &str| {
            held.iter()
                .position(|card| card.namespace.as_deref() == Some(namespace) && card.name == name)
        };
        let missing = || Err("Cannot find device".to_owned());
        match argv {
            ["ip", "netns", "del", namespace] => {
                for card in held.iter_mut() {
                    if card.namespace.as_deref() == Some(*namespace) {
                        card.namespace = None;
                    }
                }
            }
            [
                "ip",
                "-n",
                namespace,
                "link",
                "add",
                "link",
                "wire",
                "name",
                name,
                rest @ ..,
            ] => {
                let hardware = if let ["address", hardware, ..] = rest {
                    (*hardware).to_owned()
                } else {
                    self.given.set(self.given.get() + 1);
                    format!("7e:00:00:00:00:{:02x}", self.given.get())
                };
                held.push(Card {
                    namespace: Some((*namespace).to_owned()),
                    name: (*name).to_owned(),
                    hardware,
                    up: false,
                });
            }
            ["ip", "-n", namespace, "-o", "link", "show", name] => {
                let Some(index) = at(&held, namespace, name) else {
                    return missing();
                };
                return Ok(format!("{name}@wire: link/ether {}", held[index].hardware));
            }
            ["ip", "netns", "add", _]
            | ["tc", ..]
            | ["ip", "netns", "exec", _, _, "set-kernel-setting", ..]
            | ["ip", "-n", _, "address", "add", ..] => {}
            ["ip", "-n", namespace, "link", "set", name, "netns", into] => {
                let Some(index) = at(&held, namespace, name) else {
                    return missing();
                };
                held[index].namespace = Some((*into).to_owned());
            }
            ["ip", "-n", namespace, "link", "set", name, "name", renamed] => {
                let Some(index) = at(&held, namespace, name) else {
                    return missing();
                };
                (*renamed).clone_into(&mut held[index].name);
            }
            ["ip", "-n", namespace, "link", "set", name, "up"] => {
                let Some(index) = at(&held, namespace, name) else {
                    return missing();
                };
                let hardware = held[index].hardware.clone();
                if held.iter().any(|card| card.up && card.hardware == hardware) {
                    return Err("RTNETLINK answers: Address already in use".to_owned());
                }
                held[index].up = true;
            }
            ["ip", "-n", namespace, "link", "del", name] => {
                let Some(index) = at(&held, namespace, name) else {
                    return missing();
                };
                held.remove(index);
            }
            _ => return Err(format!("{} is no command of the stand-in", argv.join(" "))),
        }
        Ok(String::new())
    }

    /// The hardware addresses of the cards the kernel still holds.
    fn holding(&self) -> Vec<String> {
        self.held
            .borrow()
            .iter()
            .map(|card| card.hardware.clone())
            .collect()
    }
}

/// Verifies: REQ-TEST-869. Technique: state-transition, fault-injection. Oracle: specification.
///
/// The flood claims' client, made, taken away and made again on the
/// same wire, claim after claim, with the kernel's own order of things:
/// each client comes up, and none of its cards is left holding its
/// address. QA's effect of 2026-12-27 on line K found the second refused,
/// "link set wire up: RTNETLINK answers: Address already in use", where
/// the client's namespace was taken away with its card still in it.
#[test]
fn a_client_taken_away_leaves_its_address_free_for_the_next_one_of_it() {
    let cards = Cards::default();
    let runner = |argv: &[&str]| cards.run(argv);
    for _ in 0..3 {
        let (client, made) = super::client("probe0", FIRST, &runner);
        assert_eq!(made, Ok(()));
        assert_eq!(cards.holding(), [FIRST]);
        super::left_nothing("probe0", &client, &runner);
        assert_eq!(cards.holding(), Vec::<String>::new());
    }
    // A card its namespace was refused: taken away beside the wire,
    // where it was made.
    let unmoved = |argv: &[&str]| {
        if argv.get(6) == Some(&"netns") {
            return Err("RTNETLINK answers: Operation not permitted".to_owned());
        }
        cards.run(argv)
    };
    let (client, made) = super::client("probe0", SECOND, &unmoved);
    assert_eq!(
        made,
        Err("RTNETLINK answers: Operation not permitted".to_owned())
    );
    assert_eq!(cards.holding(), [SECOND]);
    super::left_nothing("probe0", &client, &unmoved);
    assert_eq!(cards.holding(), Vec::<String>::new());
}

/// Verifies: REQ-TEST-869. Technique: state-transition, fault-injection. Oracle: specification.
///
/// The defender made again, as each round of the prober's makes it: the
/// card of the round before is gone before the filter that kept its
/// answers off the wire is, and one defender alone holds the wire's
/// address.
#[test]
fn a_defender_made_again_leaves_none_of_the_round_before_unfiltered() {
    let cards = Cards::default();
    let at_the_filter = std::cell::RefCell::new(Vec::new());
    let runner = |argv: &[&str]| {
        if argv.starts_with(&["tc", "-n", "probe1", "qdisc", "del"]) {
            at_the_filter.borrow_mut().push(cards.holding());
        }
        cards.run(argv)
    };
    let own = "192.0.2.151".parse().expect("an address");
    for round in 1..=3 {
        defended_beside("probe1", own, &runner).expect("made");
        assert_eq!(cards.holding(), [format!("7e:00:00:00:00:{round:02x}")]);
    }
    assert_eq!(at_the_filter.into_inner(), vec![Vec::<String>::new(); 3]);
}

/// Set where [`clients_one_after_another_each_come_up_on_the_kernel`]
/// runs itself again as root of a user, mount and network namespace of
/// its own.
const ONE_AFTER_ANOTHER_INSIDE: &str = "ATOMOS_TESTD_CLIENTS_INSIDE";

/// How many clients of one address [`clients_one_after_another_each_come_up_on_the_kernel`]
/// makes and takes away in a row: a build VM refused 248 of 500 where
/// each namespace's name was removed with its card in it.
const ONE_AFTER_ANOTHER: usize = 200;

/// Verifies: REQ-TEST-869. Technique: state-transition. Oracle: observation.
///
/// The kernel's own order of things, which [`Cards`] stands for: the
/// flood claims' client made on a wire, taken away and made again,
/// [`ONE_AFTER_ANOTHER`] times in a row, with the prober's own commands
/// -- each comes up, none refused for an address a card before it
/// still held.
#[test]
#[ignore = "an oracle: needs unshare, mount, ip and timeout, and the mechanism stage runs it"]
fn clients_one_after_another_each_come_up_on_the_kernel() {
    if std::env::var_os(ONE_AFTER_ANOTHER_INSIDE).is_some() {
        clients_made_inside();
        return;
    }
    let ran = atomos_testkit::run::command("timeout")
        .arg(Timeout::Scenario.duration().as_secs().to_string())
        .args(["unshare", "--user", "--map-root-user", "--mount", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            "probe::dhcp::tests::clients_one_after_another_each_come_up_on_the_kernel",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ONE_AFTER_ANOTHER_INSIDE, "1")
        // The clients, one after another, are a scenario: about a
        // minute on a build machine, past the testkit's strictest bound.
        .timeout(Timeout::Scenario)
        .output()
        .expect("unshare runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(ran.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// [`clients_one_after_another_each_come_up_on_the_kernel`] as root of
/// its namespaces: `/run` a file system of its own, where `ip` names
/// namespaces; the prober's namespace `probe0` with its wire, a dummy
/// card; and the clients, one after another.
fn clients_made_inside() {
    let ran = super::run;
    let mounted = atomos_testkit::run::command("mount")
        .args(["-t", "tmpfs", "tmpfs", "/run"])
        .status()
        .expect("mount runs");
    assert!(mounted.success(), "/run of the test's own: {mounted}");
    std::fs::create_dir("/run/netns").expect("a directory for the namespaces' names");
    for step in [
        &["ip", "netns", "add", "probe0"][..],
        &["ip", "-n", "probe0", "link", "add", "wire", "type", "dummy"],
        &["ip", "-n", "probe0", "link", "set", "wire", "up"],
    ] {
        ran(step).expect("the prober's wire");
    }
    let refused: Vec<String> = (0..ONE_AFTER_ANOTHER)
        .filter_map(|_| {
            let (client, made) = super::client("probe0", FIRST, &ran);
            super::left_nothing("probe0", &client, &ran);
            made.err()
        })
        .collect();
    assert_eq!(refused, Vec::<String>::new());
}

#[test]
fn a_name_is_asked_for_only_where_the_machine_hands_the_prober_its_address() {
    use super::super::Wire;
    use super::super::layout::{networks, plan};
    use super::super::tests::{ROUTER, standing};

    let wire = |network: &str| Wire {
        network: network.to_owned(),
        mac: "52:54:00:00:00:01".to_owned(),
        tagged: false,
    };
    let networks = networks(ROUTER).expect("read");
    let sides = plan(&networks, &[wire("private"), wire("uplink")], &[]).expect("planned");
    let mut prober = standing(sides);
    let world = World::new(vec![vec![]]);
    let run = |argv: &[&str]| world.run(argv);
    let wait = |_: std::time::Duration| {};
    let ask = |prober: &super::Prober, network: &str| {
        prober.as_a_client(network, |at| {
            name_refused(at, "wpad.example.org", &[SECOND], (&run, &wait))
        })
    };
    assert_eq!(
        ask(&prober, "dmz"),
        Answer::Failed("not asked: no wire is on dmz".to_owned())
    );
    assert_eq!(
        ask(&prober, "private"),
        Answer::Failed("not asked: the machine's address on private is not known".to_owned())
    );
    prober.targets.insert(
        "private".to_owned(),
        "192.168.10.1".parse().expect("an address"),
    );
    prober.targets.insert(
        "uplink".to_owned(),
        "198.18.0.10".parse().expect("an address"),
    );
    assert_eq!(
        ask(&prober, "uplink"),
        Answer::Failed("not asked: the machine hands the prober no address on uplink".to_owned())
    );
    assert_eq!(world.asked(), Vec::<String>::new());
    assert_eq!(
        ask(&prober, "private"),
        Answer::Ok(value("wpad.example.org is answered with nothing"))
    );
    assert!(
        world.asked().contains(
            &"ip netns exec probe0 dig +time=2 +tries=2 @192.168.10.1 wpad.example.org A"
                .to_owned()
        ),
        "{:?}",
        world.asked()
    );
}

#[test]
fn each_name_s_claim_is_read_by_its_kind_and_asked_as_its_line_says() {
    // Requirement: networks:lease_name_never_given, lease_name_held and
    // lease_names_reloaded (decision 0076) -- each name's claim, as the
    // claims file writes it, asked by the probe its kind names, from the
    // hardware addresses its fields name. Technique: a claims file read
    // by the daemon's own reader, each claim asked of a stand-in router
    // that names the leases as the claim wants; a line of another shape.
    // Oracle: docs/boot/testd.md, the three kinds' lines.
    use super::super::Wire;
    use super::super::layout::{networks, plan};
    use super::super::tests::{ROUTER, standing};

    let wire = Wire {
        network: "private".to_owned(),
        mac: "52:54:00:00:00:01".to_owned(),
        tagged: false,
    };
    let networks = networks(ROUTER).expect("read");
    let mut prober = standing(plan(&networks, &[wire], &[]).expect("planned"));
    prober.targets.insert(
        "private".to_owned(),
        "192.168.10.1".parse().expect("an address"),
    );
    let (claims, unread) = crate::claim::read(
        "networks:lease_name_never_given/private\t3\tnetworks.dhcp:4\tname-refused\tprivate\t\
             wpad.example.org\t02:00:00:00:4e:02\n\
             networks:lease_name_held/private\t3\tnetworks.dhcp:4\tname-held\tprivate\t\
             atomos-prober.example.org\t02:00:00:00:4e:01\t02:00:00:00:4e:02\n\
             networks:lease_names_reloaded/private\t3\tnetworks.dhcp:4\tnames-reloaded\tprivate\t\
             atomos-reloaded.example.org\t02:00:00:00:4e:06\n\
             networks:lease_names_reloaded/short\t3\tnetworks.dhcp:4\tnames-reloaded\tprivate\t\
             atomos-reloaded.example.org\n",
    );
    assert!(unread.is_empty(), "{unread:?}");
    // What the router's resolver answers each claim's questions with, in
    // turn, and what the claim comes to.
    let worlds: [(Vec<Vec<&'static str>>, Option<Answer>); 4] = [
        (
            vec![vec![]],
            Some(Answer::Ok(value(
                "wpad.example.org is answered with nothing",
            ))),
        ),
        (
            vec![vec![], vec!["192.0.2.150"], vec!["192.0.2.150"]],
            Some(Answer::Ok(value(
                "atomos-prober.example.org is answered with 192.0.2.150",
            ))),
        ),
        (
            vec![vec![], vec!["192.0.2.155"]],
            Some(Answer::Measured(
                "atomos-reloaded.example.org is answered with 192.0.2.155, which keeps it"
                    .to_owned(),
            )),
        ),
        (Vec::new(), None),
    ];
    for (claim, (answers, expected)) in claims.iter().zip(worlds) {
        let world = World::new(answers);
        let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
        let answer = prober.name_asked(
            &claim.kind,
            &fields,
            (&|argv: &[&str]| world.run(argv), &|_| {}),
        );
        assert_eq!(answer, expected, "{}", claim.id);
        // Each asked from the hardware addresses its line names, the
        // last of them asking.
        let asking = claim
            .fields
            .last()
            .map_or_else(String::new, |mac| mac.replace(':', ""));
        assert_eq!(
            world
                .asked()
                .iter()
                .any(|line| line.contains(&format!("ip netns add probe0-ask{asking}"))),
            expected.is_some(),
            "{}: {:?}",
            claim.id,
            world.asked()
        );
    }
}

#[test]
fn an_address_handed_out_is_within_any_or_a_run() {
    let at = |text: &str| text.parse::<std::net::Ipv4Addr>().expect("an address");
    let inside = |within: &str, address: &str| range_of(within).expect("a range")(at(address));
    assert!(inside("any", "10.0.0.1"));
    assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.100"));
    assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.200"));
    assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.99"));
    assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.201"));
    // A network's range is no run: the check refuses it in a test, and
    // none reaches the prober.
    for none in ["some", "192.168.10.1-", "192.168.10.0/24", "192.168.10.0/x"] {
        assert!(range_of(none).is_none(), "{none}");
    }
}

#[test]
fn the_dhcp_client_s_script_says_the_address_it_was_handed_and_by_whom_and_takes_nothing() {
    let ran = |event: &str| {
        let out = atomos_testkit::run::command("sh")
            .args(["-c", HANDED_TO, "sh", event])
            .env("ip", "192.168.10.123")
            .env("serverid", "192.168.10.1")
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "{event}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let said = ran("bound");
    assert_eq!(said, "handed 192.168.10.123\nserver 192.168.10.1\n");
    assert_eq!(
        server_in(&said),
        Some("192.168.10.1".parse().expect("an address"))
    );
    assert_eq!(ran("deconfig"), "");
}

#[test]
fn the_client_that_takes_an_address_says_the_server_that_handed_it() {
    // `ip` stood in for by a function of the shell's that does
    // nothing, defined before the script: what is asserted is what the
    // script says, which the lease is kept with.
    let stood_in = format!("ip() {{ :; }}\n{BOUND}");
    let ran = |event: &str| {
        let out = atomos_testkit::run::command("sh")
            .args(["-c", &stood_in, "sh", event])
            .env("interface", "wire")
            .env("ip", "192.168.10.123")
            .env("mask", "24")
            .env("serverid", "192.168.10.1")
            .env("domain", "lan.behind.example.com")
            .output()
            .expect("sh runs");
        assert!(out.status.success(), "{event}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    for event in ["bound", "renew"] {
        assert_eq!(
            Lease::said(&ran(event)),
            Lease {
                server: Some("192.168.10.1".parse().expect("an address")),
                domain: Some("lan.behind.example.com".to_owned()),
            },
            "{event}"
        );
    }
    assert_eq!(Lease::said(&ran("deconfig")), Lease::default());
}

#[test]
fn a_name_of_one_label_is_asked_under_the_domain_the_network_named() {
    // Stage 3 at 4ddb22d9: the prober asked the router for `desk`, a
    // name of one label, which no resolver answers -- the router names
    // the desk's lease under its network's domain, which it hands with
    // every address, and a client's resolver qualifies the name with
    // it. busybox's `nslookup` told a server reads no search domain.
    let lease = Lease::said("server 192.168.31.1\ndomain lan.behind.example.com\n");
    assert_eq!(lease.qualified("desk"), "desk.lan.behind.example.com");
    assert_eq!(
        lease.qualified("desk.behind.example.com"),
        "desk.behind.example.com"
    );
    // A network that named no domain, or what is no domain: as it is.
    for printed in ["server 192.168.31.1\ndomain \n", "domain lan example\n", ""] {
        assert_eq!(
            Lease::said(printed).qualified("desk"),
            "desk",
            "{printed:?}"
        );
    }
}

#[test]
fn the_server_is_read_from_the_line_that_names_it_and_nothing_else() {
    assert_eq!(
        server_in("handed 10.0.0.5\nserver 10.0.0.1 \n"),
        Some("10.0.0.1".parse().expect("an address"))
    );
    // A server that named none -- busybox gives the script an empty
    // `serverid` -- and what is no address are no server.
    for none in [
        "handed 10.0.0.5\nserver \n",
        "server nobody\n",
        "",
        "served 10.0.0.1\n",
    ] {
        assert_eq!(server_in(none), None, "{none:?}");
    }
}

#[test]
fn the_server_s_leases_are_written_under_the_run_directory_by_its_namespace() {
    assert_eq!(
        super::leases("atomos-office"),
        std::path::Path::new(super::RUN).join("atomos-office.leases")
    );
}

#[test]
fn dhcp_answers_where_the_machine_handed_the_lease_and_nowhere_else() {
    use super::super::Wire;
    use super::super::layout::{networks, plan};
    use super::super::tests::{ROUTER, standing};

    let wire = Wire {
        network: "private".to_owned(),
        mac: "52:54:00:00:00:01".to_owned(),
        tagged: false,
    };
    let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
    let namespace = sides[0].namespace.clone();
    let mut prober = standing(sides);
    let machine: std::net::Ipv4Addr = "192.168.10.1".parse().expect("an address");
    let other: std::net::Ipv4Addr = "192.168.10.2".parse().expect("an address");
    let answers = |prober: &super::Prober, afresh: bool| {
        prober.dhcp_answers("private", machine, &namespace, afresh)
    };
    let by = |server: Option<std::net::Ipv4Addr>| super::Lease {
        server,
        domain: None,
    };
    // Handed by the machine: it answers, from the lease.
    prober
        .leased
        .insert("private".to_owned(), by(Some(machine)));
    assert!(answers(&prober, false));
    // Handed by another server on the link: the machine's did not answer.
    prober.leased.insert("private".to_owned(), by(Some(other)));
    assert!(!answers(&prober, false));
    // Handed nothing, or by a server that named itself not.
    prober.leased.insert("private".to_owned(), by(None));
    assert!(!answers(&prober, false));
    // Asked afresh, the lease is not read: the server that hands one
    // now is asked, and none does where no wire is up.
    prober
        .leased
        .insert("private".to_owned(), by(Some(machine)));
    assert!(!answers(&prober, true));
    // Asked afresh once until the machine is unsettled: what was heard
    // is what the next claim of the pass is answered from, and asked
    // again after.
    prober
        .settled
        .lock()
        .expect("not poisoned")
        .serving
        .insert("private".to_owned(), Some(machine));
    assert!(answers(&prober, true));
    prober.unsettled();
    assert!(!answers(&prober, true));
    // Unsettled on one network, what another was answered with stands.
    for network in ["private", "guests"] {
        prober
            .settled
            .lock()
            .expect("not poisoned")
            .serving
            .insert(network.to_owned(), Some(machine));
    }
    prober.unsettled_on("guests");
    assert!(answers(&prober, true), "private's answer stands");
    assert_eq!(
        prober
            .settled
            .lock()
            .expect("not poisoned")
            .serving
            .keys()
            .collect::<Vec<_>>(),
        ["private"]
    );
    prober.unsettled();
    // Nor where no lease was taken.
    prober.leased.clear();
    assert!(!answers(&prober, false));
}

#[test]
fn the_scripts_are_written_executable_and_written_over() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-scripts-")
        .tempdir()
        .expect("a directory of the test's own");
    let directory = temporary.path().join("probe");
    for _ in 0..2 {
        scripts(&directory).expect("written");
        for (name, script) in [("bound", BOUND), ("handed.sh", HANDED_TO)] {
            let path = directory.join(name);
            assert_eq!(std::fs::read_to_string(&path).expect("read"), script);
            let mode = std::fs::metadata(&path)
                .expect("there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755, "{name}");
        }
    }
}

#[test]
fn scripts_that_cannot_be_written_say_where() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-scripts-")
        .tempdir()
        .expect("a directory of the test's own");
    let directory = temporary.path().join("probe");
    std::fs::create_dir_all(directory.join("bound")).expect("a directory in the way");
    let why = scripts(&directory).expect_err("not written");
    assert!(
        why.starts_with(&format!("{}: ", directory.join("bound").display())),
        "{why}"
    );
    let file = temporary.path().join("a-file");
    std::fs::write(&file, "").expect("a file in the way");
    let why = scripts(&file.join("probe")).expect_err("no directory");
    assert!(
        why.starts_with(&format!("{}: ", file.join("probe").display())),
        "{why}"
    );
}

#[test]
fn an_exchange_hands_on_what_the_client_printed_or_what_it_said() {
    // Handed: what it printed, which the lease is read from. Not
    // handed: everything it said, its complaint the last line.
    assert_eq!(
        exchanged_within(&["sh", "-c", "echo 'server 10.30.0.1'; echo started >&2"]),
        Ok("server 10.30.0.1\n".to_owned())
    );
    assert_eq!(
        exchanged_within(&[
            "sh",
            "-c",
            "echo started; echo 'no lease, failing' >&2; exit 1"
        ]),
        Err("started\nno lease, failing\n".to_owned())
    );
    assert!(
        exchanged_within(&["/nonexistent/udhcpc"])
            .is_err_and(|why| why.contains("/nonexistent/udhcpc")),
        "a client that cannot be run says why"
    );
}

#[test]
fn the_client_s_address_is_heard_and_a_lease_not_had_is_a_no() {
    let ran = |script: &str| {
        heard(output_within(
            &["sh", "-c", script],
            Timeout::Start.duration(),
        ))
    };
    assert_eq!(
        ran("echo 'udhcpc: started'; echo 'handed 192.0.2.7'"),
        Ok(Some("192.0.2.7".parse().expect("an address")))
    );
    assert_eq!(ran("echo 'udhcpc: lease obtained'"), Ok(None));
    assert_eq!(
        ran("echo 'udhcpc: no lease, failing' >&2; exit 1"),
        Ok(None)
    );
}

#[test]
fn a_client_that_failed_or_never_ran_is_not_the_machine_s_answer() {
    let failed = heard(output_within(
        &[
            "sh",
            "-c",
            "echo 'exec of \"busybox\" failed: No such file or directory' >&2; exit 255",
        ],
        Timeout::Start.duration(),
    ))
    .expect_err("not asked");
    assert_eq!(
        failed,
        "the DHCP client failed: exec of \"busybox\" failed: No such file or directory"
    );
    let why = heard(output_within(
        &["/nonexistent/ip", "netns"],
        Timeout::Start.duration(),
    ))
    .expect_err("not asked");
    assert!(why.starts_with("/nonexistent/ip could not be run"), "{why}");
}

#[test]
fn an_address_used_is_probed_first_and_one_declined_is_asked_for_again_ten_seconds_on() {
    // Taken and used: probed by ARP for 450 ms first (RFC 5227, 2.1;
    // decision 0137's bound for atomos's own client), and asked again
    // ten seconds after a decline (RFC 2131, 3.1.5), on the namespace's
    // card `wire`, with the script that puts the address on it.
    let run = super::RUN;
    assert_eq!(
        exchanged(
            "probe1-ask020000004e02",
            Exchange::Taken,
            (3, 2),
            Some("desk"),
        ),
        [
            "ip",
            "netns",
            "exec",
            "probe1-ask020000004e02",
            "busybox",
            "udhcpc",
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-a450",
            "-A",
            "10",
            "-t",
            "3",
            "-T",
            "2",
            "-x",
            "hostname:desk",
            "-s",
            &format!("{run}/bound"),
        ]
    );
    // The card's own lease, waited for longer, and asking for no name.
    assert_eq!(
        exchanged("probe1", Exchange::Taken, (5, 3), None)[6..],
        [
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-a450",
            "-A",
            "10",
            "-t",
            "5",
            "-T",
            "3",
            "-s",
            &format!("{run}/bound"),
        ]
    );
    // Asked only, the address said and taken for nothing: nothing is
    // used that a probe would guard.
    assert_eq!(
        exchanged("probe1", Exchange::Said, (3, 2), None)[6..],
        [
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-t",
            "3",
            "-T",
            "2",
            "-s",
            &format!("{run}/handed.sh"),
        ]
    );
    // Given back: an address asked for again -- probed, since it may be
    // another than the one the client holds -- and released as the
    // client ends.
    assert_eq!(
        exchanged(
            "probe1-ask020000004e02",
            Exchange::GivenBack,
            (3, 2),
            Some("wpad"),
        )[6..],
        [
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-a450",
            "-A",
            "10",
            "-R",
            "-t",
            "3",
            "-T",
            "2",
            "-x",
            "hostname:wpad",
            "-s",
            &format!("{run}/bound"),
        ]
    );
}

#[test]
fn the_defender_holds_the_wire_s_address_beside_it_and_nothing_it_says_leaves_the_wire() {
    // Whatever a run before left taken away; then a namespace beside the
    // wire's and a `macvlan` card of the wire, whose frames the wire
    // drops as it sends them, by the hardware address the card was given,
    // before the card is moved there; IPv6 off, ARP answered only where the asker is in a subnet of the card's -- of a
    // `/32`, a probe's, from no address -- and the address alone on it,
    // before it comes up.
    let asked = std::cell::RefCell::new(Vec::new());
    let runner = |argv: &[&str]| {
        let line = argv.join(" ");
        asked.borrow_mut().push(line.clone());
        Ok(if line.contains("link show") {
            "41: defender@wire: <BROADCAST,MULTICAST,M-DOWN> mtu 1500 qdisc noop state DOWN \\    \
                 link/ether 7e:21:90:60:47:ad brd ff:ff:ff:ff:ff:ff"
                .to_owned()
        } else {
            String::new()
        })
    };
    defended_beside(
        "probe1",
        "192.0.2.151".parse().expect("an address"),
        &runner,
    )
    .expect("made");
    assert_eq!(
        asked.into_inner(),
        [
            "ip -n probe1-defender link del defender",
            "ip netns del probe1-defender",
            "ip -n probe1 link del defender",
            "tc -n probe1 qdisc del dev wire clsact",
            "ip netns add probe1-defender",
            "ip -n probe1 link add link wire name defender type macvlan mode bridge",
            "ip -n probe1 -o link show defender",
            "tc -n probe1 qdisc add dev wire clsact",
            "tc -n probe1 filter add dev wire egress pref 1 protocol all flower src_mac \
                 7e:21:90:60:47:ad action drop",
            "ip -n probe1 link set defender netns probe1-defender",
            format!(
                "ip netns exec probe1-defender {} set-kernel-setting \
                     net.ipv6.conf.defender.disable_ipv6=1 net.ipv4.conf.defender.arp_ignore=2",
                super::super::itself().expect("the daemon's path")
            )
            .as_str(),
            "ip -n probe1-defender address add 192.0.2.151/32 dev defender",
            "ip -n probe1-defender link set defender up",
        ]
    );
    // A step refused: said, and nothing after it done.
    let asked = std::cell::RefCell::new(Vec::new());
    let refusing = |argv: &[&str]| {
        let line = argv.join(" ");
        asked.borrow_mut().push(line.clone());
        if line.contains("flower") {
            Err(format!("{line}: refused"))
        } else {
            Ok("link/ether 7e:21:90:60:47:ad".to_owned())
        }
    };
    let why = defended_beside(
        "probe1",
        "192.0.2.151".parse().expect("an address"),
        &refusing,
    )
    .expect_err("refused");
    assert!(why.ends_with("action drop: refused"), "{why}");
    assert!(
        asked
            .into_inner()
            .last()
            .is_some_and(|line| line.contains("flower")),
    );
    // A card whose hardware address is not shown: no filter can name
    // it, and it never comes up.
    let asked = std::cell::RefCell::new(Vec::new());
    let unshown = |argv: &[&str]| {
        asked.borrow_mut().push(argv.join(" "));
        Ok(String::new())
    };
    assert_eq!(
        defended_beside(
            "probe1",
            "192.0.2.151".parse().expect("an address"),
            &unshown,
        ),
        Err("defender in probe1 has no hardware address: ".to_owned())
    );
    assert_eq!(
        asked.into_inner().last().map(String::as_str),
        Some("ip -n probe1 -o link show defender")
    );
}

#[test]
fn the_wire_s_address_is_defended_once_it_holds_one_and_a_defence_refused_says_where() {
    // Held: read off the wire, and defended beside it.
    let asked = std::cell::RefCell::new(Vec::new());
    let holding = |argv: &[&str]| {
        let line = argv.join(" ");
        asked.borrow_mut().push(line.clone());
        Ok(if line.ends_with("addr show dev wire") {
            "2: wire    inet 192.0.2.151/24 brd 192.0.2.255 scope global wire".to_owned()
        } else {
            "link/ether 7e:21:90:60:47:ad".to_owned()
        })
    };
    assert_eq!(
        defended_on_the_wire("probe1", &holding),
        Ok(Some("192.0.2.151".parse().expect("an address")))
    );
    let asked = asked.into_inner();
    assert_eq!(
        asked.first().map(String::as_str),
        Some("ip -n probe1 -4 -o addr show dev wire")
    );
    assert_eq!(
        asked.last().map(String::as_str),
        Some("ip -n probe1-defender link set defender up")
    );
    // None held: nothing to defend, and nothing made.
    let asked = std::cell::RefCell::new(Vec::new());
    let empty = |argv: &[&str]| {
        asked.borrow_mut().push(argv.join(" "));
        Ok(String::new())
    };
    assert_eq!(defended_on_the_wire("probe1", &empty), Ok(None));
    assert_eq!(asked.into_inner().len(), 1);
    // The wire not shown: why, and nothing made.
    let unshown = |argv: &[&str]| Err(format!("{}: refused", argv.join(" ")));
    assert_eq!(
        defended_on_the_wire("probe1", &unshown),
        Err("ip -n probe1 -4 -o addr show dev wire: refused".to_owned())
    );
    // The defence refused: said with the address and the wire's
    // namespace it was for.
    let undefended = |argv: &[&str]| {
        let line = argv.join(" ");
        if line.ends_with("addr show dev wire") {
            Ok("2: wire    inet 192.0.2.151/24 brd 192.0.2.255 scope global wire".to_owned())
        } else if line.contains("qdisc add") {
            Err(format!("{line}: refused"))
        } else {
            Ok("link/ether 7e:21:90:60:47:ad".to_owned())
        }
    };
    assert_eq!(
        defended_on_the_wire("probe1", &undefended),
        Err(
            "the wire's address 192.0.2.151 in probe1 is defended by no card beside it: \
                 tc -n probe1 qdisc add dev wire clsact: refused"
                .to_owned()
        )
    );
}

/// A router and the prober's wire beside it, each a network namespace
/// in the user, mount and network namespaces of the script's own: the
/// pinned Kea's `/usr` and `/etc` laid over the machine's first, then
/// `/run`, `/var/lib` and `/var/log` of its own -- Kea writes its leases
/// and its log only where Debian's package puts them -- the prober's
/// scripts, written to the first argument's directory, where the prober
/// runs them, the second's -- the router's card `lan` at 10.30.0.1/24,
/// the lock time of its neighbour entries 0, so that an answer after the
/// first moves one at once; the wire's card `wire` of the prober's
/// hardware address beside it; and Kea's configuration: the pool
/// 10.30.0.100 to 10.30.0.110, its leases in a file of their own, its
/// log in Debian's place and on its output, which the lab keeps. Says
/// `ready`, then holds the namespaces while the test asks.
const BESIDE_A_ROUTER: &str = r#"
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t tmpfs tmpfs /run && mkdir -p /run/netns /run/kea "$2"
mount --bind "$1" "$2"
mount -t tmpfs tmpfs /var/lib && mkdir -p /var/lib/kea
mount -t tmpfs tmpfs /var/log && mkdir -p /var/log/kea
ip link set lo up
ip netns add router
ip netns add probe0
ip -n router link set lo up
ip -n probe0 link set lo up
ip -n router link add lan type veth peer name wire netns probe0
ip -n router address add 10.30.0.1/24 dev lan
ip -n router link set lan up
ip netns exec router sysctl -q -w net.ipv4.neigh.lan.locktime=0
ip -n probe0 link set wire address 52:54:00:a1:00:00
ip -n probe0 link set wire up
cat > /run/kea.json <<'CONFIGURATION'
{"Dhcp4": {
  "interfaces-config": {"interfaces": ["lan"], "dhcp-socket-type": "raw"},
  "lease-database": {"type": "memfile", "persist": true, "lfc-interval": 0,
                     "name": "/var/lib/kea/kea-leases4-lan.csv"},
  "valid-lifetime": 43200,
  "subnet4": [{"id": 1, "subnet": "10.30.0.0/24",
               "pools": [{"pool": "10.30.0.100-10.30.0.110"}],
               "option-data": [{"name": "routers", "data": "10.30.0.1"}]}],
  "loggers": [{"name": "kea-dhcp4", "severity": "INFO",
               "output-options": [{"output": "/var/log/kea/kea-dhcp4.log"},
                                  {"output": "stdout"}]}]
}}
CONFIGURATION
echo ready
exec sleep 600
"#;

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip, tc, busybox, sysctl, nsenter and unshare, and the mechanism stage runs it"]
fn a_router_that_forgot_its_leases_hands_a_client_of_the_prober_s_no_address_its_wire_holds() {
    // Line H's project test, 2026-12-23, with the prober's own
    // commands: the wire's card leased the pool's first address; the
    // router started again without its leases, as one without a pool
    // does (decision 0094), and its Kea handed a client of the prober's
    // beside the wire the address the card still held -- the router's
    // answers to the card went to that client. The client probes the
    // address now, the defender beside the wire answers for the card,
    // and the client declines it: handed the next, Kea told of the
    // decline, and the router finding the address at the wire's card
    // alone -- asking for it, and probing it.

    // The wire's card leased, as the prober stands on a network another
    // machine runs, and its address defended beside it.
    let lab = Lab::started();
    let runner = |argv: &[&str]| lab.run(argv);
    let first = lab.kea();
    runner(&super::words(&exchanged(
        "probe0",
        Exchange::Taken,
        (3, 2),
        None,
    )))
    .expect("the card is leased");
    assert_eq!(
        defended_on_the_wire("probe0", &runner),
        Ok(Some("10.30.0.100".parse().expect("an address")))
    );

    // The router started again, its leases lost -- and the first Kea's
    // process file with them, which names a process that is gone.
    drop(first);
    runner(&[
        "rm",
        "-f",
        "/var/lib/kea/kea-leases4-lan.csv",
        "/run/kea/kea.kea-dhcp4.pid",
    ])
    .expect("the leases lost");
    let again = lab.kea();

    // The flood claim's client, as the prober makes and leases it.
    let (client, made) = super::client("probe0", "02:00:00:00:a7:01", &runner);
    made.expect("the client is made");
    let handed = super::leased(&client, "starved", &runner);
    super::left_nothing("probe0", &client, &runner);
    let log = runner(&["cat", "/var/log/kea/kea-dhcp4.log"]).unwrap_or_default();
    // Who answers the router for the card's address, asked by ARP twice.
    let router = |argv: &[&str]| {
        runner(&[&["ip", "netns", "exec", "router"], argv].concat()).unwrap_or_else(|why| why)
    };
    let answered = router(&[
        "busybox",
        "arping",
        "-c",
        "2",
        "-w",
        "3",
        "-I",
        "lan",
        "10.30.0.100",
    ]);
    // The router's own probe of the address, as a router probes one before
    // it offers it, once its kernel has an entry for the card -- made by a
    // packet it sends there; its lock time 0, a second answer moves the
    // entry at once: the entry still the card's after it, and the
    // defender's answer to it dropped at the wire.
    let pinged = router(&["busybox", "ping", "-c", "1", "-W", "2", "10.30.0.100"]);
    let before = lab.dropped();
    let probed = router(&[
        "busybox",
        "arping",
        "-D",
        "-c",
        "3",
        "-w",
        "3",
        "-I",
        "lan",
        "10.30.0.100",
    ]);
    let entry = router(&["ip", "neigh", "show", "10.30.0.100", "dev", "lan"]);
    let after = lab.dropped();
    drop(again);
    drop(lab);

    assert_eq!(
        handed,
        Ok("10.30.0.101".parse().expect("an address")),
        "{log}"
    );
    assert!(
        log.contains(
            "Received DHCPDECLINE for addr 10.30.0.100 from client [hwtype=1 02:00:00:00:a7:01]"
        ),
        "{log}"
    );
    let repliers: std::collections::BTreeSet<&str> = answered
        .lines()
        .filter_map(|line| {
            line.split_once("reply from 10.30.0.100 [")?
                .1
                .split_once(']')
        })
        .map(|(mac, _)| mac)
        .collect();
    assert_eq!(
        repliers,
        std::collections::BTreeSet::from(["52:54:00:a1:00:00"]),
        "{answered}"
    );
    assert!(
        entry.starts_with("10.30.0.100 lladdr 52:54:00:a1:00:00 "),
        "{entry} after {probed}, and before it {pinged}"
    );
    assert!(
        matches!((before.0, after.0), (Some(before), Some(after)) if after > before),
        "the defender's answers dropped at the wire before the router's probe: {}, and \
             after it: {}",
        before.1,
        after.1
    );
}

/// The variable that makes this test binary the daemon's verb
/// `set-kernel-setting` in a lab's namespace: its assignments, one a line.
const ASSIGNING: &str = "ATOMOS_TESTD_LAB_ASSIGNING";

/// The test that is the verb's part.
const ASSIGNS: &str = "a_lab_s_child_sets_the_settings_of_the_namespace_it_runs_in_when_it_is_one";

/// What the verb's part says once every setting is set.
const ASSIGNED: &str = "assigned";

/// The verb's part: the daemon's own `set-kernel-setting` -- the same
/// call its `main` makes -- with the assignments its variable hands,
/// saying [`ASSIGNED`] once they are set, and what went wrong where one
/// is not, ending with its status either way.
#[test]
fn a_lab_s_child_sets_the_settings_of_the_namespace_it_runs_in_when_it_is_one() {
    if let Some(handed) = std::env::var_os(ASSIGNING) {
        let assignments: Vec<String> = handed
            .to_string_lossy()
            .lines()
            .map(str::to_owned)
            .collect();
        match atomos_testd::setting::assigned(
            std::path::Path::new(atomos_testd::setting::ROOT),
            &assignments,
        ) {
            Ok(()) => {
                // On a line of its own, after the harness's name of
                // the test, which ends without one.
                println!("\n{ASSIGNED}");
                std::process::exit(0);
            }
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
}

/// The router and the wire beside it of [`BESIDE_A_ROUTER`], held until
/// it is dropped, and what is run there.
struct Lab {
    /// The process that holds its namespaces.
    held: atomos_testkit::run::Kept,
    /// Where the prober's scripts are written, and what Kea says before
    /// its log is open.
    scratch: tempfile::TempDir,
}

impl Lab {
    /// The lab, once it says it is ready.
    fn started() -> Self {
        use std::io::BufRead as _;

        let scratch = tempfile::Builder::new()
            .prefix("atomos-forgotten-leases-")
            .tempdir()
            .expect("a directory of the test's own");
        let written = scratch.path().join("run");
        std::fs::create_dir(&written).expect("a directory for the scripts");
        for (name, script) in [("bound", super::BOUND), ("handed.sh", super::HANDED_TO)] {
            atomos_testkit::executable::write(written.join(name), script, 0o755);
        }
        let script = format!("{}\n{BESIDE_A_ROUTER}", atomos_testkit::oracle::laid_over());
        let written = written.display().to_string();
        let mut held = atomos_testkit::run::Kept::started(
            "unshare",
            [
                "--user",
                "--map-root-user",
                "--net",
                "--mount",
                "--fork",
                "--kill-child",
                "sh",
                "-c",
                &script,
                "sh",
                &written,
                super::RUN,
            ],
        )
        .expect("unshare runs");
        let ready = held.said().expect("its output");
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut said = String::new();
            let read = std::io::BufReader::new(ready).read_line(&mut said);
            let _ = tell.send(read.map(|_| said));
        });
        let said = atomos_testkit::waited::received(&told, Timeout::Start)
            .expect("the lab says something in time")
            .expect("the lab says it is ready");
        assert_eq!(said.trim(), "ready");
        Self { held, scratch }
    }

    /// `argv` run in the lab's namespaces as their root -- the user it
    /// maps this one to, whose groups a user namespace never lets it set
    /// -- with the system's programs on the path, as the prober has them.
    fn entered(&self, argv: &[&str]) -> Vec<String> {
        let pid = self.held.id().to_string();
        [
            "nsenter",
            "-t",
            &pid,
            "--user",
            "--mount",
            "--net",
            "--preserve-credentials",
            "--",
            "env",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        ]
        .iter()
        .chain(argv)
        .map(|word| (*word).to_owned())
        .collect()
    }

    /// How many frames the wire's filter dropped -- the defender's, as
    /// the wire sent them ([`defended_beside`]) -- where `tc` says, and
    /// what it said.
    fn dropped(&self) -> (Option<u64>, String) {
        let shown = self
            .run(&[
                "tc", "-n", "probe0", "-s", "filter", "show", "dev", "wire", "egress",
            ])
            .unwrap_or_else(|why| why);
        let count = shown
            .split_once("(dropped ")
            .and_then(|(_, after)| after.split_once(','))
            .and_then(|(count, _)| count.parse::<u64>().ok());
        (count, shown)
    }

    /// What the prober runs, run in the lab ([`super::run`]).
    fn run(&self, argv: &[&str]) -> Result<String, String> {
        // The daemon setting a kernel setting in a namespace, which this
        // test's own program is not: the verb's own code, run where the
        // daemon would be -- this program, for the test that is the
        // verb's part ([`ASSIGNS`]) -- and said to have run there.
        if let [
            "ip",
            "netns",
            "exec",
            namespace,
            _,
            "set-kernel-setting",
            assignments @ ..,
        ] = argv
        {
            let handed = format!("{ASSIGNING}={}", assignments.join("\n"));
            let myself = super::super::itself()?;
            let test = module_path!()
                .split_once("::")
                .map_or_default(|(_, path)| format!("{path}::{ASSIGNS}"));
            let set = [
                handed.as_str(),
                "ip",
                "netns",
                "exec",
                namespace,
                &myself,
                "--exact",
                &test,
                "--test-threads=1",
                "--nocapture",
            ];
            let said = super::run(&super::words(&self.entered(&set)))?;
            return if said.lines().any(|line| line == ASSIGNED) {
                Ok(said)
            } else {
                Err(format!("{test} did not run in {namespace}: {said}"))
            };
        }
        super::run(&super::words(&self.entered(argv)))
    }

    /// Kea in the router's namespace -- the program itself, which the
    /// shell, `nsenter`, `env` and `ip netns exec` become, so that ending
    /// it ends Kea -- what it says written to a file of the lab's, and
    /// waited for until it says it started, its socket then listening.
    fn kea(&self) -> atomos_testkit::run::Kept {
        let said_by_kea = self.scratch.path().join("kea-dhcp4.said");
        let said_by_kea_named = said_by_kea.display().to_string();
        // Where this Kea's words will begin: an earlier Kea's are in the
        // file before them.
        let earlier = std::fs::metadata(&said_by_kea).map_or(0, |file| file.len());
        let argv = self.entered(&[
            "ip",
            "netns",
            "exec",
            "router",
            "env",
            "KEA_LOCKFILE_DIR=none",
            "KEA_PIDFILE_DIR=/run/kea",
            "kea-dhcp4",
            "-c",
            "/run/kea.json",
        ]);
        let running = atomos_testkit::run::Kept::started(
            "sh",
            [
                "-c",
                "said=$1; shift; exec \"$@\" >>\"$said\" 2>&1",
                "sh",
                &said_by_kea_named,
            ]
            .into_iter()
            .chain(argv.iter().map(String::as_str)),
        )
        .expect("Kea starts");
        // Kea says `DHCP4_STARTED` once it has opened its sockets and
        // "is ready to process DHCPv4 packets" (Kea's messages manual,
        // 2.6): its log, written to its output too, is read again each
        // time the file grows, from where this Kea's words begin.
        let started = || {
            std::fs::read(&said_by_kea).is_ok_and(|said| {
                said.get(usize::try_from(earlier).unwrap_or(usize::MAX)..)
                    .is_some_and(|own| String::from_utf8_lossy(own).contains(" DHCP4_STARTED "))
            })
        };
        assert!(
            atomos_testkit::watched::until(
                self.scratch.path(),
                atomos_syscall::fs::inotify::WatchFlags::MODIFY,
                Timeout::Start,
                started
            ),
            "Kea never said it started: {}",
            std::fs::read_to_string(&said_by_kea).unwrap_or_default()
        );
        let table = self.run(&["ip", "netns", "exec", "router", "cat", "/proc/net/udp"]);
        assert!(
            table.as_ref().is_ok_and(|table| table.contains(":0043 ")),
            "Kea started without listening on the DHCP server's port: {table:?}"
        );
        running
    }
}

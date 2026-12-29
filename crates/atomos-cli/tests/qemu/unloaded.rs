// SPDX-License-Identifier: Apache-2.0

//! A gateway whose ruleset does not load brings no card up, and nothing of
//! it answers (REQ-FIREWALL-17, REQ-FIREWALL-216; measurement 0043, its
//! case `after-nowhere`, booted again as a test).
//!
//! The router of `acceptance::router`, with the prober standing as the
//! world on its way out, is started with its firewall's unit loading the
//! image's own ruleset and, in the same transaction, a flowtable on a
//! device no machine has, which Linux refuses -- so the whole ruleset is
//! refused, as one that names a device not there yet is (measurement
//! 0043). The drop-in that does so is laid over the root at boot by the
//! test image (`Fitting::Laid`) -- never handed as a credential, which no
//! atomos machine takes (decision 0337: systemd-debug-generator, which
//! would write it, is masked); the image is otherwise the router's as it
//! ships.
//!
//! The router's own claims cannot be asked: its daemon answers them once
//! `multi-user.target` is reached, and a gateway without its network never
//! reaches it -- the units of each network it runs wait for a card
//! NetworkManager never makes. What the kernel holds is asked instead, by
//! a unit of the test's laid the same way: once NetworkManager's start is
//! over, it lists every link with `ip -o link` on the console.
//!
//! Technique: fault injection, a scenario across two machines. Oracle:
//! systemd's own account on the router's console -- the firewall's unit
//! failed and NetworkManager's start failed on it; the kernel's list of
//! the router's links -- every card there, the way out's among them, and
//! not one up; and the world, which hands the router its address on the
//! way out, never saw it take one, so that nothing of the router could be
//! asked there -- the answer the prober gives a claim that nothing of it
//! answers on the way out.

use atomos_config::expectations::{Breaker, Check, Expectation, Level, Origin, wire};
use atomos_qemu::machine;
use atomos_test_image::fitting::Laid;
use atomos_test_world::answer::{Answer, Speaker, Verdict};
use atomos_testkit::qemu::{self, Machine, Machines, enclosing, plain, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{reported, tail};
use crate::acceptance::building::{enrolled_firmware, laying};
use crate::acceptance::prober::{handed, the_world, the_world_s_wire};
use crate::acceptance::router::{WORLD_CARD, on_wires_alone, router_and_world_built, the_router};
use crate::common::fixtures::WAY_OUT;

/// The drop-in over the router's firewall unit: its own ruleset and a
/// flowtable on a device no machine has, loaded as one transaction, which
/// Linux refuses whole (measurement 0043).
const UNLOADABLE: &str = "[Service]\nExecStart=\nExecStart=/usr/sbin/nft 'include \
                          \"/etc/nftables.conf\"; add flowtable inet atomos nowhere { hook \
                          ingress priority 0; devices = { nowhere }; }'\n";

/// The test's unit that lists the router's links once NetworkManager's
/// start is over, a line each.
const LISTS: &str = "atomos-test-cards.service";

/// The listing unit itself. Its list written straight to the console
/// (`StandardOutput=tty`), not through the journal: all of it said before
/// systemd says the unit finished, which it says only once the list's
/// program has ended.
const LISTING: &str = "[Unit]\nDescription=List the links of a machine whose firewall did not \
                       load\nAfter=nftables.service NetworkManager.service \
                       network-online.target\n\n[Service]\nType=oneshot\nStandardOutput=tty\n\
                       StandardError=journal+console\nExecStart=/usr/sbin/ip -o link show\n";

/// The drop-in that has the boot start the listing unit.
const LISTED_AT_BOOT: &str = "[Unit]\nWants=atomos-test-cards.service\n";

/// The name of the test's drop-ins, read after the image's own.
const SET_ASIDE: &str = "96-atomos-test-unloadable.conf";

/// The cards of the router: its way out and the two its other networks
/// are bonded over. A link a module of the kernel makes as it loads --
/// `bond0`, `sit0` -- is listed beside them, and held to the same.
const CARDS: usize = 3;

/// The claim the prober is handed: nothing of the router answers on its way
/// out.
const UNANSWERED: &str = "firewall:unanswered/uplink";

#[test]
fn a_gateway_whose_ruleset_does_not_load_brings_no_card_up_and_answers_nothing() {
    let at = workspace();
    let (router_at, world_at) = (at.directory("router"), at.directory("world"));
    let (router_file, (vault, own)) = router_and_world_built(&router_at, &world_at);
    laying(&router_at, &router_file, &unloadable());

    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    // What the prober asks: every port of the router's address on its way
    // out, of which none is to answer: handed the prober as its claims,
    // packed as every file it is handed is.
    handed(
        &world_at,
        "claims",
        &wire::write(&[Expectation {
            id: UNANSWERED.to_owned(),
            level: Level::Four,
            origin: Origin::defaulted("firewall"),
            check: Check::Exposed {
                network: WAY_OUT.to_owned(),
                on: WAY_OUT.to_owned(),
                ports: Vec::new(),
                answered: true,
            },
            breaker: Breaker::OfItsKind,
        }]),
    );
    let its_router = the_router(&router_at, (&vault, &own), the_world_s_wire(&world_at), &[]);
    let router_described = machine::Machine {
        // On the prober's wire: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&router_at, &world_at]),
        ..its_router
    };
    on_wires_alone(&[&world_described, &router_described]);

    // The world and the router beside it, as they are described.
    let _machines = qemu::declared(
        Machines::like(1, &world_described).and(Machines::like(1, &router_described)),
    );
    let world = Machine::start(
        &enrolled_firmware(&world_at.join("keys"), &world_at),
        &world_at,
        &world_described,
    );
    let standing = world.until(&["TESTD probing"], Timeout::Boot.duration());
    assert!(
        standing
            .transcript()
            .lines()
            .any(|line| line.starts_with("TESTD probing")),
        "the prober did not stand as the router's world:\n{}",
        tail(&standing)
    );
    let router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &router_described,
    );
    let router_said = plain(&router.until(
        &[
            "Failed to start nftables.service",
            "Dependency failed for NetworkManager.service",
            &format!("Finished {LISTS}"),
        ],
        Timeout::Scenario.duration(),
    ));
    let cards = links(&router_said);
    assert!(
        cards.len() >= CARDS
            && cards.iter().any(|(name, _)| name == WAY_OUT)
            && cards.iter().all(|(_, flags)| !flags.contains(&"UP")),
        "a card was up with the ruleset unloaded, or not every card was listed: {cards:?}\n{}",
        tail(&router_said)
    );

    // The world never saw the router on its way out: it took no address
    // there, and nothing of it could be asked.
    let stood = world.until_any(
        &["TESTD probed summary", "TESTD probed nothing"],
        Timeout::Scenario.duration(),
    );
    let asked: Vec<Answer> = reported(&stood)
        .into_iter()
        .filter_map(Answer::read)
        .filter(|answer| answer.speaker == Speaker::Prober && answer.id == UNANSWERED)
        .collect();
    assert!(
        matches!(asked.as_slice(), [only] if only.verdict == Verdict::Failed
            && only.reason.contains("was not there")),
        "the router was seen on its way out with its ruleset unloaded: {asked:?}\n{}",
        tail(&stood)
    );
}

/// What the test image lays over the router's root at boot: the drop-in
/// over its firewall's unit ([`UNLOADABLE`]), the listing unit ([`LISTING`])
/// and the drop-in that has the boot start it ([`LISTED_AT_BOOT`]).
fn unloadable() -> Vec<Laid> {
    [
        (
            format!("/etc/systemd/system/nftables.service.d/{SET_ASIDE}"),
            UNLOADABLE,
        ),
        (format!("/etc/systemd/system/{LISTS}"), LISTING),
        (
            format!("/etc/systemd/system/multi-user.target.d/{SET_ASIDE}"),
            LISTED_AT_BOOT,
        ),
    ]
    .into_iter()
    .map(|(path, text)| {
        Laid::file(&path, 0o644, text.as_bytes().to_vec())
            .unwrap_or_else(|why| panic!("{path}: {why}"))
    })
    .collect()
}

/// Each link but the loopback the listing unit said, by name, with its
/// flags: a line of the console `<index>: <name>: <FLAGS,...> ...`, as
/// `ip -o link` says one.
fn links(said: &str) -> Vec<(String, Vec<&str>)> {
    said.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            fields.next()?.strip_suffix(':').filter(|index| {
                !index.is_empty() && index.bytes().all(|digit| digit.is_ascii_digit())
            })?;
            let name = fields.next()?.strip_suffix(':')?;
            let flags = fields.next()?.strip_prefix('<')?.strip_suffix('>')?;
            (name != "lo").then(|| (name.to_owned(), flags.split(',').collect()))
        })
        .collect()
}

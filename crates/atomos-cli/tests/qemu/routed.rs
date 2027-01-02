// SPDX-License-Identifier: Apache-2.0

//! A router that serves its network to a machine on it, in a world the test
//! serves: the machines of `acceptance::router`, the prober as the world on
//! the router's way out. The same router in the real world is measurement
//! 0176's (`real_world`).

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    self, Machine, Machines, Said, Transcript, Workspace, asked, attacked, booted_from, card,
    deferred, described, enclosing, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    claim_held, every_attack_made, every_claim_it_makes_about_itself, it_handed_over, tail,
};
use crate::acceptance::building::{enrolled_firmware, started_from, wire};
use crate::acceptance::prober::{standing, the_world, the_world_s_wire};
use crate::acceptance::router::{
    CARD_RETURNED, CLIENT_CARDS, CLIENT_SLOTS, DEFERRING, WORLD_CARD, Wiring,
    cables_pulled_and_reset, on_wires_alone, router_client_and_world_built,
    the_partner_gone_and_back, the_router,
};
use crate::common::fixtures::WAY_OUT;

#[test]
fn a_router_serves_its_network_to_a_machine_on_it() {
    // Q-052, Q-091, Q-116 and Q-119 end to end: a machine that runs two
    // networks, bound to its cards by its settings, and a second one on two
    // wires to it, which binds its own networks in its configuration, to the
    // PCI slots of its cards. Each bundles its two cards into a bond and the
    // two bonds agree on LACP over the wires, which carry both networks --
    // one untagged, one in VLAN 20. The router's Kea and Unbound start under
    // the drop-ins that confine them and answer on each: the client is handed
    // an address on both by Kea, and its way out on the one it says the
    // internet reaches in by, and the router resolves through itself.
    //
    // The router's way out is a wire to the prober, which stands as the
    // world there as `atomos test` stands it (Q-144): the router's resolver
    // asks Quad9 at its addresses over TLS for the name the product pins,
    // and the world answers with a certificate for that name, of an
    // authority only a test image trusts -- and its clocks and its threat
    // feeds the same. No machine of the test is on QEMU's user network, so
    // nothing of it leaves this host: every DNS claim the router makes --
    // over TLS, resolved, rebinding refused, answers validated and a
    // forgery refused, the threat zones from fetched feeds -- is judged
    // against a world the test serves, never by how a resolver outside
    // judges the address this host goes out by. The real Quad9 is
    // measurement 0176's (`real_world::a_router_asks_the_real_quad9_over_tls`).
    let Served {
        mut router,
        mut client,
        world,
        router_round,
        router_said,
        client_said,
        at: _at,
    } = served_on_its_wires(Wiring::Bonded);
    // A card of `trunk` taken off its bus and plugged in again, judged by
    // its own unit (REQ-FIREWALL-219): the program on every card of the
    // bond again, the network's unit never started again, and every Kea
    // serving on -- asked by the router's test of its own, the test
    // daemon's `card-returned`, which no claim an image carries asks, here,
    // where the bond is two cards.
    assert!(
        claim_held(&router_said, &format!("tests:{CARD_RETURNED}")),
        "a card of the bond came back unprotected:\n{}",
        tail(&router_said)
    );
    the_keas_started_again_serve(&router_round, client_said.transcript(), &mut client);
    the_world_stood(&world);
    the_partner_gone_and_back(&mut router, &mut client);
    cables_pulled_and_reset(&mut router);
}

#[test]
fn a_router_serves_an_untagged_and_a_tagged_network_on_one_card_bound_by_its_address() {
    // speed-r29-1 and attack-r13-2 end to end (REQ-NET-888, REQ-NET-889):
    // the router bound as the lab binds its own -- `private` untagged and
    // `guests` in VLAN 20 on one card, named by its hardware address and
    // the PCI slot it was found in. The link NetworkManager makes for
    // `private` above the card, a passthru macvlan, wears the card's
    // address as its permanent one; a `.link` file that matched the address
    // alone took it too, and udev, giving it the card's name, failed
    // ("File exists"): `private` never came, and Kea, Unbound and the
    // ingress units bound to it failed. Here `private` bears its name, the
    // client is handed an address on each network by the router's Kea, the
    // ingress units protect both, the ingress assessment passes, and every
    // claim of both holds. The breaker: the `.link` file's match of the
    // address alone, as develop wrote it.
    let Served {
        router: _router,
        client: _client,
        world,
        router_round,
        router_said: _,
        client_said,
        at: _at,
    } = served_on_its_wires(Wiring::OneCard);
    for network in ["private", "guests"] {
        assert!(
            claim_held(&client_said, &format!("networks:up/{network}")),
            "the client was handed no address on {network}:\n{}",
            tail(&client_said)
        );
    }
    // The ingress program on every interface each network's frames arrive
    // on, and Kea serving on each behind it.
    for claim in [
        "ingress:attached/private",
        "ingress:attached/guests",
        "ingress:served/private",
        "ingress:served/guests",
    ] {
        assert!(
            claim_held(&router_round, claim),
            "{claim} was not asked, or did not hold:\n{}",
            tail(&router_round)
        );
    }
    the_world_stood(&world);
}

/// The machines of [`served_on_its_wires`], standing, and what they said.
struct Served {
    /// The router, its round asked once the client stood.
    router: Machine,
    /// The client on its wires.
    client: Machine,
    /// The prober, standing as the world on the router's way out.
    world: Machine,
    /// The router's round, asked once the client stood.
    router_round: Transcript,
    /// What the router said, to then.
    router_said: Said,
    /// What the client said, to its first round's end.
    client_said: Said,
    /// The test's workspace, which holds their directories: dropped last.
    at: Workspace,
}

/// The router of [`router_client_and_world_built`] wired as `wiring` says,
/// the client on its wires and the prober as the world on its way out,
/// each standing, the router's round asked once the client stood: nothing
/// failed to start on either, and every claim the router and the client
/// make of themselves held, and every attack was made.
fn served_on_its_wires(wiring: Wiring) -> Served {
    let cards = match wiring {
        Wiring::Bonded => CLIENT_CARDS.len(),
        Wiring::OneCard => 1,
    };
    let at = workspace();
    let (router_at, client_at, world_at) = (
        at.directory("router"),
        at.directory("client"),
        at.directory("world"),
    );
    // What its hypervisor hands the router to open its vault by.
    let (router_file, (vault, own)) =
        router_client_and_world_built(&router_at, &client_at, &world_at, wiring);

    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    // The router's effect test of the attacks (decision 0152): its start
    // asks their round. Its round deferred until the client stands: the
    // bond's agreement is the client's answer as much as the router's, and
    // asked before the client is up it could only fail.
    let mut its_router = the_router(&router_at, (&vault, &own), the_world_s_wire(&world_at), &[]);
    its_router.credentials.extend([attacked(), deferred()]);
    // On one card, the router's second private card is none of its.
    its_router.cards.truncate(1 + cards);
    let router_described = machine::Machine {
        // On the prober's wire: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&router_at, &world_at]),
        ..its_router
    };
    let client_described = machine::Machine {
        memory: atomos_qemu::machine::mebibytes(2048),
        disks: vec![booted_from(&started_from(&client_at))],
        cards: CLIENT_CARDS
            .into_iter()
            .zip(CLIENT_SLOTS)
            .zip(0..)
            .take(cards)
            .map(|((address, slot), wire_of)| {
                card(address, Some(slot), wire(&router_at, wire_of, false))
            })
            .collect(),
        // Asked again on its line, its cables pulled and put back.
        ports: vec![asked(&client_at)],
        // On the router's wires: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&router_at, &client_at]),
        ..described(&client_at)
    };
    on_wires_alone(&[&world_described, &router_described, &client_described]);

    // The world first, standing on its wire before the router asks it: a
    // machine that finds no world as it comes online backs off past the
    // time its claims are given to settle. The three run at once, each as
    // described: the router at what its build's record asks.
    let _machines = qemu::declared(
        Machines::like(1, &world_described)
            .and(Machines::like(1, &router_described))
            .and(Machines::like(1, &client_described)),
    );
    let world = standing(&world_at, &world_described);
    let mut router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &router_described,
    );
    // The client once the router's daemon waits: its unit is ordered after
    // the target the router starts into, by which Kea and Unbound have
    // started on the bond, so that what the client is handed is the
    // router's; what it asks before they answer it asks again while its own
    // claims settle.
    // An order across systemd's lines and the daemon's, which the console
    // alone holds both of; a copy torn there fails the wait, never passes.
    let target = "Reached target multi-user.target";
    let on_its_console = format!("{target:?} and {DEFERRING:?} on its console");
    let waiting = plain(
        &router.waiting_for(&on_its_console, Timeout::Boot.duration(), |said| {
            plain(said).contains(target) && plain(said).contains(DEFERRING)
        }),
    );
    assert!(
        waiting.find(target) < waiting.find(DEFERRING),
        "the router's daemon waited before its machine reached its target:\n{}",
        tail(&waiting)
    );
    let client = Machine::start(
        &enrolled_firmware(&client_at.join("keys"), &client_at),
        &client_at,
        &client_described,
    );
    let client_said = client
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    // And the router's round once the client stands: every claim, the
    // bond's agreement with the client among them, and the attacks.
    let router_round = router.ask_again(Timeout::Boot.duration());
    let router_said = router.said().plain();

    for said in [&router_said, &client_said] {
        it_handed_over(said);
        let failures: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("Failed to start") && !line.contains("atomos-testd"))
            .collect();
        assert!(
            failures.is_empty(),
            "something failed to start: {failures:?}"
        );
    }
    every_claim_it_makes_about_itself(&router_round, &[], 30);
    every_attack_made(&router_round);
    every_claim_it_makes_about_itself(&client_said, &[], 20);
    Served {
        router,
        client,
        world,
        router_round,
        router_said,
        client_said,
        at,
    }
}

/// The world stood up whole: past its first line, the prober waits for
/// the router on its wire -- three minutes at most, then it goes on
/// without it -- and lays its routes, and says its round, empty, as it
/// was handed nothing to ask; where any of that failed, it says so and
/// stands no more. Either line ends it: the prober says one of them,
/// never both (until 2026-12-24 a wait for both sat out its patience
/// in every run).
fn the_world_stood(world: &Machine) {
    let stood = world.until_any(
        &["TESTD probed summary", "TESTD probed nothing"],
        Timeout::Scenario.duration(),
    );
    assert!(
        stood
            .transcript()
            .lines()
            .any(|line| line.starts_with("TESTD probed summary 0 answered, 0 failed")),
        "the prober did not stand as the router's world:\n{}",
        tail(&stood)
    );
}

/// A VLAN's Kea stopped and started again leaves every network served
/// (keavlan): the router's own round keeps the Kea of `private` trying
/// its sockets, makes the VLAN `guests` again after it, stops the Kea of
/// `guests`, no other Kea taking its port meanwhile, and puts both back.
/// The client's first round ran before that round, which waits for it:
/// its leases on `guests` and `private` are of the Keas before the
/// restart. After it, the client's `guests` is taken down by its breaker
/// (`nmcli device disconnect`) -- its claim then fails: no address of
/// global scope is left on it -- and brought up again by its mend
/// (`nmcli connection up`, which returns once IPv4, the only method of
/// a machine with IPv6 off, has its address): the address it holds then
/// is an answer of the Kea of `guests` started again. That of `private`
/// after the restart is not asked by a lease here: taking the bond down
/// would take the VLAN on it down too (roadmap M0.541). Each daemon's
/// lines, `router_round` and `client_said`, as its transcript holds them.
fn the_keas_started_again_serve(
    router_round: &Transcript,
    client_said: &Transcript,
    client: &mut Machine,
) {
    assert!(
        router_round
            .lines()
            .any(|line| line.starts_with("TESTD ok ingress:dhcp_restarted/guests [")),
        "ingress:dhcp_restarted/guests did not hold:\n{}",
        tail(router_round)
    );
    for claim in ["networks:up/guests", "networks:up/private"] {
        assert!(
            client_said
                .lines()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} ["))),
            "{claim} did not hold:\n{}",
            tail(client_said)
        );
    }
    let leased = "networks:up/guests";
    let patience = Timeout::Scenario.duration();
    let broke = client.broke(leased, patience);
    // Its breaker plans another answer (expectations/networks.rs, `up`).
    assert_eq!(
        broke.trim_end(),
        format!(
            "TESTD broke {leased} {}",
            atomos_test_world::answer::Outcome::Otherwise.word()
        )
    );
    let down = client.asked_once(leased, patience);
    assert!(
        down.starts_with(&format!("TESTD failed {leased} [")),
        "the client's VLAN kept its address once taken down:\n{down}"
    );
    let mended = client.mended(leased, patience);
    assert_eq!(mended.trim_end(), format!("TESTD mended {leased}"));
    let leased_again = client.asked_once(leased, patience);
    assert!(
        leased_again.starts_with(&format!("TESTD ok {leased} [")),
        "the Kea of guests, started again, gave the client no lease:\n{leased_again}"
    );
}

// SPDX-License-Identifier: Apache-2.0

//! A router that serves its network to a machine on it, in a world the test
//! serves: the machines of `acceptance::router`, the prober as the world on
//! the router's way out. The same router in the real world is measurement
//! 0176's (`real_world`).

use atomos_qemu::machine;
use atomos_testkit::qemu::{
    Machine, asked, attacked, booted_from, card, described, enclosing, plain, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{
    began_at, claim_held, every_attack_made, every_claim_it_makes_about_itself, it_handed_over,
    reported_at, tail,
};
use crate::acceptance::building::{enrolled_firmware, started_from, wire};
use crate::acceptance::prober::{standing, the_world, the_world_s_wire};
use crate::acceptance::router::{
    CARD_RETURNED, CLIENT_CARDS, CLIENT_SLOTS, WORLD_CARD, cables_pulled_and_reset, on_wires_alone,
    router_client_and_world_built, the_router,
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
    let at = workspace();
    let (router_at, client_at, world_at) = (
        at.directory("router"),
        at.directory("client"),
        at.directory("world"),
    );
    // What its hypervisor hands the router to open its vault by.
    let (router_file, own) = router_client_and_world_built(&router_at, &client_at, &world_at);

    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    // The router's effect test of the attacks (decision 0152):
    // its start asks their round.
    let mut its_router = the_router(&router_at, &own, the_world_s_wire(&world_at), &[]);
    its_router.credentials.push(attacked());
    let router_described = machine::Machine {
        // On the prober's wire: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&router_at, &world_at]),
        ..its_router
    };
    let client_described = machine::Machine {
        memory: atomos_qemu::machine::mebibytes(2048),
        disks: vec![booted_from(&started_from(&client_at))],
        cards: vec![
            card(
                CLIENT_CARDS[0],
                Some(CLIENT_SLOTS[0]),
                wire(&router_at, 0, false),
            ),
            card(
                CLIENT_CARDS[1],
                Some(CLIENT_SLOTS[1]),
                wire(&router_at, 1, false),
            ),
        ],
        // On the router's wires: started in the test's workspace, which
        // holds both machines' directories.
        directory: enclosing(&[&router_at, &client_at]),
        ports: vec![asked(&client_at)],
        ..described(&client_at)
    };
    on_wires_alone(&[&world_described, &router_described, &client_described]);

    // The world first, standing on its wire before the router asks it: a
    // machine that finds no world as it comes online backs off past the
    // time its claims are given to settle.
    let world = standing(&world_at, &world_described);
    let mut router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &router_described,
    );
    // The client once the router's daemon begins: systemd has reached its
    // target before the daemon starts, so what the client is handed is the
    // router's Kea's and Unbound's and not a timeout's. Its bond is then up
    // while the router's first round is still asked, so the router's own
    // bond agrees on LACP with it in that round, and the round holds whole
    // -- the bond's agreement among its claims. Until 2026-12-26 the client
    // started only after the router's report, and the router's first round
    // waited out its sixty seconds' settling for a partner not there, which
    // with the boot and the attack round did not fit one Boot bound on a
    // host slow to hand its guests memory (qa-10's gate, 2026-12-26).
    began_at(&router, 0, Timeout::Boot);
    let client = Machine::start(
        &enrolled_firmware(&client_at.join("keys"), &client_at),
        &client_at,
        &client_described,
    );
    let (router_said, router_answered) = up_and_answered(&router);
    let (client_said, client_answered) = up_and_answered(&client);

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
    every_claim_it_makes_about_itself(&router_answered, &[], 30);
    every_attack_made(&router_answered);
    // A card of `trunk` taken off its bus and plugged in again, judged by
    // its own unit (REQ-FIREWALL-219): the program on every card of the
    // bond again, the network's unit never started again, and every Kea
    // serving on -- asked by the router's test of its own, the test
    // daemon's `card-returned`, which no claim an image carries asks, here,
    // where the bond is two cards.
    assert!(
        claim_held(&router_answered, &format!("tests:{CARD_RETURNED}")),
        "a card of the bond came back unprotected:\n{}",
        tail(&router_said)
    );
    every_claim_it_makes_about_itself(&client_answered, &[], 20);
    // A VLAN's Kea stopped and started again leaves every network served
    // (keavlan): the router's own round keeps the Kea of `private` trying
    // its sockets, makes the VLAN `guests` again after it, stops the Kea of
    // `guests`, no other Kea taking its port meanwhile, and puts both back;
    // the client, started after that round, is handed a lease on the VLAN
    // and on the network beside it, an address of global scope on each
    // that only a server's answer gives.
    for (said, claim) in [
        (&*router_answered, "ingress:dhcp_restarted/guests"),
        (&*client_answered, "networks:up/guests"),
        (&*client_answered, "networks:up/private"),
    ] {
        assert!(
            said.contains(&format!("TESTD ok {claim} [")),
            "{claim} did not hold:\n{}",
            tail(said)
        );
    }
    // The world stood up whole: past its first line, the prober waits for
    // the router on its wire -- three minutes at most, then it goes on
    // without it -- and lays its routes, and says its round, empty, as it
    // was handed nothing to ask; where any of that failed, it says so and
    // stands no more. Either line ends it: the prober says one of them,
    // never both (until 2026-12-24 a wait for both sat out its patience
    // in every run).
    let stood = world.waiting_for_answers(Timeout::Scenario, |answered| {
        ["TESTD probed summary", "TESTD probed nothing"]
            .iter()
            .any(|marker| answered.contains(marker))
    });
    assert!(
        stood.contains("TESTD probed summary 0 answered, 0 failed"),
        "the prober did not stand as the router's world:\n{}",
        tail(&stood)
    );
    cables_pulled_and_reset(&mut router);
}

/// What `machine` said on its console, and what its daemon answered on its
/// own line, once it answered its claims and systemd reached its target.
/// Its first start's, every answer its summary counts read; systemd reached
/// its target before the daemon, which starts after it, answered.
fn up_and_answered(machine: &Machine) -> (String, atomos_testkit::qemu::Answered) {
    let answered = reported_at(machine, 0, Timeout::Boot);
    let said = machine.until(&["Reached target multi-user.target"], Timeout::Boot);
    (plain(&said), answered)
}

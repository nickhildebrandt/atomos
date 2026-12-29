// SPDX-License-Identifier: Apache-2.0

//! A router whose resolvers over TLS refuse it from its first boot, in a
//! world the test serves: the case of hermeticdns2's cut run, in which a
//! router asked the root's servers in plain DNS for the names beneath its
//! zones of a policy's (block rootleak, roadmap M4.214).

use std::path::{Path, PathBuf};

use atomos_config::expectations::{derive, traffic, wire};
use atomos_qemu::machine::{self, Capture};
use atomos_testkit::qemu::{self, Machine, Machines, enclosing, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{left_out_of, tail};
use crate::acceptance::building::{built, enrolled_firmware, output};
use crate::acceptance::kept::machine_own;
use crate::acceptance::prober::{PROBER_CONFIGURATION, the_world, the_world_s_wire};
use crate::acceptance::router::{
    WORLD_CARD, on_wires_alone, router_building, the_router, the_router_s_project,
};
use crate::acceptance::vm::{alone_in_a_project, assembled};
use crate::common::fixtures::{UPLINK_CARD, WAY_OUT};

/// What the router alone on its bond cannot hold, and why: left out
/// (Q-187), never asked, so never waited for.
const ALONE: &[(&str, &str)] = &[(
    "networks:aggregated/private",
    "no machine stands on the other end of the router's bond in this test, so no partner \
     answers the agreement",
)];

/// Verifies: REQ-UNBOUND-6, REQ-FIREWALL-217. Technique: scenario. Oracle:
/// observation.
///
/// The router of `acceptance::router`, which fetches Feodo Tracker's and
/// Spamhaus DROP's feeds and asks its resolvers over TLS, booted with the
/// prober as its world -- whose resolvers answer at their addresses in the
/// clear alone, so that every connection to port 853 is refused at once, as
/// a resolver that is not listening refuses it, from the router's first
/// frame on. No feed can be fetched, so the canaries of its zones are asked
/// before any feed's zone holds them: the capture's case. Judged by what
/// crossed its way out the whole run long -- Unbound's own start at boot,
/// every claim its daemon asks and the minute it is given to settle --
/// read from QEMU's capture of the card by the classification of
/// `traffic:encrypted`, which lets no question to a resolver the
/// configuration declares pass in the clear, and by the router's own claim
/// that nothing leaves for port 53, `dns:nothing_in_the_clear`; and by its
/// claim of the firewall's wall behind the resolver,
/// `firewall:resolver_walled`: the wall's rule stands in the output chain
/// and its counter, of the resolver's own questions alone, does not grow
/// while every zone the resolver holds is asked, and a name of the
/// world's -- read as it stands, nothing told the resolver and nothing
/// started again (D-20261224-1421). That the wall drops what the resolver
/// would send the root's servers is the kernel's word in the evaluation's
/// oracle on the output hook (`rule_evaluation`, `SENDING`). That the cut
/// was there is the router's own word: neither resolver is reached.
///
/// The capture's window is a bound of its own: the cut's claims,
/// `dns:reaches/` of each resolver, fail by the cut and are asked again
/// until sixty seconds past the round's first pass (docs/boot/testd.md, "A
/// machine is given time to settle"), so that the round, and the capture up
/// to its summary, hold the router's resolver retrying under the cut for
/// that minute at least. No claim that can only fail on this machine holds
/// it open: the bond's agreement, `networks:aggregated/private`, which no
/// machine on the bond's other end can answer here, is left out ([`ALONE`]).
#[test]
fn a_router_whose_resolvers_refuse_it_from_its_first_boot_says_no_name_in_the_clear() {
    let at = workspace();
    let (router_at, world_at) = (at.directory("router"), at.directory("world"));
    let (router_file, (vault, own)) = router_and_world_built(&router_at, &world_at);

    let config = assembled(&router_file);
    let world_described = the_world(&world_at, &router_file, (WAY_OUT, WORLD_CARD));
    the_world_s_resolvers_in_the_clear(&world_at, &config);

    let wired = at.directory("wire");
    let captured = wired.join("uplink.pcap");
    let mut its_router = the_router(&router_at, (&vault, &own), the_world_s_wire(&world_at), &[]);
    let left_out = router_at.join("left-out.credential");
    left_out_of(
        &std::fs::read(output(&router_at, "efi")).expect("the router's image"),
        ALONE,
        &left_out,
    );
    its_router
        .credentials
        .push(machine::Credential::File(left_out));
    its_router.cards[0].capture = Some(Capture {
        file: captured.clone(),
        length: traffic::KEPT,
    });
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
    let mut router = Machine::start(
        &enrolled_firmware(&router_at.join("keys"), &router_at),
        &router_at,
        &router_described,
    );
    let said = router.until(&["TESTD summary"], Timeout::Scenario.duration());
    for line in [
        // The cut: neither resolver reached over TLS.
        "TESTD failed dns:reaches/9.9.9.9 ",
        "TESTD failed dns:reaches/149.112.112.112 ",
        // And, its resolver started again under the cut, nothing for port
        // 53: every zone it holds asked, and a name of the world's.
        "TESTD ok dns:nothing_in_the_clear ",
        // And the firewall's wall behind it stands, and the resolver sent it
        // nothing to hold (roadmap M4.215).
        "TESTD ok firewall:resolver_walled ",
    ] {
        assert!(
            said.transcript()
                .lines()
                .any(|answer| answer.starts_with(line)),
            "{line}:\n{}",
            tail(&said.plain())
        );
    }
    router
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));

    let carried = nothing_in_the_clear_crossed(
        &std::fs::read(&captured).expect("the way out's capture"),
        &config,
    );
    println!("the way out carried, by verdict: {carried}");
}

/// The wired router built in `router_at` and the prober in `world_at`, at
/// once, each with a cache of its own: the router's file, and its own vault
/// and passphrase ([`machine_own`]): its hypervisor is handed the
/// passphrase.
fn router_and_world_built(router_at: &Path, world_at: &Path) -> (PathBuf, (String, String)) {
    let (project, settings) = the_router_s_project(router_at);
    let router_file = std::thread::scope(|all| {
        let world = all.spawn(|| {
            let prober = alone_in_a_project(world_at, PROBER_CONFIGURATION);
            built(world_at, &prober.display().to_string(), true, None);
        });
        let router = router_building(router_at, &project, &settings);
        world.join().expect("the prober built");
        router
    });
    (router_file, machine_own(&project, "router"))
}

/// The world handed to the prober in `world_at`, its resolvers -- every one
/// the machine `config` assembles asks over TLS -- each answering in the
/// clear alone: the name it proves taken from its line, so that nothing
/// listens on port 853 -- handed again, packed, as QEMU hands the prober
/// the packed file ([`atomos_test_image::handed::written`]).
fn the_world_s_resolvers_in_the_clear(world_at: &Path, config: &atomos_config::schema::Config) {
    use atomos_test_world::{Kind, written};
    let world_file = world_at.join("world");
    let mut world = std::fs::read_to_string(&world_file).expect("the world handed");
    let read = wire::world_read(&wire::world(config)).expect("the router's world");
    let mut cut = 0;
    for resolver in &read.resolvers {
        if let Some(proven) = &resolver.proven {
            let over_tls = written(
                Kind::Resolver,
                &[resolver.address.as_str(), proven.as_str()],
            );
            assert!(world.contains(&over_tls), "{over_tls:?} in:\n{world}");
            world = world.replace(
                &over_tls,
                &written(Kind::Resolver, &[resolver.address.as_str(), "-"]),
            );
            cut += 1;
        }
    }
    assert_eq!(cut, 2, "the router asks both its resolvers over TLS");
    atomos_test_image::handed::written(world_at, "world", &world)
        .expect("the world, its resolvers in the clear");
}

/// What crossed the way out of the machine `config` assembles, `capture`,
/// judged by the classification of `traffic:encrypted` against its claims:
/// nothing its system said in the clear that no row allows. What it
/// carried, by verdict, counted.
fn nothing_in_the_clear_crossed(capture: &[u8], config: &atomos_config::schema::Config) -> String {
    // What the router's firmware says as it starts, before its system runs:
    // OVMF's own network stack takes the card and claims IPv6's link-local
    // address (a Multicast Listener Report, a Neighbor Solicitation), which
    // no row of the classification names, as the machine's system never
    // speaks IPv6. Told apart by the order QEMU kept them in: each before
    // the first IPv4 frame the router sends, its system's first DHCP.
    let (firmware, system) = ipv6_before_ipv4(capture, UPLINK_CARD);
    assert_eq!(
        system, 0,
        "the router's system said IPv6 on its way out, {system} frame(s)"
    );
    let answered = traffic::answered(
        &[(UPLINK_CARD, capture.to_vec())],
        &wire::write(&derive(config)),
    )
    .unwrap_or_else(|why| panic!("the way out's capture: {why}"));
    // Every verdict kept with the run's output, counted by its kind; a card
    // that said nothing would be a finding of its own.
    let mut counted = std::collections::BTreeMap::new();
    for verdict in answered.record.lines() {
        *counted.entry(verdict.to_owned()).or_insert(0_usize) += 1;
    }
    // The firmware's frames as the classification names an IPv6 packet, by
    // its next header and its destination: the report behind a hop-by-hop
    // header (0) and the solicitation (ICMPv6, 58), each to a group of the
    // link's own scope.
    let firmware_s = |finding: &str| {
        [
            "IPv6 next header 0 to ff02::",
            "IPv6 next header 58 to ff02::",
        ]
        .iter()
        .any(|named| finding.starts_with(named))
            && finding.ends_with(", which no row names")
    };
    assert!(
        answered
            .findings
            .iter()
            .all(|finding| firmware > 0 && firmware_s(finding)),
        "the router said in the clear what it should not have: {:?}",
        answered.findings
    );
    format!("{counted:?}; the firmware's IPv6 frames: {firmware}")
}

/// How many IPv6 frames the machine whose card is `card` sent in `capture`,
/// a pcap file, before its first IPv4 frame -- and how many after it.
fn ipv6_before_ipv4(capture: &[u8], card: &str) -> (usize, usize) {
    let card: Vec<u8> = card
        .split(':')
        .map(|pair| u8::from_str_radix(pair, 16).expect("a hexadecimal pair"))
        .collect();
    let (mut before, mut after, mut ipv4_seen) = (0, 0, false);
    let mut at = 24;
    while let Some(header) = capture.get(at..at + 16) {
        let kept = u32::from_le_bytes(header[8..12].try_into().expect("four bytes")) as usize;
        let frame = capture
            .get(at + 16..at + 16 + kept)
            .expect("a whole record");
        at += 16 + kept;
        if frame.get(6..12) != Some(card.as_slice()) {
            continue;
        }
        match frame.get(12..14) {
            Some([0x08, 0x00]) => ipv4_seen = true,
            Some([0x86, 0xdd]) if ipv4_seen => after += 1,
            Some([0x86, 0xdd]) => before += 1,
            _ => {}
        }
    }
    (before, after)
}

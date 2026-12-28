// SPDX-License-Identifier: Apache-2.0

//! What a machine whose links the atomos Network Manager owns claims of its
//! links' engines (roadmap M21.6).

use atomos_config::expectations::{
    Breaker, Check, ENGINE_EXPOSURE, ENGINE_UNIT, Expectation, engines,
};
use atomos_test_world::answer::Outcome;

use super::common::projects::on;
use super::{COHERENT, HOME, argv, check_of};

/// The claims of [`COHERENT`]'s engines, `heard` the networks whose links
/// hear their neighbours.
fn claimed(heard: &[&str]) -> Vec<Expectation> {
    let config = on(HOME, COHERENT)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    engines(&config, heard)
}

/// Verifies: REQ-PERM-267, REQ-NET-809. Technique: partition -- a link
/// that hears its neighbours beside a network that does not, no link that
/// does, and one the configuration has not. Oracle: the engines' units as
/// the build names them, the ceiling its oracle holds the template under,
/// and the kinds of docs/boot/testd.md.
#[test]
fn a_link_s_engine_is_claimed_confined_and_its_wire_s_neighbour_heard_there_alone() {
    let claims = claimed(&["private"]);
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "hardening:confined/atomos-network-manager-engine@.service",
            "networks:neighbour_heard/private",
            "networks:neighbour_apart/private",
        ]
    );
    assert_eq!(
        check_of(&claims, ids[0]),
        Check::CommandSucceeds {
            argv: argv(&[
                "systemd-analyze",
                "security",
                &format!("--threshold={ENGINE_EXPOSURE}"),
                &format!("{ENGINE_UNIT}@0.service"),
            ]),
        }
    );
    assert_eq!(
        check_of(&claims, "networks:neighbour_heard/private"),
        Check::NeighbourTold {
            link: "private".to_owned(),
            network: "private".to_owned(),
            told: true,
        }
    );
    // The other network the prober stands on: never heard on this link.
    assert_eq!(
        check_of(&claims, "networks:neighbour_apart/private"),
        Check::NeighbourTold {
            link: "private".to_owned(),
            network: "external".to_owned(),
            told: false,
        }
    );
    // A machine on one network: the prober stands on no other wire.
    let alone = on(
        "networks:\n  - name: home\n    internet: outbound\n",
        "networks:\n  - network: home\n",
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    let ids: Vec<String> = engines(&alone, &["home"])
        .into_iter()
        .map(|claim| claim.id)
        .collect();
    assert_eq!(
        ids,
        [
            "hardening:confined/atomos-network-manager-engine@.service",
            "networks:neighbour_heard/home",
        ]
    );
    for heard in [&[][..], &["guests"][..]] {
        assert_eq!(claimed(heard).len(), 0, "{heard:?}");
    }
}

/// Verifies: REQ-PERM-267, REQ-NET-809. Technique: breakers, one per
/// claim. Oracle: what each claim asks -- the capability the template's
/// oracle scores over the ceiling, the engines' socket, and another card's
/// frames on this link.
#[test]
fn each_engine_claim_is_broken_by_what_it_rules_out() {
    let claims = claimed(&["private", "external"]);
    let breaker = |id: &str| {
        let Some(Breaker::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        }) = claims
            .iter()
            .find(|claim| claim.id == id)
            .map(|claim| claim.breaker.clone())
        else {
            panic!("no commands break {id}");
        };
        (breaks, mends)
    };
    let (breaks, mends) = breaker("hardening:confined/atomos-network-manager-engine@.service");
    assert!(
        breaks.contains("/atomos-network-manager-engine@.service.d/")
            && breaks.contains("AmbientCapabilities=CAP_NET_RAW")
            && breaks.contains("CapabilityBoundingSet=CAP_NET_RAW"),
        "{breaks}"
    );
    assert!(
        mends.contains("atomos-network-manager-engine@.service.d/"),
        "{mends}"
    );
    assert_eq!(
        breaker("networks:neighbour_heard/external"),
        (
            "systemctl stop atomos-network-manager-engine.socket \
             'atomos-network-manager-engine@*.service'"
                .to_owned(),
            "systemctl start atomos-network-manager-engine.socket".to_owned()
        )
    );
    // Each link's other is the first other network: external's, private.
    assert_eq!(
        breaker("networks:neighbour_apart/external"),
        (
            "tc qdisc add dev 'private' handle ffff: ingress && tc filter add dev 'private' \
             parent ffff: protocol 0x88cc matchall action mirred ingress mirror dev 'external'"
                .to_owned(),
            "tc qdisc del dev 'private' handle ffff: ingress".to_owned()
        )
    );
    assert_eq!(
        claims.len(),
        5,
        "one ceiling, and each link heard and apart"
    );
}

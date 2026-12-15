// SPDX-License-Identifier: Apache-2.0

//! Where the XDP ingress program is attached and what it does there,
//! derived from the networks (decision 0086), and what it claims.

use atomos_config::expectations::{Breaker, Check, Expectation, Flood, Level};
use atomos_node::xdp::Protection;
use indoc::indoc;

use super::common::claims::{claim, claims_on};
use super::common::projects::on;

/// A project of a network handed out, one provided and handed nothing,
/// one the internet reaches, and a VPN of its own.
const PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: lan
        vlan: 10
        range: 192.168.10.0/24
        dhcp: 192.168.10.100-192.168.10.200
      - name: servers
        vlan: 20
        range: 192.168.20.0/24
      - name: uplink
        internet: exposed
"};

/// A router of [`PROJECT`] on all three.
const ROUTER: &str = indoc! {"
    networks:
      - network: lan
        role: provider
      - network: servers
        role: provider
      - network: uplink
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

/// A project of the uplink alone.
const UPLINK: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: uplink
        internet: exposed
"};

/// A machine of [`UPLINK`], as somebody else's client.
const CLIENT: &str = indoc! {"
    networks:
      - network: uplink
"};

fn words(config: &atomos_config::schema::Config) -> Vec<String> {
    atomos_config::ingress::attachments(config)
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn every_wire_gets_the_early_drops_and_a_provided_one_storm_control_and_dhcp_where_kea_serves() {
    let router = on(PROJECT, ROUTER).expect("the router");
    assert_eq!(
        words(&router),
        [
            "lan/10=early,dhcp,storm@192.168.10.0",
            "servers/20=early,storm",
            "uplink=early"
        ]
    );
    let lan = &atomos_config::ingress::attachments(&router)[0];
    assert!(lan.protections.contains(&Protection::Dhcp));
    assert_eq!(lan.subnet, Some(std::net::Ipv4Addr::new(192, 168, 10, 0)));
    let client = on(UPLINK, CLIENT).expect("the client");
    assert_eq!(words(&client), ["uplink=early"]);
}

#[test]
fn a_pppoe_session_carries_no_frame_the_program_reads() {
    let dialled = indoc! {"
        networks:
          - network: lan
            role: provider
          - network: servers
            role: provider
          - network: uplink
            pppoe:
              username: ISP-user
              password: vault:pppoe-isp
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let router = on(PROJECT, dialled).expect("the router");
    assert_eq!(
        words(&router),
        [
            "lan/10=early,dhcp,storm@192.168.10.0",
            "servers/20=early,storm"
        ]
    );
}

#[test]
fn the_program_is_claimed_on_every_interface_and_a_flood_where_it_limits_dhcp() {
    let claims = claims_on(PROJECT, ROUTER);
    let ids: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("ingress:"))
        .collect();
    assert_eq!(
        ids,
        [
            "ingress:verdicts",
            "ingress:reattached",
            "ingress:attached/lan",
            "ingress:attached/servers",
            "ingress:attached/uplink",
            "ingress:dhcp_flood/lan",
            "ingress:dhcp_flood_spoofed_source/lan",
            "ingress:dhcp_flood_double_tagged/lan"
        ]
    );
    // Broken while the unit runs: killed, its restart held back.
    let killed = Breaker::Commands {
        breaks: "mkdir -p '/run/systemd/system/atomos-node.service.d' && printf %s \
                 '[Service]\nRestart=no\n' > \
                 '/run/systemd/system/atomos-node.service.d'/atomos-broken.conf && systemctl \
                 daemon-reload && systemctl kill --signal=KILL 'atomos-node.service'"
            .to_owned(),
        mends: "rm '/run/systemd/system/atomos-node.service.d'/atomos-broken.conf && systemctl \
                daemon-reload && systemctl start 'atomos-node.service'"
            .to_owned(),
    };
    let attached: &Expectation = claim(&claims, "ingress:attached/lan");
    assert_eq!(
        attached.check,
        Check::IngressAttached {
            interface: "lan".to_owned()
        }
    );
    assert_eq!(attached.level, Level::Two);
    assert_eq!(attached.breaker, killed);
    assert_eq!(claim(&claims, "ingress:attached/uplink").breaker, killed);
    assert_eq!(attached.origin.field, "networks.role");
    assert_eq!(
        claim(&claims, "ingress:attached/uplink").check,
        Check::IngressAttached {
            interface: "uplink".to_owned()
        }
    );
    // Each flood broken alike: the program gone, which lets it all through;
    // mended with Kea's leases forgotten, and both started again.
    let starved = Breaker::Commands {
        breaks: "systemctl stop atomos-node.service".to_owned(),
        mends: "systemctl stop kea-dhcp4-server.service && rm -f /var/lib/kea/kea-leases4.csv \
                /var/lib/kea/kea-leases4.csv.2 /var/lib/kea/kea-leases4.csv.1 \
                /var/lib/kea/kea-leases4.csv.completed && systemctl start \
                kea-dhcp4-server.service && systemctl start atomos-node.service"
            .to_owned(),
    };
    for (id, flood) in [
        ("ingress:dhcp_flood/lan", Flood::MadeUp),
        (
            "ingress:dhcp_flood_spoofed_source/lan",
            Flood::SpoofedSource,
        ),
        ("ingress:dhcp_flood_double_tagged/lan", Flood::DoubleTagged),
    ] {
        let claimed = claim(&claims, id);
        assert_eq!(
            claimed.check,
            Check::DhcpFloodWithstood {
                network: "lan".to_owned(),
                flood,
            },
            "{id}"
        );
        assert_eq!(claimed.level, Level::Four, "{id}");
        assert_eq!(claimed.origin.field, "networks.dhcp", "{id}");
        assert_eq!(claimed.breaker, starved, "{id}");
    }
    let hidden = Breaker::Commands {
        breaks: "mount --bind /dev/null /usr/lib/atomos/xdp/ingress.o".to_owned(),
        mends: "umount /usr/lib/atomos/xdp/ingress.o".to_owned(),
    };
    let verdicts = claim(&claims, "ingress:verdicts");
    assert_eq!(verdicts.check, Check::IngressVerdicts);
    assert_eq!(verdicts.breaker, hidden);
    let reattached = claim(&claims, "ingress:reattached");
    assert_eq!(reattached.check, Check::IngressReattached);
    assert_eq!(reattached.level, Level::Two);
    assert_eq!(reattached.origin.field, "networks.role");
    assert_eq!(reattached.breaker, hidden);
}

#[test]
fn a_machine_without_a_network_kea_serves_is_claimed_no_flood() {
    let claims = claims_on(UPLINK, CLIENT);
    let ids: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("ingress:"))
        .collect();
    assert_eq!(
        ids,
        [
            "ingress:verdicts",
            "ingress:reattached",
            "ingress:attached/uplink"
        ]
    );
}

#[test]
fn the_decision_says_each_interface_and_what_the_program_does_there() {
    let router = on(PROJECT, ROUTER).expect("the router");
    let decision = atomos_config::decisions::derive(&router)
        .into_iter()
        .find(|decision| decision.about == "ingress")
        .expect("the decision");
    assert_eq!(
        decision.decided,
        "XDP on lan (early, dhcp, storm), servers (early, storm), uplink (early)"
    );
    assert!(
        decision.because.contains("decision 0086"),
        "{}",
        decision.because
    );
}

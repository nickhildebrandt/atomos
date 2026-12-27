// SPDX-License-Identifier: Apache-2.0

//! Where the XDP ingress program is attached and what it does there,
//! derived from the networks (decision 0086), and what it claims.

use atomos_config::expectations::{Breaker, Check, Expectation, Flood, Level};
use atomos_ingress_definition::attachment::Protection;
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
            "1:lan/10=early,dhcp,storm@192.168.10.0",
            "2:servers/20=early,storm",
            "3:uplink=early"
        ]
    );
    let lan = &atomos_config::ingress::attachments(&router)[0];
    assert!(lan.protections.contains(&Protection::Dhcp));
    assert_eq!(lan.subnet, Some(std::net::Ipv4Addr::new(192, 168, 10, 0)));
    let client = on(UPLINK, CLIENT).expect("the client");
    assert_eq!(words(&client), ["1:uplink=early"]);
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
        // Each numbered by its network's place among them all: the
        // session's third is none of the program's, and no other network
        // takes its number.
        [
            "1:lan/10=early,dhcp,storm@192.168.10.0",
            "2:servers/20=early,storm"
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
            "ingress:privilege_unheld",
            "ingress:attached/lan",
            "ingress:judged/lan",
            "ingress:attached/servers",
            "ingress:judged/servers",
            "ingress:attached/uplink",
            "ingress:served/lan",
            "ingress:dhcp_held_back/lan",
            "ingress:late_port/lan",
            "ingress:vlan_remade/lan",
            "ingress:dhcp_flood/lan",
            "ingress:dhcp_flood_spoofed_source/lan",
            "ingress:dhcp_flood_double_tagged/lan"
        ]
    );
    // Broken by the pin of the link on the network's port taken away, which
    // takes the program off the port; mended by the network's unit
    // attaching anew.
    let attached: &Expectation = claim(&claims, "ingress:attached/lan");
    assert_eq!(
        attached.check,
        Check::IngressAttached {
            interface: "lan".to_owned()
        }
    );
    assert_eq!(
        attached.breaker,
        Breaker::Commands {
            breaks: "rm /run/atomos-ingress/bpf/links/$(cat /sys/class/net/'lan'/iflink)"
                .to_owned(),
            mends: "systemctl restart 'atomos-ingress@lan.service'".to_owned(),
        }
    );
    assert_eq!(attached.origin.field, "networks.role");
    assert_eq!(
        claim(&claims, "ingress:attached/uplink").check,
        Check::IngressAttached {
            interface: "uplink".to_owned()
        }
    );
    // Each flood broken alike: the limit lifted on the network -- its unit
    // started again with its attachment limiting no DHCP, still protecting
    // it, so that its Kea serves it -- which lets it all through; mended
    // with the network's Kea's leases forgotten, and both started again.
    let starved = Breaker::Commands {
        breaks: "mkdir -p '/run/systemd/system/atomos-ingress@lan.service.d' && printf %s \
                 '[Service]\nExecStart=\nExecStart=/usr/lib/atomos/atomos-ingress attach \
                 1:lan/10=early,storm\n' > \
                 '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
                 systemctl daemon-reload && systemctl restart 'atomos-ingress@lan.service'"
            .to_owned(),
        mends: "rm '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
                systemctl daemon-reload && systemctl stop 'atomos-kea@lan.service' && rm -f \
                '/var/lib/kea/kea-leases4-lan.csv' '/var/lib/kea/kea-leases4-lan.csv.2' \
                '/var/lib/kea/kea-leases4-lan.csv.1' '/var/lib/kea/kea-leases4-lan.csv.completed' \
                && systemctl restart 'atomos-ingress@lan.service' && systemctl start \
                'atomos-kea@lan.service'"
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
}

#[test]
fn the_verdicts_and_the_privilege_are_claimed_once_a_machine() {
    let claims = claims_on(PROJECT, ROUTER);
    let verdicts = claim(&claims, "ingress:verdicts");
    assert_eq!(verdicts.check, Check::IngressVerdicts);
    assert_eq!(
        verdicts.breaker,
        Breaker::Commands {
            breaks: "mount --bind /dev/null /usr/lib/atomos/xdp/ingress.o".to_owned(),
            mends: "umount /usr/lib/atomos/xdp/ingress.o".to_owned(),
        }
    );
    // No process left holding the right to load a program: broken by a
    // unit of atomos's name started holding it.
    let unheld = claim(&claims, "ingress:privilege_unheld");
    assert_eq!(unheld.check, Check::IngressPrivilegeUnheld);
    assert_eq!(unheld.level, Level::Three);
    assert_eq!(
        unheld.breaker,
        Breaker::Commands {
            breaks: "systemd-run --unit=atomos-held-bpf.service -p DynamicUser=yes -p \
                     AmbientCapabilities=CAP_BPF -p CapabilityBoundingSet=CAP_BPF \
                     /usr/bin/sleep infinity"
                .to_owned(),
            mends: "systemctl stop atomos-held-bpf.service".to_owned(),
        }
    );
}

#[test]
fn a_tagged_network_is_claimed_judged_as_its_own_broken_by_its_unit_attaching_the_next_vlan() {
    let claims = claims_on(PROJECT, ROUTER);
    let judged = claim(&claims, "ingress:judged/lan");
    assert_eq!(
        judged.check,
        Check::IngressJudged {
            interface: "lan".to_owned(),
            number: 1,
            vlan: 10,
        }
    );
    assert_eq!(judged.level, Level::Three);
    assert_eq!(judged.origin.field, "networks.role");
    assert_eq!(
        judged.breaker,
        Breaker::Commands {
            breaks: "mkdir -p '/run/systemd/system/atomos-ingress@lan.service.d' && printf %s \
                     '[Service]\nExecStart=\nExecStart=/usr/lib/atomos/atomos-ingress attach \
                     1:lan/11=early,dhcp,storm@192.168.10.0\n' > \
                     '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
                     systemctl daemon-reload && systemctl restart 'atomos-ingress@lan.service'"
                .to_owned(),
            mends: "rm '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
                    systemctl daemon-reload && systemctl restart 'atomos-ingress@lan.service'"
                .to_owned(),
        }
    );
    // The last VLAN moved to the first, never past the last there is.
    let last = indoc! {"
        domain: home.arpa
        networks:
          - name: lan
            vlan: 4094
            range: 192.168.10.0/24
          - name: uplink
            internet: exposed
    "};
    let lone = indoc! {"
        networks:
          - network: lan
            role: provider
          - network: uplink
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let claims = claims_on(last, lone);
    let Breaker::Commands { breaks, .. } = &claim(&claims, "ingress:judged/lan").breaker else {
        panic!("commands");
    };
    assert!(breaks.contains(" attach 1:lan/1=early,storm\n"), "{breaks}");
}

/// The router of [`PROJECT`] on a machine that bonds two cards for
/// `servers` and carries `lan` on the bond too, and binds `uplink` to no
/// card.
fn bonded_router() -> atomos_config::schema::Config {
    let mut config = on(PROJECT, ROUTER).expect("the router");
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        bound: vec!["lan".to_owned(), "servers".to_owned(), "uplink".to_owned()],
        tagged: vec!["lan".to_owned()],
        bonds: vec![atomos_config::machine::Bonded {
            network: "servers".to_owned(),
            mode: "802.3ad".to_owned(),
            sockets: vec![
                "52:54:00:00:30:01".to_owned(),
                "52:54:00:00:30:02".to_owned(),
            ],
        }],
        sockets: vec![
            ("servers".to_owned(), "trunk".to_owned()),
            ("lan".to_owned(), "trunk".to_owned()),
        ],
    });
    config
}

#[test]
fn the_program_on_a_bond_is_taken_off_each_of_its_cards() {
    let claims = atomos_config::expectations::derive(&bonded_router());
    // The VLAN on the bond as the bond itself: each card's link.
    for network in ["lan", "servers"] {
        let Breaker::Commands { breaks, .. } =
            &claim(&claims, &format!("ingress:attached/{network}")).breaker
        else {
            panic!("commands");
        };
        assert_eq!(
            breaks,
            "for card in /sys/class/net/'servers'/lower_*; do rm \
             /run/atomos-ingress/bpf/links/\"$(cat \"$card/ifindex\")\" || exit 1; done"
        );
    }
}

/// The router of [`PROJECT`] bound to a machine whose `servers` is a bond
/// of the cards `sockets`, `lan` tagged on it, and `uplink` on a card of
/// its own.
fn bonded(sockets: &[&str]) -> atomos_config::schema::Config {
    let mut config = on(PROJECT, ROUTER).expect("the router");
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        bound: vec!["lan".to_owned(), "servers".to_owned(), "uplink".to_owned()],
        tagged: vec!["lan".to_owned()],
        bonds: vec![atomos_config::machine::Bonded {
            network: "servers".to_owned(),
            mode: "802.3ad".to_owned(),
            sockets: sockets.iter().map(|socket| (*socket).to_owned()).collect(),
        }],
        sockets: vec![
            ("servers".to_owned(), "trunk".to_owned()),
            ("lan".to_owned(), "trunk".to_owned()),
            ("uplink".to_owned(), "52:54:00:00:30:09".to_owned()),
        ],
    });
    config
}

/// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
#[test]
fn each_card_of_a_bond_is_judged_by_its_socket_and_a_card_of_its_own_is_none() {
    // Partition: a bond's cards, by address and by slot, each once; a
    // network on a card of its own, or a machine with no binding, has none.
    let config = bonded(&["52:54:00:00:30:01", "pci-0000:00:10.0"]);
    assert_eq!(
        atomos_config::ingress::cards(&config),
        ["52:54:00:00:30:01", "pci-0000:00:10.0"]
    );
    assert_eq!(
        atomos_config::ingress::cards(&on(PROJECT, ROUTER).expect("the router")),
        [] as [String; 0]
    );
    // Each card's unit under the ceiling of a network's, which it is
    // confined as.
    let ceilings = atomos_config::expectations::ceilings(&config);
    for socket in ["52:54:00:00:30:01", "pci-0000:00:10.0"] {
        assert!(
            ceilings.contains(&(
                format!("atomos-ingress-card@{socket}.service"),
                atomos_config::expectations::INGRESS_ATTACH_EXPOSURE
            )),
            "{ceilings:?}"
        );
    }
}

/// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
#[test]
fn a_breaker_that_starts_a_bond_s_network_again_tells_it_the_cards_its_unit_is_told() {
    // Partition: the VLAN `lan` on the bond, whose unit is told the bond's
    // cards, and whose breakers that start it again with another
    // attachment tell them alike; `uplink`, on a card in no bond, none.
    let config = bonded(&["52:54:00:00:30:01", "pci-0000:00:10.0"]);
    let claims = atomos_config::expectations::derive(&config);
    for id in ["ingress:judged/lan", "ingress:dhcp_flood/lan"] {
        let Breaker::Commands { breaks, .. } = &claim(&claims, id).breaker else {
            panic!("{id} is broken by commands");
        };
        assert!(
            breaks.contains("/usr/lib/atomos/atomos-ingress attach 1:lan/")
                && breaks.contains(" 52:54:00:00:30:01 pci-0000:00:10.0\n"),
            "{id}: {breaks}"
        );
    }
}

/// Verifies: REQ-FIREWALL-219. Technique: decision-table. Oracle: specification.
#[test]
fn a_bond_s_card_plugged_in_again_is_claimed_once_broken_by_its_cards_upholding_held_aside() {
    // State transition, on the first network Kea serves on a bond -- the
    // VLAN `lan`, tagged on it -- and on the bond's first card; oracle:
    // decision 0086, a card of a bond judged by a unit of its own.
    let config = bonded(&["52:54:00:00:30:01", "pci-0000:00:10.0"]);
    let claims = atomos_config::expectations::derive(&config);
    let returned: Vec<&Expectation> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("ingress:card_returned/"))
        .collect();
    let [returned] = returned.as_slice() else {
        panic!("one claim: {returned:?}");
    };
    assert_eq!(returned.id, "ingress:card_returned/lan");
    assert_eq!(
        returned.check,
        Check::IngressCardReturned {
            interface: "lan".to_owned(),
            number: 1,
            vlan: 10,
            socket: "52:54:00:00:30:01".to_owned(),
        }
    );
    assert_eq!(returned.level, Level::Four);
    assert_eq!(returned.origin.field, "networks.dhcp");
    let device = |socket: &str| {
        format!(
            "'/etc/systemd/system/sys-subsystem-net-atomos\\x2dcards-{}.device.d/\
             10-atomos-upholds.conf'",
            socket.replace('-', "\\x2d")
        )
    };
    assert_eq!(
        returned.breaker,
        Breaker::Commands {
            breaks: format!(
                "mv {} '/run/atomos-held-card-upholds-52:54:00:00:30:01.conf' && mv {} \
                 '/run/atomos-held-card-upholds-pci-0000:00:10.0.conf' && systemctl \
                 daemon-reload",
                device("52:54:00:00:30:01"),
                device("pci-0000:00:10.0")
            ),
            mends: format!(
                "mv '/run/atomos-held-card-upholds-52:54:00:00:30:01.conf' {} && mv \
                 '/run/atomos-held-card-upholds-pci-0000:00:10.0.conf' {} && systemctl \
                 daemon-reload && systemctl restart \
                 'atomos-ingress-card@52:54:00:00:30:01.service' \
                 'atomos-ingress-card@pci-0000:00:10.0.service'",
                device("52:54:00:00:30:01"),
                device("pci-0000:00:10.0")
            ),
        }
    );
    // None where no network Kea serves is on a bond: the router unbound.
    assert!(
        claims_on(PROJECT, ROUTER)
            .iter()
            .all(|claim| !claim.id.starts_with("ingress:card_returned/"))
    );
}

/// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
#[test]
fn each_card_of_a_bond_is_measured_under_its_ceiling_and_runs_once() {
    let claims = atomos_config::expectations::derive(&bonded_router());
    // Each card of the bond is judged by a unit of its own, measured under
    // the ceiling of a network's, which it is confined as; the uplink, on
    // no bond, has none.
    let measured: Vec<&str> = claims
        .iter()
        .filter_map(|expectation| {
            expectation
                .id
                .strip_prefix("hardening:confined/atomos-ingress-card@")
        })
        .collect();
    assert_eq!(
        measured,
        ["52:54:00:00:30:01.service", "52:54:00:00:30:02.service"]
    );
    assert_eq!(
        claim(
            &claims,
            "hardening:confined/atomos-ingress-card@52:54:00:00:30:01.service"
        )
        .check,
        Check::CommandSucceeds {
            argv: [
                "systemd-analyze",
                "security",
                &format!(
                    "--threshold={}",
                    atomos_config::expectations::INGRESS_ATTACH_EXPOSURE
                ),
                "atomos-ingress-card@52:54:00:00:30:01.service",
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    // A oneshot that judges its card and ends, as the program's others: of
    // the program's units only the clients' teller is claimed running.
    let running: Vec<&str> = claims
        .iter()
        .filter_map(|expectation| expectation.id.strip_prefix("hardening:running/"))
        .filter(|unit| unit.starts_with("atomos-ingress"))
        .collect();
    assert_eq!(running, ["atomos-ingress-clients.service"]);
}

#[test]
fn kea_serves_what_the_program_protects_broken_by_its_interface_taken_from_it() {
    let claims = claims_on(PROJECT, ROUTER);
    let served = claim(&claims, "ingress:served/lan");
    assert_eq!(
        served.check,
        Check::IngressServed {
            interface: "lan".to_owned()
        }
    );
    assert_eq!(served.level, Level::Three);
    assert_eq!(served.origin.field, "networks.dhcp");
    // The network's own Kea told to serve no interface, the edit held to the
    // line it makes; then started again where the interface is there, and
    // where it is not, an interface of its name made, so that the network
    // is there and unserved -- never a Kea started that waits for a device
    // that does not come. Mended as the break went.
    assert_eq!(
        served.breaker,
        Breaker::Commands {
            breaks: "cp -p '/etc/kea/kea-dhcp4-lan.conf' '/run/atomos-broken-kea-lan.conf' && sed \
                     -i 's/\"interfaces\": \\[ \"lan\" ]/\"interfaces\": [ ]/' \
                     '/etc/kea/kea-dhcp4-lan.conf' && grep -qF '\"interfaces\": [ ]' \
                     '/etc/kea/kea-dhcp4-lan.conf' && if ip link show dev 'lan' > /dev/null \
                     2>&1; then systemctl restart 'atomos-kea@lan.service'; else ip link add \
                     name 'lan' type dummy && touch '/run/atomos-broken-kea-lan.made'; fi"
                .to_owned(),
            mends: "mv '/run/atomos-broken-kea-lan.conf' '/etc/kea/kea-dhcp4-lan.conf' && if [ -e \
                    '/run/atomos-broken-kea-lan.made' ]; then rm \
                    '/run/atomos-broken-kea-lan.made' && ip link delete 'lan'; else systemctl \
                    restart 'atomos-kea@lan.service'; fi"
                .to_owned(),
        }
    );
}

/// Verifies: REQ-FIREWALL-145. Technique: decision-table. Oracle: specification.
#[test]
fn a_card_plugged_in_and_a_vlan_made_again_are_broken_by_each_network_s_upholding_held_aside() {
    let claims = claims_on(PROJECT, ROUTER);
    let late = claim(&claims, "ingress:late_port/lan");
    assert_eq!(
        late.check,
        Check::IngressLatePort {
            interface: "lan".to_owned(),
            networks: vec!["lan".to_owned()],
        }
    );
    assert_eq!(late.level, Level::Four);
    // What the image writes under /etc to start a network's unit as its
    // interface appears moved aside -- each device's upholding drop-in; one
    // of the same name under /run would be overridden by it, and break
    // nothing -- and every network's unit started again once they are
    // back.
    let device = |network: &str| {
        format!(
            "'/etc/systemd/system/sys-subsystem-net-devices-{network}.device.d/\
             10-atomos-upholds.conf'"
        )
    };
    let networks = ["lan", "servers", "uplink"];
    let breaks: Vec<String> = networks
        .iter()
        .map(|n| format!("mv {} '/run/atomos-held-upholds-{n}.conf'", device(n)))
        .collect();
    let mends: Vec<String> = networks
        .iter()
        .map(|n| format!("mv '/run/atomos-held-upholds-{n}.conf' {}", device(n)))
        .collect();
    let held = Breaker::Commands {
        breaks: format!("{} && systemctl daemon-reload", breaks.join(" && ")),
        mends: format!(
            "{} && systemctl daemon-reload && systemctl restart 'atomos-ingress@lan.service' \
             'atomos-ingress@servers.service' 'atomos-ingress@uplink.service'",
            mends.join(" && ")
        ),
    };
    assert_eq!(late.breaker, held);
    let remade = claim(&claims, "ingress:vlan_remade/lan");
    assert_eq!(
        remade.check,
        Check::IngressVlanRemade {
            interface: "lan".to_owned(),
            remaking: "nmcli connection down id 'lan' && nmcli connection up id 'lan'".to_owned(),
        }
    );
    assert_eq!(remade.level, Level::Four);
    assert_eq!(remade.breaker, held);
}

#[test]
fn a_card_plugged_in_is_claimed_on_a_network_whose_port_is_a_card() {
    // A bond's port is the kernel's, which no bus gives back: the claim is
    // the first network's whose port is a card, and none where each is a
    // bond's.
    let late = |bonded: &[&str], sockets: &[(&str, &str)]| -> Vec<String> {
        let mut config = on(PROJECT, ROUTER).expect("the router");
        config.machine = Some(atomos_config::machine::Machine {
            hostname: "gw".to_owned(),
            profiles: Vec::new(),
            bound: vec!["lan".to_owned(), "servers".to_owned(), "uplink".to_owned()],
            tagged: Vec::new(),
            bonds: bonded
                .iter()
                .map(|network| atomos_config::machine::Bonded {
                    network: (*network).to_owned(),
                    mode: "802.3ad".to_owned(),
                    sockets: vec!["52:54:00:00:30:01".to_owned()],
                })
                .collect(),
            sockets: sockets
                .iter()
                .map(|(network, socket)| ((*network).to_owned(), (*socket).to_owned()))
                .collect(),
        });
        atomos_config::expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("ingress:late_port/"))
            .map(|claim| claim.id)
            .collect()
    };
    assert_eq!(late(&[], &[]), ["ingress:late_port/lan"]);
    assert_eq!(late(&["lan"], &[]), [] as [String; 0]);
    // A VLAN on the bond another network is: the bond's socket, named as
    // the settings name it, is the socket of both.
    assert_eq!(
        late(&["servers"], &[("servers", "trunk"), ("lan", "trunk")]),
        [] as [String; 0]
    );
    assert_eq!(
        late(
            &["servers"],
            &[("servers", "trunk"), ("lan", "52:54:00:00:30:02")]
        ),
        ["ingress:late_port/lan"]
    );
    // A network with no socket named is on no bond's.
    assert_eq!(
        late(&["servers"], &[("servers", "trunk")]),
        ["ingress:late_port/lan"]
    );
}

#[test]
fn a_card_plugged_in_names_every_network_kea_serves_on_it() {
    let project = indoc! {"
        domain: home.arpa
        networks:
          - name: lan
            vlan: 10
            range: 192.168.10.0/24
            dhcp: 192.168.10.100-192.168.10.200
          - name: office
            vlan: 30
            range: 192.168.30.0/24
            dhcp: 192.168.30.100-192.168.30.200
          - name: guests
            vlan: 40
            range: 192.168.40.0/24
            dhcp: 192.168.40.100-192.168.40.200
          - name: uplink
            internet: exposed
    "};
    let router = indoc! {"
        networks:
          - network: lan
            role: provider
          - network: office
            role: provider
          - network: guests
            role: provider
          - network: uplink
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let mut config = on(project, router).expect("the router");
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        bound: vec![
            "lan".to_owned(),
            "office".to_owned(),
            "guests".to_owned(),
            "uplink".to_owned(),
        ],
        tagged: vec!["lan".to_owned(), "office".to_owned(), "guests".to_owned()],
        bonds: Vec::new(),
        sockets: vec![
            ("lan".to_owned(), "52:54:00:00:30:01".to_owned()),
            ("office".to_owned(), "52:54:00:00:30:02".to_owned()),
            ("guests".to_owned(), "52:54:00:00:30:01".to_owned()),
        ],
    });
    let claims = atomos_config::expectations::derive(&config);
    assert_eq!(
        claim(&claims, "ingress:late_port/lan").check,
        Check::IngressLatePort {
            interface: "lan".to_owned(),
            networks: vec!["lan".to_owned(), "guests".to_owned()],
        }
    );
}

#[test]
fn kea_held_back_is_broken_by_its_binding_to_the_network_s_unit_taken_out() {
    let claims = claims_on(PROJECT, ROUTER);
    // The network's unit held in its start by a drop-in of its own -- its
    // Kea stopped with it and waiting behind it -- and released, by the
    // scripts the claim hands the machine.
    let held = claim(&claims, "ingress:dhcp_held_back/lan");
    assert_eq!(
        held.check,
        Check::DhcpHeldBack {
            interface: "lan".to_owned(),
            holding: "mkdir -p '/run/systemd/system/atomos-ingress@lan.service.d' && printf %s \
                      '[Service]\nExecStart=\nExecStart=/usr/bin/sleep \
                      infinity\nTimeoutStartSec=infinity\n' > \
                      '/run/systemd/system/atomos-ingress@lan.service.d/atomos-held-back.conf' \
                      && systemctl daemon-reload && systemctl --no-block restart \
                      'atomos-ingress@lan.service'"
                .to_owned(),
            releasing: "rm -f \
                        '/run/systemd/system/atomos-ingress@lan.service.d/atomos-held-back.conf' \
                        && systemctl daemon-reload && systemctl restart \
                        'atomos-ingress@lan.service'"
                .to_owned(),
        }
    );
    assert_eq!(held.level, Level::Three);
    assert_eq!(held.origin.field, "networks.dhcp");
    // A dependency no drop-in takes away: the unit file itself changed, kept
    // under /run, and put back.
    assert_eq!(
        held.breaker,
        Breaker::Commands {
            breaks: "cp -p '/etc/systemd/system/atomos-kea@lan.service' \
                     '/run/atomos-broken-atomos-kea@lan.service' && sed -i \
                     '/^\\(BindsTo\\|After\\)=.*atomos-ingress@lan\\.service/d' \
                     '/etc/systemd/system/atomos-kea@lan.service' && ! grep -qE \
                     '^(BindsTo|After)=.*atomos-ingress@lan\\.service' \
                     '/etc/systemd/system/atomos-kea@lan.service' && systemctl daemon-reload"
                .to_owned(),
            mends: "mv '/run/atomos-broken-atomos-kea@lan.service' \
                    '/etc/systemd/system/atomos-kea@lan.service' && systemctl daemon-reload && \
                    systemctl restart 'atomos-ingress@lan.service'"
                .to_owned(),
        }
    );
}

#[test]
fn the_program_on_an_interface_is_asked_again_while_the_machine_settles() {
    // What the running kernel runs on an interface, which settles: a VLAN's
    // interface NetworkManager makes after `atomos-ingress` started has the
    // program from the round after it appears, which stage 3 at c4329a0a
    // found the boot's first ask to come before -- on VLANs and bonds alike.
    // The daemon asks again, while the machine settles, only what is level
    // three or four; the program's own verdicts, run on an instance the
    // daemon loads itself, depend on nothing that settles.
    let claims = claims_on(PROJECT, ROUTER);
    let levels: Vec<(&str, Level)> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("ingress:attached/"))
        .map(|claim| (claim.id.as_str(), claim.level))
        .collect();
    assert_eq!(
        levels,
        [
            ("ingress:attached/lan", Level::Three),
            ("ingress:attached/servers", Level::Three),
            ("ingress:attached/uplink", Level::Three)
        ]
    );
    assert_eq!(claim(&claims, "ingress:verdicts").level, Level::Two);
}

#[test]
fn a_machine_without_a_network_kea_serves_is_claimed_no_flood_no_hold_and_no_late_port() {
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
            "ingress:privilege_unheld",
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

#[test]
fn kea_is_claimed_held_back_once_on_the_network_made_last() {
    // Two networks Kea serves, the first arriving untagged once the machine
    // is bound: the claim is the tagged one's, whose interface
    // NetworkManager makes last; with neither tagged, the first's.
    let project = indoc! {"
        domain: home.arpa
        networks:
          - name: office
            vlan: 30
            range: 192.168.30.0/24
            dhcp: 192.168.30.100-192.168.30.200
          - name: lan
            vlan: 10
            range: 192.168.10.0/24
            dhcp: 192.168.10.100-192.168.10.200
          - name: uplink
            internet: exposed
    "};
    let router = indoc! {"
        networks:
          - network: office
            role: provider
          - network: lan
            role: provider
          - network: uplink
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let held = |tagged: &[&str]| -> Vec<String> {
        let mut config = on(project, router).expect("the router");
        config.machine = Some(atomos_config::machine::Machine {
            hostname: "gw".to_owned(),
            profiles: Vec::new(),
            bound: vec!["office".to_owned(), "lan".to_owned(), "uplink".to_owned()],
            tagged: tagged.iter().map(|name| (*name).to_owned()).collect(),
            bonds: Vec::new(),
            sockets: Vec::new(),
        });
        atomos_config::expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("ingress:dhcp_held_back/"))
            .map(|claim| claim.id)
            .collect()
    };
    assert_eq!(held(&["lan"]), ["ingress:dhcp_held_back/lan"]);
    assert_eq!(held(&[]), ["ingress:dhcp_held_back/office"]);
}

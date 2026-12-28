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

#[test]
fn each_network_s_wait_for_its_cards_is_measured_under_its_ceiling_and_runs_once() {
    let claims = atomos_config::expectations::derive(&bonded_router());
    // Each network the binding gives a card waits for it in a unit of its
    // own, measured under its ceiling; the uplink, on no card, has none.
    let measured: Vec<&str> = claims
        .iter()
        .filter_map(|expectation| {
            expectation
                .id
                .strip_prefix("hardening:confined/atomos-ingress-cards@")
        })
        .collect();
    assert_eq!(measured, ["lan.service", "servers.service"]);
    assert_eq!(
        claim(
            &claims,
            "hardening:confined/atomos-ingress-cards@lan.service"
        )
        .check,
        Check::CommandSucceeds {
            argv: [
                "systemd-analyze",
                "security",
                &format!(
                    "--threshold={}",
                    atomos_config::expectations::INGRESS_CARDS_EXPOSURE
                ),
                "atomos-ingress-cards@lan.service",
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    // A oneshot that waits once and ends, as the program's others: of the
    // program's units only the clients' teller is claimed running.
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

#[test]
fn a_card_plugged_in_and_a_vlan_made_again_are_broken_by_the_image_s_rule_held_aside() {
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
    // interface or card appears moved aside -- each device's upholding
    // drop-in and the rule; one of the same name under /run would be
    // overridden by it, and break nothing -- and every network's unit
    // started again once they are back.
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
        breaks: format!(
            "{} && mv /etc/udev/rules.d/90-atomos-ingress.rules /run/atomos-held-ingress.rules \
             && systemctl daemon-reload && udevadm control --reload",
            breaks.join(" && ")
        ),
        mends: format!(
            "{} && mv /run/atomos-held-ingress.rules /etc/udev/rules.d/90-atomos-ingress.rules \
             && systemctl daemon-reload && udevadm control --reload && systemctl restart \
             'atomos-ingress@lan.service' 'atomos-ingress@servers.service' \
             'atomos-ingress@uplink.service'",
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

/// A project of networks on three ports: `office` untagged on one with
/// `phones`, which Kea serves, and `servers`, which it does not -- a host
/// there reaches `office`'s Kea all the same, and nothing there answers to
/// show its message arrived; `dmz` untagged on another with `cameras`;
/// `lab` tagged on a third, beside nothing untagged.
const TRUNKS: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: office
        vlan: 10
        range: 192.168.10.0/24
        dhcp: 192.168.10.100-192.168.10.200
      - name: phones
        vlan: 30
        range: 10.30.0.0/24
        dhcp: 10.30.0.100-10.30.0.150
      - name: servers
        vlan: 20
        range: 192.168.20.0/24
      - name: dmz
        vlan: 60
        range: 192.168.30.0/24
        dhcp: 192.168.30.100-192.168.30.200
      - name: cameras
        vlan: 40
        range: 10.40.0.0/24
        dhcp: 10.40.0.100-10.40.0.150
      - name: lab
        vlan: 50
        range: 10.50.0.0/24
        dhcp: 10.50.0.100-10.50.0.150
      - name: uplink
        internet: exposed
"};

/// A router of [`TRUNKS`], providing each but the uplink.
const TRUNKS_ROUTER: &str = indoc! {"
    networks:
      - network: office
        role: provider
      - network: phones
        role: provider
      - network: servers
        role: provider
      - network: dmz
        role: provider
      - network: cameras
        role: provider
      - network: lab
        role: provider
      - network: uplink
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
"};

/// The sockets [`TRUNKS_ROUTER`]'s networks are bound to.
const PORTS: [(&str, &str); 7] = [
    ("office", "pci-0000:00:11.0"),
    ("phones", "pci-0000:00:11.0"),
    ("servers", "pci-0000:00:11.0"),
    ("dmz", "pci-0000:00:12.0"),
    ("cameras", "pci-0000:00:12.0"),
    ("lab", "pci-0000:00:13.0"),
    ("uplink", "pci-0000:00:10.0"),
];

/// [`TRUNKS_ROUTER`], bound to [`PORTS`] where `bound` says so: `office`,
/// `dmz` and the uplink each untagged on a socket of its own, the others
/// tagged beside them.
fn trunks_router(bound: bool) -> atomos_config::schema::Config {
    let mut config = on(TRUNKS, TRUNKS_ROUTER).expect("the router");
    if bound {
        config.machine = Some(atomos_config::machine::Machine {
            hostname: "gw".to_owned(),
            profiles: Vec::new(),
            bound: PORTS.iter().map(|(name, _)| (*name).to_owned()).collect(),
            tagged: ["phones", "servers", "cameras", "lab"]
                .map(str::to_owned)
                .into(),
            bonds: Vec::new(),
            sockets: PORTS
                .iter()
                .map(|(name, socket)| ((*name).to_owned(), (*socket).to_owned()))
                .collect(),
        });
    }
    config
}

#[test]
fn a_network_untagged_on_a_port_is_claimed_to_hear_nothing_of_each_vlan_served_there() {
    let alone = |bound: bool| -> Vec<Expectation> {
        atomos_config::expectations::derive(&trunks_router(bound))
            .into_iter()
            .filter(|claim| claim.id.starts_with("ingress:dhcp_alone/"))
            .collect()
    };
    assert!(
        alone(false).is_empty(),
        "unbound, no port is known to carry two networks"
    );
    let claimed = alone(true);
    let ids: Vec<&str> = claimed.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "ingress:dhcp_alone/office/phones",
            "ingress:dhcp_alone/dmz/cameras"
        ]
    );
    let phones = &claimed[0];
    assert_eq!(
        phones.check,
        Check::DhcpAlone {
            from: "phones".to_owned(),
            served: "office".to_owned(),
        }
    );
    assert_eq!(phones.level, Level::Four);
    assert_eq!(phones.origin.field, "networks.dhcp");
    // Broken by the VLAN's DHCP messages heard on its port untagged as
    // well, at the port's `tc` ingress -- past the port's packet sockets,
    // before the VLAN's interface -- the port found below the VLAN's.
    assert_eq!(
        phones.breaker,
        Breaker::Commands {
            breaks: "port=$(basename /sys/class/net/'phones'/lower_* | cut -c7-) && tc qdisc add \
                     dev \"$port\" handle ffff: ingress && tc filter add dev \"$port\" parent \
                     ffff: protocol 802.1Q flower vlan_id 30 vlan_ethtype ipv4 ip_proto udp \
                     dst_port 67 action vlan pop pipe action mirred ingress mirror dev \"$port\" \
                     pipe action vlan push id 30"
                .to_owned(),
            mends: "port=$(basename /sys/class/net/'phones'/lower_* | cut -c7-) && tc qdisc del \
                    dev \"$port\" handle ffff: ingress"
                .to_owned(),
        }
    );
}

#[test]
fn a_vlan_kea_does_not_serve_on_a_served_network_s_port_is_said_not_built_in_the_matrix() {
    // Verifies: REQ-FIREWALL-72
    // Class: T.
    // M5.270: `servers`, a VLAN without DHCP on `office`'s port, reaches
    // `office`'s DHCP server as `phones` does (measurement 0487), but no
    // claim of its own shows it: its ingress cell toward `office` is not
    // built, never the program's; `phones`' is its claim; `lab`, on a port
    // of its own, and the machine unbound, the program's. Technique:
    // example of the trunks' router, bound and unbound.
    use atomos_config::protection::Layer;
    use atomos_config::protection::matrix::{self, Cell};
    let ingress = |config: &atomos_config::schema::Config, flow: &str| -> Cell {
        let held = matrix::of(config, &atomos_config::expectations::derive(config))
            .unwrap_or_else(|contradiction| panic!("{}", atomos_error::said(&contradiction)));
        let row = held
            .rows
            .into_iter()
            .find(|row| row.flow.to_string() == flow)
            .unwrap_or_else(|| panic!("no row {flow}"));
        row.cells
            .into_iter()
            .find_map(|(layer, cell)| matches!(layer, Layer::Ingress).then_some(cell))
            .unwrap_or_else(|| panic!("no ingress cell in {flow}"))
    };
    let claim_of = |cell: Cell| match cell {
        Cell::Present { claim, .. } => claim,
        other => panic!("{other:?} is held by no claim"),
    };
    let bound = trunks_router(true);
    assert_eq!(
        ingress(&bound, "C5 servers: office"),
        Cell::NotBuilt("M5.270")
    );
    assert_eq!(
        claim_of(ingress(&bound, "C5 phones: office")),
        "ingress:dhcp_alone/office/phones"
    );
    assert_eq!(
        claim_of(ingress(&bound, "C5 lab: office")),
        "ingress:attached/lab"
    );
    assert_eq!(
        claim_of(ingress(&trunks_router(false), "C5 servers: office")),
        "ingress:attached/servers"
    );
}

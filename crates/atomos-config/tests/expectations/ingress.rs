// SPDX-License-Identifier: Apache-2.0

//! Where the XDP ingress program is attached and what it does there,
//! derived from the networks (decision 0086), and what it claims.

use atomos_config::expectations::{Beside, Breaker, Check, Expectation, Flood, Level};
use atomos_ingress_definition::attachment::Protection;
use atomos_test_world::answer::Outcome;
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

/// How a test starts the network's unit of `interface` again: the refusal
/// of a restart by hand, which the unit holds as one that holds a
/// protection (decision 0086 as amended 2026-12-24), lifted by a drop-in of
/// its own for that restart alone.
fn restarted(interface: &str) -> String {
    lifted_for(interface, "systemctl restart")
}

/// [`restarted`], the restart queued and not waited for.
fn queued(interface: &str) -> String {
    lifted_for(interface, "systemctl --no-block restart")
}

fn lifted_for(interface: &str, restart: &str) -> String {
    let directory = format!("/run/systemd/system/atomos-ingress@{interface}.service.d");
    let file = format!("'{directory}/atomos-restarting.conf'");
    format!(
        "mkdir -p '{directory}' && printf %s '[Unit]\nRefuseManualStop=no\n' > {file} && \
         systemctl daemon-reload && {{ {restart} 'atomos-ingress@{interface}.service'; \
         restarted=$?; rm {file} && systemctl daemon-reload && [ \"$restarted\" = 0 ]; }}"
    )
}

/// The start line the drop-in `breaker` lays starts the program with, held
/// to the golden of `place` for the program's own tests to read by its tree
/// as `attach` (REQ-ARG-17, `atomos_testkit::command_line::held_starts`):
/// the words of its last `ExecStart=`, as systemd reads them, after the
/// program's path. The drop-in is the text the breaker's first `printf`
/// writes; what follows it lifts the unit's refusal of a stop for its
/// restart.
fn started_attaching(breaker: &Breaker, place: &str) {
    let Breaker::Commands { breaks, .. } = breaker else {
        panic!("commands: {breaker:?}");
    };
    let dropped = breaks
        .split_once("printf %s '")
        .and_then(|(_, rest)| rest.split_once('\''))
        .map_or_else(|| panic!("no drop-in written: {breaks}"), |(text, _)| text);
    let lines = atomos_testkit::command_line::unit_commands(dropped, "ExecStart")
        .unwrap_or_else(|why| panic!("{why}"));
    let (_, words) = lines.last().unwrap_or_else(|| panic!("{breaks}"));
    let (program, words) = words.split_first().unwrap_or_else(|| panic!("{breaks}"));
    assert_eq!(program, atomos_programs::INGRESS.path);
    assert_eq!(
        words.first().map(String::as_str),
        Some("attach"),
        "{breaks}"
    );
    atomos_testkit::command_line::held_starts(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        atomos_programs::INGRESS.name,
        place,
        &[words.to_vec()],
    );
}

fn words(config: &atomos_config::schema::Config) -> Vec<String> {
    atomos_config::ingress::attachments(config)
        .iter()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn a_served_wire_and_a_dhcp_uplink_get_the_early_drops_and_storm_and_dhcp_where_kea_serves() {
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
    // The session's socket is named as its port, with no machine bound
    // and no VLAN beside it: the one name every claim of the socket reads.
    assert_eq!(router.socket_device("uplink"), "uplink_port");
    assert_eq!(router.socket_device("lan"), "lan");
}

#[test]
fn a_network_untagged_is_claimed_to_hear_no_dhcp_of_a_vlan_its_port_does_not_carry() {
    // On the uplink, untagged: a VLAN no network is declared with, the
    // highest -- broken by an entry for it made the network's, mended by
    // it taken away again, each the test daemon's.
    let claims = claims_on(PROJECT, ROUTER);
    let uncarried = claim(&claims, "ingress:uncarried/uplink");
    assert_eq!(
        uncarried.check,
        Check::IngressUncarried {
            interface: "uplink".to_owned(),
            vlan: 4094,
        }
    );
    assert_eq!(
        uncarried.breaker,
        Breaker::Commands {
            breaks: "/usr/lib/atomos/atomos-testd xdp-carry 'uplink' 4094".to_owned(),
            mends: "/usr/lib/atomos/atomos-testd xdp-uncarry 'uplink' 4094".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    assert_eq!(uncarried.level, Level::Three);
    assert_eq!(uncarried.origin.field(), "networks.role");
    // A network that arrives tagged is a VLAN of its port: none of its own.
    for tagged in ["lan", "servers"] {
        assert!(
            !claims
                .iter()
                .any(|claim| claim.id == format!("ingress:uncarried/{tagged}")),
            "{tagged}"
        );
    }
    // A VLAN a network is declared with is passed over for the next below.
    let highest = PROJECT.replace("vlan: 20", "vlan: 4094");
    assert_eq!(
        claim(&claims_on(&highest, ROUTER), "ingress:uncarried/uplink").check,
        Check::IngressUncarried {
            interface: "uplink".to_owned(),
            vlan: 4093,
        }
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
            "ingress:uncarried/uplink",
            "ingress:served/lan",
            "ingress:dhcp_held_back/lan",
            "ingress:late_port/lan",
            "ingress:vlan_remade/lan",
            "ingress:dhcp_flood/lan",
            "ingress:dhcp_flood_spoofed_source/lan",
            "ingress:dhcp_flood_double_tagged/lan",
            // Each unit that holds the program kept on while the machine
            // runs (decision 0086 as amended 2026-12-24).
            "ingress:kept_on/atomos-ingress.service",
            "ingress:kept_through_isolation/atomos-ingress.service",
            "ingress:kept_on/atomos-ingress@lan.service",
            "ingress:kept_through_isolation/atomos-ingress@lan.service",
            "ingress:kept_on/atomos-ingress@servers.service",
            "ingress:kept_through_isolation/atomos-ingress@servers.service",
            "ingress:kept_on/atomos-ingress@uplink.service",
            "ingress:kept_through_isolation/atomos-ingress@uplink.service",
            "ingress:kept_on/run/atomos-ingress/bpf",
            "ingress:kept_through_isolation/run/atomos-ingress/bpf"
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
            mends: restarted("lan"),
            outcome: Outcome::Otherwise,
        }
    );
    assert_eq!(attached.origin.field(), "networks.role");
    assert_eq!(
        claim(&claims, "ingress:attached/uplink").check,
        Check::IngressAttached {
            interface: "uplink".to_owned()
        }
    );
    // Each flood broken alike ([`starved`]).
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
        assert_eq!(claimed.origin.field(), "networks.dhcp", "{id}");
        assert_eq!(claimed.breaker, starved(), "{id}");
    }
    started_attaching(&starved(), "flood");
}

/// The breaker of each flood on `lan`: the limit lifted on the network -- its
/// unit started again with its attachment limiting no DHCP, still protecting
/// it, so that its Kea serves it -- which lets it all through, Kea's lease
/// files kept under `/run` while it is stopped; mended with them put back
/// while it is stopped again, and both started again.
fn starved() -> Breaker {
    let kept = ["", ".2", ".1", ".completed"]
        .map(|suffix| {
            format!(
                "rm -f '/run/atomos-broken-kea-leases4-lan.csv{suffix}' && {{ [ ! -e \
                 '/var/lib/kea/kea-leases4-lan.csv{suffix}' ] || cp -p \
                 '/var/lib/kea/kea-leases4-lan.csv{suffix}' \
                 '/run/atomos-broken-kea-leases4-lan.csv{suffix}'; }}"
            )
        })
        .join(" && ");
    let put_back = ["", ".2", ".1", ".completed"]
        .map(|suffix| {
            format!(
                "if [ -e '/run/atomos-broken-kea-leases4-lan.csv{suffix}' ]; then mv -f \
                 '/run/atomos-broken-kea-leases4-lan.csv{suffix}' \
                 '/var/lib/kea/kea-leases4-lan.csv{suffix}'; else rm -f \
                 '/var/lib/kea/kea-leases4-lan.csv{suffix}'; fi"
            )
        })
        .join(" && ");
    Breaker::Commands {
        breaks: format!(
            "systemctl stop 'atomos-kea@lan.service' && {kept} && mkdir -p \
             '/run/systemd/system/atomos-ingress@lan.service.d' && printf %s \
             '[Service]\nExecStart=\nExecStart=/usr/lib/atomos/atomos-ingress attach \
             1:lan/10=early,storm\n' > \
             '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
             systemctl daemon-reload && {} && systemctl start 'atomos-kea@lan.service'",
            restarted("lan")
        ),
        mends: format!(
            "rm '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
             systemctl daemon-reload && systemctl stop 'atomos-kea@lan.service' && {put_back} \
             && {} && systemctl start 'atomos-kea@lan.service'",
            restarted("lan")
        ),
        outcome: Outcome::Otherwise,
    }
}

/// Verifies: REQ-TEST-13. Technique: scenario, the breaker's own words run
/// over stood-in places -- Kea's state directory and `/run` under a
/// directory of the test's, `systemctl` a script that says what it was
/// asked. Oracle: the leases a client held before the break (beside's
/// desk, 2026-12-31: forgotten by the mend, its address was handed to a
/// starvation's new client, which declined it).
///
/// A flood broken and mended keeps every lease held before the break: the
/// lease file as it was, the files the flood made taken away, nothing left
/// under `/run`, and Kea stopped before each look at its files and started
/// after.
#[test]
fn a_starvation_s_mend_gives_kea_back_the_leases_held_before_the_break() {
    let claims = claims_on(PROJECT, ROUTER);
    let Breaker::Commands { breaks, mends, .. } = &claim(&claims, "ingress:dhcp_flood/lan").breaker
    else {
        panic!("a breaker of commands");
    };
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (state, run, tools) = (at.join("kea"), at.join("run"), at.join("bin"));
    for made in [&state, &run, &tools] {
        std::fs::create_dir(made).expect("a directory");
    }
    let asked = at.join("asked");
    atomos_testkit::executable::write(
        tools.join("systemctl"),
        format!("#!/bin/sh\necho \"$*\" >> '{}'\n", asked.display()),
        0o755,
    );
    let stood_in = |script: &str| {
        script
            .replace("/var/lib/kea/", &format!("{}/", state.display()))
            .replace("/run/", &format!("{}/", run.display()))
    };
    let ran = |script: &str| {
        let out = atomos_testkit::run::command("sh")
            .args(["-ec", &stood_in(script)])
            .env("PATH", format!("{}:/usr/bin:/bin", tools.display()))
            .output()
            .expect("sh runs");
        assert!(
            out.status.success(),
            "{script}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let held = "address,hwaddr\n192.168.30.101,52:54:00:00:32:01\n";
    let leases = state.join("kea-leases4-lan.csv");
    std::fs::write(&leases, held).expect("the leases");
    ran(breaks);
    // The flood's leases, as Kea writes them while the limit is lifted, and
    // a cleanup's files beside them.
    std::fs::write(&leases, format!("{held}192.168.30.102,8e:22:a7:00:00:00\n"))
        .expect("the flood's leases");
    std::fs::write(state.join("kea-leases4-lan.csv.2"), "flooded").expect("a cleanup's file");
    ran(mends);
    assert_eq!(std::fs::read_to_string(&leases).expect("the leases"), held);
    let mut left: Vec<String> = std::fs::read_dir(&state)
        .expect("Kea's state")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    left.sort();
    assert_eq!(left, ["kea-leases4-lan.csv"]);
    assert!(
        !std::fs::read_dir(&run)
            .expect("/run")
            .map(|entry| entry.expect("an entry").file_name())
            .any(|name| name.to_string_lossy().starts_with("atomos-broken-kea")),
        "a lease file is left under /run"
    );
    let asked = std::fs::read_to_string(&asked).expect("what systemctl was asked");
    let kea: Vec<&str> = asked
        .lines()
        .filter(|line| line.contains("atomos-kea@lan.service"))
        .collect();
    assert_eq!(
        kea,
        [
            "stop atomos-kea@lan.service",
            "start atomos-kea@lan.service",
            "stop atomos-kea@lan.service",
            "start atomos-kea@lan.service",
        ]
    );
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
            outcome: Outcome::Otherwise,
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
            outcome: Outcome::Otherwise,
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
    assert_eq!(judged.origin.field(), "networks.role");
    assert_eq!(
        judged.breaker,
        Breaker::Commands {
            breaks: format!(
                "mkdir -p '/run/systemd/system/atomos-ingress@lan.service.d' && printf %s \
                 '[Service]\nExecStart=\nExecStart=/usr/lib/atomos/atomos-ingress attach \
                 1:lan/11=early,dhcp,storm@192.168.10.0\n' > \
                 '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
                 systemctl daemon-reload && {}",
                restarted("lan")
            ),
            mends: format!(
                "rm '/run/systemd/system/atomos-ingress@lan.service.d/atomos-broken.conf' && \
                 systemctl daemon-reload && {}",
                restarted("lan")
            ),
            outcome: Outcome::Otherwise,
        }
    );
    started_attaching(&judged.breaker, "tagged");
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
    let Breaker::Commands {
        breaks, outcome, ..
    } = &claim(&claims, "ingress:judged/lan").breaker
    else {
        panic!("commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains(" attach 1:lan/1=early,storm\n"), "{breaks}");
}

/// Where each card this file binds by its hardware address was found: in
/// a PCI slot, as a virtual machine's `virtio-net-pci` is.
fn on_pci() -> Vec<(
    atomos_network_plan::HardwareAddress,
    atomos_network_plan::Found,
)> {
    [
        "52:54:00:00:30:01",
        "52:54:00:00:30:02",
        "52:54:00:00:30:03",
        "52:54:00:00:30:09",
    ]
    .map(|address| {
        (
            address.parse().expect("an address"),
            atomos_network_plan::Found::Pci,
        )
    })
    .into()
}

/// The router of [`PROJECT`] on a machine that bonds two cards for
/// `servers` and carries `lan` on the bond too, and binds `uplink` to no
/// card.
fn bonded_router() -> atomos_config::schema::Config {
    let mut config = on(PROJECT, ROUTER).expect("the router");
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        adapters: on_pci(),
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
fn a_network_untagged_on_a_bond_of_vlans_is_above_the_bond_named_as_its_port() {
    let config = bonded_router();
    let machine = config.machine.as_ref().expect("bound");
    // `servers` untagged beside `lan` tagged: a link above the bond.
    assert!(machine.beside_vlans("servers"));
    assert!(
        !machine.beside_vlans("lan"),
        "a VLAN is on its port, not above it"
    );
    assert!(
        !machine.beside_vlans("uplink"),
        "a socket of no VLAN is its network"
    );
    // The bond's one name, which every claim of it reads: the port's.
    assert_eq!(config.socket_device("servers"), "servers_port");
    assert_eq!(config.socket_device("uplink"), "uplink");
    let mut unbound = bonded_router();
    unbound.machine = None;
    assert_eq!(
        unbound.socket_device("servers"),
        "servers",
        "no machine bound, no VLAN beside it known"
    );
    let claims = atomos_config::expectations::derive(&config);
    for id in ["networks:bonded/servers", "networks:aggregated/servers"] {
        let check = format!("{:?}", claim(&claims, id).check);
        assert!(
            check.contains("/proc/net/bonding/servers_port"),
            "{id} reads the bond, the network's port: {check}"
        );
    }
}

#[test]
fn the_program_on_a_bond_is_taken_off_each_of_its_cards() {
    let claims = atomos_config::expectations::derive(&bonded_router());
    // The VLAN on the bond as the bond itself: each card's link -- the
    // bond named as `servers`' port, `servers` a link above it, since the
    // bond carries `lan` tagged (measurement 0487).
    for network in ["lan", "servers"] {
        let Breaker::Commands {
            breaks, outcome, ..
        } = &claim(&claims, &format!("ingress:attached/{network}")).breaker
        else {
            panic!("commands");
        };
        assert_eq!(*outcome, Outcome::Otherwise);
        assert_eq!(
            breaks,
            "for card in /sys/class/net/'servers_port'/lower_*; do rm \
             /run/atomos-ingress/bpf/links/\"$(cat \"$card/ifindex\")\" || exit 1; done"
        );
    }
    // A bond of no VLAN is its network.
    let mut alone = bonded_router();
    if let Some(machine) = alone.machine.as_mut() {
        machine.tagged.clear();
    }
    let claims = atomos_config::expectations::derive(&alone);
    let Breaker::Commands { breaks, .. } = &claim(&claims, "ingress:attached/servers").breaker
    else {
        panic!("commands");
    };
    assert!(
        breaks.starts_with("for card in /sys/class/net/'servers'/lower_*;"),
        "{breaks}"
    );
}

/// The router of [`PROJECT`] bound to a machine whose `servers` is a bond
/// of the cards `sockets`, `lan` tagged on it, and `uplink` on a card of
/// its own.
fn bonded(sockets: &[&str]) -> atomos_config::schema::Config {
    let mut config = on(PROJECT, ROUTER).expect("the router");
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        adapters: on_pci(),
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
    // Partition: a bond's cards, by address and where it was found and by
    // slot, each once; a network on a card of its own, or a machine with no
    // binding, has none; a card by an address no adapter records is none
    // (REQ-NET-888).
    let config = bonded(&["52:54:00:00:30:01", "pci-0000:00:10.0"]);
    assert_eq!(
        atomos_config::ingress::cards(&config)
            .iter()
            .filter_map(atomos_network_plan::Card::word)
            .collect::<Vec<_>>(),
        ["52:54:00:00:30:01~pci", "pci-0000:00:10.0"]
    );
    assert_eq!(
        atomos_config::ingress::cards(&on(PROJECT, ROUTER).expect("the router")),
        [] as [atomos_network_plan::Card; 0]
    );
    assert_eq!(
        atomos_config::ingress::cards(&bonded(&["52:54:00:00:30:07", "pci-0000:00:10.0"]))
            .iter()
            .filter_map(atomos_network_plan::Card::word)
            .collect::<Vec<_>>(),
        ["pci-0000:00:10.0"]
    );
    // Each card's unit, named by the bond's first network -- the VLAN
    // `lan` -- and the card's number there, under the ceiling its own
    // walls give it; and kept on, as every unit whose
    // stop takes the program off a port (decision 0086 as amended
    // 2026-12-24), its claims' ids with no escape.
    let claimed = atomos_config::expectations::claimed(&config);
    let ids: Vec<String> = atomos_config::expectations::derive(&config)
        .into_iter()
        .map(|claim| claim.id)
        .collect();
    for name in ["lan-1", "lan-2"] {
        for kept in ["kept_on", "kept_through_isolation"] {
            let id = format!("ingress:{kept}/atomos-ingress-card@{name}.service");
            assert!(ids.contains(&id), "{id} in {ids:?}");
        }
        assert!(
            claimed.contains(&format!("atomos-ingress-card@{name}.service")),
            "{claimed:?}"
        );
    }
}

/// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
#[test]
fn a_breaker_that_starts_a_bond_s_network_again_tells_it_its_cards_have_units_as_its_unit_is_told()
{
    // Partition: the VLAN `lan` on the bond, whose unit is told its bond's
    // cards have units (`carded`), and whose breakers that start it again
    // with another attachment tell it alike.
    let config = bonded(&["52:54:00:00:30:01", "pci-0000:00:10.0"]);
    let claims = atomos_config::expectations::derive(&config);
    for id in ["ingress:judged/lan", "ingress:dhcp_flood/lan"] {
        let Breaker::Commands { breaks, .. } = &claim(&claims, id).breaker else {
            panic!("{id} is broken by commands");
        };
        assert!(
            breaks.contains("/usr/lib/atomos/atomos-ingress attach 1:lan/")
                && breaks.contains("+52:54:00:00:30:01~pci+pci-0000:00:10.0=")
                && breaks.contains(" carded\n")
                && !breaks.contains(" 52:54:00:00:30:01"),
            "{id}: {breaks}"
        );
    }
}

/// Verifies: REQ-FIREWALL-219. Technique: decision-table. Oracle: specification.
#[test]
fn a_bond_s_card_plugged_in_again_is_asked_by_the_test_daemon_alone_on_the_bond_s_first_card() {
    // On the first network Kea serves on a bond -- the VLAN `lan`, tagged on
    // it -- and on the bond's first card: what the test daemon's
    // `card-returned` is asked, by a test of the machine's own in the QEMU
    // test of the router alone. No claim an image carries asks it: it has
    // the kernel refuse the card's unit's run, which takes the program off
    // the card (D-20261224-1421).
    let config = bonded(&["52:54:00:00:30:01", "pci-0000:00:10.0"]);
    assert_eq!(
        atomos_config::expectations::card_returning(&config),
        Some(["lan", "1", "10", "52:54:00:00:30:01~pci", "lan-1"].map(str::to_owned))
    );
    assert!(
        atomos_config::expectations::derive(&config)
            .iter()
            .all(|claim| !claim.id.starts_with("ingress:card_returned/"))
    );
    // None where no network Kea serves is on a bond: the router unbound.
    assert_eq!(
        atomos_config::expectations::card_returning(&on(PROJECT, ROUTER).expect("the router")),
        None
    );
}

/// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
#[test]
fn each_card_of_a_bond_is_measured_under_its_ceiling_and_runs_once() {
    let claims = atomos_config::expectations::derive(&bonded_router());
    // Each card of the bond is judged by a unit of its own, measured under
    // the ceiling its own walls give it; the uplink, on no bond, has none.
    let measured: Vec<&str> = claims
        .iter()
        .filter_map(|expectation| {
            expectation
                .id
                .strip_prefix("hardening:confined/atomos-ingress-card@")
        })
        .collect();
    assert_eq!(measured, ["lan-1.service", "lan-2.service"]);
    assert_eq!(
        claim(
            &claims,
            "hardening:confined/atomos-ingress-card@lan-1.service"
        )
        .check,
        atomos_config::expectations::under_its_ceiling("atomos-ingress-card@lan-1.service")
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
    assert_eq!(served.origin.field(), "networks.dhcp");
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
            outcome: Outcome::Otherwise,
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
            "{} && systemctl daemon-reload && {} && {} && {}",
            mends.join(" && "),
            restarted("lan"),
            restarted("servers"),
            restarted("uplink")
        ),
        outcome: Outcome::Stopped,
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
            adapters: on_pci(),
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

/// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
#[test]
fn a_bond_s_card_plugged_in_again_is_asked_once_on_a_bond_of_two_cards() {
    // Once a machine, on the first network Kea serves on a bond of two cards
    // or more -- one card taken off, the bond stays -- and none where no
    // network served is on such a bond.
    let asked = |bond: &str, cards: &[&str], sockets: &[(&str, &str)]| -> Option<String> {
        let mut config = on(PROJECT, ROUTER).expect("the router");
        config.machine = Some(atomos_config::machine::Machine {
            hostname: "gw".to_owned(),
            profiles: Vec::new(),
            adapters: on_pci(),
            bound: vec!["lan".to_owned(), "servers".to_owned(), "uplink".to_owned()],
            tagged: Vec::new(),
            bonds: vec![atomos_config::machine::Bonded {
                network: bond.to_owned(),
                mode: "802.3ad".to_owned(),
                sockets: cards.iter().map(|card| (*card).to_owned()).collect(),
            }],
            sockets: sockets
                .iter()
                .map(|(network, socket)| ((*network).to_owned(), (*socket).to_owned()))
                .collect(),
        });
        atomos_config::expectations::card_returning(&config).map(|[network, ..]| network)
    };
    let two = ["52:54:00:00:30:01", "52:54:00:00:30:02"];
    // `lan` bonded itself.
    assert_eq!(asked("lan", &two, &[]).as_deref(), Some("lan"));
    // `lan` a VLAN on the bond `servers` is, the bond's socket named as the
    // settings name it.
    assert_eq!(
        asked("servers", &two, &[("servers", "trunk"), ("lan", "trunk")]).as_deref(),
        Some("lan")
    );
    // `lan` on a card of its own, beside the bond: no network served is on
    // the bond.
    assert_eq!(
        asked(
            "servers",
            &two,
            &[("servers", "trunk"), ("lan", "52:54:00:00:30:03")]
        ),
        None
    );
    // A bond of one card goes with it: nothing is plugged in again.
    assert_eq!(asked("lan", &two[..1], &[]), None);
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
        adapters: on_pci(),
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
fn kea_held_back_is_read_off_its_binding_and_broken_by_the_binding_taken_out() {
    let claims = claims_on(PROJECT, ROUTER);
    // Read, never tried: the Kea's unit bound to the network's unit, so
    // that it does not run while the program does not protect the network.
    let held = claim(&claims, "ingress:dhcp_held_back/lan");
    assert_eq!(
        held.check,
        Check::CommandOutputContains {
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=BindsTo".to_owned(),
                "atomos-kea@lan.service".to_owned(),
            ],
            needle: "atomos-ingress@lan.service".to_owned(),
        }
    );
    assert_eq!(held.level, Level::Three);
    assert_eq!(held.origin.field(), "networks.dhcp");
    // A dependency no drop-in takes away: the unit file itself changed, kept
    // under /run, and put back -- nothing started again, since the claim
    // reads what systemd says.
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
                    '/etc/systemd/system/atomos-kea@lan.service' && systemctl daemon-reload"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
}

#[test]
fn the_program_is_held_back_and_released_by_the_scripts_the_test_daemon_runs() {
    // The network's unit held in its start by a drop-in of its own -- its
    // Kea stopped with it and waiting behind it -- and released: what the
    // test daemon's `held-back` runs, asked by the QEMU test of the gateway
    // alone.
    assert_eq!(
        atomos_config::expectations::holding_back("lan"),
        format!(
            "mkdir -p '/run/systemd/system/atomos-ingress@lan.service.d' && printf %s \
             '[Service]\nExecStart=\nExecStart=/usr/bin/sleep \
             infinity\nTimeoutStartSec=infinity\n' > \
             '/run/systemd/system/atomos-ingress@lan.service.d/atomos-held-back.conf' \
             && systemctl daemon-reload && {}",
            queued("lan")
        )
    );
    assert_eq!(
        atomos_config::expectations::releasing("lan"),
        format!(
            "rm -f '/run/systemd/system/atomos-ingress@lan.service.d/atomos-held-back.conf' \
             && {}",
            restarted("lan")
        )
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
            "ingress:attached/uplink",
            "ingress:uncarried/uplink",
            "ingress:kept_on/atomos-ingress.service",
            "ingress:kept_through_isolation/atomos-ingress.service",
            "ingress:kept_on/atomos-ingress@uplink.service",
            "ingress:kept_through_isolation/atomos-ingress@uplink.service",
            "ingress:kept_on/run/atomos-ingress/bpf",
            "ingress:kept_through_isolation/run/atomos-ingress/bpf"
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
            adapters: on_pci(),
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

/// A project of two networks handed out, `office` and `lan`, and the
/// internet.
const TWO_SERVED: &str = indoc! {"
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

/// A router of [`TWO_SERVED`] on all three, `lan` bound tagged.
const SERVING_TWO: &str = indoc! {"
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

#[test]
fn a_kea_stopped_and_started_again_is_claimed_on_a_vlan_made_again_beside_another() {
    // Two networks Kea serves: the claim is the tagged one's, whose interface
    // NetworkManager makes again -- the one a Kea started before it took as
    // its own in Kea 2.6.3 (keavlan) --, beside the other, whose Kea is kept
    // trying its sockets at its own address; each Kea stopped and started
    // by its unit; broken by the other network's Kea told to serve it too
    // and to try its sockets again every half second.
    let mut config = on(TWO_SERVED, SERVING_TWO).expect("the router");
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        adapters: on_pci(),
        bound: vec!["office".to_owned(), "lan".to_owned(), "uplink".to_owned()],
        tagged: vec!["lan".to_owned()],
        bonds: Vec::new(),
        sockets: Vec::new(),
    });
    let claims = atomos_config::expectations::derive(&config);
    let restarted = claim(&claims, "ingress:dhcp_restarted/lan");
    assert_eq!(
        restarted.check,
        Check::DhcpRestarted {
            interface: "lan".to_owned(),
            taking_down: "nmcli connection down id 'lan'".to_owned(),
            bringing_up: "nmcli connection up id 'lan'".to_owned(),
            stopping: "systemctl stop 'atomos-kea@lan.service'".to_owned(),
            starting: "systemctl start 'atomos-kea@lan.service'".to_owned(),
            beside: Beside {
                network: "office".to_owned(),
                address: "192.168.30.1".to_owned(),
                stopping: "systemctl stop 'atomos-kea@office.service'".to_owned(),
                starting: "systemctl start 'atomos-kea@office.service'".to_owned(),
            },
        }
    );
    assert_eq!(restarted.level, Level::Three);
    assert_eq!(restarted.origin.field(), "networks.dhcp");
    assert_eq!(
        restarted.breaker,
        Breaker::Commands {
            breaks: "cp -p '/etc/kea/kea-dhcp4-office.conf' \
                     '/run/atomos-broken-kea-office-adopting.conf' && sed -i -e \
                     's/\"interfaces\": \\[ \"office\" ]/\"interfaces\": [ \"office\", \"lan\" ]/' \
                     -e 's/\"service-sockets-require-all\": true, \"service-sockets-max-retries\": \
                     0/\"service-sockets-require-all\": false, \"service-sockets-max-retries\": \
                     4294967295, \"service-sockets-retry-wait-time\": 500/' \
                     '/etc/kea/kea-dhcp4-office.conf' && grep -qF '\"interfaces\": [ \"office\", \
                     \"lan\" ]' '/etc/kea/kea-dhcp4-office.conf' && grep -qF \
                     '\"service-sockets-require-all\": false, \"service-sockets-max-retries\": \
                     4294967295, \"service-sockets-retry-wait-time\": 500' \
                     '/etc/kea/kea-dhcp4-office.conf' && systemctl restart \
                     'atomos-kea@office.service'"
                .to_owned(),
            mends: "mv '/run/atomos-broken-kea-office-adopting.conf' \
                    '/etc/kea/kea-dhcp4-office.conf' && systemctl restart \
                    'atomos-kea@office.service' && systemctl restart 'atomos-kea@lan.service'"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // With neither tagged, no interface is made again: no claim.
    config.machine.as_mut().expect("bound").tagged.clear();
    let claims = atomos_config::expectations::derive(&config);
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.starts_with("ingress:dhcp_restarted/")),
        "{claims:?}"
    );
}

#[test]
fn a_machine_that_serves_one_network_is_claimed_no_restart_of_its_kea() {
    // The claim is of one Kea beside another: with one network served there
    // is no other to take its interface, nor to break it by.
    let claims = claims_on(PROJECT, ROUTER);
    let served: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("ingress:dhcp_"))
        .collect();
    assert_eq!(
        served,
        [
            "ingress:dhcp_held_back/lan",
            "ingress:dhcp_flood/lan",
            "ingress:dhcp_flood_spoofed_source/lan",
            "ingress:dhcp_flood_double_tagged/lan"
        ]
    );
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
            adapters: on_pci(),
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
    assert_eq!(phones.origin.field(), "networks.dhcp");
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
            outcome: Outcome::Otherwise,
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

/// How a network of a row of [`where_the_program_runs`] is on its machine.
#[derive(Debug, Clone, Copy)]
enum On {
    /// The machine provides it.
    Provided,
    /// The network's DHCP hands the machine its address.
    Dhcp,
    /// The machine's address there is written.
    Fixed,
    /// A `PPPoE` session dials it.
    Dialled,
}

/// One network of a row: how the machine is on it, the card it arrives on
/// (the last octet of the card's address) and whether tagged.
#[derive(Debug, Clone, Copy)]
struct Side {
    on: On,
    card: u8,
    tagged: bool,
}

/// The machine of a row: `judged` -- VLAN 30 of its project -- and, where
/// `beside` is, VLAN 40 beside it, each bound to its card as the
/// configuration says (Q-119), and whether the atomos Network Manager owns
/// its links -- whose engines hear LLDP on every wired card
/// (`Plan::neighbours_heard`).
fn row_machine(judged: Side, beside: Option<Side>, lldp: bool) -> atomos_config::schema::Config {
    use std::fmt::Write as _;
    let mut project = "domain: home.arpa\nnetworks:\n".to_owned();
    let mut machine = "networks:\n".to_owned();
    for (name, vlan, side) in [("judged", 30, Some(judged)), ("beside", 40, beside)] {
        let Some(side) = side else { continue };
        let _ = write!(
            project,
            "  - name: {name}\n    vlan: {vlan}\n    range: 192.168.{vlan}.0/24\n"
        );
        // A network of the machine's own hands addresses out; one somebody
        // else runs says what the internet is to it.
        if matches!(side.on, On::Provided) {
            let _ = writeln!(project, "    dhcp: 192.168.{vlan}.100-192.168.{vlan}.200");
        } else {
            project.push_str("    internet: none\n");
        }
        let _ = writeln!(machine, "  - network: {name}");
        match side.on {
            On::Provided => machine.push_str("    role: provider\n"),
            On::Dhcp => machine.push_str("    address: dhcp\n"),
            On::Fixed => {
                let _ = writeln!(machine, "    address: 192.168.{vlan}.5");
            }
            On::Dialled => {
                machine.push_str("    pppoe:\n      username: isp\n      password: vault:pppoe\n");
            }
        }
        let _ = write!(
            machine,
            "    socket: \"02:00:00:00:00:{:02x}\"\n    tagged: {}\n",
            side.card, side.tagged
        );
    }
    // The vault, where a field references a secret: a session's
    // password, and the instance's CA a provided network's clock is served
    // from (Q-263).
    if [Some(judged), beside]
        .into_iter()
        .flatten()
        .any(|side| matches!(side.on, On::Provided | On::Dialled))
    {
        machine.push_str("vault:\n  unlock: passphrase\n");
    }
    let mut config = on(&project, &machine).unwrap_or_else(|error| {
        panic!(
            "{project}\n{machine}\naccepted: {}",
            atomos_error::said(&error)
        )
    });
    let declared = super::common::declared(&config);
    config.bind(declared).expect("bound");
    if lldp {
        config.subsystem = atomos_config::machine::Subsystem::AtomosNetworkManager;
    }
    config
}

/// Verifies: REQ-FIREWALL-125. Technique: decision-table. Oracle: specification.
#[test]
fn where_the_program_runs_is_the_ruling_s_decision_table() {
    // Class: T.
    // Technique: decision table -- how the machine is on a network (it
    // provides it, its DHCP client listens, its address is written, a
    // session dials it) x tagged or not x a network beside it on the same
    // card or on another, and how that one is on it x an LLDP receiver
    // listening on every wired card (the atomos Network Manager's) or none.
    // Oracle: the coordinator's ruling of 2026-12-30 20:10
    // (D-20261230-2010-6): "the ingress program stays on an untagged
    // network where a DHCP client or an LLDP receiver listens, on every
    // class of machine, until each such socket refuses tagged frames
    // itself", with D-20261230-1022-8's served networks -- and the LLDP
    // receiver's socket refuses such a frame itself (measurement 0593,
    // `tests/engine.rs` of atomos-network-manager), so it keeps the program
    // nowhere. A VLAN on a card the program runs on is entered there, for
    // the program drops a DHCP message tagged for a VLAN its port has no
    // entry for.
    use atomos_config::ingress::Rule;
    let side = |on: On, card: u8, tagged: bool| Side { on, card, tagged };
    let rows: [(Side, Option<Side>, Rule); 14] = [
        // Served: always, tagged or not.
        (side(On::Provided, 1, false), None, Rule::Provided),
        (
            side(On::Provided, 1, true),
            Some(side(On::Fixed, 1, false)),
            Rule::Provided,
        ),
        // A DHCP client untagged: always.
        (side(On::Dhcp, 1, false), None, Rule::Client),
        (
            side(On::Dhcp, 1, false),
            Some(side(On::Fixed, 1, true)),
            Rule::Client,
        ),
        // A DHCP client tagged: its VLAN's interface hears no other VLAN's
        // frame -- entered only where its card runs the program.
        (
            side(On::Dhcp, 1, true),
            Some(side(On::Dhcp, 1, false)),
            Rule::Carried,
        ),
        (
            side(On::Dhcp, 1, true),
            Some(side(On::Fixed, 1, false)),
            Rule::Unguarded,
        ),
        (
            side(On::Dhcp, 1, true),
            Some(side(On::Dhcp, 2, false)),
            Rule::Unguarded,
        ),
        // A written address: nothing the ruleset cannot guard -- but a VLAN
        // of a card the program runs on.
        (side(On::Fixed, 1, false), None, Rule::Unguarded),
        (
            side(On::Fixed, 1, false),
            Some(side(On::Fixed, 1, true)),
            Rule::Unguarded,
        ),
        (
            side(On::Fixed, 1, false),
            Some(side(On::Provided, 1, true)),
            Rule::Unguarded,
        ),
        (
            side(On::Fixed, 1, true),
            Some(side(On::Dhcp, 1, false)),
            Rule::Carried,
        ),
        (
            side(On::Fixed, 1, true),
            Some(side(On::Provided, 1, false)),
            Rule::Carried,
        ),
        (
            side(On::Fixed, 1, true),
            Some(side(On::Provided, 2, false)),
            Rule::Unguarded,
        ),
        // A session carries no frame the program reads.
        (side(On::Dialled, 1, false), None, Rule::Frameless),
    ];
    for (judged, beside, expected) in rows {
        for lldp in [false, true] {
            let config = row_machine(judged, beside, lldp);
            let network = config
                .networks
                .iter()
                .find(|network| network.name.value == "judged")
                .expect("the judged network");
            let rule = atomos_config::ingress::rule(&config, network);
            assert_eq!(rule, expected, "{judged:?} beside {beside:?}, LLDP {lldp}");
            // The attachments are the rule's, and the claims follow them.
            let attached = atomos_config::ingress::attachments(&config)
                .iter()
                .any(|attachment| attachment.interface == "judged");
            assert_eq!(
                attached,
                expected.attaches(),
                "{judged:?} beside {beside:?}"
            );
            let claimed = atomos_config::expectations::derive(&config)
                .iter()
                .any(|claim| claim.id == "ingress:attached/judged");
            assert_eq!(claimed, expected.attaches(), "{judged:?} beside {beside:?}");
        }
    }
}

/// Verifies: REQ-FIREWALL-125. Technique: decision-table. Oracle: specification.
#[test]
fn a_bond_is_one_port_to_the_rule() {
    // The decision table's rows of one card, with both networks on a bond
    // of two cards instead: the bond is the port the rule asks, as a card
    // is. A written address untagged beside a served VLAN stays out; a
    // written address tagged beside a DHCP client untagged is entered.
    use atomos_config::ingress::Rule;
    let side = |on: On, tagged: bool| Side {
        on,
        card: 1,
        tagged,
    };
    for (judged, beside, expected) in [
        (
            side(On::Fixed, false),
            side(On::Provided, true),
            Rule::Unguarded,
        ),
        (side(On::Fixed, true), side(On::Dhcp, false), Rule::Carried),
        (side(On::Dhcp, false), side(On::Fixed, true), Rule::Client),
    ] {
        let mut config = row_machine(judged, Some(beside), false);
        let machine = config.machine.as_mut().expect("bound");
        for (_, socket) in &mut machine.sockets {
            "trunk".clone_into(socket);
        }
        machine.bonds = vec![atomos_config::machine::Bonded {
            network: if beside.tagged { "judged" } else { "beside" }.to_owned(),
            mode: "802.3ad".to_owned(),
            sockets: vec![
                "02:00:00:00:00:01".to_owned(),
                "02:00:00:00:00:02".to_owned(),
            ],
        }];
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == "judged")
            .expect("the judged network");
        assert_eq!(
            atomos_config::ingress::rule(&config, network),
            expected,
            "{judged:?} beside {beside:?} on a bond"
        );
    }
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn the_rule_and_the_late_port_s_claim_read_a_network_s_port_alike() {
    // Two networks Kea serves on one card, `beside` tagged: the claim of a
    // card plugged in late names both, as the rule reads them on one port.
    // A binding that names no socket for `beside` leaves the configuration's
    // own `socket:` to both readers: the same port still, for each.
    let side = |on: On, tagged: bool| Side {
        on,
        card: 1,
        tagged,
    };
    let late_port = |config: &atomos_config::schema::Config| {
        atomos_config::expectations::derive(config)
            .into_iter()
            .find_map(|claim| match claim.check {
                atomos_config::expectations::Check::IngressLatePort { networks, .. } => {
                    Some(networks)
                }
                _ => None,
            })
            .expect("a late port's claim")
    };
    let mut config = row_machine(
        side(On::Provided, false),
        Some(side(On::Provided, true)),
        false,
    );
    assert_eq!(late_port(&config), ["judged", "beside"]);
    let machine = config.machine.as_mut().expect("bound");
    machine.sockets.retain(|(network, _)| network != "beside");
    assert_eq!(late_port(&config), ["judged", "beside"]);
    // A VLAN at a written address beside the served network: entered on
    // the port by the same reading.
    let mut written = row_machine(
        side(On::Fixed, true),
        Some(side(On::Provided, false)),
        false,
    );
    let machine = written.machine.as_mut().expect("bound");
    machine.sockets.retain(|(network, _)| network != "judged");
    let judged = written
        .networks
        .iter()
        .find(|network| network.name.value == "judged")
        .expect("the judged network");
    assert_eq!(
        atomos_config::ingress::rule(&written, judged),
        atomos_config::ingress::Rule::Carried
    );
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn a_topology_s_machine_without_the_program_is_said_every_reason_its_networks_are_given() {
    // The ingress cell of a topology's machine the rule attaches the
    // program to no network of: a PPPoE session alone, one reason; the
    // session beside a network at a written address it does not serve, both
    // reasons, each once; a network by DHCP beside it, the program there,
    // and no reason.
    use atomos_config::protection::{Built, Fixture, Layer, TOPOLOGIES};
    let topology = TOPOLOGIES
        .iter()
        .find(|topology| matches!(topology.built, Built::Booted(Fixture::Dialling)))
        .expect("the dialling topology");
    let side = |on: On, card: u8| Side {
        on,
        card,
        tagged: false,
    };
    let why = |beside: Option<Side>| {
        topology.not_applicable_to(
            Layer::Ingress,
            &row_machine(side(On::Dialled, 1), beside, false),
        )
    };
    let session = why(None).expect("no program on a session");
    assert!(
        session.starts_with("a tunnel or a PPPoE session carries no hardware address"),
        "{session}"
    );
    assert!(!session.contains("; and "), "{session}");
    let both = why(Some(side(On::Fixed, 2))).expect("no program on either");
    let reasons: Vec<&str> = both.split("; and ").collect();
    assert_eq!(reasons.len(), 2, "{both}");
    assert_eq!(reasons.first(), Some(&session.as_str()));
    assert!(
        reasons.get(1).is_some_and(
            |reason| reason.starts_with("the ingress program runs only where it guards")
        ),
        "{both}"
    );
    assert_eq!(why(Some(side(On::Dhcp, 2))), None);
    // Two networks at written addresses, on cards of their own: the one
    // reason they are both given, said once.
    let written = topology
        .not_applicable_to(
            Layer::Ingress,
            &row_machine(side(On::Fixed, 1), Some(side(On::Fixed, 2)), false),
        )
        .expect("no program on either");
    assert!(
        written.starts_with("the ingress program runs only where it guards"),
        "{written}"
    );
    assert!(!written.contains("; and "), "{written}");
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn a_wireless_network_by_dhcp_keeps_the_program_and_its_uncarried_claim() {
    // A station can send a frame with 802.1Q's type over a radio, which the
    // kernel untags in software: the same client's socket, the same rule.
    let config = on(
        "networks:\n  - name: office\n    internet: none\n    wifi:\n      ssid: office\n      \
         passphrase: vault:office-wifi\nsites:\n  - name: here\n    timezone: Europe/Vienna\n",
        "hardware: [wifi]\nnetworks:\n  - network: office\nvault:\n  unlock: passphrase\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(words(&config), ["1:office=early"]);
    let claims = atomos_config::expectations::derive(&config);
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "ingress:uncarried/office")
    );
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn a_machine_whose_networks_the_program_guards_nothing_on_carries_none_of_it() {
    // A server of a written address, alone on its card: no unit, no claim
    // of the program's, and the decision says the network it left out.
    let server = row_machine(
        Side {
            on: On::Fixed,
            card: 1,
            tagged: false,
        },
        None,
        false,
    );
    assert_eq!(atomos_config::ingress::attachments(&server), []);
    assert!(
        !atomos_config::expectations::derive(&server)
            .iter()
            .any(|claim| claim.id.starts_with("ingress:"))
    );
    let decision = atomos_config::decisions::derive(&server)
        .into_iter()
        .find(|decision| decision.about == "ingress")
        .expect("the decision");
    assert_eq!(decision.decided, "XDP on no network; none on judged");
    // Beside a network it runs on, both said.
    let beside = row_machine(
        Side {
            on: On::Fixed,
            card: 1,
            tagged: false,
        },
        Some(Side {
            on: On::Dhcp,
            card: 2,
            tagged: false,
        }),
        false,
    );
    let decision = atomos_config::decisions::derive(&beside)
        .into_iter()
        .find(|decision| decision.about == "ingress")
        .expect("the decision");
    assert_eq!(decision.decided, "XDP on beside (early); none on judged");
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn each_class_of_machine_runs_the_program_by_the_one_rule() {
    // The reference machines of every class: a router, laptops by DHCP on
    // a wire, file servers and cluster members at written addresses. The
    // same rule for each, and the claim of a VLAN the port does not carry
    // on every untagged network it keeps.
    let configurations: std::collections::BTreeMap<String, atomos_config::schema::Config> =
        super::common::configurations().into_iter().collect();
    for (machine, expected) in [
        (
            "office/gw01.atomos.yaml",
            &[
                "1:private/10=early,dhcp,storm@192.168.10.0",
                "2:admin/11=early,storm",
            ][..],
        ),
        ("laptop-desktop/kq7zvx.atomos.yaml", &["1:home=early"][..]),
        // Its socket named in its file, its machine not bound here: the
        // VLAN's number kept, the program on it as on a DHCP client's.
        (
            "company/laptop.atomos.yaml",
            &["1:berlin-office/10=early"][..],
        ),
        ("office/files.atomos.yaml", &[][..]),
        ("company/files.atomos.yaml", &[][..]),
        ("cluster/node1.atomos.yaml", &[][..]),
        ("member/member.atomos.yaml", &[][..]),
    ] {
        let config = configurations
            .get(machine)
            .unwrap_or_else(|| panic!("{machine} is no configuration of the tests"));
        assert_eq!(words(config), expected, "{machine}");
        let claims = atomos_config::expectations::derive(config);
        for attachment in atomos_config::ingress::attachments(config) {
            if attachment.vlan.is_none() {
                assert!(
                    claims
                        .iter()
                        .any(|claim| claim.id
                            == format!("ingress:uncarried/{}", attachment.interface)),
                    "{machine}: {attachment}"
                );
            }
        }
    }
}

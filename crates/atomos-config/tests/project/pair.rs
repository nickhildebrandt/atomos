// SPDX-License-Identifier: Apache-2.0

//! A router pair (Q-378, decision 0128): one entry read as its two members,
//! each told the pair's virtual address, its own and its partner's on every
//! network the pair provides -- and what only one machine can be refused.

use atomos_config::project::{self, Member};

use super::{office_of, origin, refused};

/// A project whose networks `gw`, a pair, provides: `lan`, handing addresses
/// out, and `voice` at an address it writes; `files` a server on `lan`.
pub(super) const PAIRED: &str = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: voice
    range: 10.20.0.0/24
    vlan: 20
    dhcp: 10.20.0.100-10.20.0.200
machines:
  - name: gw
    instances: pair
  - name: files
    instances: one
";

/// The pair's file, both members': `lan` and `voice` provided -- `voice` at
/// the address it writes, the pair's there -- and an uplink by DHCP.
pub(super) const PAIR: &str = "\
networks:
  - network: lan
    role: provider
  - network: voice
    role: provider
    address: 10.20.0.254
  - network: uplink
    role: consumer
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// The networks the pair provides, as each refused case begins.
const PROVIDED: &str =
    "networks:\n  - network: lan\n    role: provider\n  - network: voice\n    role: provider\n";

pub(super) const FILES: &str = "networks:\n  - network: lan\n    role: consumer\n";

fn paired(pair: &str) -> Result<Vec<atomos_config::schema::Config>, atomos_config::error::Error> {
    office_of(PAIRED, &[("gw-a", pair), ("gw-b", pair), ("files", FILES)])
}

/// An entry as the project reads it: its name, the pair it is a member of
/// and as which, and its file.
type Named<'a> = (&'a str, Option<(&'a str, Member)>, String);

#[test]
fn a_pair_is_read_as_its_two_members() {
    let project = project::read(project::FILE, PAIRED).expect("the project reads");
    let names: Vec<Named<'_>> = project
        .machines
        .iter()
        .map(|entry| {
            (
                entry.name.value.host_name(),
                entry
                    .pair
                    .as_ref()
                    .map(|membership| (membership.pair.value.as_str(), membership.member)),
                entry.file(),
            )
        })
        .collect();
    assert_eq!(
        names,
        [
            ("gw-a", Some(("gw", Member::A)), "gw.atomos.yaml".to_owned()),
            ("gw-b", Some(("gw", Member::B)), "gw.atomos.yaml".to_owned()),
            ("files", None, "files.atomos.yaml".to_owned()),
        ]
    );
    // Each at the pair's entry: its name, and the file it is read from.
    for member in &project.machines[..2] {
        assert_eq!(member.name.defined.line(), 19, "{}", member.name.value);
        let file = member.file.as_ref().expect("a member's file");
        assert_eq!(file.defined.line(), 19, "{}", member.name.value);
    }
    assert_eq!(Member::A.partner(), Member::B);
    assert_eq!(Member::B.partner(), Member::A);
    assert_eq!(Member::B.of("gw"), "gw-b");
}

#[test]
fn each_member_is_told_the_virtual_address_its_own_and_its_partner_s() {
    let machines = paired(PAIR).expect("the pair assembles");
    let (a, b) = (&machines[0], &machines[1]);
    assert_eq!(a.name.value, "gw-a");
    assert_eq!(b.name.value, "gw-b");
    let pair = a.pair.as_ref().expect("a member");
    assert_eq!(
        (
            pair.name.as_str(),
            pair.member,
            pair.partner.as_str(),
            pair.entered.line
        ),
        ("gw", Member::A, "gw-b", 20)
    );
    let other = b.pair.as_ref().expect("a member");
    assert_eq!((other.member, other.partner.as_str()), (Member::B, "gw-a"));
    // The provider's address, written or the range's first host, is the
    // pair's; each member's own is derived from its name, and each is the
    // other's partner.
    let lan = pair.on("lan").expect("provided");
    let voice = pair.on("voice").expect("provided");
    // Said where it is said: `voice`'s by the pair's file, `lan`'s by the
    // project's range.
    assert_eq!(
        (lan.address.as_str(), lan.written, lan.at.line),
        ("192.168.10.1", false, 10)
    );
    assert_eq!(
        (voice.address.as_str(), voice.written, voice.at.line),
        ("10.20.0.254", true, 6)
    );
    assert!(pair.on("uplink").is_none());
    for (network, shared) in [("lan", lan), ("voice", voice)] {
        let theirs = other.on(network).expect("provided by both");
        assert_eq!(shared.own, theirs.partner);
        assert_eq!(shared.partner, theirs.own);
        assert_ne!(shared.own, shared.partner);
        assert_ne!(shared.own, shared.address);
        // What the member's network says its address is: its own.
        let attached = a
            .networks
            .iter()
            .find(|attached| attached.name.value == network)
            .expect("on it");
        assert_eq!(
            attached.address.value.to_string(),
            format!("{}/24", shared.own)
        );
        assert_eq!(a.served_address(attached), Some(shared.address.clone()));
    }
    // Neither member's own lies in the run its pair hands out.
    let host = |address: &str| {
        address
            .rsplit('.')
            .next()
            .and_then(|last| last.parse::<u8>().ok())
    };
    for shared in [lan, voice] {
        let last = host(&shared.own).expect("an address");
        assert!(!(100..=200).contains(&last), "{} in the run", shared.own);
    }
    // The uplink, taken by DHCP by each member alike.
    let uplink = a
        .networks
        .iter()
        .find(|attached| attached.name.value == "uplink")
        .expect("on it");
    assert_eq!(
        uplink.address.value,
        atomos_config::schema::networks::Addressing::Dhcp
    );
    // Nobody is told to ask it there: it serves nothing on its uplink.
    assert_eq!(a.served_address(uplink), None);
}

#[test]
fn a_pair_is_known_by_its_name_and_each_member_by_its_own() {
    let machines = paired(PAIR).expect("the pair assembles");
    let (a, files) = (&machines[0], &machines[2]);
    assert_eq!((a.served_host(), a.host_name()), ("gw", "gw-a"));
    assert_eq!((files.served_host(), files.host_name()), ("files", "files"));
    // Its clock certified for the pair's names, which the member that holds
    // a virtual address answers, and the member's own.
    assert_eq!(
        atomos_config::schema::time::certified_names(a),
        Some(vec![
            "gw.lan.office.example.com".to_owned(),
            "gw.office.example.com".to_owned(),
            "gw-a.lan.office.example.com".to_owned(),
            "gw-a.office.example.com".to_owned(),
        ])
    );
    // A machine on a network the pair runs is told its resolver is the
    // pair's virtual address, and its clock the pair's name.
    let lan = files
        .networks
        .iter()
        .find(|attached| attached.name.value == "lan")
        .expect("on it");
    let named = lan.named_by.as_ref().expect("named by the pair");
    assert_eq!(named.resolver.as_deref(), Some("192.168.10.1"));
    assert_eq!(named.clock.as_deref(), Some("gw.lan.office.example.com"));
    // Each member names its partner and the server, and neither is the
    // other's provider.
    let on_lan = a
        .networks
        .iter()
        .find(|attached| attached.name.value == "lan")
        .expect("on it");
    let neighbours: Vec<&str> = on_lan
        .neighbours
        .iter()
        .map(|neighbour| neighbour.name.as_str())
        .collect();
    assert_eq!(neighbours, ["gw-b", "files"]);
    assert!(on_lan.named_by.is_none());
}

#[test]
fn a_client_of_the_pair_is_told_no_member_s_hardware_address() {
    // The pair answers on `lan` at its virtual address, which neither
    // member's card answers with alone (VRRP's virtual hardware address,
    // roadmap M21.11): a member's socket named by its card tells the
    // client's isolation observer none, and the observer learns what
    // answers from the kernel. Partition over the provider: a pair here, a
    // single machine in apart.rs.
    let named = |card: &str| {
        PAIR.replace(
            "    role: provider\n  - network: voice",
            &format!(
                "    role: provider\n    socket: \"{card}\"\n    tagged: false\n  - network: voice"
            ),
        )
    };
    let (a, b) = (named("52:54:00:00:10:01"), named("52:54:00:00:10:02"));
    let machines = office_of(PAIRED, &[("gw-a", &a), ("gw-b", &b), ("files", FILES)])
        .expect("the pair assembles");
    let lan = machines[2]
        .networks
        .iter()
        .find(|attached| attached.name.value == "lan")
        .expect("on it");
    let by = lan.named_by.as_ref().expect("named by the pair");
    assert_eq!(by.resolver.as_deref(), Some("192.168.10.1"));
    assert_eq!(by.hardware, None);
}

#[test]
fn a_pair_that_provides_nothing_is_refused() {
    let alone = "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
                 - name: uplink\n    internet: exposed\nmachines:\n  - name: gw\n    instances: \
                 pair\n";
    let file = "networks:\n  - network: uplink\n    role: consumer\n";
    let refusal = refused(office_of(alone, &[("gw-a", file), ("gw-b", file)]));
    assert_eq!(refusal.field, "machines.instances");
    assert!(
        refusal.problem.contains("provides no network"),
        "{refusal:?}"
    );
}

#[test]
fn what_only_one_machine_can_hold_is_refused_on_a_pair() {
    let cases = [
        (
            "  - network: uplink\n    role: consumer\n    address: 203.0.113.7\n    gateway: \
             203.0.113.1\nvault:\n  unlock: passphrase\n",
            "networks.address",
            "a static address on a network a pair does not provide",
        ),
        (
            "  - network: uplink\n    pppoe:\n      username: isp\n      password: \
             vault:isp\nvault:\n  unlock: passphrase\n",
            "networks.pppoe",
            "a PPPoE session on a router pair",
        ),
        (
            "dyndns:\n  dyndns2: https://dyndns.example.net/nic/update\n  username: gw\n  \
             password: vault:dyndns\nvault:\n  unlock: passphrase\n",
            "dyndns",
            "a dynamic name on a router pair",
        ),
        (
            "dyndns:\n  rfc2136: ns1.example.net\n  key_name: office-update.example.net\n  key: \
             vault:tsig\nvault:\n  unlock: passphrase\n",
            "dyndns",
            "a dynamic name on a router pair",
        ),
    ];
    for (file, field, problem) in cases {
        let refusal = refused(paired(&(PROVIDED.to_owned() + file)));
        assert_eq!(
            (refusal.field.as_str(), refusal.problem.as_str()),
            (field, problem)
        );
        // What follows the active member waits for its row; an address is
        // never both's.
        assert_eq!(
            refusal.remedy.contains("M5.5"),
            field != "networks.address",
            "{refusal:?}"
        );
    }
    // DHCP on a network somebody else runs is each member's own.
    paired(
        &(PROVIDED.to_owned()
            + "  - network: uplink\n    role: consumer\n    address: dhcp\ndns:\n  upstream: \
               [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n"),
    )
    .expect("a member's address by DHCP");
}

/// Verifies: REQ-PLANE-26. Technique: partition. Oracle: specification.
#[test]
fn builds_and_tests_on_a_pair_are_refused_at_the_word() {
    // A pool of the pair's one file is both members': the word would build
    // or test on both. Partition over the plane: on `files`, and on the
    // member `gw-a` itself, whose partner's pool it would be as well -- the
    // refusal naming where the images are built instead. The project
    // writes its plane: a pair serving networks is no reason for one
    // (D-20261229-2348-3), and an image project refuses the words before
    // it asks where they stand.
    for (word, plane) in [
        ("builds", "files"),
        ("tests", "files"),
        ("builds", "gw-a"),
        ("tests", "gw-a"),
    ] {
        let file = format!(
            "{PROVIDED}  - network: uplink\n    role: consumer\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nvault:\n  unlock: passphrase\npools:\n  - name: tank\n    disks: \
             2\n    holds: [{word}]\n"
        );
        let refusal = refused(office_of(
            &format!("{PAIRED}plane: {plane}\n"),
            &[("gw-a", &file), ("gw-b", &file), ("files", FILES)],
        ));
        assert_eq!(
            (
                refusal.field.as_str(),
                refusal.problem.as_str(),
                refusal.location.line
            ),
            (
                "pools.holds",
                format!("{word} on a router pair").as_str(),
                15
            ),
            "{plane}"
        );
        assert!(
            refusal.remedy.contains("whose pools are both members'")
                && refusal
                    .remedy
                    .contains("an administrator builds the project's signed version"),
            "{}",
            refusal.remedy
        );
    }
}

#[test]
fn a_member_named_as_another_machine_is_refused() {
    let refusal = refused(project::read(
        project::FILE,
        &PAIRED.replace("  - name: files\n", "  - name: gw-b\n"),
    ));
    assert_eq!(refusal.field, "machines.name");
    assert!(refusal.found.contains("gw-b"), "{refusal:?}");
}

#[test]
fn a_pair_s_name_leaves_room_for_its_members() {
    let name = "g".repeat(62);
    let refusal = refused(project::read(
        project::FILE,
        &PAIRED.replace("  - name: gw\n", &format!("  - name: {name}\n")),
    ));
    assert_eq!(refusal.field, "machines.name");
    project::read(
        project::FILE,
        &PAIRED.replace("  - name: gw\n", &format!("  - name: {}\n", "g".repeat(61))),
    )
    .expect("61 letters and a member's suffix are a name");
}

#[test]
fn another_machine_providing_a_pair_s_network_is_refused() {
    let project = PAIRED.replace(
        "  - name: files\n    instances: one\n",
        "  - name: files\n    instances: one\n  - name: rogue\n    instances: one\n",
    );
    let result = office_of(
        &project,
        &[
            ("gw-a", PAIR),
            ("gw-b", PAIR),
            ("files", FILES),
            ("rogue", "networks:\n  - network: lan\n    role: provider\n"),
        ],
    );
    let Err(atomos_config::error::Error::Contradiction(contradiction)) = result else {
        panic!("two providers: {result:?}");
    };
    assert!(
        contradiction.problem.contains("rogue and gw"),
        "{contradiction:?}"
    );
}

#[test]
fn a_pair_named_by_a_test_or_at_a_link_s_end_is_refused() {
    let tested = PAIRED.to_owned()
        + "tests:\n  - name: reached\n    on: gw\n    port: tcp/22\n    from: lan\n";
    let refusal = refused(project::read(project::FILE, &tested));
    assert_eq!(refusal.field, "tests.on");
    assert!(refusal.remedy.contains("M5.5"), "{refusal:?}");
    let asking = PAIRED.to_owned()
        + "tests:\n  - name: reached\n    by: gw\n    on: files\n    port: tcp/22\n";
    let refusal = refused(project::read(project::FILE, &asking));
    assert_eq!(refusal.field, "tests.by");
    let linked = PAIRED.replace(
        "machines:\n",
        "links:\n  - name: files\n    between: [gw, files]\n    networks: [lan]\nmachines:\n",
    );
    let refusal = refused(project::read(project::FILE, &linked));
    assert_eq!(refusal.field, "links.between");
    assert!(refusal.problem.contains("router pair"), "{refusal:?}");
}

#[test]
fn a_member_waits_for_what_holds_the_pair_s_addresses() {
    let machines = paired(PAIR).expect("the pair assembles");
    for member in &machines[..2] {
        let refused = project::awaiting_vrrp(project::FILE, member).expect_err("a member");
        let said = refused.to_string();
        assert!(
            said.contains("machines.instances")
                && said.contains("roadmap M21.11")
                && said.contains("roadmap M5.5"),
            "{said}"
        );
    }
    assert!(project::awaiting_vrrp(project::FILE, &machines[2]).is_ok());
}

#[test]
fn a_pair_without_a_domain_a_vault_or_with_an_access_is_refused() {
    // Each member's failover certificate names it under the instance's
    // domain and is issued at every start from the pair's authority in the
    // vault.
    let refusal = refused(office_of(
        &PAIRED
            .replace("domain: office.example.com\n", "")
            .replace("    subdomain: lan\n", "")
            .replace("    dhcp: 192.168.10.100-192.168.10.200\n", "")
            .replace("    dhcp: 10.20.0.100-10.20.0.200\n", ""),
        &[("gw-a", PAIR), ("gw-b", PAIR), ("files", FILES)],
    ));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        ("machines.instances", "a pair in a project without a domain")
    );
    let refusal = refused(paired(&PAIR.replace("vault:\n  unlock: passphrase\n", "")));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        ("vault.unlock", "a pair without a vault")
    );
    // A vault the TPM opens opens at boot as well (decision 0258).
    let sealed = PAIR.replace("unlock: passphrase", "unlock: tpm");
    paired(&sealed).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A WireGuard access on a network the pair provides: its tunnel would
    // be on one member alone.
    let accessed = PAIRED.replace(
        "    dhcp: 10.20.0.100-10.20.0.200\n",
        "    dhcp: 10.20.0.100-10.20.0.200\n    vpn:\n      port: 51821\n      peers:\n        \
         - name: phone\n          address: 10.20.0.50\n          key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
    );
    let refusal = refused(office_of(
        &accessed,
        &[("gw-a", PAIR), ("gw-b", PAIR), ("files", FILES)],
    ));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        ("networks.network", "a WireGuard access on a router pair")
    );
}

#[test]
fn a_member_named_as_a_network_is_refused() {
    // Q-331: a name is one thing's, a member's among them.
    let refusal = refused(project::read(
        project::FILE,
        &PAIRED.replace("  - name: voice\n", "  - name: gw-b\n"),
    ));
    assert_eq!(refusal.field, "machines.name");
    assert!(refusal.found.contains("gw-b"), "{refusal:?}");
}

#[test]
fn the_pair_s_virtual_address_is_held_by_it_alone_and_never_handed_out() {
    // In the run its DHCP server hands out: refused, as a provider's is.
    let pooled = PAIR.replace(
        "  - network: lan\n    role: provider\n",
        "  - network: lan\n    role: provider\n    address: 192.168.10.150\n",
    );
    let said = paired(&pooled).expect_err("in the run").to_string();
    assert!(
        said.contains("the router pair gw holds 192.168.10.150") && said.contains("run"),
        "{said}"
    );
    // Another machine at it: two hosts at one address.
    let files = "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.1\n";
    let said = office_of(PAIRED, &[("gw-a", PAIR), ("gw-b", PAIR), ("files", files)])
        .expect_err("two hosts")
        .to_string();
    assert!(
        said.contains("the router pair gw") && said.contains("files"),
        "{said}"
    );
}

#[test]
fn a_pair_provides_only_networks_the_project_ranges() {
    // Each member's own address is derived within the range.
    let unranged = PAIRED.replace(
        "  - name: voice\n    range: 10.20.0.0/24\n    vlan: 20\n    dhcp: \
         10.20.0.100-10.20.0.200\n",
        "  - name: voice\n    vlan: 20\n",
    );
    let refusal = refused(office_of(
        &unranged,
        &[("gw-a", PAIR), ("gw-b", PAIR), ("files", FILES)],
    ));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        (
            "networks.network",
            "a network without a range, provided by a router pair"
        )
    );
    // And one the project does not declare, as any machine's.
    let undeclared = PAIR.replace(
        "  - network: uplink\n",
        "  - network: video\n    role: provider\n  - network: uplink\n",
    );
    let refusal = refused(paired(&undeclared));
    assert_eq!(refusal.field, "networks.network", "{refusal:?}");
    // And the pair's virtual address written on a network the project lacks:
    // the network refused at the line that names it, and no address read.
    let addressed = PAIR.replace(
        "  - network: uplink\n",
        "  - network: video\n    role: provider\n    address: 10.30.0.254\n  - network: \
         uplink\n",
    );
    let refusal = refused(paired(&addressed));
    assert_eq!(
        (
            refusal.field.as_str(),
            refusal.problem.as_str(),
            refusal.found.as_str(),
            refusal.location.line,
        ),
        (
            "networks.network",
            "a network the project does not declare",
            "\"video\"",
            7,
        ),
        "{refusal:?}"
    );
    assert_eq!(
        refusal.expected, "one of the project's networks: uplink, lan, voice",
        "{refusal:?}"
    );
}

#[test]
fn each_member_claims_its_failover_and_the_serving_member_alone_its_dhcp() {
    let machines = paired(PAIR).expect("the pair assembles");
    let ids = |config: &atomos_config::schema::Config| -> Vec<String> {
        atomos_config::expectations::derive(config)
            .into_iter()
            .map(|claim| claim.id)
            .collect()
    };
    let (a, b) = (ids(&machines[0]), ids(&machines[1]));
    for claims in [&a, &b] {
        for network in ["lan", "voice"] {
            for id in [
                format!("dhcp:failover/{network}"),
                format!("dhcp:failover/{network}/handshakes"),
            ] {
                assert!(claims.contains(&id), "{id}: {claims:?}");
            }
        }
    }
    // The pair's alarm (the coordinator's Q2): hot standby as the last
    // state Kea reached, not the first; and no handshake refused.
    let derived = atomos_config::expectations::derive(&machines[0]);
    let check = |id: &str| {
        derived
            .iter()
            .find(|expectation| expectation.id == id)
            .map(|expectation| expectation.check.clone())
            .expect("claimed")
    };
    match check("dhcp:failover/lan") {
        atomos_config::expectations::Check::CommandOutputContains { argv, needle } => {
            assert_eq!(needle, "to HOT-STANDBY state");
            assert!(
                argv.contains(&"--lines=1".to_owned())
                    && argv.contains(&"--grep=HA_STATE_TRANSITION".to_owned())
                    && argv.contains(&"--unit=atomos-kea@lan.service".to_owned()),
                "{argv:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    match check("dhcp:failover/lan/handshakes") {
        atomos_config::expectations::Check::CommandOutputExcludes { argv, needle } => {
            assert_eq!(needle, "HTTP_CONNECTION_HANDSHAKE_FAILED");
            assert!(
                argv.contains(&"--grep=HTTP_CONNECTION_HANDSHAKE_FAILED".to_owned()),
                "{argv:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(a.contains(&"services:dhcp/lan".to_owned()), "{a:?}");
    assert!(!b.contains(&"services:dhcp/lan".to_owned()), "{b:?}");
    let origin = origin(
        &atomos_config::expectations::derive(&machines[1]),
        "dhcp:failover/lan",
    );
    assert_eq!(origin.1, "machines.instances");
    // The failover's port, from the partner alone, where a pool is.
    let openings = atomos_config::openings::openings(&machines[0]);
    let failover: Vec<&atomos_config::openings::Opening> = openings
        .iter()
        .filter(|opening| opening.port() == project::FAILOVER_PORT)
        .collect();
    assert_eq!(failover.len(), 2, "{failover:?}");
    let partner = &machines[1]
        .pair
        .as_ref()
        .expect("a member")
        .on("lan")
        .expect("lan")
        .own;
    assert!(
        failover
            .iter()
            .any(|opening| *opening.of() == atomos_config::openings::Of::Failover(partner.clone())),
        "{failover:?}"
    );
    // Each on a network the pair runs, which the internet is never behind
    // (Q-330): narrowed to the partner on the interface, and to no subnet,
    // which a claim of an accept within it (`firewall:within`) would ask.
    for opening in &failover {
        assert!(
            machines[0]
                .networks
                .iter()
                .any(|there| there.name.value == opening.network()
                    && there.role.value == atomos_config::schema::networks::Role::Provider),
            "{opening:?}"
        );
        assert_eq!(
            atomos_config::openings::within(&machines[0], opening.network()),
            None,
            "{opening:?}"
        );
    }
}

#[test]
fn exactly_one_member_of_a_pair_stands_by_and_it_is_the_second() {
    // Requirement (decision 0128): member A's DHCP servers serve while both
    // run, member B's stand by -- one answer the networks module configures
    // Kea's failover by and the claims and openings read (archreview-r5
    // R5-6: the two once decided it apart). Technique: partition over the
    // two members. Oracle: the decision's roles.
    assert!(!Member::A.stands_by());
    assert!(Member::B.stands_by());
    assert!(
        Member::BOTH
            .into_iter()
            .all(|member| member.stands_by() != member.partner().stands_by())
    );
}

// SPDX-License-Identifier: Apache-2.0

//! The networks a machine joins or runs: their addresses, ways out and
//! wireless links, and what answers on each.

use std::net::IpAddr;

use atomos_config::error::Location;
use atomos_config::expectations::{Breaker, Check, LeaseAside, RouteAsked, Stop, Why};
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::{claim, claims, claims_on};
use super::common::places::written;
use super::common::projects::project_of;
use super::{COHERENT, HOME, argv, check_of, decides};

#[test]
fn what_answers_on_each_network_is_claimed_to_be_what_the_ruleset_opens_there_and_no_more() {
    // Round 14's security scan by default: every TCP port asked on each of
    // the machine's networks from that network, and the ruleset's openings
    // there the answer -- of UDP what a scanner can tell answering, which a
    // WireGuard access's port never is.
    let expectations = claims_on(
        &HOME.replace(
            "  - name: external\n",
            "  - name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      peers:\n        - \
             name: phone\n          key: xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n          \
             address: 10.99.0.2\n  - name: external\n",
        ),
        &COHERENT.replace(
            "  - network: external\n",
            "  - network: vpn\n    role: provider\n  - network: external\n",
        ),
    );
    let ports = |network: &str| {
        let Check::Exposed {
            network: asked,
            on,
            ports,
            answered,
        } = check_of(&expectations, &format!("firewall:answers/{network}"))
        else {
            panic!("a scan of {network}");
        };
        assert_eq!(
            (asked.as_str(), on.as_str(), answered),
            (network, network, true)
        );
        ports
            .iter()
            .map(|port| format!("{}/{}", port.protocol.word(), port.number))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ports("private"),
        [
            "tcp/22", "tcp/53", "tcp/853", "tcp/4460", "udp/53", "udp/123"
        ],
        "SSH, the resolver both ways and over TLS, the clock and its NTS keys: no DHCP where \
         nothing is handed out"
    );
    assert!(
        ports("external").is_empty(),
        "WireGuard's port answers no scanner"
    );
}

#[test]
fn the_network_is_claimed_to_wait_for_the_firewall_wherever_there_is_one() {
    // A machine with no network has no NetworkManager to wait.
    let minimal = claims("");
    assert!(
        !minimal
            .iter()
            .any(|expectation| expectation.id == "firewall:before_the_network")
    );
    let gateway = claims_on(HOME, COHERENT);
    let Check::CommandSucceeds { argv } = check_of(&gateway, "firewall:before_the_network") else {
        panic!("a script")
    };
    // The script, against a systemctl that answers as systemd would: the
    // firewall's unit among what NetworkManager requires and among what it
    // starts after, and a name that only begins like it is not it.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-systemctl-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let stand_in = temporary.path();
    for (requires, after, holds) in [
        (
            "dbus.socket atomos-firewall.service",
            "network-pre.target atomos-firewall.service",
            true,
        ),
        (
            "dbus.socket",
            "network-pre.target atomos-firewall.service",
            false,
        ),
        ("atomos-firewall.service", "network-pre.target", false),
        (
            "atomos-firewall.service.d",
            "atomos-firewall.service",
            false,
        ),
    ] {
        atomos_testkit::executable::write(
            stand_in.join("systemctl"),
            format!(
                "#!/bin/sh\ncase \"$2\" in --property=Requires) echo '{requires}' ;; \
                 --property=After) echo '{after}' ;; esac\n"
            ),
            0o755,
        );
        let ran = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
            .status()
            .expect("sh runs");
        assert_eq!(ran.success(), holds, "{requires} / {after}");
    }
}

/// Verifies: REQ-BUILD-718. Technique: partition. Oracle: specification.
///
/// Where a network is, NetworkManager is, and its script runner is claimed
/// not there: systemd finds no unit of it, and a message to its bus name
/// that lets the bus start it is answered by the bus at once that no file
/// provides the name. Where no network is, neither is claimed. And what the
/// claims name is what dpkg leaves out: the runner's unit and the bus's
/// file for its name are among `DISPATCHER_NOT_UNPACKED`.
#[test]
fn network_manager_s_script_runner_is_claimed_unknown_to_systemd_and_to_the_bus() {
    use atomos_config::expectations::{DISPATCHER, DISPATCHER_BUS_NAME, DISPATCHER_NOT_UNPACKED};

    let unit = format!("networks:not_shipped/{DISPATCHER}");
    let bus = format!("networks:unknown_to_the_bus/{DISPATCHER_BUS_NAME}");
    let minimal = claims("");
    assert!(
        !minimal
            .iter()
            .any(|expectation| expectation.id == unit || expectation.id == bus)
    );
    let gateway = claims_on(HOME, COHERENT);
    assert_eq!(
        check_of(&gateway, &unit),
        Check::CommandOutputContains {
            argv: argv(&["systemctl", "show", "--property=LoadState", DISPATCHER]),
            needle: "LoadState=not-found".to_owned(),
        }
    );
    assert_eq!(
        check_of(&gateway, &bus),
        Check::CommandRefused {
            argv: argv(&[
                "busctl",
                "--system",
                "--timeout=5",
                "call",
                DISPATCHER_BUS_NAME,
                "/",
                "org.freedesktop.DBus.Peer",
                "Ping",
            ]),
            needle: format!(
                "Call failed: The name {DISPATCHER_BUS_NAME} was not provided by any .service \
                 files"
            ),
        }
    );
    // Each broken where systemd or the bus reads it, and mended again: the
    // bus given a file for the name and root let call it, so that the bus
    // asks systemd.
    for (id, breaks, mends) in [
        (
            &unit,
            format!("/etc/systemd/system/{DISPATCHER}' && systemctl daemon-reload"),
            format!("rm '/etc/systemd/system/{DISPATCHER}' && systemctl daemon-reload"),
        ),
        (
            &bus,
            "<servicedir>/run/atomos-broken-services</servicedir><policy user=\"root\"><allow \
             send_destination=\"org.freedesktop.nm_dispatcher\"/></policy></busconfig>' > \
             /etc/dbus-1/system.d/zz-atomos-broken-services.conf && systemctl reload dbus.service"
                .to_owned(),
            "rm /etc/dbus-1/system.d/zz-atomos-broken-services.conf \
             /run/atomos-broken-services/org.freedesktop.nm_dispatcher.service && rmdir \
             /run/atomos-broken-services && systemctl reload dbus.service"
                .to_owned(),
        ),
    ] {
        let claim = gateway
            .iter()
            .find(|expectation| &expectation.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"));
        let Breaker::Commands {
            breaks: broken,
            mends: mended,
            outcome: Outcome::Otherwise,
        } = &claim.breaker
        else {
            panic!("{id}: a breaker of commands");
        };
        assert!(broken.ends_with(&breaks), "{id}: {broken}");
        assert_eq!(mended, &mends, "{id}");
    }
    for path in [
        format!("/usr/lib/systemd/system/{DISPATCHER}"),
        format!("/usr/share/dbus-1/system-services/{DISPATCHER_BUS_NAME}.service"),
    ] {
        assert!(DISPATCHER_NOT_UNPACKED.contains(&path.as_str()), "{path}");
    }
}

#[test]
fn a_network_joined_over_pppoe_is_claimed_to_serve_nothing_by_nobody() {
    // Its link is a point-to-point one, the far end the provider's: Kea
    // finds no address of its own to serve from there, so no breaker makes
    // it serve, and the claim held while broken (the flagship's effect run
    // of 2026-12-25). A network joined over Ethernet beside it still is.
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 20
                range: 192.168.10.0/24
                dhcp: 192.168.10.100-192.168.10.200
              - name: wan
                internet: exposed
              - name: external
                internet: none
        "},
        indoc! {"
            networks:
              - network: private
                role: provider
              - network: wan
              - network: external
                pppoe:
                  username: ISP-user
                  password: vault:pppoe-isp
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            vault:
              unlock: passphrase
        "},
    );
    let serving: Vec<&str> = expectations
        .iter()
        .filter_map(|expectation| expectation.id.strip_prefix("networks:serves_nothing/"))
        .collect();
    assert_eq!(serving, ["wan"]);
}

#[test]
fn a_consumer_network_is_claimed_to_serve_nothing_where_this_machine_hands_addresses_out() {
    // No pool, no DHCP server, and nothing to claim of one.
    assert!(
        !claims_on(HOME, COHERENT)
            .iter()
            .any(|expectation| expectation.id.starts_with("networks:serves_nothing/"))
    );
    let pooled = HOME.replace(
        "    range: 192.168.10.0/24\n",
        "    range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n",
    );
    // Joined over Ethernet: one over PPPoE is claimed nothing of a server
    // ([`a_network_joined_over_pppoe_is_claimed_to_serve_nothing_by_nobody`]).
    let joined = COHERENT.replace(
        "    pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\n",
        "",
    );
    assert_ne!(joined, COHERENT, "joined over Ethernet");
    let expectations = claims_on(&pooled, &joined);
    let Check::CommandSucceeds { argv } =
        check_of(&expectations, "networks:serves_nothing/external")
    else {
        panic!("a yes or no")
    };
    // Asked of the server's sockets as `ss` shows them, where the network's
    // interface is there: one of Kea's on it fails it, and one of Kea's on
    // another -- or on one whose name only begins like it -- holds it. No
    // socket of Kea's at all, or no interface, is no evidence: Kea skipped
    // or the device missing, which the breaker could not make serve there
    // (stage 3 at 0ee0371e), fails it rather than holding it unasked.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ss-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let stand_in = temporary.path();
    let socket = |at: &str, program: &str| {
        format!("p_raw 0      0      *:{at} * users:((\"{program}\",pid=14,fd=12))")
    };
    for (there, sockets, holds) in [
        (true, vec![socket("private", "kea-dhcp4")], true),
        (true, vec![socket("external2", "kea-dhcp4")], true),
        (
            true,
            vec![
                socket("private", "kea-dhcp4"),
                socket("external", "tcpdump"),
            ],
            true,
        ),
        (true, vec![socket("external", "tcpdump")], false),
        (true, Vec::new(), false),
        (false, vec![socket("private", "kea-dhcp4")], false),
        (
            true,
            vec![
                socket("private", "kea-dhcp4"),
                socket("external", "kea-dhcp4"),
            ],
            false,
        ),
    ] {
        // `ip` says whether the device is there by its exit, as iproute2's
        // does for `link show dev` of one that is not.
        atomos_testkit::executable::write(
            stand_in.join("ip"),
            format!(
                "#!/bin/sh\n[ \"$*\" = '-o link show dev external' ] && exit {}\nexit 2\n",
                u8::from(!there)
            ),
            0o755,
        );
        let program = stand_in.join("ss");
        atomos_testkit::executable::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s\\n' {}\n",
                sockets
                    .iter()
                    .map(|line| format!("'{line}'"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            0o755,
        );
        let ran = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
            .status()
            .expect("sh runs");
        assert_eq!(ran.success(), holds, "{there} {sockets:?}");
    }
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "networks:serves_nothing/external")
        .expect("claimed");
    assert_eq!(claim.level, atomos_config::expectations::Level::Three);
    let (breaks, mends, outcome) = crate::common::claims::commands(&claim.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    // The first served network's Kea told to serve it too, the edit held to
    // the line it makes.
    assert_eq!(
        breaks,
        "cp -p '/etc/kea/kea-dhcp4-private.conf' '/run/atomos-broken-kea-private.conf' && sed -i \
         's/\"interfaces\": \\[ \"private\" ]/\"interfaces\": [ \"external\", \"private\" ]/' \
         '/etc/kea/kea-dhcp4-private.conf' && grep -qF '\"interfaces\": [ \"external\", \
         \"private\" ]' '/etc/kea/kea-dhcp4-private.conf' && systemctl restart \
         'atomos-kea@private.service'"
    );
    assert_eq!(
        mends,
        "mv '/run/atomos-broken-kea-private.conf' '/etc/kea/kea-dhcp4-private.conf' && systemctl \
         restart 'atomos-kea@private.service'"
    );
}

#[test]
fn a_dhcp_consumer_is_claimed_to_use_automatic_addressing() {
    let expectations = claims_on(
        "networks:\n  - name: wan\n    internet: none\n",
        "networks:\n  - network: wan\n",
    );
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "networks:address/wan")
        .expect("the address claim");
    let Check::CommandOutputContains { needle, .. } = &claim.check else {
        panic!("expected a command check");
    };
    // The method's whole line, as a static address's claim takes its own.
    assert_eq!(needle, "auto\n");
}

#[test]
fn a_wired_network_that_asks_for_its_address_is_claimed_to_ask_again_for_ever() {
    // Measurement 0059: four tries, then five minutes of nothing. A written
    // address has nothing to ask, and a WLAN is left as it is.
    let expectations = claims_on(
        indoc! {"
            networks:
              - name: wan
                internet: none
              - name: lab
                internet: none
              - name: away
                internet: none
                wifi:
                  ssid: away
                  passphrase: vault:away
            sites:
              - name: here
                timezone: Europe/Vienna
        "},
        indoc! {"
            hardware: [wifi]
            networks:
              - network: wan
              - network: lab
                address: 10.0.0.2/24
              - network: away
            vault:
              unlock: passphrase
        "},
    );
    let Check::CommandSucceeds { argv } = check_of(&expectations, "networks:asks_again/wan") else {
        panic!("a command that holds or not");
    };
    assert!(
        argv[2].contains("nmcli -g connection.autoconnect-retries connection show 'wan'"),
        "{argv:?}"
    );
    assert!(argv[2].contains("'0\n.'"), "the whole answer: {argv:?}");
    for none in ["networks:asks_again/lab", "networks:asks_again/away"] {
        assert!(
            expectations
                .iter()
                .all(|expectation| expectation.id != none),
            "{none}"
        );
    }
}

#[test]
fn a_fixed_address_is_claimed_whole_with_its_method() {
    // `nmcli -g ipv4.method,ipv4.addresses` prints each on a line of its own;
    // the address with its line break, so that /2 is not found in /24.
    let claim = check_of(
        &claims_on(
            "networks:\n  - name: wan\n    internet: none\n",
            "networks:\n  - network: wan\n    address: 10.0.0.1/2\n",
        ),
        "networks:address/wan",
    );
    let Check::CommandOutputContains { argv, needle } = &claim else {
        panic!("expected a command check: {claim:?}");
    };
    assert!(
        argv.contains(&"ipv4.method,ipv4.addresses".to_owned()),
        "{argv:?}"
    );
    assert!("manual\n10.0.0.1/2\n".contains(needle.as_str()));
    assert!(!"manual\n10.0.0.1/24\n".contains(needle.as_str()));
    assert!(!"auto\n10.0.0.1/2\n".contains(needle.as_str()));
}

#[test]
fn a_fixed_address_s_way_out_is_through_the_router_it_names() {
    // Q-275: the default route through the provider's router, as the
    // address's `gateway` names it.
    let Check::Routed { asked } = check_of(
        &claims_on(
            "networks:\n  - name: wan\n    internet: exposed\n",
            "networks:\n  - network: wan\n    address: 198.51.100.20/24\n    gateway: \
             198.51.100.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
        "networks:way_out/wan",
    ) else {
        panic!("expected a lookup of the kernel's");
    };
    assert_eq!(
        asked
            .iter()
            .map(|lookup| (lookup.leaves.as_str(), lookup.via))
            .collect::<Vec<_>>(),
        [("wan", Some(IpAddr::from([198, 51, 100, 1])))]
    );
}

#[test]
fn a_value_is_found_after_its_key_on_the_first_line_that_writes_it() {
    // The oracle the tests of origins take their places from: the first of
    // two lines that write the key, the one whose value is asked; spaces
    // between the key and its value; a list's item.
    let text = "a: 1\nb:   2\nc: [x, y]\nb: 3\n";
    let at = |line, column| Location { line, column };
    assert_eq!(written(text, "b:", "2"), at(2, 6));
    assert_eq!(written(text, "b:", "3"), at(4, 4));
    assert_eq!(written(text, "c:", "[x"), at(3, 4));
}

#[test]
fn a_way_out_s_internet_is_said_where_it_is_decided() {
    // Partition (D8): a machine's `way_out` on a network the project says
    // the internet is not on -- `none` -- decides it, in the machine's file;
    // on one the project says the internet is behind, the project's line
    // does, beside a `way_out`, without one, and beside one written at the
    // very line and column of the project's, in the other file.
    let blocks = |internet: &str| format!("networks:\n  - name: wan\n    internet: {internet}\n");
    // The machine's file, its `way_out` at `at` where it writes one:
    // comments to reach the line, spaces to reach the column.
    let machine = |at: Option<Location>| {
        let mut source = "networks:\n  - network: wan\n".to_owned();
        if let Some(Location { line, column }) = at {
            while u64::try_from(source.lines().count() + 1).expect("a line") < line {
                source.push_str("    #\n");
            }
            source.push_str("    way_out:");
            source.push_str(&" ".repeat(usize::try_from(column - 13).expect("a column")));
            source.push_str("true\n");
        }
        source.push_str("    address: dhcp\n");
        source
    };
    let said = |internet: &str, source: &str| {
        claim(
            &claims_on(&blocks(internet), source),
            "firewall:no_echo/wan",
        )
        .origin
        .to_string()
    };
    let own = machine(Some(Location {
        line: 4,
        column: 14,
    }));
    let Location { line, column } = written(&own, "way_out:", "true");
    assert_eq!(
        said("none", &own),
        format!("networks.way_out:{line}:{column}")
    );
    let internet = written(&project_of(&blocks("outbound")), "internet:", "outbound");
    let theirs = format!(
        "atomos.project.yaml: networks.internet:{}:{}",
        internet.line, internet.column
    );
    for source in [own, machine(None), machine(Some(internet))] {
        assert_eq!(said("outbound", &source), theirs, "{source}");
    }
}

#[test]
fn of_several_ways_out_the_first_carries_the_default_route_and_each_is_in_its_place() {
    // Multi-WAN (Q-272): the route the kernel takes is the fibre's, of its
    // `priority`'s line; each way out has its default route at the metric
    // its place derives, and one whose cable is out is left aside.
    let expectations = claims_on(
        "networks:\n  - name: fibre\n    internet: exposed\n  - name: lte\n    internet: \
         outbound\n",
        "networks:\n  - network: fibre\n    address: 198.51.100.20/24\n    gateway: \
         198.51.100.1\n    priority: 1\n  - network: lte\n    priority: 2\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\n",
    );
    let ids: Vec<&str> = expectations
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| {
            id.starts_with("networks:way_out/")
                || id.starts_with("networks:priority/")
                || id.starts_with("networks:linkdown_ignored/")
        })
        .collect();
    assert_eq!(
        ids,
        [
            "networks:priority/fibre",
            "networks:linkdown_ignored/fibre",
            "networks:way_out/fibre",
            "networks:priority/lte",
            "networks:linkdown_ignored/lte",
        ]
    );
    let claim = |id: &str| {
        expectations
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    // The fibre's route is the one taken, through its router; said of the
    // gateway's line, which names it.
    assert_eq!(claim("networks:way_out/fibre").origin.line(), Some(4));
    // LTE's route is the one that answers what is marked for its table:
    // its default, in its own table at 200, leaving by it.
    assert_eq!(
        claim("networks:priority/lte").check,
        Check::Routed {
            asked: vec![RouteAsked {
                destination: IpAddr::from([192, 0, 2, 1]),
                arriving: None,
                mark: Some(1002),
                leaves: "lte".to_owned(),
                via: None,
                found: Some((1002, Some(200))),
            }],
        }
    );
    assert_eq!(
        (
            claim("networks:priority/lte").origin.field(),
            claim("networks:priority/lte").origin.line()
        ),
        ("networks.priority", Some(7))
    );
    let (breaks, mends, outcome) =
        crate::common::claims::commands(&claim("networks:priority/lte").breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    // Taken away by NetworkManager, which a renewal of its lease does not
    // put back as it puts back a route deleted under it.
    assert_eq!(
        (breaks, mends),
        (
            "nmcli device modify lte ipv4.never-default yes",
            "nmcli connection up lte"
        )
    );
    assert_eq!(
        claim("networks:linkdown_ignored/fibre").check,
        Check::KernelSetting {
            name: "net/ipv4/conf/fibre/ignore_routes_with_linkdown".to_owned(),
            value: "1".to_owned(),
            held: true,
        }
    );
    // Nothing is claimed of what crosses between them: the internet joins
    // them, whatever the machine forwards.
    assert!(
        !expectations
            .iter()
            .any(|claim| claim.id.starts_with("firewall:closed/")),
        "{expectations:?}"
    );
    // One way out has no place, and claims none.
    let one = claims_on(
        "networks:\n  - name: wan\n    internet: exposed\n",
        "networks:\n  - network: wan\n",
    );
    assert!(
        !one.iter()
            .any(|claim| claim.id.starts_with("networks:priority/")
                || claim.id.starts_with("networks:linkdown_ignored/")),
        "{one:?}"
    );
}

#[test]
fn the_way_out_is_asked_of_an_address_no_network_here_holds() {
    // A route asked for an address on one of the machine's own networks is
    // answered on that network, or by the machine itself -- never by the
    // default route the claim is about.
    let asked = |blocks: &str, source: &str| {
        let Check::Routed { asked } = check_of(&claims_on(blocks, source), "networks:way_out/wan")
        else {
            panic!("expected a lookup of the kernel's");
        };
        asked[0].destination.to_string()
    };
    let wan = "networks:\n  - name: wan\n    internet: exposed\n";
    assert_eq!(asked(wan, "networks:\n  - network: wan\n"), "192.0.2.1");
    assert_eq!(
        asked(
            &format!(
                "domain: home.arpa\n{wan}  - name: lab\n    vlan: 9\n    range: 192.0.2.0/24\n"
            ),
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: wan\n  - network: lab\n    \
             role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        ),
        "198.51.100.1"
    );
}

#[test]
fn a_network_is_claimed_up_with_its_address_or_a_lease() {
    // What the profile came to on the running machine: a carrier, and the
    // declared address, with the space after it so that a shorter prefix
    // cannot pass on a longer one -- or, for DHCP, an address of global scope,
    // which only a lease gives. A PPPoE session is the PPPoE claims' to ask
    // about.
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 20
                range: 192.168.10.0/24
              - name: wan
                internet: exposed
              - name: external
                internet: none
        "},
        indoc! {"
            networks:
              - network: private
                role: provider
              - network: wan
              - network: external
                pppoe:
                  username: ISP-user
                  password: vault:pppoe-isp
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            vault:
              unlock: passphrase
        "},
    );
    let up = |network: &str, address: &str| {
        let check = check_of(&expectations, &format!("networks:up/{network}"));
        let Check::CommandSucceeds { argv } = &check else {
            panic!("networks:up/{network} is a command: {check:?}");
        };
        let script = format!("ip -o link show dev '{network}' | grep -q LOWER_UP && {address}");
        assert_eq!(*argv, ["sh", "-c", script.as_str()]);
    };
    up(
        "private",
        "ip -4 -o address show dev 'private' | grep -qF ' inet 192.168.10.1/24 '",
    );
    up(
        "wan",
        "ip -4 -o address show dev 'wan' scope global | grep -q ' inet '",
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "networks:up/external"),
        "a PPPoE session is asked about by its own claims"
    );
}

#[test]
fn the_way_out_is_claimed_to_carry_the_default_route() {
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 70
                range: 192.168.10.0/24
              - name: external
                internet: exposed
        "},
        indoc! {"
            networks:
              - network: private
                role: provider
              - network: external
                pppoe:
                  username: ISP-user
                  password: vault:pppoe-isp
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            vault:
              unlock: passphrase
        "},
    );
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "networks:way_out/external"),
        "the public network makes a claim"
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "networks:way_out/private"),
        "a network not marked public makes none"
    );
}

/// The claims of a machine with a wireless card on `office`, a WLAN called
/// `ssid`.
fn on_the_office_wlan(ssid: &str) -> Vec<atomos_config::expectations::Expectation> {
    claims_on(
        &format!(
            "networks:\n  - name: office\n    internet: none\n    wifi:\n      ssid: {ssid}\n      \
             passphrase: vault:office-wifi\nsites:\n  - name: here\n    timezone: Europe/Vienna\n"
        ),
        "hardware: [wifi]\nnetworks:\n  - network: office\nvault:\n  unlock: passphrase\n",
    )
}

#[test]
fn a_wlan_claims_its_ssid_and_that_the_secret_did_not_leak() {
    let expectations = on_the_office_wlan("'Cafe:Gu\\est'");
    let ssid = check_of(&expectations, "networks:wifi/office");
    // Whole, and as `nmcli -g` prints it, a colon and a backslash escaped:
    // the network passes on itself, and not on one whose name holds it.
    assert!(decides(&ssid, "nmcli", "Cafe\\:Gu\\\\est"));
    assert!(!decides(&ssid, "nmcli", "Cafe\\:Gu\\\\est-5G"));
    assert!(!decides(&ssid, "nmcli", "My Cafe\\:Gu\\\\est"));
    assert!(!decides(&ssid, "nmcli", "Cafe:Gu\\est"));

    // The one that matters: a reference in the configuration must not have
    // become a literal on the way into the image.
    let secret = expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wifi_secret_not_in_image/office")
        .expect("the passphrase claim");
    // Every keyfile, not one by a name the installer may write differently.
    let Check::CommandSucceeds { argv } = &secret.check else {
        panic!("a yes or no: {:?}", secret.check);
    };
    assert!(
        argv.last().is_some_and(
            |script| script.contains("/etc/NetworkManager/system-connections")
                && !script.contains(".nmconnection")
        ),
        "{argv:?}"
    );
    assert_eq!(secret.origin.field(), "networks.wifi.passphrase");

    // Broken by another name in the profile, and by a passphrase written down
    // where the profiles are -- each mended again.
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wifi/office")
        .expect("the SSID claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.ends_with("802-11-wireless.ssid 'atomos-broken'"),
        "{breaks}"
    );
    assert!(mends.contains("nmcli connection load"), "{mends}");
    let (breaks, mends, outcome) = crate::common::claims::commands(&secret.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.contains("psk=") && breaks.contains("/etc/NetworkManager/system-connections/"),
        "{breaks}"
    );
    assert!(mends.starts_with("rm "), "{mends}");
}

/// Whether the claim's `sh` script holds where `busctl` answers
/// `GetInterface` with `path` and `CurrentAuthMode` with `mode`, as it
/// prints them.
fn agreed(check: &Check, path: &str, mode: &str) -> bool {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let stand_in = temporary.path().join("busctl");
    // Written by a process of its own: sh starts it, and a fork on another
    // thread must not hold it open for writing then (§5d rule 36).
    atomos_testkit::executable::write(
        &stand_in,
        "#!/bin/sh\ncase \"$*\" in\n\
         'call fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 fi.w1.wpa_supplicant1 \
         GetInterface s office') printf '%s\\n' \"$PATH_ANSWER\" ;;\n\
         \"get-property fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1/Interfaces/3 \
         fi.w1.wpa_supplicant1.Interface CurrentAuthMode\") printf '%s\\n' \"$MODE\" ;;\n\
         *) exit 1 ;;\nesac\n",
        0o755,
    );
    atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", temporary.path().display()),
        )
        .env("PATH_ANSWER", path)
        .env("MODE", mode)
        .output()
        .expect("sh runs")
        .status
        .success()
}

#[test]
fn a_wlan_claims_sae_alone_with_protected_management_frames_and_that_sae_was_agreed() {
    let expectations = on_the_office_wlan("Office");
    let by_id = |id: &str| {
        expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .unwrap_or_else(|| panic!("{id} is not derived"))
            .clone()
    };

    // The profile: SAE and PMF required, after its name, whole.
    let profile = by_id("networks:wifi_sae/office");
    assert_eq!(profile.origin.field(), "networks.wifi.ssid");
    assert!(decides(&profile.check, "nmcli", "office\nsae\n3"));
    for weaker in [
        "office\nwpa-psk\n3",
        "office\nsae\n2",
        "office\nsae\n0",
        "office\nsae",
        "office",
        "",
        "office\nsae\n3\n",
    ] {
        assert!(!decides(&profile.check, "nmcli", weaker), "{weaker:?}");
    }
    let (breaks, mends, outcome) = crate::common::claims::commands(&profile.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert!(
        breaks.ends_with("'office' 802-11-wireless-security.key-mgmt wpa-psk"),
        "{breaks}"
    );
    assert!(mends.contains("nmcli connection load"), "{mends}");

    // What the radio agreed, asked of wpa_supplicant over the bus.
    let radio = by_id("networks:wifi_sae_agreed/office");
    let object = "o \"/fi/w1/wpa_supplicant1/Interfaces/3\"";
    assert!(agreed(&radio.check, object, "s \"SAE\""));
    assert!(agreed(&radio.check, object, "s \"FT-SAE\""));
    // SAE over the group-dependent hash, as Wi-Fi 7 agrees it: SAE still.
    assert!(agreed(&radio.check, object, "s \"SAE-EXT-KEY\""));
    assert!(agreed(&radio.check, object, "s \"FT-SAE-EXT-KEY\""));
    for mode in [
        "s \"WPA2-PSK\"",
        "s \"WPA-PSK-SHA256\"",
        "s \"INACTIVE\"",
        "s \"SAE-EXT\"",
        "s \"FT-SAE\" x",
        "",
    ] {
        assert!(!agreed(&radio.check, object, mode), "{mode:?}");
    }
    assert!(
        !agreed(&radio.check, "", "s \"SAE\""),
        "no interface of the supplicant's"
    );
    let (breaks, mends, outcome) = crate::common::claims::commands(&radio.breaker);
    assert_eq!(outcome, Outcome::Otherwise);
    assert_eq!(breaks, "nmcli device disconnect 'office'");
    assert_eq!(mends, "nmcli connection up 'office'");
}

#[test]
fn a_wlan_named_as_the_breaker_names_one_is_broken_by_another_name() {
    let expectations = on_the_office_wlan("atomos-broken");
    let Breaker::Commands {
        breaks, outcome, ..
    } = &expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wifi/office")
        .expect("the SSID claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.ends_with("802-11-wireless.ssid 'atomos-broken-2'"),
        "{breaks}"
    );
}

#[test]
fn a_pppoe_connection_claims_its_account_and_that_it_holds_no_password() {
    // The negative is the one the vault exists for: `1` is NetworkManager's
    // flag for a secret an agent owns, and anything else means the image is
    // carrying the password.
    let dialled = claims_on(
        "networks:\n  - name: wan\n    vlan: 7\n    internet: none\n",
        indoc! {"
            networks:
              - network: wan
                pppoe:
                  username: ISP-user-12345
                  password: vault:pppoe-isp
            vault:
              unlock: passphrase
        "},
    );

    let by_id = |id: &str| {
        dialled
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id} is not derived"))
            .clone()
    };

    let user = by_id("networks:pppoe_user/wan");
    assert_eq!(user.origin.field(), "networks.pppoe.username");
    // The whole account name: not one that holds it.
    assert!(decides(&user.check, "nmcli", "ISP-user-12345"));
    assert!(!decides(&user.check, "nmcli", "ISP-user-123456"));
    // As `nmcli -g` prints a colon, which an account name may hold.
    let coloned = claims_on(
        "networks:\n  - name: wan\n    internet: none\n",
        indoc! {"
            networks:
              - network: wan
                pppoe:
                  username: 'user:1@isp'
                  password: vault:pppoe-isp
            vault:
              unlock: passphrase
        "},
    );
    let coloned = check_of(&coloned, "networks:pppoe_user/wan");
    assert!(decides(&coloned, "nmcli", "user\\:1@isp"));
    assert!(!decides(&coloned, "nmcli", "user\\:1@isp.example"));

    assert!(matches!(
        &by_id("networks:pppoe_secret_not_in_image/wan").check,
        Check::CommandOutputContains { needle, .. } if needle == "1"
    ));

    // EAP, MS-CHAPv1 and MS-CHAPv2 refused, whatever is written, after the
    // profile's name; broken by letting EAP in again, and mended.
    let weak = by_id("networks:pppoe_weak_methods_refused/wan");
    assert!(decides(&weak.check, "nmcli", "wan\nyes\nyes\nyes"));
    for unrefused in [
        "wan\nno\nyes\nyes",
        "wan\nyes\nno\nyes",
        "wan\nyes\nyes\nno",
        "wan",
        "",
        "wan\nyes\nyes\nyes\n",
    ] {
        assert!(!decides(&weak.check, "nmcli", unrefused), "{unrefused:?}");
    }
    assert_eq!(weak.origin.field(), "networks.address");
    let Breaker::Commands { breaks, mends, .. } = &weak.breaker else {
        panic!("a breaker of its own: {:?}", weak.breaker);
    };
    assert!(breaks.ends_with("'wan' ppp.refuse-eap no"), "{breaks}");
    assert!(mends.contains("nmcli connection load"), "{mends}");

    // Nothing written is CHAP alone, the standard (A-7): PAP refused and
    // CHAP not, after the profile's name. A profile that is not there says
    // nothing at all, and an empty line after the answer is not the answer.
    let standard = by_id("networks:pppoe_authentication/wan");
    assert_eq!(standard.origin.line(), None, "it came from a default");
    assert!(decides(&standard.check, "nmcli", "wan\nyes\nno"));
    assert!(!decides(&standard.check, "nmcli", "wan"));
    assert!(!decides(&standard.check, "nmcli", ""));
    assert!(!decides(&standard.check, "nmcli", "wan\nno\nno"));
    assert!(!decides(&standard.check, "nmcli", "wan\nyes\nno\n"));

    // And the line asked whether it is there, given up when it is not, and
    // dialled again for ever.
    let kept = by_id("networks:pppoe_keepalive/wan");
    assert!(decides(&kept.check, "nmcli", "10\n3\n0"));
    assert!(!decides(&kept.check, "nmcli", "0\n0\n-1"));
}

/// REQ: A-7, M4.29, Q-547's answer -- the claim holds a session's profile
/// to the methods its set admits: PAP refused unless `pap` is written, CHAP
/// never, and EAP, MS-CHAPv1 and MS-CHAPv2 always; each claim's breaker
/// flips what it holds. Technique: partition over the field (left out,
/// `pap`). Oracle: the decisions, as `nmcli -g` prints a profile's values.
#[test]
fn a_session_s_claims_hold_the_methods_its_set_admits_and_their_breakers_flip_pap() {
    for (written, line, admitted, refused, flipped) in [
        ("", None, "wan\nyes\nno", "wan\nno\nno", "ppp.refuse-pap no"),
        (
            "      authentication: pap\n",
            Some(6),
            "wan\nno\nno",
            "wan\nyes\nno",
            "ppp.refuse-pap yes",
        ),
    ] {
        let claims = claims_on(
            "networks:\n  - name: wan\n    internet: none\n",
            &format!(
                "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      \
                 password: vault:isp\n{written}vault:\n  unlock: passphrase\n"
            ),
        );
        let claim = claims
            .iter()
            .find(|claim| claim.id == "networks:pppoe_authentication/wan")
            .expect("derived");
        assert_eq!(
            (claim.origin.field(), claim.origin.line()),
            ("networks.pppoe.authentication", line),
            "{written:?}: the line it is written on, or the standard"
        );
        assert!(
            decides(&claim.check, "nmcli", admitted),
            "{written:?}: {:?}",
            claim.check
        );
        assert!(
            !decides(&claim.check, "nmcli", refused),
            "{written:?}: the other set is not this one"
        );
        let (breaks, _, outcome) = crate::common::claims::commands(&claim.breaker);
        assert_eq!(outcome, Outcome::Otherwise);
        assert!(breaks.ends_with(flipped), "{written:?}: {breaks}");
        // The methods no set admits, refused whatever is written.
        let weak = claims
            .iter()
            .find(|claim| claim.id == "networks:pppoe_weak_methods_refused/wan")
            .expect("derived");
        assert!(
            decides(&weak.check, "nmcli", "wan\nyes\nyes\nyes"),
            "{written:?}: {:?}",
            weak.check
        );
        assert!(
            !decides(&weak.check, "nmcli", "wan\nyes\nyes\nno"),
            "{written:?}: MS-CHAPv2 let in"
        );
    }
}

#[test]
fn each_network_this_machine_runs_claims_whether_its_clients_reach_each_other() {
    // Q-492, both partitions of `isolation` on a provided network: kept
    // apart by default, the ruleset's accept from the network back into it
    // claimed absent, its breaker planting that accept; `none`, the same
    // accept claimed present -- the negative counterpart of one claim.
    let blocks = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
                  192.168.10.0/24\n  - name: uplink\n    internet: exposed\n";
    let source = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                  provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let rule = "iifname \"lan\" oifname \"lan\" accept".to_owned();
    let apart = claims_on(blocks, source);
    assert_eq!(
        check_of(&apart, "networks:isolation/lan"),
        Check::CommandOutputExcludes {
            argv: argv(&["nft", "-t", "list", "ruleset"]),
            needle: rule.clone(),
        }
    );
    let Some(Breaker::Commands {
        breaks, outcome, ..
    }) = apart
        .iter()
        .find(|expectation| expectation.id == "networks:isolation/lan")
        .map(|expectation| &expectation.breaker)
    else {
        panic!("the isolation claim breaks by commands");
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(
        breaks.contains(&format!("nft insert rule inet atomos forward {rule}")),
        "{breaks}"
    );
    // A network somebody else runs claims nothing of its clients.
    assert!(
        !apart
            .iter()
            .any(|expectation| expectation.id == "networks:isolation/uplink")
    );

    let together = claims_on(
        &blocks.replace(
            "range: 192.168.10.0/24\n",
            "range: 192.168.10.0/24\n    isolation: none\n",
        ),
        source,
    );
    assert_eq!(
        check_of(&together, "networks:isolation/lan"),
        Check::CommandOutputContains {
            argv: argv(&["nft", "-t", "list", "ruleset"]),
            needle: rule,
        }
    );
    // Together, nothing is counted.
    assert!(
        !together
            .iter()
            .any(|expectation| expectation.id == "networks:peers_counted/lan")
    );
}

#[test]
fn a_wired_network_kept_apart_counts_its_clients_and_is_never_answered_for_by_proxy() {
    // Q-492 and the coordinator's decision of 2026-12-22: what one client
    // sends another is counted; and on a wire, until the wiring is known
    // (M5.74), the provider answers for no address but its own -- no claim
    // of `proxy_arp_pvlan` or of an address answered for by proxy, which a
    // switch that does not keep its ports apart turns into connections that
    // hang. No claim of redirects either: hardening's holds on every
    // interface (`hardening:redirects/send/everywhere`).
    let blocks = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: \
                  192.168.10.0/24\n    dhcp: 192.168.10.2-192.168.10.200\n  - name: uplink\n    \
                  internet: exposed\n";
    let source = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                  provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let claims = claims_on(blocks, source);
    assert_eq!(
        check_of(&claims, "networks:peers_counted/lan"),
        Check::CommandOutputContains {
            argv: argv(&["nft", "-t", "list", "ruleset"]),
            needle: "update @network.lan.peer_attempts { ip saddr counter".to_owned(),
        }
    );
    // Broken by the one rule that keeps the clients apart taken out of the
    // forward chain, by its handle -- never the whole ruleset flushed, which
    // would prove only that the check can fail, not that this drop acts
    // (the coordinator's ruling on protectionmatrix's review).
    let counted = claims
        .iter()
        .find(|expectation| expectation.id == "networks:peers_counted/lan")
        .expect("the claim");
    let Breaker::Commands {
        breaks,
        mends,
        outcome: Outcome::Otherwise,
    } = &counted.breaker
    else {
        panic!("{:?}", counted.breaker);
    };
    assert!(
        breaks.contains(
            "nft -a list chain inet atomos forward | grep -F -- 'update @network.lan.peer_attempts \
             { ip saddr counter'"
        ) && breaks.contains("nft delete rule inet atomos forward handle"),
        "{breaks}"
    );
    assert!(!breaks.contains("nft flush ruleset"), "{breaks}");
    assert!(mends.contains("nft -f "), "{mends}");
    let proxied: Vec<&str> = claims
        .iter()
        .map(|expectation| expectation.id.as_str())
        .filter(|id| {
            id.contains("proxy_arp")
                || id.starts_with("networks:proxied")
                || id.starts_with("networks:no_redirect")
        })
        .collect();
    assert!(proxied.is_empty(), "{proxied:?}");
    assert!(
        !claims
            .iter()
            .any(|expectation| matches!(expectation.check, Check::AnswersFor { .. })),
        "an address claimed answered for by proxy"
    );
}

#[test]
fn a_network_s_address_is_broken_by_another_one_whatever_it_is() {
    // The address a breaker lays over a profile's (Q-230) is never the one
    // the profile has: the one it takes otherwise is taken already here.
    let breaks = |address: &str| {
        let expectations = claims_on(
            "networks:\n  - name: lab\n    internet: none\n",
            &format!("networks:\n  - network: lab\n    address: {address}\n"),
        );
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == "networks:address/lab")
            .expect("the address claim");
        match &claim.breaker {
            atomos_config::expectations::Breaker::Commands {
                breaks,
                outcome: Outcome::Otherwise,
                ..
            } => breaks.clone(),
            other => panic!("a breaker of its module's: {other:?}"),
        }
    };
    assert!(
        breaks("10.1.2.3/24").contains("ipv4.addresses 198.51.100.254/32"),
        "{}",
        breaks("10.1.2.3/24")
    );
    assert!(
        breaks("198.51.100.254/32").contains("ipv4.addresses 198.51.100.253/32"),
        "{}",
        breaks("198.51.100.254/32")
    );
}

#[test]
fn a_network_handed_no_addresses_is_broken_by_a_server_offering_the_next_one() {
    // The claim that nothing answers DHCP on a network without a pool is
    // broken by a server after all, for a moment: the test daemon's, offering
    // the address after the machine's -- or, where that is the broadcast
    // address, the network's first -- with the firewall letting it be asked.
    // The machine's address on `lan`, in the range written, where it is
    // not the range's first host.
    let breaker = |range: &str, address: &str, pooled: bool| -> Breaker {
        let (pool, guest) = if pooled {
            (
                "  - name: guest\n    vlan: 20\n    range: 10.9.9.0/24\n    dhcp: \
                 10.9.9.100-10.9.9.200\n",
                "  - network: guest\n    role: provider\n",
            )
        } else {
            ("", "")
        };
        let blocks = format!(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: {range}\n\
             {pool}  - name: wan\n    internet: exposed\n"
        );
        let source = format!(
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n\
             {address}{guest}  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
        );
        let claim = claims_on(&blocks, &source)
            .into_iter()
            .find(|expectation| expectation.id == "services:dhcp_closed/lan")
            .expect("no pool, claimed");
        claim.breaker
    };
    let commands = |breaker: Breaker| -> (String, String) {
        let Breaker::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        } = breaker
        else {
            panic!("{breaker:?}");
        };
        (breaks, mends)
    };
    let offered = |range: &str, address: &str| -> String {
        let (breaks, _) = commands(breaker(range, address, false));
        breaks
            .split("serve-dhcp ")
            .nth(1)
            .unwrap_or_else(|| panic!("{breaks}"))
            .to_owned()
    };
    assert_eq!(
        offered("192.168.10.0/24", ""),
        "lan 192.168.10.1 192.168.10.2 24 /run/atomos-broken-dhcp.lease"
    );
    assert_eq!(
        offered("192.168.40.0/30", "    address: 192.168.40.2\n"),
        "lan 192.168.40.2 192.168.40.1 30 /run/atomos-broken-dhcp.lease"
    );
    let (breaks, mends) = commands(breaker("192.168.10.0/24", "", false));
    assert!(
        breaks.contains("nft insert rule inet atomos input iifname '\"lan\"' udp dport 67 accept"),
        "{breaks}"
    );
    assert!(!breaks.contains("kea"), "no Kea to stop: {breaks}");
    assert!(
        mends.starts_with("{ systemctl stop atomos-broken-dhcp.service || :; }"),
        "{mends}"
    );
    // Where Kea runs for another network, each network's is stopped and
    // held stopped for the moment: the daemon's server takes port 67 on the
    // network's device. Its mend puts the firewall back and stops the
    // daemon's server before Kea starts again.
    let Breaker::Stopped(stopped) = breaker("192.168.10.0/24", "", true) else {
        panic!("Kea is held");
    };
    assert_eq!(stopped.units, ["atomos-kea@guest.service"]);
    assert_eq!(stopped.stop, Stop::WithWhatRequiresThem);
    assert_eq!(stopped.breaks, Some(breaks));
    assert_eq!(stopped.mends, Some(mends.clone()));
    assert!(
        mends.ends_with(
            " && { echo 'add table inet atomos'; echo 'delete table inet atomos'; cat \
             /run/atomos-broken.nft; } | nft -f - && systemctl start atomos-firewall.service"
        ),
        "{mends}"
    );
}

#[test]
fn a_network_that_hands_addresses_out_is_claimed_a_zone_of_its_own_under_its_name() {
    // Decision 0076: its clients are named under its subdomain -- the one it
    // declares, or its name -- never directly under the instance's domain.
    let zone = |networks: &str| {
        let expectations = claims_on(
            &HOME.replace(
                "    range: 192.168.10.0/24\n",
                &format!("    range: 192.168.10.0/24\n{networks}"),
            ),
            COHERENT,
        );
        expectations
            .iter()
            .find(|claim| claim.id == "networks:subdomain/private")
            .map(|claim| {
                let Check::FileContains { needle, .. } = &claim.check else {
                    panic!("a file's line: {:?}", claim.check);
                };
                (needle.clone(), claim.origin.field().to_owned())
            })
    };
    let pool = "    dhcp: 192.168.10.100-192.168.10.200\n";
    assert_eq!(
        zone(pool),
        Some((
            "local-zone: \"private.home.arpa.\" static\n".to_owned(),
            "networks.network".to_owned()
        ))
    );
    assert_eq!(
        zone(&format!("{pool}    subdomain: lan\n")),
        Some((
            "local-zone: \"lan.home.arpa.\" static\n".to_owned(),
            "networks.subdomain".to_owned()
        ))
    );
    assert_eq!(zone(""), None, "no pool, no zone of its name");
}

/// A server on two networks at fixed addresses, `lab` and `store`, a member
/// of its site's cluster on `lab`, its data on its pool -- or, with `cluster`
/// false, of no cluster and with no pool, which nothing would mount.
fn on_two_networks(cluster: bool) -> atomos_config::schema::Config {
    let (block, pool) = if cluster {
        (
            "    cluster:\n      machines: [node1]\n      advertised_on: lab\n",
            "pools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
             encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
             pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the \
             disk\n",
        )
    } else {
        ("", "")
    };
    let project = format!(
        "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n{block}networks:\n  - name: lab\n    \
         range: 10.9.1.0/24\n    internet: none\n  - name: store\n    range: 10.9.2.0/24\n    \
         internet: none\nmachines:\n  - name: node1\n    instances: one\n"
    );
    let machine = format!(
        "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\n  - network: store\n    \
         address: 10.9.2.11\n{pool}"
    );
    let mut machines =
        atomos_config::recommended::every(&project, &[&machine]).expect("the server assembles");
    machines.remove(0)
}

/// Verifies: decision 0148, amended 2026-12-26, as the coordinator ruled on
/// the review of block quorumfirst (finding 1, (a)). Requirement: on a member
/// of a site's cluster, every breaker of commands of the network the cluster
/// speaks on takes this server's voter -- the link taken down cuts it off from
/// the other voters as surely as k3s stopped -- and says so; derived from the
/// cluster's network, never from a list of claims. Technique: partition --
/// the cluster's network, another network of the same member, and the same
/// machine in no cluster. Oracle: the decision, and `nmcli device disconnect`
/// taking the link down (nmcli(1)).
#[test]
fn a_breaker_of_the_cluster_s_network_takes_the_voter_and_no_other_does() {
    use atomos_config::expectations::Guarded;

    let member = atomos_config::expectations::derive(&on_two_networks(true));
    let alone = atomos_config::expectations::derive(&on_two_networks(false));
    let of = |claims: &[atomos_config::expectations::Expectation], network: &str| {
        claims
            .iter()
            .filter(|claim| {
                claim.id.starts_with("networks:") && claim.id.ends_with(&format!("/{network}"))
            })
            .map(|claim| (claim.id.clone(), claim.breaker.clone()))
            .collect::<Vec<_>>()
    };
    // The cluster's network: each breaker of commands or of units held
    // stopped it had alone, the same, now one that takes the voter; the
    // rest as they were.
    let lab = of(&member, "lab");
    let lab_alone = of(&alone, "lab");
    assert_eq!(lab.len(), lab_alone.len());
    let mut taking = 0;
    for ((id, breaker), (_, alone)) in lab.iter().zip(&lab_alone) {
        match (breaker, alone) {
            (
                Breaker::TakesAVoter(Guarded::Commands {
                    breaks,
                    mends,
                    outcome,
                }),
                Breaker::Commands {
                    breaks: was_breaks,
                    mends: was_mends,
                    outcome: was_outcome,
                },
            ) => {
                assert_eq!(
                    (breaks, mends, outcome),
                    (was_breaks, was_mends, was_outcome),
                    "{id}"
                );
                taking += 1;
            }
            (Breaker::TakesAVoter(Guarded::Stopped(stopped)), Breaker::Stopped(was)) => {
                assert_eq!(stopped, was, "{id}");
                taking += 1;
            }
            (Breaker::Commands { .. } | Breaker::Stopped(_) | Breaker::TakesAVoter(_), _) => {
                panic!("{id}: {breaker:?}, alone {alone:?}")
            }
            (other, _) => assert_eq!(other, alone, "{id}"),
        }
    }
    assert!(
        lab.iter().any(|(id, breaker)| id == "networks:up/lab"
            && matches!(breaker, Breaker::TakesAVoter(Guarded::Commands { breaks, .. })
                if breaks == "nmcli device disconnect 'lab'")),
        "{lab:?}"
    );
    assert!(taking >= 2, "{lab:?}");
    // Another network of the same member, and the machine of no cluster:
    // nothing of theirs takes a voter.
    assert_eq!(of(&member, "store"), of(&alone, "store"));
    assert!(
        of(&member, "store")
            .iter()
            .any(|(id, breaker)| id == "networks:up/store"
                && matches!(
                    breaker,
                    Breaker::Commands {
                        outcome: Outcome::Otherwise,
                        ..
                    }
                ))
    );
    assert!(
        alone
            .iter()
            .all(|claim| !matches!(claim.breaker, Breaker::TakesAVoter(_))),
        "a machine of no cluster has no voter to take"
    );
}

/// NetworkManager's lines of the session `external` in the vault's
/// passphrase test of 2026-12-25: its audit of the keyring's update.
const UPDATE: &str = "<info>  [1798221642.4505] audit: op=\"connection-update\" \
                  uuid=\"048adba1-0797-8acb-bf75-795bc4fd29d9\" name=\"external\" \
                  args=\"connection.autoconnect\" pid=570 uid=0 result=\"success\"";

/// Its auto-activation of the session once it was let dial.
const AUTO: &str = "<info>  [1798221642.4508] policy: auto-activating connection 'external' \
                (048adba1-0797-8acb-bf75-795bc4fd29d9)";

/// Its start of the session's activation.
const STARTING: &str = "<info>  [1798221642.4510] device (external): Activation: starting \
                    connection 'external' (048adba1-0797-8acb-bf75-795bc4fd29d9)";

/// The session up.
const UP: &str = "<info>  [1798221642.6875] device (external): Activation: successful, device \
              activated.";

#[test]
fn a_pppoe_session_is_judged_dialled_with_its_password_by_networkmanager_s_own_order() {
    // The QEMU run of the vault's passphrase test of 2026-12-25 on
    // a60c5cd08c: NetworkManager audited the keyring's update at its own
    // 1798221642.4505 and had the session up at .6875, and the keyring's
    // line, which it says once NetworkManager answered the update, came
    // later, so a claim that compared the two programs' times said the
    // session came up before its password was there. Requirement: the
    // order is NetworkManager's own -- no activation of the session begun
    // before it took the keyring's update, then its auto-activation, then
    // the session up -- the keyring said it let the session dial, and no
    // refusal of the provider's and no question without an agent in the
    // boot. Technique: the claim's own script run with the test daemon
    // stood in for, the journal of each partition handed to it as
    // NetworkManager's unit wrote it. Oracle: NetworkManager 1.52's lines of
    // the run (audit, policy, device), and pppd(8)'s refusal lines.
    let script = dial_claim_script();
    let script = script.as_str();
    for (partition, keyring, lines, holds, why) in DIAL_PARTITIONS {
        let (held, printed) = dialled_on(script, keyring, lines);
        assert_eq!(held, *holds, "{partition}: {printed}");
        assert!(printed.contains(*why), "{partition}: {printed}");
    }
}

/// Whether the PPPoE dial claim's `script` held, and what it said, where
/// the keyring's unit wrote `keyring` and NetworkManager's `lines`, as the
/// test daemon answers the script: `journal-says` quiet where the
/// keyring's line is one of its unit's, `read-journal` the unit's lines.
/// Anything else asked fails, saying what.
fn dialled_on(script: &str, keyring: &str, lines: &[&str]) -> (bool, String) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the call's own");
    let at = temporary.path();
    std::fs::write(at.join("networkmanager"), lines.join("\n") + "\n").expect("written");
    std::fs::write(at.join("keyring"), format!("{keyring}\n")).expect("written");
    atomos_testkit::executable::write(
        at.join("atomos-testd"),
        format!(
            "#!/bin/sh\nat='{at}'\ncase \"$*\" in\n  'journal-says --within 30 --contains \
             [keyring-dial-let] external:  -- --boot --output=cat \
             --unit=atomos-keyring.service') grep -qF \"$5\" \"$at/keyring\" ;;\n  \
             'read-journal -- --boot \
             --output=cat --unit=NetworkManager.service') cat \"$at/networkmanager\" ;;\n  \
             *) echo \"asked: $*\" >&2; exit 2 ;;\nesac\n",
            at = at.display()
        ),
        0o755,
    );
    let ran = atomos_testkit::run::command("sh")
        .args([
            "-c",
            &script.replace(
                "/usr/lib/atomos/atomos-testd ",
                &format!("{} ", at.join("atomos-testd").display()),
            ),
        ])
        .output()
        .expect("sh runs");
    let printed = String::from_utf8_lossy(&ran.stdout).into_owned();
    let complained = String::from_utf8_lossy(&ran.stderr);
    (ran.status.success(), format!("{printed}{complained}"))
}

/// The script of the PPPoE dial claim of a machine whose `external` is
/// dialled over PPPoE, its password in the vault: what `sh -c` runs.
fn dial_claim_script() -> String {
    let claims = claims_on(
        "networks:\n  - name: external\n    internet: none\n",
        indoc! {"
            networks:
              - network: external
                pppoe:
                  username: ISP-user-12345
                  password: vault:pppoe-isp
            vault:
              unlock: passphrase
        "},
    );
    let Check::CommandSucceeds { argv } =
        check_of(&claims, "networks:pppoe_dials_with_its_password/external")
    else {
        panic!("a yes or no");
    };
    let [shell, flag, script] = &argv[..] else {
        panic!("sh -c and a script: {argv:?}");
    };
    assert_eq!((shell.as_str(), flag.as_str()), ("sh", "-c"));
    script.clone()
}

/// The keyring's line once it let `external` dial.
const SAID: &str =
    "[keyring-dial-let] external: NetworkManager dials it now, its password being there";

/// NetworkManager's audit of an update that let another network dial.
const OTHER: &str = "<info>  [1798221642.4505] audit: op=\"connection-update\" \
                     uuid=\"048adba1-0797-8acb-bf75-795bc4fd29d9\" name=\"external2\" \
                     args=\"connection.autoconnect\" pid=570 uid=0 result=\"success\"";

/// NetworkManager's audit of the keyring's update, refused.
const FAILED: &str = "<info>  [1798221642.4505] audit: op=\"connection-update\" \
                      uuid=\"048adba1-0797-8acb-bf75-795bc4fd29d9\" name=\"external\" \
                      args=\"connection.autoconnect\" pid=570 uid=0 result=\"fail\"";

/// pppd's word that the provider took CHAP.
const CHAP: &str = "CHAP authentication succeeded";

/// pppd's word that the provider refused CHAP.
const REFUSED: &str = "CHAP authentication failed";

/// NetworkManager's PPP manager, asking with no agent there.
const NO_AGENT: &str = "<warn>  [1798221634.5000] ppp-manager: No agents were available for this \
                        request.";

/// The partitions of the PPPoE dial claim of
/// [`a_pppoe_session_is_judged_dialled_with_its_password_by_networkmanager_s_own_order`]:
/// each one's name, the keyring's line, NetworkManager's unit's lines,
/// whether the claim holds, and what it says where it does not.
const DIAL_PARTITIONS: &[(&str, &str, &[&str], bool, &str)] = &[
    ("held", SAID, &[UPDATE, AUTO, STARTING, CHAP, UP], true, ""),
    (
        "held, the keyring's line said after the session was up",
        SAID,
        &[UPDATE, AUTO, STARTING, UP],
        true,
        "",
    ),
    (
        "refused, after it came up too",
        SAID,
        &[UPDATE, AUTO, STARTING, UP, REFUSED],
        false,
        "1 refusals in this boot, the first: CHAP authentication failed",
    ),
    (
        "an agent asked in vain",
        SAID,
        &[NO_AGENT, UPDATE, AUTO, STARTING, UP],
        false,
        "1 refusals in this boot",
    ),
    (
        "dialled before it was let",
        SAID,
        &[STARTING, UPDATE, AUTO, UP],
        false,
        "external was dialled before NetworkManager was let dial it",
    ),
    (
        "never let",
        SAID,
        &[AUTO, UP],
        false,
        "NetworkManager never took the keyring's update that lets external dial",
    ),
    (
        "another network let",
        SAID,
        &[OTHER, AUTO, UP],
        false,
        "NetworkManager never took the keyring's update",
    ),
    (
        "the update refused",
        SAID,
        &[FAILED, AUTO, UP],
        false,
        "NetworkManager never took the keyring's update",
    ),
    (
        "let and never dialled by it",
        SAID,
        &[AUTO, UPDATE, UP],
        false,
        "NetworkManager did not dial external once it was let",
    ),
    (
        "refused by PAP",
        SAID,
        &[UPDATE, AUTO, STARTING, "PAP authentication failed", UP],
        false,
        "1 refusals in this boot, the first: PAP authentication failed",
    ),
    (
        "up before NetworkManager dialled it",
        SAID,
        &[UPDATE, UP, AUTO],
        false,
        "external never came up once it was dialled",
    ),
    (
        "dialled and never up",
        SAID,
        &[UPDATE, AUTO, STARTING],
        false,
        "external never came up once it was dialled",
    ),
    (
        "the keyring never said it",
        "[keyring-dial-let] external2: NetworkManager dials it now, its password being there",
        &[UPDATE, AUTO, STARTING, UP],
        false,
        "",
    ),
];

/// The router of the preview's QEMU claim -- a LAN it runs and a fixed
/// uplink -- bound to its machine for `subsystem`.
fn previewed_router(
    subsystem: atomos_config::machine::Subsystem,
) -> Vec<atomos_config::expectations::Expectation> {
    let mut config = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  \
         - name: wan\n    internet: exposed\n",
        "target: vm\nnetworks:\n  - network: lan\n    role: provider\n  - network: wan\n    \
         address: \
         198.51.100.20/24\n    gateway: 198.51.100.1\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nvault:\n  unlock: hypervisor\n",
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    config.subsystem = subsystem;
    config.machine = Some(atomos_config::machine::Machine {
        hostname: "gw".to_owned(),
        profiles: Vec::new(),
        bound: vec!["lan".to_owned(), "wan".to_owned()],
        tagged: Vec::new(),
        bonds: Vec::new(),
        sockets: vec![
            ("lan".to_owned(), "pci-0000:00:10.0".to_owned()),
            ("wan".to_owned(), "pci-0000:00:11.0".to_owned()),
        ],
    });
    atomos_config::expectations::derive(&config)
}

#[test]
fn the_plan_held_whole_is_broken_by_a_card_let_go_of_not_by_a_stop() {
    // Requirement: decision 0338 item 2 and the breakers' rule -- the
    // breaker breaks what the claim says: the plan held whole, broken on the
    // first network on a card of its own, after which the service says a
    // card is not there; a unit stopped keeps the status it last told, and
    // would hold the claim (QEMU run of 2026-12-24). Technique: model
    // equality with the card's own claim. Oracle: the breakers' rule
    // (docs/planning/breakers.md).
    use atomos_config::machine::Subsystem;
    let previewed = previewed_router(Subsystem::AtomosNetworkManager);
    let breaker = |id: &str| {
        previewed
            .iter()
            .find(|claim| claim.id == id)
            .map_or_else(|| panic!("{id}"), |claim| claim.breaker.clone())
    };
    assert_eq!(breaker("networks:plan_held"), breaker("networks:up/lan"));
}

#[test]
fn a_machine_with_no_network_claims_nothing_of_the_atomos_network_manager() {
    // Requirement: decision 0338 item 2 -- the service's claims are of the
    // networks it owns; with none, there is nothing it holds to claim (the
    // build refuses such a preview; the claims hold to it all the same).
    // Technique: boundary -- no network. Oracle: the decision's words.
    let mut config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
    config.subsystem = atomos_config::machine::Subsystem::AtomosNetworkManager;
    let claims = atomos_config::expectations::derive(&config);
    assert!(
        !claims.iter().any(|claim| claim.id.starts_with("networks:")),
        "{:?}",
        claims.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
}

#[test]
fn a_plan_held_on_no_card_of_its_own_is_shown_able_to_fail_elsewhere() {
    // Requirement: decision 0338 item 2 -- the plan held whole is broken by
    // a card let go of; where no network is on a card of its own (bound to
    // no machine), there is none to let go of, and the claim says where it
    // is shown able to fail instead. Technique: boundary -- no card.
    // Oracle: the breakers' rule (docs/planning/breakers.md).
    use atomos_config::machine::Subsystem;
    let mut config = atomos_config::recommended::on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "target: vm\nnetworks:\n  - network: lan\n    role: provider\nvault:\n  unlock: \
         hypervisor\n",
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
    config.subsystem = Subsystem::AtomosNetworkManager;
    let claims = atomos_config::expectations::derive(&config);
    let held = claims
        .iter()
        .find(|claim| claim.id == "networks:plan_held")
        .expect("the plan held");
    assert!(
        matches!(held.breaker, Breaker::Unbreakable(Why::Elsewhere, _)),
        "{:?}",
        held.breaker
    );
}

#[test]
fn a_card_s_breaker_lets_it_go_and_gives_it_back_once_it_was_judged_coming() {
    // Requirement: decision 0338 item 2 and netcardevents' decision 1 --
    // a card is broken by its driver let go of while the service starts,
    // and mended only once the service said it judged the card coming.
    // Technique: model equality with the breaker's commands. Oracle: the
    // decision's words and the journal's reading (`journalctl` since the
    // break, at notice).
    let previewed = previewed_router(atomos_config::machine::Subsystem::AtomosNetworkManager);
    let up = previewed
        .iter()
        .find(|claim| claim.id == "networks:up/lan")
        .expect("the LAN up");
    let Breaker::Commands { breaks, mends, .. } = &up.breaker else {
        panic!("commands");
    };
    // Its card's driver let go of while the service starts, and given
    // back: the card comes late, and udev renames it (decision 0338); given
    // back only once the service said it judged the card coming since the
    // break (netcardevents' decision 1).
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "systemctl stop atomos-network-manager.service && device=$(readlink -f \
             /sys/class/net/'lan'/device) && driver=$(readlink -f \"$device/driver\") && echo \
             \"$device $driver $(date +%s)\" > /run/atomos-broken-card && basename \"$device\" \
             > \"$driver/unbind\" && systemctl start atomos-network-manager.service",
            "read -r device driver since < /run/atomos-broken-card && journalctl --sync && \
             journalctl -b -q -o cat -p notice -u atomos-network-manager.service --since \
             @\"$since\" | grep -qF 'the card lan is not there yet: ' && rm \
             /run/atomos-broken-card && basename \"$device\" > \"$driver/bind\""
        )
    );
}

/// Verifies: REQ-NET-811. Technique: model equality with the claim's
/// check and breaker. Oracle: specification (roadmap M5.26: the way out's
/// default route names BBR as the kernel holds it, in whichever table;
/// ip-route(8): `congctl`).
///
/// The way out's default route naming BBR, read back from the kernel;
/// broken by the route changed by hand to name none, mended by naming it
/// again.
#[test]
fn a_way_out_s_default_route_is_claimed_to_name_bbr_as_the_kernel_holds_it() {
    let previewed = previewed_router(atomos_config::machine::Subsystem::AtomosNetworkManager);
    let congestion = previewed
        .iter()
        .find(|claim| claim.id == "networks:congestion/wan")
        .expect("the way out's congestion control");
    let Check::CommandOutputContains { argv, needle } = &congestion.check else {
        panic!("networks:congestion/wan: the route as the kernel holds it");
    };
    assert_eq!(argv.join(" "), "ip -4 route show table all default dev wan");
    assert_eq!(needle, " congctl bbr");
    assert_eq!(
        congestion.breaker,
        Breaker::Commands {
            breaks: "ip route change $(ip -4 route show table all default dev 'wan' | sed \
                     's/ congctl [^ ]*//')"
                .to_owned(),
            mends: "ip route change $(ip -4 route show table all default dev 'wan') congctl \
                    bbr"
            .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
}

#[test]
fn a_machine_the_atomos_network_manager_owns_claims_the_kernel_s_links_and_no_profile() {
    // Requirement: decision 0338 item 2 -- the claims follow the one
    // choice: of the service and of the kernel, read by `ip`, where the
    // atomos Network Manager owns the links. Technique: model equality over
    // the claims of the network block, then each that differs by its
    // check. Oracle: the decision's list.
    use atomos_config::machine::Subsystem;
    let previewed = previewed_router(Subsystem::AtomosNetworkManager);
    let ids: Vec<&str> = previewed
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("networks:"))
        .collect();
    assert_eq!(
        ids,
        [
            "networks:backend",
            "networks:plan_held",
            "networks:model_socket",
            "networks:one_subsystem",
            "networks:up/lan",
            "networks:served/lan",
            "networks:up/wan",
            "networks:congestion/wan",
            "networks:way_out/wan",
            // The firewall's, read from nft whichever subsystem brings the
            // links up.
            "networks:isolation/lan",
            "networks:peers_counted/lan",
            // The resolver's, what would take a client's traffic elsewhere
            // answered absent (roadmap M5.61).
            "networks:absent/lan/use-application-dns.net",
            "networks:absent/lan/wpad.home.arpa",
            "networks:absent/lan/isatap.home.arpa",
        ]
    );
    for (id, argv, needle) in [
        (
            "networks:backend",
            "systemctl show --property=ActiveState atomos-network-manager.service",
            "ActiveState=active",
        ),
        (
            "networks:plan_held",
            "systemctl show --property=StatusText atomos-network-manager.service",
            "StatusText=the kernel holds the network plan\n",
        ),
        (
            "networks:model_socket",
            "stat --format=%a %G /run/atomos-network-manager/de.ts13.atomos.NetworkManager",
            "660 atomos-network\n",
        ),
        (
            "networks:one_subsystem",
            "systemctl show --property=LoadState NetworkManager.service",
            "LoadState=not-found",
        ),
    ] {
        let Check::CommandOutputContains {
            argv: asked,
            needle: wanted,
        } = check_of(&previewed, id)
        else {
            panic!("{id}: a command's output");
        };
        assert!(asked.join(" ").starts_with(argv), "{id}: {asked:?}");
        assert_eq!(wanted, needle, "{id}");
    }
    // The way out, the route the kernel takes: through the provider's
    // router, whichever subsystem brought the link up.
    let Check::Routed { asked } = check_of(&previewed, "networks:way_out/wan") else {
        panic!("networks:way_out/wan: the route taken");
    };
    assert_eq!(
        asked
            .iter()
            .map(|lookup| (lookup.leaves.as_str(), lookup.via))
            .collect::<Vec<_>>(),
        [("wan", Some(IpAddr::from([198, 51, 100, 1])))]
    );
    // The same router, NetworkManager's: its profiles claimed, as ever.
    let networkmanager = previewed_router(Subsystem::NetworkManager);
    assert!(
        networkmanager
            .iter()
            .any(|claim| claim.id == "networks:configured/lan"),
        "NetworkManager's profiles claimed"
    );
    // And what the firewall holds back, and the ceiling, the owner's.
    for (claims, unit) in [
        (&previewed, "atomos-network-manager.service"),
        (&networkmanager, "NetworkManager.service"),
    ] {
        let Check::CommandSucceeds { argv } = check_of(claims, "firewall:before_the_network")
        else {
            panic!("a command");
        };
        assert!(argv[2].contains(&format!("--value {unit} |")), "{argv:?}");
        assert!(
            claims
                .iter()
                .any(|claim| claim.id == format!("hardening:confined/{unit}")),
            "{unit}"
        );
    }
}

/// Verifies: REQ-NET-811. Technique: partition (a way out whose address
/// a DHCP server hands, one the machine dials). Oracle: specification
/// (roadmap M5.26: a learnt way out's default names BBR as its lease makes
/// it; M21.9: a dialled way out's default route is its session's, which
/// names no congestion control of the plan's).
#[test]
fn a_learnt_way_out_s_congestion_control_is_claimed_and_a_dialled_one_s_is_not() {
    use atomos_config::machine::Subsystem;
    for (joined, claimed) in [
        ("    address: dhcp\n", true),
        // The session's password in the vault, which opens for it.
        (
            "    pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\nvault:\n  \
             unlock: hypervisor\n",
            false,
        ),
    ] {
        let mut config = atomos_config::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n",
            &format!("target: vm\nnetworks:\n  - network: wan\n{joined}"),
        )
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)));
        config.subsystem = Subsystem::AtomosNetworkManager;
        let claims = atomos_config::expectations::derive(&config);
        let ids: Vec<&str> = claims
            .iter()
            .map(|claim| claim.id.as_str())
            .filter(|id| id.ends_with("/wan"))
            .collect();
        assert!(ids.contains(&"networks:way_out/wan"), "{joined}{ids:?}");
        let congestion = claims
            .iter()
            .find(|claim| claim.id == "networks:congestion/wan");
        assert_eq!(congestion.is_some(), claimed, "{joined}{ids:?}");
        if let Some(claim) = congestion {
            // Where the network's address is placed: a DHCP server's.
            assert_eq!(claim.origin.field(), "networks.address");
            assert!(claim.origin.line().is_some(), "{:?}", claim.origin);
        }
    }
}

/// Verifies: REQ-NET-703. Technique: partition (a member under the atomos
/// Network Manager, the same member under NetworkManager, a machine of no
/// cluster). Oracle: specification (roadmap M21.23 as amended 2026-12-30:
/// `ExplainPacket` reads the pods' file the ruleset includes; varlinkctl(1)'s
/// `--json=short`, the answer on one line).
#[test]
fn a_member_s_network_manager_explains_a_pod_s_packet_by_its_own_pods() {
    use atomos_config::machine::Subsystem;
    let mut member = on_two_networks(true);
    member.subsystem = Subsystem::AtomosNetworkManager;
    let claims = atomos_config::expectations::derive(&member);
    let explained = claims
        .iter()
        .find(|claim| claim.id == "networks:pods_explained")
        .expect("a pod's packet explained");
    let Check::CommandOutputContains { argv, needle } = &explained.check else {
        panic!("the service's answer");
    };
    assert_eq!(
        argv,
        &[
            "varlinkctl",
            "--json=short",
            "call",
            "/run/atomos-network-manager/de.ts13.atomos.NetworkManager",
            "de.ts13.atomos.NetworkManager.ExplainPacket",
            "{\"packet\": {\"input\": \"veth0\", \"protocol\": 17, \"source\": \"192.0.2.1\", \
             \"destination\": \"9.9.9.9\", \"sourcePort\": 40000, \"destinationPort\": 53}}",
        ]
    );
    // The answer's first fate assumes nothing and a rule decides it: the
    // set is decided -- the keys in the order the service writes them,
    // sorted, as atomos-network-manager's tests hold.
    assert_eq!(
        needle,
        "{\"fates\":[{\"acceptedBy\":[],\"assuming\":[],\"decidedBy\":{\"chain\":"
    );
    assert_eq!(
        explained.breaker,
        Breaker::Commands {
            breaks: "chmod 0700 '/run/atomos-k3s-pods'".to_owned(),
            mends: "chmod 0755 '/run/atomos-k3s-pods'".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // Asked of the atomos Network Manager alone, on a member alone.
    for (cluster, subsystem, asked) in [
        (true, Subsystem::NetworkManager, false),
        (false, Subsystem::AtomosNetworkManager, false),
        (true, Subsystem::AtomosNetworkManager, true),
    ] {
        let mut config = on_two_networks(cluster);
        config.subsystem = subsystem;
        assert_eq!(
            atomos_config::expectations::derive(&config)
                .iter()
                .filter(|claim| claim.id == "networks:pods_explained")
                .count(),
            usize::from(asked)
        );
    }
}

/// Verifies: REQ-NET-876. Technique: partition. Oracle: specification.
/// A network learnt by DHCP that is no way out is claimed to keep its lease
/// aside (finding acts-r5-1): its range where it says one, the first way out by
/// name and an address only a default route leads to; none for a way out, a
/// network the machine runs or one at a fixed address. Broken by develop's form
/// laid live and mended by the profile brought up again. Inputs: a side network
/// with and without its range, beside a way out and on a machine with none, and
/// the networks that get no such claim. Decided by: the configuration, by hand.
#[test]
fn a_side_network_learnt_by_dhcp_is_claimed_to_keep_its_lease_aside() {
    let project = indoc! {"
        domain: home.arpa
        networks:
          - name: wan
            internet: outbound
          - name: lab
            internet: none
          - name: storage
            range: 192.0.2.0/24
            internet: none
          - name: lan
            vlan: 10
            range: 192.168.10.0/24
    "};
    let machine = "vault:\n  unlock: passphrase\nnetworks:\n  - network: wan\n    address: \
                   dhcp\n  - network: lab\n    address: dhcp\n  - network: storage\n    \
                   address: dhcp\n  - network: lan\n    role: provider\ndns:\n  upstream: \
                   [9.9.9.9, 149.112.112.112]\n";
    let claims = claims_on(project, machine);
    let away = IpAddr::from([198, 51, 100, 1]);
    assert_eq!(
        check_of(&claims, "networks:no_way_out/lab"),
        Check::LeaseAside(LeaseAside {
            network: "lab".to_owned(),
            way_out: Some("wan".to_owned()),
            away,
            range: None,
            beside: vec!["storage".to_owned()],
            served: vec!["lan".to_owned()],
        })
    );
    assert_eq!(
        check_of(&claims, "networks:no_way_out/storage"),
        Check::LeaseAside(LeaseAside {
            network: "storage".to_owned(),
            way_out: Some("wan".to_owned()),
            away,
            range: Some("192.0.2.0/24".parse().expect("a prefix")),
            beside: vec!["lab".to_owned()],
            served: vec!["lan".to_owned()],
        })
    );
    let lab = claims
        .iter()
        .find(|claim| claim.id == "networks:no_way_out/lab")
        .expect("lab's claim");
    assert_eq!(
        lab.breaker,
        Breaker::Commands {
            breaks: "{ nmcli -g ipv4.route-table connection show 'lab' && nmcli -g \
                     ipv4.routing-rules connection show 'lab'; } > '/run/atomos-unruled-lab' && \
                     nmcli connection modify --temporary 'lab' ipv4.route-table 0 \
                     ipv4.routing-rules '' +ipv4.routes '128.0.0.0/1 65535' && nmcli connection \
                     up 'lab'"
                .to_owned(),
            mends: "{ read -r table && read -r rules; } < '/run/atomos-unruled-lab' && nmcli \
                    connection modify --temporary 'lab' ipv4.route-table \"$table\" \
                    ipv4.routing-rules \"$rules\" -ipv4.routes '128.0.0.0/1 65535' && nmcli \
                    connection up 'lab' && rm \
                    '/run/atomos-unruled-lab'"
                .to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // The route it plants leads to the address the claim asks for, on
    // every machine: under a lease that brings none the claim fails too.
    let planted: atomos_ip_address::Prefix = "128.0.0.0/1".parse().expect("a prefix");
    assert!(planted.contains(away));
    assert_eq!(lab.origin.field(), "networks.address");
    let storage = claims
        .iter()
        .find(|claim| claim.id == "networks:no_way_out/storage")
        .expect("storage's claim");
    assert_eq!(storage.origin.field(), "networks.range");
    // Written as testd reads it: the network, the way out, the address, the
    // range and the other networks that are no way out, `-` for none.
    let written = atomos_config::expectations::wire::write(&claims);
    let line = |id: &str| {
        written
            .lines()
            .find(|line| line.starts_with(&format!("{id}\t")))
            .unwrap_or_else(|| panic!("{id} written"))
            .split('\t')
            .skip(3)
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(
        line("networks:no_way_out/storage"),
        "lease-aside storage wan 198.51.100.1 192.0.2.0/24 lab lan"
    );
    for none in ["wan", "lan"] {
        assert!(
            !claims
                .iter()
                .any(|claim| claim.id == format!("networks:no_way_out/{none}")),
            "{none}"
        );
    }
}

/// Verifies: REQ-NET-876. Technique: boundary. Oracle: specification.
/// On a machine with no way out, a side network's claim names none: the
/// lookup of an address only a default route leads to is to find no route,
/// and no other network, served or beside, is named.
#[test]
fn a_side_network_s_claim_on_a_machine_with_no_way_out_names_none() {
    let alone = claims_on(
        "networks:\n  - name: lab\n    internet: none\n",
        "networks:\n  - network: lab\n    address: dhcp\n",
    );
    assert_eq!(
        check_of(&alone, "networks:no_way_out/lab"),
        Check::LeaseAside(LeaseAside {
            network: "lab".to_owned(),
            way_out: None,
            away: IpAddr::from([192, 0, 2, 1]),
            range: None,
            beside: Vec::new(),
            served: Vec::new(),
        })
    );
    // Broken by a route of its own, whatever its lease brings: with no way
    // out nothing else answers.
    assert!(
        alone
            .iter()
            .any(|claim| claim.id == "networks:no_way_out/lab"
                && matches!(&claim.breaker, Breaker::Commands { breaks, .. }
                if breaks.contains(" +ipv4.routes '128.0.0.0/1 65535' "))),
    );
    assert_eq!(
        atomos_config::expectations::wire::write(&alone)
            .lines()
            .find(|line| line.starts_with("networks:no_way_out/lab\t"))
            .map(|line| line.split('\t').skip(3).collect::<Vec<_>>().join(" ")),
        Some("lease-aside lab - 192.0.2.1 - - -".to_owned())
    );
}

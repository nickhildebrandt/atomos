// SPDX-License-Identifier: Apache-2.0

//! The networks a machine joins or runs: their addresses, ways out and
//! wireless links, and what answers on each.

use atomos_config::expectations::{Breaker, Check, Why};
use indoc::indoc;

use super::common::claims::{claims, claims_on};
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
            "  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - \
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
        ["tcp/22", "tcp/53", "tcp/4460", "udp/53", "udp/123"],
        "SSH, the resolver both ways, the clock and its NTS keys: no DHCP where nothing is \
         handed out"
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
            "dbus.socket nftables.service",
            "network-pre.target nftables.service",
            true,
        ),
        ("dbus.socket", "network-pre.target nftables.service", false),
        ("nftables.service", "network-pre.target", false),
        ("nftables.service.d", "nftables.service", false),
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
    let expectations = claims_on(&pooled, COHERENT);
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
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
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
    let Check::CommandOutputContains { needle, .. } = check_of(
        &claims_on(
            "networks:\n  - name: wan\n    internet: exposed\n",
            "networks:\n  - network: wan\n    address: 198.51.100.20/24\n    gateway: \
             198.51.100.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
        "networks:way_out/wan",
    ) else {
        panic!("expected a command check");
    };
    assert_eq!(needle, " via 198.51.100.1 dev wan ");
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
    assert_eq!(claim("networks:way_out/fibre").origin.line, Some(4));
    // LTE's route is there at 200, in its own table, and a whole word of
    // the line.
    let Check::CommandSucceeds { argv } = &claim("networks:priority/lte").check else {
        panic!("expected a command");
    };
    assert_eq!(
        argv[2],
        "ip -4 route show table 1002 default dev lte | grep -Eq ' metric 200( |$)' && ip -4 \
         route get 192.0.2.1 mark 1002 | grep -qF ' dev lte '"
    );
    assert_eq!(
        (
            claim("networks:priority/lte").origin.field.as_str(),
            claim("networks:priority/lte").origin.line
        ),
        ("networks.priority", Some(7))
    );
    let Breaker::Commands { breaks, mends } = &claim("networks:priority/lte").breaker else {
        panic!("expected commands");
    };
    // Taken away by NetworkManager, which a renewal of its lease does not
    // put back as it puts back a route deleted under it.
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "nmcli device modify lte ipv4.never-default yes",
            "nmcli connection up lte"
        )
    );
    assert_eq!(
        claim("networks:linkdown_ignored/fibre").check,
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/conf/fibre/ignore_routes_with_linkdown".to_owned(),
            content: "1".to_owned(),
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
        let Check::CommandOutputContains { argv, .. } =
            check_of(&claims_on(blocks, source), "networks:way_out/wan")
        else {
            panic!("expected a command check");
        };
        argv.last().expect("an address").clone()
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
        assert_eq!(
            check_of(&expectations, &format!("networks:up/{network}")),
            Check::CommandSucceeds {
                argv: argv(&[
                    "sh",
                    "-c",
                    &format!("ip -o link show dev '{network}' | grep -q LOWER_UP && {address}"),
                ]),
            }
        );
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
    assert_eq!(secret.origin.field, "networks.wifi.passphrase");

    // Broken by another name in the profile, and by a passphrase written down
    // where the profiles are -- each mended again.
    let Breaker::Commands { breaks, mends } = &expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wifi/office")
        .expect("the SSID claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
    assert!(
        breaks.ends_with("802-11-wireless.ssid 'atomos-broken'"),
        "{breaks}"
    );
    assert!(mends.contains("nmcli connection load"), "{mends}");
    let Breaker::Commands { breaks, mends } = &secret.breaker else {
        panic!("a breaker of its own");
    };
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
    assert_eq!(profile.origin.field, "networks.wifi.ssid");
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
    let Breaker::Commands { breaks, mends } = &profile.breaker else {
        panic!("a breaker of its own: {:?}", profile.breaker);
    };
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
    let Breaker::Commands { breaks, mends } = &radio.breaker else {
        panic!("a breaker of its own: {:?}", radio.breaker);
    };
    assert_eq!(breaks, "nmcli device disconnect 'office'");
    assert_eq!(mends, "nmcli connection up 'office'");
}

#[test]
fn a_wlan_named_as_the_breaker_names_one_is_broken_by_another_name() {
    let expectations = on_the_office_wlan("atomos-broken");
    let Breaker::Commands { breaks, .. } = &expectations
        .iter()
        .find(|expectation| expectation.id == "networks:wifi/office")
        .expect("the SSID claim")
        .breaker
    else {
        panic!("a breaker of its own");
    };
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
    assert_eq!(user.origin.field, "networks.pppoe.username");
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
    assert_eq!(weak.origin.field, "networks.address");
    let Breaker::Commands { breaks, mends } = &weak.breaker else {
        panic!("a breaker of its own: {:?}", weak.breaker);
    };
    assert!(breaks.ends_with("'wan' ppp.refuse-eap no"), "{breaks}");
    assert!(mends.contains("nmcli connection load"), "{mends}");

    // Nothing written is CHAP alone, the standard (A-7): PAP refused and
    // CHAP not, after the profile's name. A profile that is not there says
    // nothing at all, and an empty line after the answer is not the answer.
    let standard = by_id("networks:pppoe_authentication/wan");
    assert_eq!(standard.origin.line, None, "it came from a default");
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
            (claim.origin.field.as_str(), claim.origin.line),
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
        let Breaker::Commands { breaks, .. } = &claim.breaker else {
            panic!("{:?}", claim.breaker);
        };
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
            argv: argv(&["nft", "list", "ruleset"]),
            needle: rule.clone(),
        }
    );
    let Some(Breaker::Commands { breaks, .. }) = apart
        .iter()
        .find(|expectation| expectation.id == "networks:isolation/lan")
        .map(|expectation| &expectation.breaker)
    else {
        panic!("the isolation claim breaks by commands");
    };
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
            argv: argv(&["nft", "list", "ruleset"]),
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
            argv: argv(&["nft", "list", "ruleset"]),
            needle: "update @network.lan.peer_attempts { ip saddr counter".to_owned(),
        }
    );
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
            atomos_config::expectations::Breaker::Commands { breaks, .. } => breaks.clone(),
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
    let breaker = |range: &str, address: &str, pooled: bool| -> (String, String) {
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
        let Breaker::Commands { breaks, mends } = claim.breaker else {
            panic!("{:?}", claim.breaker);
        };
        (breaks, mends)
    };
    let offered = |range: &str, address: &str| -> String {
        let (breaks, _) = breaker(range, address, false);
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
    let (breaks, mends) = breaker("192.168.10.0/24", "", false);
    assert!(
        breaks.contains("nft insert rule inet atomos input iifname '\"lan\"' udp dport 67 accept"),
        "{breaks}"
    );
    assert!(!breaks.contains("kea"), "no Kea to stop: {breaks}");
    assert!(
        mends.starts_with("{ systemctl stop atomos-broken-dhcp.service || :; }"),
        "{mends}"
    );
    // Where Kea runs for another network, each network's is stopped for the
    // moment: the daemon's server takes port 67 on the network's device.
    let (breaks, mends) = breaker("192.168.10.0/24", "", true);
    assert!(
        breaks.contains(" && systemctl stop 'atomos-kea@guest.service' && systemd-run "),
        "{breaks}"
    );
    assert!(
        mends.contains(" && systemctl start 'atomos-kea@guest.service' && nft flush ruleset"),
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
                (needle.clone(), claim.origin.field.clone())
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
    let Breaker::Commands { breaks, mends } = &up.breaker else {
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
            "networks:way_out/wan",
            // The firewall's, read from nft whichever subsystem brings the
            // links up.
            "networks:isolation/lan",
            "networks:peers_counted/lan",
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
            "stat --format=%a %G /run/atomos-network-manager/org.atomos.NetworkManager",
            "660 atomos-network\n",
        ),
        (
            "networks:one_subsystem",
            "systemctl show --property=LoadState NetworkManager.service",
            "LoadState=not-found",
        ),
        (
            "networks:way_out/wan",
            "ip route get ",
            " via 198.51.100.1 dev wan ",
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

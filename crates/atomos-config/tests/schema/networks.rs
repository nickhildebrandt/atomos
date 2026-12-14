// SPDX-License-Identifier: Apache-2.0

//! The networks a machine joins or runs: names, addresses, VLANs,
//! subdomains, ranges and pppoe.

use atomos_config::error::Error;
use atomos_config::read;

use super::{expect_invalid_body, invalid_field, with_preamble};

#[test]
fn network_names_that_cannot_be_interface_aliases_are_rejected() {
    // The name becomes an interface alias and a firewall chain name, and both
    // have opinions about length and character set.
    for bad in [
        "Private",
        "2lan",
        "lan_guest",
        "lan-",
        "",
        &"n".repeat(16),
        "lan.1",
        // The name another network's WireGuard interface takes.
        "lan-wg",
    ] {
        let invalid = expect_invalid_body(&format!(
            "networks:\n  - name: {bad:?}\n    role: consumer\n    address: dhcp\n"
        ));
        assert_eq!(invalid.field, "networks.name", "for {bad:?}");
    }
}

#[test]
fn addresses_that_are_not_addresses_are_rejected() {
    for bad in [
        "192.168.10.1",      // no prefix length
        "192.168.10.1/33",   // prefix out of range
        "192.168.10.1.5/24", // five octets
        "192.168.10/24",     // three octets
        "192.168.010.1/24",  // leading zero: octal to some parsers, not to others
        "192.168.10.1/024",  // and in the length, which is /24 written back
        "192.168.10.256/24", // octet out of range
        "static",
        "",
    ] {
        let invalid = expect_invalid_body(&format!(
            "networks:\n  - name: lan\n    role: consumer\n    address: {bad:?}\n"
        ));
        assert_eq!(invalid.field, "networks.address", "for {bad:?}");
    }
}

#[test]
fn the_three_ways_of_having_an_address_are_accepted() {
    for (good, credentials) in [
        ("dhcp", ""),
        // PPPoE is a session that logs in, so it comes with the account name
        // and a reference to the password -- one without the other is refused.
        (
            "pppoe",
            "    pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\n\
             vault:\n  unlock: passphrase\n",
        ),
        ("10.0.0.2/8", ""),
    ] {
        let source = with_preamble(&format!(
            "networks:\n  - name: lan\n    role: consumer\n    address: {good}\n{credentials}"
        ));
        read("test.yaml", &source).unwrap_or_else(|error| {
            panic!("{good} should parse: {}", atomos_journal::said(&error))
        });
    }
}

#[test]
fn a_fixed_address_on_the_public_network_names_its_gateway() {
    // Q-275: the provider's router, which nothing else says.
    let public = |address: &str, gateway: &str| {
        format!(
            "networks:\n  - name: uplink\n    role: consumer\n    address: {address}\n    \
             internet: exposed\n{gateway}"
        )
    };
    read(
        "test.yaml",
        &with_preamble(&public(
            "198.51.100.20/24",
            "    gateway: 198.51.100.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )),
    )
    .expect("a fixed address and its router");
    for (source, said) in [
        (public("198.51.100.20/24", ""), "and no way out"),
        (
            public("dhcp", "    gateway: 198.51.100.1\n"),
            "a gateway where no fixed address",
        ),
        (
            "networks:\n  - name: lan\n    role: consumer\n    address: 192.168.10.5/24\n    \
             gateway: 192.168.10.1\n"
                .to_owned(),
            "a gateway where no fixed address",
        ),
    ] {
        let invalid = expect_invalid_body(&source);
        assert_eq!(invalid.field, "networks.gateway", "{source}");
        assert!(
            invalid.problem.contains(said),
            "{source}: {}",
            invalid.problem
        );
    }
    for wrong in [
        "198.51.100.20",  // the machine's own
        "203.0.113.1",    // another network's
        "198.51.100.255", // the network's broadcast
        "198.51.100.0",   // the network's own
        "router",
    ] {
        let invalid = expect_invalid_body(&public(
            "198.51.100.20/24",
            &format!("    gateway: {wrong:?}\n"),
        ));
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            (
                "networks.gateway",
                "not a router of the network the address is on"
            ),
            "{wrong}"
        );
    }
}

#[test]
fn a_fixed_address_behind_somebody_else_s_router_names_it_too() {
    // Q-275 and Q-330: a network the internet is behind and does not reach
    // into is a way out as well, and a fixed address on it has no other way
    // to say where the internet is.
    let behind = |gateway: &str| {
        format!(
            "networks:\n  - name: home\n    role: consumer\n    address: 192.168.1.20/24\n    \
             internet: outbound\n{gateway}"
        )
    };
    read(
        "test.yaml",
        &with_preamble(&behind(
            "    gateway: 192.168.1.1\ndns:\n  upstream: [192.168.1.1, 9.9.9.9]\n",
        )),
    )
    .expect("a fixed address and its router");
    let invalid = expect_invalid_body(&behind(""));
    assert_eq!(invalid.field, "networks.gateway");
    assert_eq!(
        invalid.problem,
        "a fixed address on \"home\", which the internet is behind, and no way out"
    );
}

#[test]
fn what_the_internet_is_to_a_network_is_one_of_three_and_absent_none() {
    use atomos_config::schema::networks::Internet;
    let configured = |internet: &str| {
        read(
            "test.yaml",
            &with_preamble(&format!(
                "networks:\n  - name: home\n    role: consumer\n    address: dhcp\n{internet}"
            )),
        )
        .expect("parses")
    };
    for (written, internet, word) in [
        ("    internet: none\n", Internet::None, "none"),
        ("    internet: outbound\n", Internet::Outbound, "outbound"),
        ("    internet: exposed\n", Internet::Exposed, "exposed"),
        ("", Internet::None, "none"),
    ] {
        let config = configured(written);
        let network = &config.networks[0];
        assert_eq!(network.internet(), internet, "{written}");
        assert_eq!(network.internet().word(), word);
        assert_eq!(
            network.reaches_internet().is_some(),
            internet != Internet::None
        );
        assert_eq!(
            network.marked_exposed().is_some(),
            internet == Internet::Exposed
        );
    }
    let error = read(
        "test.yaml",
        &with_preamble(
            "networks:\n  - name: home\n    role: consumer\n    address: dhcp\n    internet: \
             public\n",
        ),
    )
    .expect_err("no such value");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn public_is_read_as_the_old_spelling_of_internet() {
    use atomos_config::schema::networks::Internet;
    // Q-330: `public: true` is `internet: exposed`, and `false` `none` --
    // said of `internet` from then on, at the line `public` is written on.
    for (written, internet) in [("true", Internet::Exposed), ("false", Internet::None)] {
        let config = read(
            "test.yaml",
            &with_preamble(&format!(
                "networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
                 public: {written}\n"
            )),
        )
        .expect("the old spelling");
        let network = &config.networks[0];
        assert_eq!(network.internet(), internet, "{written}");
        assert!(network.public.is_none(), "read, and taken out");
        assert_eq!(
            network.internet.as_ref().map(|said| said.defined.line()),
            Some(6),
            "at the line it was written on"
        );
        // And said, at every validate and build, until it is written anew.
        let said: Vec<String> = atomos_config::caveats::derive(&config)
            .iter()
            .filter(|warning| warning.id() == "former-spelling")
            .map(|warning| warning.text.clone())
            .collect();
        assert_eq!(
            said,
            [format!(
                "networks.public, line 6: `public: {written}` is a former spelling, read as \
                 `internet: {}`; write that instead",
                internet.word()
            )]
        );
    }
    // Written in the spelling it is read as, nothing is said.
    let config = read(
        "test.yaml",
        &with_preamble(
            "networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    \
             internet: exposed\n",
        ),
    )
    .expect("the spelling it is read as");
    assert_eq!(config.translated, []);
}

#[test]
fn public_and_internet_on_one_network_name_both_lines_and_keep_internet() {
    let source = with_preamble(
        "networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    public: true\n    \
         internet: exposed\n",
    );
    let Err(Error::Contradiction(both)) = read("test.yaml", &source) else {
        panic!("both spellings refused");
    };
    assert_eq!(
        (both.primary.field.as_str(), both.primary.location.line),
        ("networks.public", 6)
    );
    assert_eq!(
        (
            both.related[0].field.as_str(),
            both.related[0].location.line
        ),
        ("networks.internet", 7)
    );
    assert_eq!(both.related[0].note, "internet: exposed");
    assert!(
        both.remedy.starts_with("keep `internet`"),
        "{}",
        both.remedy
    );
}

#[test]
fn a_network_s_own_range_is_one_beside_an_address_somebody_else_hands_out() {
    // Q-330: what an inward service is accepted from where the internet is
    // behind the network; a fixed address says it with its prefix length.
    let config = read(
        "test.yaml",
        &with_preamble(
            "networks:\n  - name: home\n    role: consumer\n    address: dhcp\n    range: \
             192.168.1.0/24\n",
        ),
    )
    .expect("a range beside DHCP");
    assert_eq!(
        config.networks[0].inward_subnet().as_deref(),
        Some("192.168.1.0/24")
    );
    for (network, said) in [
        (
            "  - name: home\n    role: consumer\n    address: 192.168.1.20/24\n    range: \
             192.168.1.0/24\n",
            "a range beside an address that says its network, or has none",
        ),
        (
            "  - name: lan\n    role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n    \
             range: 192.168.10.0/24\n",
            "a range beside an address that says its network, or has none",
        ),
        (
            "  - name: home\n    role: consumer\n    address: dhcp\n    range: 192.168.1.1/24\n",
            "not a network's range",
        ),
        (
            "  - name: home\n    role: consumer\n    address: dhcp\n    range: 192.168.1.0/31\n",
            "not a network's range",
        ),
    ] {
        let invalid = expect_invalid_body(&format!("networks:\n{network}"));
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            ("networks.range", said),
            "{network}"
        );
    }
}

#[test]
fn an_unknown_role_lists_the_roles_that_exist() {
    let source = with_preamble("networks:\n  - name: lan\n    role: gateway\n    address: dhcp\n");
    let error = read("test.yaml", &source).expect_err("rejected");
    let rendered = error.to_string();
    assert!(rendered.contains("consumer"), "{rendered}");
    assert!(rendered.contains("provider"), "{rendered}");
}

fn one_network(extra: &str) -> String {
    with_preamble(&format!(
        "networks:\n  - name: lan\n    role: provider\n    vlan: 20\n    address: 192.168.10.1/24\n{extra}"
    ))
}

#[test]
fn vlan_ids_outside_the_standard_are_rejected() {
    for bad in [0, 4095, 9999] {
        // Written over the id the helper already carries: a network may say
        // it once, and saying it twice is a different error.
        let source = one_network("").replace("vlan: 20", &format!("vlan: {bad}"));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("VLAN"),
            "for {bad}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_network_this_machine_runs_says_which_vlan_it_is() {
    // The id belongs to the network rather than to this machine's wiring: two
    // machines on it have to agree, and the switch between them is configured
    // with it (§11c).
    let source = one_network("").replace("    vlan: 20\n", "");
    let error = read("t.yaml", &source).expect_err("rejected");
    assert!(
        error.to_string().contains("does not say which VLAN"),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("1 to 4094"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_network_this_machine_only_joins_may_leave_it_out() {
    // That id is somebody else's to decide, and sometimes there is nothing to
    // write down. It may still be set -- with PPPoE a provider often insists.
    for network in [
        "networks:\n  - name: wan\n    role: consumer\n    address: dhcp\n",
        "networks:\n  - name: wan\n    role: consumer\n    vlan: 7\n    address: dhcp\n",
    ] {
        let source = with_preamble(network);
        read("t.yaml", &source)
            .unwrap_or_else(|error| panic!("{network}: {}", atomos_journal::said(&error)));
    }
}

#[test]
fn a_subdomain_is_one_label() {
    for bad in ["lan.office", "-lan", "LAN", ""] {
        let source = one_network(&format!("    subdomain: {bad:?}\n"));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("DNS label"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn dhcp_ranges_that_are_not_ranges_are_rejected() {
    for bad in [
        "192.168.10.200-192.168.10.100", // backwards
        "192.168.10.100",                // one end
        "192.168.10.100-",
        "192.168.010.1-192.168.10.9", // leading zero
    ] {
        let source = one_network(&format!("    dhcp:\n      range: {bad:?}\n"));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("range"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn an_ssid_has_to_be_something_an_access_point_could_broadcast() {
    for bad in ["", &"a".repeat(33)] {
        let source = with_preamble(&format!(
            "networks:\n  - name: office\n    role: consumer\n    address: dhcp\n    wifi:\n      ssid: {bad:?}\n      passphrase: vault:wifi\n"
        ));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("SSID"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_pppoe_account_name_is_one_that_survives_a_line_of_a_file() {
    // Whatever the provider issued -- often shaped like an address -- as long
    // as it can be put on a line without arriving as two.
    for good in ["ISP-user-12345", "name@provider.example", "0123456789"] {
        let source = with_preamble(&format!(
            "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
             pppoe:\n      username: {good:?}\n      password: vault:isp\n\
             vault:\n  unlock: passphrase\n"
        ));
        read("t.yaml", &source).unwrap_or_else(|error| {
            panic!("{good} should parse: {}", atomos_journal::said(&error))
        });
    }

    for bad in ["", "with space", "with\"quote", "back\\slash"] {
        let source = with_preamble(&format!(
            "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
             pppoe:\n      username: {bad:?}\n      password: vault:isp\n"
        ));
        let error = read("t.yaml", &source).expect_err("rejected");
        assert!(
            error.to_string().contains("PPPoE account name"),
            "for {bad:?}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_pppoe_method_is_one_of_three_and_the_two_never_admitted_are_refused_saying_why() {
    use atomos_config::schema::networks::Authentication;
    let written = |method: &str| {
        with_preamble(&format!(
            "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
             pppoe:\n      username: ISP-user\n      password: vault:isp\n      \
             authentication: {method}\nvault:\n  unlock: passphrase\n"
        ))
    };
    for (method, read_as) in [
        ("pap", Authentication::Pap),
        ("chap", Authentication::Chap),
        ("ms_chap_v2", Authentication::MsChapV2),
    ] {
        let config = read("t.yaml", &written(method))
            .unwrap_or_else(|error| panic!("{method}: {}", atomos_journal::said(&error)));
        let pppoe = config.networks[0].pppoe.as_ref().expect("the block");
        assert_eq!(
            pppoe.authentication.as_ref().map(|m| m.value),
            Some(read_as)
        );
    }
    // MS-CHAPv1 and EAP-MD5, by each word a provider's documentation may
    // write: refused at their line, saying why and what to write instead.
    for method in ["ms_chap", "ms_chap_v1", "eap", "eap_md5"] {
        let refused = read("t.yaml", &written(method))
            .expect_err(method)
            .to_string();
        for said in [
            "t.yaml:9:",
            method,
            "never offered",
            "single DES",
            "offline dictionary attack",
            "cryptography standard of 2026-12-13",
            "`ms_chap_v2`",
        ] {
            assert!(refused.contains(said), "{method}, {said}: {refused}");
        }
    }
    // Anything else is no method, and the three are listed.
    let unknown = read("t.yaml", &written("kerberos"))
        .expect_err("no such method")
        .to_string();
    for said in ["kerberos", "pap", "chap", "ms_chap_v2"] {
        assert!(unknown.contains(said), "{said}: {unknown}");
    }
    assert!(!unknown.contains("never offered"), "{unknown}");
}

#[test]
fn the_pppoe_password_is_a_vault_reference_and_not_a_password() {
    let source = with_preamble(
        "networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
         pppoe:\n      username: ISP-user\n      password: hunter2\n",
    );
    let error = read("t.yaml", &source).expect_err("rejected");
    assert!(
        error.to_string().contains("vault:"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn the_network_around_an_address_clears_the_host_part() {
    use atomos_config::schema::networks::subnet;
    assert_eq!(
        subnet("192.168.10.1/24").as_deref(),
        Some("192.168.10.0/24")
    );
    assert_eq!(subnet("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
    assert_eq!(subnet("10.1.2.3/32").as_deref(), Some("10.1.2.3/32"));
    assert_eq!(
        subnet("10.1.2.3/0").as_deref(),
        Some("0.0.0.0/0"),
        "a shift past the width"
    );
    assert_eq!(subnet("dhcp"), None);
}

#[test]
fn a_subdomain_is_one_dns_label() {
    let labelled = |label: &str| {
        with_preamble(&format!(
            "domain: example.com\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
             address: 192.168.10.1/24\n    subdomain: \"{label}\"\n"
        ))
    };
    let field = Some("networks.subdomain".to_owned());
    for refused in ["", "-lan", "lan-", "my_lan", "Lan", "a.b", &"a".repeat(64)] {
        assert_eq!(invalid_field(&labelled(refused)), field, "{refused:?}");
    }
    for label in ["lan", "my-lan", "l2", &"a".repeat(63)] {
        assert_ne!(invalid_field(&labelled(label)), field, "{label:?}");
    }
}

#[test]
fn a_network_s_own_and_broadcast_address_are_no_host_s_down_to_a_slash_30() {
    let addressed = |address: &str| {
        with_preamble(&format!(
            "networks:\n  - name: lan\n    role: provider\n    vlan: 10\n    address: {address}\n"
        ))
    };
    let field = Some("networks.address".to_owned());
    for refused in [
        "192.168.10.0/30",
        "192.168.10.3/30",
        "192.168.10.0/24",
        "192.168.10.255/24",
    ] {
        assert_eq!(invalid_field(&addressed(refused)), field, "{refused}");
    }
    // A /31 is two hosts and no broadcast (RFC 3021), a /32 one host.
    for host in [
        "192.168.10.1/30",
        "192.168.10.0/31",
        "192.168.10.1/31",
        "192.168.10.7/32",
    ] {
        assert_ne!(invalid_field(&addressed(host)), field, "{host}");
    }
}

#[test]
fn wlan_is_read_as_the_former_spelling_of_wifi() {
    // Q-337: a wireless network to join is `wifi`, the word `drivers` names
    // the card with; `wlan` is read as it, said at its `ssid`'s line.
    let block = |key: &str| {
        format!(
            "networks:\n  - name: home\n    role: consumer\n    address: dhcp\n    {key}:\n      \
             ssid: Home\n      passphrase: vault:home\ndrivers: [wifi]\nvault:\n  unlock: passphrase\n"
        )
    };
    let config = read("test.yaml", &with_preamble(&block("wlan"))).expect("the former spelling");
    let network = &config.networks[0];
    assert!(network.wlan.is_none(), "read, and taken out");
    assert_eq!(
        network.wifi.as_ref().map(|wifi| wifi.ssid.value.as_str()),
        Some("Home")
    );
    let said: Vec<String> = atomos_config::caveats::derive(&config)
        .iter()
        .filter(|warning| warning.id() == "former-spelling")
        .map(|warning| warning.text.clone())
        .collect();
    assert_eq!(
        said,
        [
            "networks.wlan, line 7: `wlan: {ssid: Home, passphrase: vault:home}` is a former \
          spelling, read as `wifi: {ssid: Home, passphrase: vault:home}`; write that instead"
        ]
    );
    let config = read("test.yaml", &with_preamble(&block("wifi"))).expect("the spelling");
    assert_eq!(config.translated, []);
    let both = with_preamble(&block("wifi").replace(
        "drivers:",
        "    wlan:\n      ssid: Away\n      passphrase: vault:away\ndrivers:",
    ));
    let Err(Error::Contradiction(twice)) = read("test.yaml", &both) else {
        panic!("both spellings refused");
    };
    assert_eq!(
        (
            (twice.primary.field.as_str(), twice.primary.location.line),
            (
                twice.related[0].field.as_str(),
                twice.related[0].location.line
            )
        ),
        (("networks.wlan", 10), ("networks.wifi", 7))
    );
}

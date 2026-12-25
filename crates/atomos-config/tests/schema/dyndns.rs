// SPDX-License-Identifier: Apache-2.0

//! Dynamic DNS (Q-135): each protocol's server and credentials.

use atomos_config::error::Error;

use crate::common::projects::{alone, on};
use crate::common::refusals::{expect_invalid, expect_invalid_on};

/// The project of a gateway that keeps its domain: the domain, and the
/// public network.
const UPLINK: &str = "domain: office.example.com\nnetworks:\n  - name: uplink\n    \
                      internet: exposed\n";

/// The gateway's file on [`UPLINK`]: the network, the vault, and `block` as
/// the dyndns block.
fn dyndns(block: &str) -> String {
    format!("networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n{block}")
}

const DYNDNS2: &str = "  dyndns2: https://dyndns.example.net/nic/update\n  \
                       username: office\n  password: vault:dyndns\n";

const RFC2136: &str = "  rfc2136: ns1.example.net\n  \
                       key_name: office-update.example.net\n  key: vault:tsig\n";

#[test]
fn each_protocol_takes_its_own_credentials_and_not_the_other_s() {
    let missing = expect_invalid_on(
        UPLINK,
        &dyndns(&DYNDNS2.replace("  username: office\n", "")),
    );
    assert_eq!(missing.field, "dyndns.username");
    assert!(missing.problem.contains("dyndns2 takes it"), "{missing:?}");
    let missing = expect_invalid_on(UPLINK, &dyndns(&RFC2136.replace("  key: vault:tsig\n", "")));
    assert_eq!(missing.field, "dyndns.key");
    let foreign = expect_invalid_on(
        UPLINK,
        &dyndns(&format!("{DYNDNS2}  key_name: x.example.net\n")),
    );
    assert_eq!(foreign.field, "dyndns.key_name");
    assert!(foreign.problem.contains("no such field"), "{foreign:?}");
    let foreign = expect_invalid_on(UPLINK, &dyndns(&format!("{RFC2136}  username: office\n")));
    assert_eq!(foreign.field, "dyndns.username");
}

#[test]
fn a_dyndns_account_or_key_is_named_as_its_request_can_carry_it() {
    // A colon would end the name in HTTP's basic credentials, and a space
    // or nothing at all is no account; a key's name is a DNS name.
    let long = "o".repeat(256);
    for username in ["''", "'office:1'", "'the office'", long.as_str()] {
        let refused = expect_invalid_on(
            UPLINK,
            &dyndns(&DYNDNS2.replace("username: office", &format!("username: {username}"))),
        );
        assert_eq!(refused.field, "dyndns.username", "{username}");
        assert!(
            refused
                .problem
                .contains("not an account name HTTP can send"),
            "{username}: {}",
            refused.problem
        );
    }
    for key_name in ["'office update'", "office_update.example.net"] {
        let refused = expect_invalid_on(
            UPLINK,
            &dyndns(&RFC2136.replace(
                "key_name: office-update.example.net",
                &format!("key_name: {key_name}"),
            )),
        );
        assert_eq!(refused.field, "dyndns.key_name", "{key_name}");
    }
    // The name as the server writes it, with its root's dot, is the name.
    on(
        UPLINK,
        &dyndns(&RFC2136.replace(
            "key_name: office-update.example.net",
            "key_name: office-update.example.net.",
        )),
    )
    .expect("a key name with its root's dot");
}

#[test]
fn a_dyndns2_server_is_an_https_url_with_nothing_the_service_writes() {
    for server in [
        "http://dyndns.example.net/nic/update",
        "https://office:secret@dyndns.example.net/nic/update",
        "https://dyndns.example.net/nic/update?hostname=x",
        "https:///nic/update",
        "https://dyndns.example.net:0/nic/update",
        "dyndns.example.net",
    ] {
        let refused = expect_invalid_on(
            UPLINK,
            &dyndns(&DYNDNS2.replace("https://dyndns.example.net/nic/update", server)),
        );
        assert_eq!(refused.field, "dyndns.dyndns2", "{server}");
    }
    // A port of its own after the host is the server's.
    on(
        UPLINK,
        &dyndns(&DYNDNS2.replace(
            "https://dyndns.example.net/nic/update",
            "https://dyndns.example.net:8443/nic/update",
        )),
    )
    .expect("a server on a port of its own");
}

/// An update URL of neither HTTP's schemes is refused where the file is
/// read, at its own line and with the reason, never left to the service to
/// find no host in.
///
/// Verifies: Q-135 (the dyndns2 server an HTTPS URL). Technique:
/// equivalence partitioning of the schemes -- HTTP's plain one, another
/// protocol's, none. Oracle: the refusal's own words.
#[test]
fn an_update_url_of_neither_http_scheme_is_refused_at_its_line_with_the_reason() {
    for server in [
        "http://dyndns.example.net/nic/update",
        "ftp://dyndns.example.net/nic/update",
        "dyndns.example.net/nic/update",
    ] {
        let refused = expect_invalid_on(
            UPLINK,
            &dyndns(&DYNDNS2.replace("https://dyndns.example.net/nic/update", server)),
        );
        // networks, its entry, vault, unlock, dyndns: the server's is the
        // sixth line.
        assert_eq!(
            (refused.field.as_str(), refused.location.line),
            ("dyndns.dyndns2", 6),
            "{server}"
        );
        assert_eq!(
            refused.problem, "not a server the record can be kept through",
            "{server}"
        );
        assert!(
            refused
                .remedy
                .starts_with("HTTPS, because the request carries the password"),
            "{server}: {refused:?}"
        );
        assert_eq!(refused.found, format!("{server:?}"));
    }
}

#[test]
fn an_rfc2136_server_is_a_name_or_an_address_and_a_port_where_not_853() {
    for (server, fine) in [
        ("ns1.example.net", true),
        ("ns1.example.net:8853", true),
        ("primary", true),
        // A label of digits below the top one is a name's.
        ("ns1.123.example", true),
        // An address its certificate names among its address names.
        ("192.0.2.53", true),
        ("192.0.2.53:8853", true),
        // A top label of digits is an IPv4 address in full or nothing: a
        // leading zero (which C's inet_aton reads as octal), an octet past
        // 255, an octet missing.
        ("192.0.2.053", false),
        ("192.0.2.530", false),
        ("192.0.2", false),
        ("192.0.2.", false),
        // The program connects over IPv4 alone; the bracketed form quoted,
        // as YAML reads a bracket as a list.
        ("2001:db8::53", false),
        ("\"[2001:db8::53]:853\"", false),
        // DNS's port in the clear, whichever way the server is written.
        ("ns1.example.net:53", false),
        ("192.0.2.53:53", false),
        ("ns1.example.net:0", false),
        ("ns1.example.net:dns", false),
        ("https://ns1.example.net", false),
    ] {
        let body = dyndns(&RFC2136.replace("ns1.example.net\n", &format!("{server}\n")));
        if fine {
            on(UPLINK, &body)
                .unwrap_or_else(|error| panic!("{server}: {}", atomos_error::said(&error)));
        } else {
            let refused = expect_invalid_on(UPLINK, &body);
            assert_eq!(refused.field, "dyndns.rfc2136", "{server}");
            assert_eq!(
                (refused.expected.as_str(), refused.remedy.as_str()),
                (
                    "the zone's primary server, a name or an IPv4 address, and :port where it is \
                     not 853, never 53: ns1.example.net, 192.0.2.53:8853",
                    "the server the zone's updates go to over DNS over TLS (RFC 7858), as its \
                     certificate names it -- a DNS name, or an IPv4 address in full among its \
                     certificate's address names -- on 853 or the port its TLS listens on, never \
                     53, DNS's port in the clear; where the zone's provider takes no update over \
                     TLS, keep the domain by `dyndns2` over HTTPS where it offers that, or with a \
                     provider that does"
                ),
                "{server}"
            );
        }
    }
}

#[test]
fn a_dyndns_server_is_reached_at_its_host_its_port_and_its_path() {
    use atomos_config::schema::dyndns::{primary_at, url_at};
    let at = |host: &str, port, path: &str| Some((host.to_owned(), port, path.to_owned()));
    assert_eq!(
        url_at("https://DynDNS.example.net/nic/update"),
        at("dyndns.example.net", 443, "/nic/update")
    );
    assert_eq!(
        url_at("https://checkip.example.net:8443"),
        at("checkip.example.net", 8443, "/")
    );
    assert_eq!(
        url_at("https://checkip.example.net?format=text"),
        at("checkip.example.net", 443, "/?format=text")
    );
    for refused in [
        "http://dyndns.example.net/nic/update",
        "https://:443/nic/update",
        "https://dyndns.example.net:0/nic/update",
        "https://dyndns.example.net:https/",
    ] {
        assert_eq!(url_at(refused), None, "{refused}");
    }
    // DNS over TLS's port where the block names none (RFC 7858 section
    // 3.1).
    assert_eq!(atomos_config::schema::dns::TLS_PORT, 853);
    assert_eq!(
        primary_at("NS1.example.net"),
        Some(("ns1.example.net".to_owned(), 853))
    );
    assert_eq!(
        primary_at("192.0.2.53:8853"),
        Some(("192.0.2.53".to_owned(), 8853))
    );
    assert_eq!(primary_at("ns1.example.net:0"), None);
}

#[test]
fn address_from_is_asked_over_https_alone() {
    // How often it is asked is atomos's standard, every five minutes
    // (decision 0100): the period is no key of the block.
    on(
        UPLINK,
        &dyndns(&format!(
            "{DYNDNS2}  address_from: https://checkip.example.net\n"
        )),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let plain = expect_invalid_on(
        UPLINK,
        &dyndns(&format!(
            "{DYNDNS2}  address_from: http://checkip.example.net\n"
        )),
    );
    assert_eq!(plain.field, "dyndns.address_from");
}

/// Verifies: REQ-VAULT-17. Technique: partition. Oracle: specification.
#[test]
fn a_dyndns_secret_is_a_vault_reference() {
    // Both of its secrets, each refused as it is read and never repeated.
    for (block, column) in [
        (DYNDNS2.replace("vault:dyndns", "hunter2"), 13),
        (RFC2136.replace("vault:tsig", "hunter2"), 8),
    ] {
        let (path, at) =
            crate::common::refusals::expect_secret_refused(on(UPLINK, &dyndns(&block)), "hunter2");
        assert_eq!(
            (path.as_str(), at.line, at.column),
            ("gw.atomos.yaml", 8, column)
        );
    }
}

#[test]
fn a_machine_is_reached_at_its_domain_else_at_its_fixed_public_address() {
    // Q-158: where a device's file says the machine is -- and nowhere, where
    // neither says, or there is no public network to be reached on.
    let reached = |project: &str, machine: &str| {
        on(project, machine)
            .expect("the fixture parses")
            .reached_at()
    };
    let exposed = "networks:\n  - name: uplink\n    internet: exposed\n";
    let dynamic = "networks:\n  - network: uplink\n";
    let fixed = "networks:\n  - network: uplink\n    address: 203.0.113.7/24\n    \
                 gateway: 203.0.113.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    assert_eq!(
        reached(&format!("domain: office.example.com\n{exposed}"), dynamic),
        Some("office.example.com".to_owned())
    );
    assert_eq!(reached(exposed, dynamic), None);
    assert_eq!(reached(exposed, fixed), Some("203.0.113.7".to_owned()));
    assert_eq!(
        reached(
            &exposed.replace("internet: exposed", "internet: none"),
            dynamic
        ),
        None
    );
    // A domain set aside for use inside a network is no way in: the fixed
    // address, where there is one, and nowhere where there is none.
    let inside = format!("domain: home.arpa\n{exposed}");
    assert_eq!(reached(&inside, dynamic), None);
    assert_eq!(reached(&inside, fixed), Some("203.0.113.7".to_owned()));
}

#[test]
fn a_name_set_aside_for_inside_is_known_by_its_last_labels() {
    use atomos_config::schema::special_use;
    for inside in [
        "home.arpa",
        "office.home.arpa",
        "gw.local",
        "corp.internal",
        "localhost",
        "lab.test",
        "x.invalid",
        "office.example",
    ] {
        assert!(special_use(inside), "{inside}");
    }
    // A label that merely ends in the same letters is not under it, and
    // `example.com` is a public name.
    for public in [
        "office.example.com",
        "mylocal",
        "notest",
        "home.arpa.example.com",
    ] {
        assert!(!special_use(public), "{public}");
    }
}

#[test]
fn a_dyndns_block_keeps_its_record_one_way_and_says_which() {
    let both = "dyndns:\n  dyndns2: https://dyndns.example.net/nic/update\n  rfc2136: \
                ns1.example.net\n  username: office\n  password: vault:dyndns\n";
    let Err(Error::Contradiction(twice)) = alone(both) else {
        panic!("two ways refused");
    };
    assert_eq!(
        (
            twice.primary.field.as_str(),
            twice.related[0].field.as_str()
        ),
        ("dyndns.rfc2136", "dyndns.dyndns2")
    );
    let neither = expect_invalid("dyndns:\n  username: office\n  password: vault:dyndns\n");
    assert_eq!(
        (neither.field.as_str(), neither.location.line),
        ("dyndns", 2)
    );
}

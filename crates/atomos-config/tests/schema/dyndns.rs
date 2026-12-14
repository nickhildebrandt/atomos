// SPDX-License-Identifier: Apache-2.0

//! Dynamic DNS (Q-135): each protocol's server and credentials.

use atomos_config::error::Error;

use super::expect_unreadable_on;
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

#[test]
fn an_rfc2136_server_is_a_name_or_an_address_and_a_port_where_not_53() {
    for (server, fine) in [
        ("ns1.example.net", true),
        ("192.0.2.53", true),
        ("192.0.2.53:5353", true),
        ("ns1.example.net:0", false),
        ("ns1.example.net:dns", false),
        ("https://ns1.example.net", false),
    ] {
        let body = dyndns(&RFC2136.replace("ns1.example.net\n", &format!("{server}\n")));
        if fine {
            on(UPLINK, &body)
                .unwrap_or_else(|error| panic!("{server}: {}", atomos_journal::said(&error)));
        } else {
            assert_eq!(
                expect_invalid_on(UPLINK, &body).field,
                "dyndns.rfc2136",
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
    assert_eq!(
        primary_at("NS1.example.net"),
        Some(("ns1.example.net".to_owned(), 53))
    );
    assert_eq!(
        primary_at("192.0.2.53:5353"),
        Some(("192.0.2.53".to_owned(), 5353))
    );
    assert_eq!(primary_at("ns1.example.net:0"), None);
}

#[test]
fn every_asks_address_from_at_a_period_between_a_minute_and_a_day() {
    let alone = expect_invalid_on(UPLINK, &dyndns(&format!("{DYNDNS2}  every: 5min\n")));
    assert_eq!(alone.field, "dyndns.every");
    assert!(alone.problem.contains("nothing to ask"), "{alone:?}");
    let asked = format!("{DYNDNS2}  address_from: https://checkip.example.net\n");
    for unreadable in ["5", "5m"] {
        let said =
            expect_unreadable_on(UPLINK, &dyndns(&format!("{asked}  every: {unreadable}\n")));
        assert!(said.contains("a duration"), "{unreadable}: {said}");
    }
    for (every, fine) in [
        ("5min", true),
        ("1min", true),
        ("24h", true),
        ("1d", true),
        ("30s", false),
        ("25h", false),
    ] {
        let body = dyndns(&format!("{asked}  every: {every}\n"));
        if fine {
            on(UPLINK, &body)
                .unwrap_or_else(|error| panic!("{every}: {}", atomos_journal::said(&error)));
        } else {
            assert_eq!(
                expect_invalid_on(UPLINK, &body).field,
                "dyndns.every",
                "{every}"
            );
        }
    }
    let plain = expect_invalid_on(
        UPLINK,
        &dyndns(&format!(
            "{DYNDNS2}  address_from: http://checkip.example.net\n"
        )),
    );
    assert_eq!(plain.field, "dyndns.address_from");
}

#[test]
fn a_dyndns_secret_is_a_vault_reference() {
    let written = expect_invalid_on(UPLINK, &dyndns(&DYNDNS2.replace("vault:dyndns", "hunter2")));
    assert_eq!(written.field, "dyndns.password");
    assert!(
        !format!("{written:?}").contains("hunter2"),
        "never repeated"
    );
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

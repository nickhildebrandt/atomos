// SPDX-License-Identifier: Apache-2.0

//! The networks a machine joins or runs: names, addresses, VLANs,
//! subdomains, ranges and pppoe.

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;

use super::invalid_field;
use crate::common::projects::on;
use crate::common::refusals::expect_invalid_on;

/// A project's network `name` that somebody else runs, the internet not on
/// it, and `more` of its lines.
fn theirs(name: &str, more: &str) -> String {
    format!("networks:\n  - name: {name}\n    internet: none\n{more}")
}

/// The machine's file on the network `name`, with `more` of its lines on it.
fn joins(name: &str, more: &str) -> String {
    format!("networks:\n  - network: {name}\n{more}")
}

/// A project's network `lan` the machine runs, with `more` of its lines,
/// and the domain serving one needs.
fn ours(more: &str) -> String {
    format!(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 20\n{more}"
    )
}

/// The machine's file that runs `lan`, with the vault its CA is in.
const RUNS: &str =
    "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n";

/// The machine running [`ours`] with `more`.
fn running(more: &str) -> Result<Config, Error> {
    on(&ours(more), RUNS)
}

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
        // The beginning of a pod's interface's name, which a cluster
        // member's firewall holds to its own pods (decision 0309, amended
        // 2026-12-24).
        "veth0",
        "vethlan",
    ] {
        let invalid = expect_invalid_on(
            &theirs(&format!("{bad:?}"), ""),
            &joins(&format!("{bad:?}"), ""),
        );
        assert_eq!(invalid.field, "networks.name", "for {bad:?}");
    }
}

/// Verifies: a network's name the grammar lets through but the kernel
/// keeps for the settings of every interface and of a new one is refused
/// at `networks.name`, saying so, and the names beside the two words are
/// taken (M3.388). Technique: partition -- the kept words, and names that
/// begin or end as they do. Oracle: the kernel's `dev_valid_name`, as the
/// one reader of a network card's name reads it.
#[test]
fn a_network_named_as_the_kernel_keeps_a_word_is_refused_at_its_name() {
    for kept in ["all", "default"] {
        let invalid = expect_invalid_on(&theirs(kept, ""), &joins(kept, ""));
        assert_eq!(invalid.field, "networks.name", "for {kept:?}");
        assert!(
            invalid
                .problem
                .contains(&format!("`{kept}` is no interface's name")),
            "for {kept:?}: {}",
            invalid.problem
        );
    }
    for beside in ["alls", "all0", "defaults", "default-lan"] {
        on(&theirs(beside, ""), &joins(beside, ""))
            .unwrap_or_else(|error| panic!("{beside:?}: {}", atomos_error::said(&error)));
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
        let invalid = expect_invalid_on(
            &theirs("lan", ""),
            &joins("lan", &format!("    address: {bad:?}\n")),
        );
        assert_eq!(invalid.field, "networks.address", "for {bad:?}");
    }
    // Where the project gives the network its range, an address is written
    // without its prefix length and read with the range's: one that is no
    // address is refused all the same, as the two read together.
    for bad in ["192.168.10.256", "192.168.010.1", "static"] {
        let invalid = expect_invalid_on(
            &theirs("lan", "    range: 192.168.10.0/24\n"),
            &joins("lan", &format!("    address: {bad:?}\n")),
        );
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            ("networks.address", "not an address or a way of getting one"),
            "for {bad:?}"
        );
        assert_eq!(invalid.found, format!("{:?}", format!("{bad}/24")));
    }
}

#[test]
fn the_three_ways_of_having_an_address_are_accepted() {
    for (good, written) in [
        // Nothing written: the network hands it out.
        ("dhcp", ""),
        // PPPoE is a session that logs in, so it comes with the account name
        // and a reference to the password -- one without the other is refused.
        (
            "pppoe",
            "    pppoe:\n      username: ISP-user\n      password: vault:pppoe-isp\n\
             vault:\n  unlock: passphrase\n",
        ),
        ("10.0.0.2/8", "    address: 10.0.0.2/8\n"),
    ] {
        let config = on(&theirs("lan", ""), &joins("lan", written))
            .unwrap_or_else(|error| panic!("{good} should parse: {}", atomos_error::said(&error)));
        assert_eq!(config.networks[0].address.value.to_string(), good);
    }
}

#[test]
fn a_fixed_address_on_the_public_network_names_its_gateway() {
    // Q-275: the provider's router, which nothing else says.
    let uplink = "networks:\n  - name: uplink\n    internet: exposed\n";
    let public = |address: &str, gateway: &str| {
        joins("uplink", &format!("    address: {address}\n{gateway}"))
    };
    on(
        uplink,
        &public(
            "198.51.100.20/24",
            "    gateway: 198.51.100.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
    )
    .expect("a static address and its router");
    let lan = theirs("lan", "");
    for (project, source, said) in [
        (uplink, public("198.51.100.20/24", ""), "and no way out"),
        (
            uplink,
            joins("uplink", "    gateway: 198.51.100.1\n"),
            "a gateway where no static address",
        ),
        (
            &lan,
            joins(
                "lan",
                "    address: 192.168.10.5/24\n    gateway: 192.168.10.1\n",
            ),
            "a gateway where no static address",
        ),
    ] {
        let invalid = expect_invalid_on(project, &source);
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
        let invalid = expect_invalid_on(
            uplink,
            &public("198.51.100.20/24", &format!("    gateway: {wrong:?}\n")),
        );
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
    // into is a way out as well, and a static address on it has no other way
    // to say where the internet is.
    let home = "networks:\n  - name: home\n    internet: outbound\n";
    let behind = |gateway: &str| joins("home", &format!("    address: 192.168.1.20/24\n{gateway}"));
    on(
        home,
        &behind("    gateway: 192.168.1.1\ndns:\n  upstream: [192.168.1.1, 9.9.9.9]\n  tls_name: none\n"),
    )
    .expect("a static address and its router");
    let invalid = expect_invalid_on(home, &behind(""));
    assert_eq!(invalid.field, "networks.gateway");
    assert_eq!(
        invalid.problem,
        "a static address on \"home\", which the internet is behind, and no way out"
    );
}

#[test]
fn what_the_internet_is_to_a_network_is_one_of_three_and_absent_none() {
    use atomos_config::schema::networks::Internet;
    let configured = |internet: &str| {
        on(
            &format!("networks:\n  - name: home\n{internet}"),
            &joins("home", ""),
        )
        .expect("parses")
    };
    for (written, internet, word) in [
        ("    internet: none\n", Internet::None, "none"),
        ("    internet: outbound\n", Internet::Outbound, "outbound"),
        ("    internet: exposed\n", Internet::Exposed, "exposed"),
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
    // Absent, it is none on a network the machine runs, whose other
    // networks are what lead out -- and said, on one somebody else runs,
    // whom only that somebody knows (D4).
    let config = running("").expect("parses");
    assert_eq!(config.networks[0].internet(), Internet::None);
    let unsaid = expect_invalid_on("networks:\n  - name: home\n", &joins("home", ""));
    assert_eq!(
        (unsaid.field.as_str(), unsaid.path.as_str()),
        ("networks.internet", project::FILE)
    );
    let error = on(
        "networks:\n  - name: home\n    internet: public\n",
        &joins("home", ""),
    )
    .expect_err("no such value");
    assert!(
        matches!(error, Error::Parse { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_network_s_own_range_is_one_beside_an_address_somebody_else_hands_out() {
    // Q-330: what an inward service is accepted from where the internet is
    // behind the network; a static address says it with its prefix length.
    let config = on(
        &theirs("home", "    range: 192.168.1.0/24\n"),
        &joins("home", ""),
    )
    .expect("a range beside DHCP");
    assert_eq!(
        config.networks[0].inward_subnet().as_deref(),
        Some("192.168.1.0/24")
    );
    // The range says the prefix length, once: an address beside it is the
    // address alone.
    let twice = expect_invalid_on(
        &theirs("home", "    range: 192.168.1.0/24\n"),
        &joins("home", "    address: 192.168.1.20/24\n"),
    );
    assert_eq!(
        (twice.field.as_str(), twice.problem.as_str()),
        (
            "networks.address",
            "a prefix length the network has already"
        )
    );
    for range in ["192.168.1.1/24", "192.168.1.0/31"] {
        let invalid = expect_invalid_on(
            &theirs("home", &format!("    range: {range}\n")),
            &joins("home", ""),
        );
        assert_eq!(
            (invalid.field.as_str(), invalid.problem.as_str()),
            ("networks.range", "not a network's range"),
            "{range}"
        );
    }
}

#[test]
fn an_unknown_role_lists_the_roles_that_exist() {
    let error = on(&theirs("lan", ""), &joins("lan", "    role: gateway\n")).expect_err("rejected");
    let rendered = error.to_string();
    assert!(rendered.contains("consumer"), "{rendered}");
    assert!(rendered.contains("provider"), "{rendered}");
}

#[test]
fn vlan_ids_outside_the_standard_are_rejected() {
    for bad in [0, 4095, 9999] {
        // Written over the id the helper already carries: a network may say
        // it once, and saying it twice is a different error.
        let project = ours("").replace("vlan: 20", &format!("vlan: {bad}"));
        let error = on(&project, RUNS).expect_err("rejected");
        assert!(
            error.to_string().contains("VLAN"),
            "for {bad}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_network_this_machine_runs_says_which_vlan_it_is() {
    // The id belongs to the network rather than to this machine's wiring: two
    // machines on it have to agree, and the switch between them is configured
    // with it (§11c).
    let project = ours("").replace("    vlan: 20\n", "");
    let error = on(&project, RUNS).expect_err("rejected");
    assert!(
        error.to_string().contains("does not say which VLAN"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("1 to 4094"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_network_this_machine_only_joins_may_leave_it_out() {
    // That id is somebody else's to decide, and sometimes there is nothing to
    // write down. It may still be set -- with PPPoE a provider often insists.
    for network in ["", "    vlan: 7\n"] {
        on(&theirs("wan", network), &joins("wan", ""))
            .unwrap_or_else(|error| panic!("{network}: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_subdomain_is_one_label() {
    for bad in ["lan.office", "-lan", "LAN", ""] {
        let error = running(&format!("    subdomain: {bad:?}\n")).expect_err("rejected");
        assert!(
            error.to_string().contains("DNS label"),
            "for {bad:?}: {}",
            atomos_error::said(&error)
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
        let error = running(&format!("    dhcp: {bad:?}\n")).expect_err("rejected");
        assert!(
            error.to_string().contains("range"),
            "for {bad:?}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn an_ssid_has_to_be_something_an_access_point_could_broadcast() {
    for bad in ["", &"a".repeat(33)] {
        let project = theirs(
            "office",
            &format!("    wifi:\n      ssid: {bad:?}\n      passphrase: vault:wifi\n"),
        );
        let error = on(&project, &joins("office", "")).expect_err("rejected");
        assert!(
            error.to_string().contains("SSID"),
            "for {bad:?}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_pppoe_account_name_is_one_that_survives_a_line_of_a_file() {
    // Whatever the provider issued -- often shaped like an address -- as long
    // as it can be put on a line without arriving as two.
    for good in ["ISP-user-12345", "name@provider.example", "0123456789"] {
        let source = joins(
            "wan",
            &format!(
                "    pppoe:\n      username: {good:?}\n      password: vault:isp\n\
                 vault:\n  unlock: passphrase\n"
            ),
        );
        on(&theirs("wan", ""), &source)
            .unwrap_or_else(|error| panic!("{good} should parse: {}", atomos_error::said(&error)));
    }

    for bad in ["", "with space", "with\"quote", "back\\slash"] {
        let source = joins(
            "wan",
            &format!("    pppoe:\n      username: {bad:?}\n      password: vault:isp\n"),
        );
        let error = on(&theirs("wan", ""), &source).expect_err("rejected");
        assert!(
            error.to_string().contains("PPPoE account name"),
            "for {bad:?}: {}",
            atomos_error::said(&error)
        );
    }
}

/// A session of `wan` written with `authentication: <method>`.
fn written_method(method: &str) -> Result<Config, Error> {
    on(
        &theirs("wan", ""),
        &joins(
            "wan",
            &format!(
                "    pppoe:\n      username: ISP-user\n      password: vault:isp\n      \
                 authentication: {method}\nvault:\n  unlock: passphrase\n"
            ),
        ),
    )
}

/// REQ: A-7, M4.29, Q-547's answer -- a session admits CHAP alone, or CHAP
/// and PAP where `pap` is written; `chap` is the standard written, and every
/// method no set admits is refused at its line naming the decision that
/// refuses it. Technique: partition over the field (left out, each word
/// there is, each word a provider's documentation writes, a word of
/// nothing). Oracle: the decisions; the refusals' rendered texts held to
/// `tests/golden/pppoe-authentication/refusals.txt` (`ATOMOS_BLESS=1` writes
/// it again, and `git diff` is what to read).
#[test]
fn a_session_admits_chap_or_chap_and_pap_and_every_other_method_is_refused_at_its_line() {
    use std::fmt::Write as _;

    use atomos_network_plan::Authentication;
    // Left out: CHAP alone, the standard.
    let config = on(
        &theirs("wan", ""),
        &joins(
            "wan",
            "    pppoe:\n      username: ISP-user\n      password: vault:isp\nvault:\n  \
             unlock: passphrase\n",
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pppoe = config.networks[0].pppoe.as_ref().expect("the block");
    assert!(pppoe.authentication.is_none());
    assert_eq!(pppoe.methods(), Authentication::Chap);
    // `pap`: CHAP and PAP, which the risk analysis holds until it is
    // acknowledged (the catalogue's tests).
    let config =
        written_method("pap").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pppoe = config.networks[0].pppoe.as_ref().expect("the block");
    assert_eq!(pppoe.methods(), Authentication::ChapAndPap);
    // Every refusal, at the line that writes it (6), by the decision that
    // refuses it.
    let mut rendered = String::new();
    for (method, decision) in [
        ("chap", "Q-547's answer, decision 0100"),
        ("ms_chap_v2", "Q-547's answer"),
        ("ms_chap", "M4.29"),
        ("ms_chap_v1", "M4.29"),
        ("eap", "M4.29"),
        ("eap_md5", "M4.29"),
        ("kerberos", "names no method"),
    ] {
        let refused = atomos_error::said(&written_method(method).expect_err(method));
        assert!(refused.contains("gw.atomos.yaml:6:"), "{method}: {refused}");
        assert!(
            refused.contains(decision),
            "{method}, {decision}: {refused}"
        );
        let _ = writeln!(rendered, "== authentication: {method}\n{refused}");
    }
    // A word of nothing is not repeated, as it may be anything typed
    // (decision 0126).
    let unknown = written_method("kerberos")
        .expect_err("no method")
        .to_string();
    assert!(!unknown.contains("kerberos"), "{unknown}");
    // Nor is it offered `chap`, which is refused as the standard written:
    // it is told what every refusal tells (decision 0082).
    assert!(!unknown.contains("chap,"), "{unknown}");
    assert!(unknown.contains("leave `authentication` out"), "{unknown}");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/pppoe-authentication/refusals.txt");
    atomos_testkit::golden::held(path, rendered);
}

/// A session of `wan` with `lines` written in its block after its login.
fn session_with(lines: &str) -> Result<Config, Error> {
    on(
        &theirs("wan", ""),
        &joins(
            "wan",
            &format!(
                "    pppoe:\n      username: ISP-user\n      password: vault:isp\n{lines}vault:\n  \
                 unlock: passphrase\n"
            ),
        ),
    )
}

/// Verifies: REQ-NET-807. Technique: partition over the field (left out,
/// `never`, a span, a span across midnight). Oracle: specification
/// (Q-588's Q2: left out, the span the machine learns; `never`, the
/// provider's cut; a span of the day read as written, across midnight too;
/// docs/schema/rules.md, a field holds its type, read once, kept at its
/// line and column), each span's minutes counted by hand.
#[test]
fn a_session_is_renewed_in_the_span_it_learns_never_or_within_a_span_of_the_day() {
    use atomos_network_plan::{Renewal, Span};
    let config = session_with("").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let pppoe = config.networks[0].pppoe.as_ref().expect("the block");
    assert!(pppoe.renewal.is_none());
    assert_eq!(pppoe.renewal(), Renewal::Learnt);
    for (written, renewal) in [
        ("never", Renewal::Never),
        (
            "03:00-05:00",
            Renewal::Within(Span::new(180, 300).expect("a span")),
        ),
        (
            "23:30-00:30",
            Renewal::Within(Span::new(1410, 30).expect("a span")),
        ),
        (
            "00:00-23:59",
            Renewal::Within(Span::new(0, 1439).expect("a span")),
        ),
    ] {
        let config = session_with(&format!("      renewal: {written}\n"))
            .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
        let pppoe = config.networks[0].pppoe.as_ref().expect("the block");
        assert_eq!(pppoe.renewal(), renewal, "{written}");
        let kept = pppoe.renewal.as_ref().expect("written");
        assert_eq!(kept.value, renewal, "{written}");
        assert_eq!(
            atomos_config::schema::at(kept),
            atomos_config::error::Location {
                line: 6,
                column: 16
            },
            "{written}"
        );
    }
}

/// Verifies: REQ-NET-807. Technique: partition over the words refused (the
/// standard written; a time of day alone; an hour of one digit; minutes
/// past the hour's last; an hour past the day's last; spaces around the
/// dash; no colon; three times of day; a span that begins where it ends; a
/// word of another case; a time of twelve hours). Oracle: specification
/// (decision 0100, `learnt` the standard written, refused by the check as
/// `chap` is; docs/schema/rules.md, one reader of a value, so every other
/// word is refused where the field is read, at its line, by the plan's
/// reader of a renewal); the refusals' rendered texts held to
/// `tests/golden/pppoe-renewal/refusals.txt` (`ATOMOS_BLESS=1` writes it
/// again, and `git diff` is what to read).
#[test]
fn a_renewal_that_is_none_or_the_standard_written_is_refused_at_its_line() {
    use std::fmt::Write as _;

    let mut rendered = String::new();
    for (written, said) in [
        ("learnt", "the standard written"),
        ("\"03:00\"", "expected `never` or a span of the day"),
        ("3:00-05:00", "expected `never` or a span of the day"),
        ("03:60-05:00", "expected `never` or a span of the day"),
        ("24:00-01:00", "expected `never` or a span of the day"),
        ("\"03:00 - 05:00\"", "expected `never` or a span of the day"),
        ("0300-0500", "expected `never` or a span of the day"),
        ("03:00-04:00-05:00", "expected `never` or a span of the day"),
        ("04:00-04:00", "begins where it ends"),
        ("Never", "expected `never` or a span of the day"),
        ("3am-5am", "expected `never` or a span of the day"),
    ] {
        let source = format!("      renewal: {written}\n");
        let refused = session_with(&source).expect_err(written);
        match &refused {
            // The standard written is a renewal, refused by the check.
            Error::Invalid(invalid) if written == "learnt" => {
                assert_eq!(invalid.field, "networks.pppoe.renewal", "{written}");
                assert_eq!(
                    (invalid.location.line, invalid.location.column),
                    (6, 16),
                    "{written}"
                );
                assert!(
                    invalid.problem.contains(said),
                    "{written}: {}",
                    invalid.problem
                );
            }
            // Every other word is no renewal, refused as it is read.
            Error::Parse {
                location: Some(location),
                message,
                ..
            } if written != "learnt" => {
                assert_eq!((location.line, location.column), (6, 16), "{written}");
                assert!(message.contains(said), "{written}: {message}");
                // Not repeated, as it may be anything typed (decision 0126).
                let word = format!("{:?}", written.trim_matches('"'));
                assert!(!message.contains(&word), "{written}: {message}");
            }
            _ => panic!("{written}: {}", atomos_error::said(&refused)),
        }
        let _ = writeln!(
            rendered,
            "== renewal: {written}\n{}",
            atomos_error::said(&refused)
        );
    }
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/pppoe-renewal/refusals.txt"),
        rendered,
    );
}

#[test]
fn the_pppoe_password_is_a_vault_reference_and_not_a_password() {
    let source = joins(
        "wan",
        "    pppoe:\n      username: ISP-user\n      password: hunter2\n",
    );
    // Refused as the machine's file is read, at the value's line and column.
    let (path, at) =
        crate::common::refusals::expect_secret_refused(on(&theirs("wan", ""), &source), "hunter2");
    assert_eq!(
        (path.as_str(), at.line, at.column),
        ("gw.atomos.yaml", 5, 17)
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
    let labelled = |label: &str| running(&format!("    subdomain: \"{label}\"\n"));
    let field = Some("networks.subdomain".to_owned());
    for refused in ["", "-lan", "lan-", "my_lan", "Lan", "a.b", &"a".repeat(64)] {
        assert_eq!(invalid_field(labelled(refused)), field, "{refused:?}");
    }
    for label in ["lan", "my-lan", "l2", &"a".repeat(63)] {
        assert_ne!(invalid_field(labelled(label)), field, "{label:?}");
    }
}

#[test]
fn a_network_s_own_and_broadcast_address_are_no_host_s_down_to_a_slash_30() {
    let addressed = |address: &str| {
        on(
            &theirs("lan", ""),
            &joins("lan", &format!("    address: {address}\n")),
        )
    };
    let field = Some("networks.address".to_owned());
    for refused in [
        "192.168.10.0/30",
        "192.168.10.3/30",
        "192.168.10.0/24",
        "192.168.10.255/24",
    ] {
        assert_eq!(invalid_field(addressed(refused)), field, "{refused}");
    }
    // A /31 is two hosts and no broadcast (RFC 3021), a /32 one host.
    for host in [
        "192.168.10.1/30",
        "192.168.10.0/31",
        "192.168.10.1/31",
        "192.168.10.7/32",
    ] {
        assert_ne!(invalid_field(addressed(host)), field, "{host}");
    }
}

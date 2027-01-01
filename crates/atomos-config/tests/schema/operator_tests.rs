// SPDX-License-Identifier: Apache-2.0

//! The operator's tests (Q-186, Q-254): each kind and what it takes.

use atomos_config::error::Error;

use super::expect_unreadable;
use crate::common::projects::{alone, on};
use crate::common::refusals::expect_invalid;

#[test]
fn every_kind_of_test_is_written_as_the_page_writes_it() {
    let tests = |block: &str| format!("tests:\n{block}");
    alone(&tests(
        "  - name: backup-made\n    file: /srv/backup/last\n    contains: ok\n\
             \x20 - name: telnet-gone\n    file: /usr/sbin/telnetd\n    holds: false\n\
             \x20 - name: data\n    directory: /srv\n\
             \x20 - name: kept\n    mount: /srv\n\
             \x20 - name: wiki\n    unit: wiki.service\n\
             \x20 - name: sshd\n    process: sshd\n\
             \x20 - name: forwarding\n    sysctl: net.ipv4.ip_forward\n    value: \"1\"\n\
             \x20 - name: wireguard\n    kernel: wireguard\n\
             \x20 - name: ada\n    user: ada\n\
             \x20 - name: check\n    command: [/usr/lib/office/check, --quick]\n    timeout: 2min\n",
    ))
    .expect("every kind, as the page writes it");
}

#[test]
fn a_time_limit_without_its_unit_is_no_time_limit() {
    for unreadable in ["5", "2m", "1h30min"] {
        let said = expect_unreadable(&format!(
            "tests:\n  - name: x\n    command: [/bin/true]\n    timeout: {unreadable}\n"
        ));
        assert!(said.contains("a duration"), "{unreadable}: {said}");
    }
}

#[test]
fn a_test_is_one_kind_and_what_that_kind_takes() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        ("  - name: nothing\n", "tests", "says no kind"),
        (
            "  - name: two\n    file: /a\n    directory: /b\n",
            "tests",
            "more than one kind",
        ),
        (
            "  - name: Bad_Name\n    file: /a\n",
            "tests.name",
            "not a name",
        ),
        (
            "  - name: same\n    file: /a\n  - name: same\n    file: /b\n",
            "tests.name",
            "twice",
        ),
        (
            "  - name: x\n    unit: a.service\n    contains: y\n",
            "tests.contains",
            "another kind",
        ),
        (
            "  - name: x\n    file: /a\n    value: \"1\"\n",
            "tests.value",
            "another kind",
        ),
        (
            "  - name: x\n    sysctl: net.ipv4.ip_forward\n",
            "tests.value",
            "no value",
        ),
        (
            "  - name: x\n    file: /a\n    timeout: 5s\n",
            "tests.timeout",
            "another kind",
        ),
        (
            "  - name: x\n    command: [/bin/true]\n    timeout: 11min\n",
            "tests.timeout",
            "time limit",
        ),
        ("  - name: x\n    file: srv/a\n", "tests.file", "not a path"),
        (
            "  - name: x\n    directory: /srv/../etc\n",
            "tests.directory",
            "not a path",
        ),
        ("  - name: x\n    unit: wiki\n", "tests.unit", "not a name"),
        (
            "  - name: x\n    process: a-name-of-sixteen\n",
            "tests.process",
            "not a name",
        ),
        (
            "  - name: x\n    sysctl: forwarding\n    value: \"1\"\n",
            "tests.sysctl",
            "not a name",
        ),
        (
            "  - name: x\n    sysctl: net.ipv4.conf.wg@0.rp_filter\n    value: \"1\"\n",
            "tests.sysctl",
            "not a name",
        ),
        (
            "  - name: x\n    kernel: wireguard.ko\n",
            "tests.kernel",
            "not a name",
        ),
        (
            "  - name: x\n    user: \"a b\"\n",
            "tests.user",
            "not a name",
        ),
    ] {
        let refused = expect_invalid(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn a_test_from_outside_is_asked_from_somewhere_and_of_somewhere_else() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    port: tcp/22\n",
            "tests.from",
            "from nowhere",
        ),
        ("  - name: x\n    ping: wan\n", "tests.from", "from nowhere"),
        (
            "  - name: x\n    port: \"22\"\n    from: lan\n",
            "tests.port",
            "not a port",
        ),
        (
            "  - name: x\n    route: wan\n    port: https\n    from: lan\n",
            "tests.port",
            "not a port",
        ),
        (
            "  - name: x\n    route: lan\n    from: lan\n",
            "tests.route",
            "asked from itself",
        ),
        (
            "  - name: x\n    ping: lan\n    from: lan\n",
            "tests.ping",
            "asked from itself",
        ),
        (
            "  - name: x\n    port: tcp/22\n    ping: wan\n    from: lan\n",
            "tests",
            "more than one kind",
        ),
        (
            "  - name: x\n    file: /a\n    from: lan\n",
            "tests.from",
            "another kind",
        ),
        (
            "  - name: x\n    route: wan\n    network: lan\n    from: dmz\n",
            "tests.network",
            "another kind",
        ),
        (
            "  - name: x\n    port: tcp/22\n    from: lan\n    timeout: 5s\n",
            "tests.timeout",
            "another kind",
        ),
        (
            "  - name: x\n    resolves: wiki.example.org\n",
            "tests.from",
            "from nowhere",
        ),
        (
            "  - name: x\n    resolves: \"https://wiki.example.org/\"\n    from: lan\n",
            "tests.resolves",
            "not a name",
        ),
        (
            "  - name: x\n    resolves: -wiki.example.org\n    from: lan\n",
            "tests.resolves",
            "not a name",
        ),
        // A number last: an address's text, which no resolver is asked.
        (
            "  - name: x\n    resolves: \"127.1\"\n    from: lan\n",
            "tests.resolves",
            "not a name",
        ),
        (
            "  - name: x\n    resolves: wiki.example.org\n    address: wiki\n    from: lan\n",
            "tests.address",
            "not an address",
        ),
        (
            "  - name: x\n    port: tcp/53\n    address: 192.0.2.1\n    from: lan\n",
            "tests.address",
            "another kind",
        ),
        (
            "  - name: x\n    file: /a\n    authenticated: true\n",
            "tests.authenticated",
            "another kind",
        ),
        (
            "  - name: x\n    resolves: bogus.example\n    authenticated: true\n    holds: false\n    \
             from: lan\n",
            "tests.authenticated",
            "not to resolve",
        ),
    ] {
        let refused = expect_invalid(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn a_page_is_asked_for_by_its_url_with_a_status_a_text_and_a_time() {
    let tests = |block: &str| format!("tests:\n{block}");
    // Every field of it holds on its own: what is refused is the file as a
    // whole, which declares neither network.
    let whole = alone(&tests(
        "  - name: up\n    http: https://wiki.example.org:8443/health?full\n    status: 204\n    \
         contains: ok\n    timeout: 30s\n    network: lan\n    from: lan\n",
    ));
    assert!(matches!(whole, Err(Error::Contradiction(_))), "{whole:?}");
    for (block, field, said) in [
        (
            "  - name: x\n    http: https://wiki.example.org/\n",
            "tests.from",
            "from nowhere",
        ),
        (
            "  - name: x\n    http: wiki.example.org/health\n    from: lan\n",
            "tests.http",
            "not a page",
        ),
        (
            "  - name: x\n    http: \"https://wiki.example.org/a page\"\n    from: lan\n",
            "tests.http",
            "not a page",
        ),
        (
            "  - name: x\n    http: http://wiki.example.org:0/\n    from: lan\n",
            "tests.http",
            "not a page",
        ),
        (
            "  - name: x\n    http: http://wiki.example.org/\n    status: 99\n    from: lan\n",
            "tests.status",
            "not a status",
        ),
        (
            "  - name: x\n    port: tcp/80\n    status: 200\n    from: lan\n",
            "tests.status",
            "another kind",
        ),
        (
            "  - name: x\n    port: tcp/80\n    contains: ok\n    from: lan\n",
            "tests.contains",
            "another kind",
        ),
    ] {
        let refused = expect_invalid(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn a_certificate_the_time_and_an_address_are_asked_for_as_a_client_asks() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    tls: \"https://wiki.example.org\"\n    from: lan\n",
            "tests.tls",
            "not a site",
        ),
        (
            "  - name: x\n    tls: wiki.example.org:https\n    from: lan\n",
            "tests.tls",
            "not a site",
        ),
        ("  - name: x\n    ntp: lan\n", "tests.from", "from nowhere"),
        (
            "  - name: x\n    ntp: lan\n    network: lan\n    from: lan\n",
            "tests.network",
            "another kind",
        ),
        (
            "  - name: x\n    dhcp: some\n    from: lan\n",
            "tests.dhcp",
            "not where",
        ),
        (
            "  - name: x\n    dhcp: 192.168.10.200-192.168.10.100\n    from: lan\n",
            "tests.dhcp",
            "not where",
        ),
        (
            "  - name: x\n    dhcp: 192.168.10.0/33\n    from: lan\n",
            "tests.dhcp",
            "not where",
        ),
    ] {
        let refused = expect_invalid(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn what_answers_what_speaks_tls_and_what_an_auditor_finds_are_asked_as_written() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    reachable: [tcp/443, 80]\n    from: lan\n",
            "tests.port",
            "not a port",
        ),
        (
            "  - name: x\n    reachable: []\n    from: lan\n    holds: false\n",
            "tests.reachable",
            "no port, turned round",
        ),
        (
            "  - name: x\n    encrypted: udp/443\n    from: lan\n",
            "tests.encrypted",
            "TLS does not speak",
        ),
        (
            "  - name: x\n    audit: \"ssh://gw\"\n    from: lan\n",
            "tests.audit",
            "nothing an auditor",
        ),
        (
            "  - name: x\n    audit: gw.example.org:0\n    from: lan\n",
            "tests.audit",
            "nothing an auditor",
        ),
        (
            "  - name: x\n    audit: gw.example.org:ntske\n    from: lan\n",
            "tests.audit",
            "nothing an auditor",
        ),
        (
            "  - name: x\n    audit: ssh\n",
            "tests.from",
            "from nowhere",
        ),
    ] {
        let refused = expect_invalid(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
    // A TLS server on a port of its own, as `tls` names one.
    on(
        "networks:\n  - name: lan\n    internet: none\n",
        &format!(
            "networks:\n  - network: lan\n{}",
            tests("  - name: x\n    audit: gw.example.org:4460\n    from: lan\n")
        ),
    )
    .expect("an audit of the clock's key exchange");
}

#[test]
fn a_test_is_asked_at_the_machine_s_address_where_an_answer_can_come() {
    // Technique: decision table -- each kind asked from outside at the
    // machine's address on another network than the one it is asked from,
    // either way round. Oracle: the firewall's baseline, which drops a
    // packet for one of the machine's addresses that arrives on another
    // network's interface (firewall.md, `services:resolver_closed`), and
    // the prober, which fails a kind it hears nothing from either way round
    // but a port, the time and the ports that answer turned round
    // (docs/boot/testd.md): a test that could never hold is refused, with
    // the asking network's own address as its remedy.
    let across = "    network: lan\n    from: dmz\n";
    let turned = "    network: lan\n    from: dmz\n    holds: false\n";
    let mut refusals = vec![
        (format!("    port: tcp/22\n{across}"), "tests.network"),
        ("    ntp: lan\n    from: dmz\n".to_owned(), "tests.ntp"),
        (
            format!("    reachable: [tcp/22]\n{across}"),
            "tests.network",
        ),
    ];
    for kind in [
        "    resolves: wiki.example.org\n",
        "    http: http://wiki.example.org/\n",
        "    tls: wiki.example.org\n",
        "    encrypted: tcp/443\n",
        "    audit: ssh\n",
        "    audit: wiki.example.org\n",
        "    latency: tcp/22\n    within: 5ms\n",
    ] {
        for way in [across, turned] {
            refusals.push((format!("{kind}{way}"), "tests.network"));
        }
    }
    for (block, field) in refusals {
        let refused = expect_invalid(&format!("tests:\n  - name: x\n{block}"));
        assert_eq!(refused.field, field, "{block}");
        assert!(
            refused.problem.contains("where no answer comes"),
            "{block}: {refused:?}"
        );
        let remedy = if field == "tests.ntp" {
            "`ntp: dmz`"
        } else {
            "`network: dmz`, or no `network`"
        };
        assert!(refused.remedy.contains(remedy), "{block}: {refused:?}");
    }
    // What holds on the silence stands: a port, the time and the ports
    // that answer, turned round, and no port at all -- and every kind asked
    // at the asking network's own address.
    on(
        "networks:\n  - name: lan\n    internet: none\n  - name: dmz\n    internet: none\n",
        &format!(
            "networks:\n  - network: lan\n  - network: dmz\ntests:\n  - name: a\n    port: \
             tcp/22\n{turned}  - name: b\n    ntp: lan\n    from: dmz\n    holds: false\n  \
             - name: c\n    reachable: [tcp/22]\n{turned}  - name: d\n    reachable: []\n\
             {across}  - name: e\n    resolves: wiki.example.org\n    network: dmz\n    from: \
             dmz\n"
        ),
    )
    .expect("what holds on the silence, and a name asked where it is answered");
}

/// The longest the prober waits for one connection a `latency` times, in
/// milliseconds: its own data, compiled in, read where it is so that a
/// change to it alone selects this test.
const CONNECTION_WAITED: &str = include_str!("../../../atomos-testd/data/connected-within-ms");

#[test]
fn a_latency_is_bounded_below_the_prober_s_wait_for_a_connection() {
    // Technique: boundary value, either way round. Oracle: atomos-testd,
    // which gives up on a connection after its `data/connected-within-ms`
    // (docs/boot/testd.md, `latency`): a `within` of that or more holds
    // wherever a connection is made, and turned round can never hold.
    let waited: u64 = CONNECTION_WAITED
        .trim_ascii()
        .parse()
        .expect("crates/atomos-testd/data/connected-within-ms holds a number");
    let latency = |within: &str, holds: &str| {
        format!("    latency: tcp/22\n    within: {within}\n    from: lan\n{holds}")
    };
    for within in [
        format!("{waited}ms"),
        format!("{}ms", waited + 1),
        "2s".to_owned(),
        "1min".to_owned(),
    ] {
        for holds in ["", "    holds: false\n"] {
            let block = latency(&within, holds);
            let refused = expect_invalid(&format!("tests:\n  - name: x\n{block}"));
            assert_eq!(refused.field, "tests.within", "{block}");
            assert!(
                refused
                    .problem
                    .contains("past the longest a connection is waited for"),
                "{block}: {refused:?}"
            );
            assert!(refused.remedy.contains("under 2s"), "{block}: {refused:?}");
        }
    }
    let under = format!("{}ms", waited - 1);
    on(
        "networks:\n  - name: lan\n    internet: none\n",
        &format!(
            "networks:\n  - network: lan\ntests:\n  - name: a\n{}  - name: b\n{}",
            latency(&under, ""),
            latency(&under, "    holds: false\n"),
        ),
    )
    .expect("a bound just under the wait, either way round");
}

/// Each of `refusals` -- the block of a test under `tests:`, the field
/// refused and what its problem says -- refused so.
fn refused_each(refusals: &[(String, &str, &str)]) {
    for (block, field, said) in refusals {
        let refused = expect_invalid(&format!("tests:\n  - name: x\n{block}"));
        assert_eq!(refused.field, *field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

/// A page from a network, as the request's refusals write it.
const PAGE: &str = "    http: http://sensor.example.org/calibration\n    from: lan\n";

/// Requirement M3.150, each refusal by its rule (the kinds' table in
/// docs/schema/README.md and rules.md's "One spelling per field"), by
/// equivalence partition: a field of the new forms beside a kind that does
/// not take it, and a field of another kind beside `journal`.
#[test]
fn a_field_of_the_new_forms_is_refused_beside_a_kind_that_does_not_take_it() {
    refused_each(&[
        (
            "    file: /a\n    json: $.a\n".to_owned(),
            "tests.json",
            "a field of another kind",
        ),
        (
            "    file: /a\n    method: PUT\n".to_owned(),
            "tests.method",
            "a field of another kind",
        ),
        (
            "    file: /a\n    body: a.json\n".to_owned(),
            "tests.body",
            "a field of another kind",
        ),
        (
            format!("{PAGE}    value: ok\n"),
            "tests.value",
            "a field of another kind",
        ),
        (
            "    port: tcp/443\n    valid_for: 30d\n    from: lan\n".to_owned(),
            "tests.valid_for",
            "a field of another kind",
        ),
        (
            "    unit: a.service\n    message_id: 39f53479d3a045ac8e11786248231fbf\n".to_owned(),
            "tests.message_id",
            "a field of another kind",
        ),
        (
            "    unit: a.service\n    severity: err\n".to_owned(),
            "tests.severity",
            "a field of another kind",
        ),
        (
            "    journal: a.service\n    severity: err\n    timeout: 5s\n".to_owned(),
            "tests.timeout",
            "a field of another kind",
        ),
        (
            "    journal: a.service\n    severity: err\n    from: lan\n".to_owned(),
            "tests.from",
            "a field of another kind",
        ),
    ]);
}

/// Requirement M3.150, a request's refusals by partition and boundary: a
/// method of RFC 9110's grammar in capitals, 32 letters at most; a body
/// only with a method whose request carries content (RFC 9110, section
/// 9.3) and only as a path on the build machine; a JSONPath query RFC 9535
/// reads, never beside `contains`; nothing of an answer's content beside
/// `HEAD`.
#[test]
fn a_request_is_refused_where_it_says_nothing_or_twice() {
    refused_each(&[
        (
            format!("{PAGE}    method: put\n"),
            "tests.method",
            "not a method a page is asked with",
        ),
        (
            format!("{PAGE}    method: P0ST\n"),
            "tests.method",
            "not a method a page is asked with",
        ),
        (
            format!("{PAGE}    method: -PUT\n"),
            "tests.method",
            "not a method a page is asked with",
        ),
        (
            format!("{PAGE}    method: {}\n", "A".repeat(33)),
            "tests.method",
            "not a method a page is asked with",
        ),
        (
            format!("{PAGE}    body: a.json\n"),
            "tests.body",
            "a body beside a method whose request carries none",
        ),
        (
            format!("{PAGE}    method: DELETE\n    body: a.json\n"),
            "tests.body",
            "a body beside a method whose request carries none",
        ),
        (
            format!("{PAGE}    method: PUT\n    body: ../a.json\n"),
            "tests.body",
            "not a file of the project",
        ),
        (
            format!("{PAGE}    method: PUT\n    body: /home/ada/a.json\n"),
            "tests.body",
            "not a file of the project",
        ),
        (
            format!("{PAGE}    method: PUT\n    body: ~/a.json\n"),
            "tests.body",
            "not a file of the project",
        ),
        (
            format!("{PAGE}    method: PUT\n    body: $HOME/a.json\n"),
            "tests.body",
            "not a file of the project",
        ),
        (
            format!("{PAGE}    method: PUT\n    body: tests/\n"),
            "tests.body",
            "not a file of the project",
        ),
        (
            format!("{PAGE}    method: PUT\n    body: \"\"\n"),
            "tests.body",
            "not a file of the project",
        ),
        (
            format!("{PAGE}    json: state\n"),
            "tests.json",
            "not a JSONPath query",
        ),
        (
            format!("{PAGE}    json: $.state\n    contains: ok\n"),
            "tests.contains",
            "a text beside a JSONPath query",
        ),
        (
            format!("{PAGE}    method: HEAD\n    json: $.state\n"),
            "tests.json",
            "what an answer to HEAD holds",
        ),
        (
            format!("{PAGE}    method: HEAD\n    contains: ok\n"),
            "tests.contains",
            "what an answer to HEAD holds",
        ),
    ]);
}

/// Requirement M3.150 (the prober asks what the line says, so a query it
/// would answer one way whatever the answer holds is refused at its line),
/// by equivalence partition of a pattern, RFC 9485's grammar the oracle: a
/// text that is no I-Regexp and a literal that is no string are refused,
/// saying the query, where the pattern begins and what an I-Regexp is,
/// asked either way (an I-Regexp is read: the test of what is written
/// right, below).
#[test]
fn a_query_whose_pattern_no_text_matches_is_refused_saying_what_is_allowed() {
    for (query, found) in [
        (
            "$.sensors[?match(@.name, 'hall-[')]",
            "at character 26: expected ",
        ),
        (
            "$.sensors[?search(@.name, 1)]",
            "at character 27: expected a string, an I-Regexp, found a number",
        ),
    ] {
        for holds in ["true", "false"] {
            let refused = expect_invalid(&format!(
                "tests:\n  - name: x\n{PAGE}    json: \"{query}\"\n    holds: {holds}\n"
            ));
            assert_eq!(refused.field, "tests.json");
            assert!(
                refused
                    .problem
                    .starts_with("a pattern of match() or search() that no text"),
                "{refused:?}"
            );
            assert!(
                refused.found.starts_with(&format!("{query:?}: {found}")),
                "{refused:?}"
            );
            assert!(
                refused.expected.contains("I-Regexp (RFC 9485)"),
                "{refused:?}"
            );
        }
    }
}

/// Requirement M3.150, a horizon of whole seconds, never turned round; a
/// journal's line said by one of its three, each of its form.
#[test]
fn a_horizon_and_a_journal_are_refused_where_they_say_nothing() {
    refused_each(&[
        (
            "    tls: wiki.example.org\n    valid_for: 30d\n    holds: false\n    from: lan\n"
                .to_owned(),
            "tests.holds",
            "a horizon of a certificate that is not to be trusted",
        ),
        (
            "    tls: wiki.example.org\n    valid_for: 500ms\n    from: lan\n".to_owned(),
            "tests.valid_for",
            "not a horizon a certificate is held to",
        ),
        (
            "    tls: wiki.example.org\n    valid_for: 1500ms\n    from: lan\n".to_owned(),
            "tests.valid_for",
            "not a horizon a certificate is held to",
        ),
        (
            "    journal: a.service\n".to_owned(),
            "tests.journal",
            "a unit's journal with no line to find in it",
        ),
        (
            "    journal: readings\n    severity: err\n".to_owned(),
            "tests.journal",
            "not a name of that kind",
        ),
        (
            "    journal: a.service\n    contains: \" \"\n".to_owned(),
            "tests.contains",
            "a line of the journal that every line holds",
        ),
        (
            "    journal: a.service\n    message_id: 39F53479D3A045AC8E11786248231FBF\n".to_owned(),
            "tests.message_id",
            "not a message's identifier",
        ),
        (
            "    journal: a.service\n    message_id: 39f53479d3a045ac8e11786248231fb\n".to_owned(),
            "tests.message_id",
            "not a message's identifier",
        ),
        (
            "    journal: a.service\n    severity: error\n".to_owned(),
            "tests.severity",
            "not a severity of the journal's",
        ),
    ]);
}

/// Requirement M3.150, the boundary of each new form that is written
/// right: every method of RFC 9110's own and a registered one with a
/// hyphen; a body beside each method that carries content; a horizon of a
/// second; a journal's line by each of its three and all of them -- every
/// one read where it stands, the file refused only for the networks it
/// does not declare.
#[test]
fn a_request_a_horizon_and_a_journal_written_right_are_read() {
    let tests = |block: &str| format!("tests:\n  - name: x\n{block}");
    for block in [
        format!("{PAGE}    method: GET\n"),
        format!("{PAGE}    method: OPTIONS\n    body: a.json\n"),
        format!("{PAGE}    method: POST\n    body: ./tests/a.json\n"),
        format!("{PAGE}    method: PATCH\n    body: tests/calibration/a.json\n"),
        format!("{PAGE}    method: VERSION-CONTROL\n"),
        format!("{PAGE}    method: HEAD\n    status: 204\n"),
        format!("{PAGE}    json: $.state\n    value: ok\n"),
        format!("{PAGE}    json: \"$.sensors[?match(@.name, 'hall-[0-9]+')]\"\n"),
        "    tls: wiki.example.org\n    valid_for: 1s\n    from: lan\n".to_owned(),
    ] {
        let read = alone(&tests(&block));
        assert!(
            matches!(read, Err(Error::Contradiction(_))),
            "{block}: {read:?}"
        );
    }
    for block in [
        "    journal: a.service\n    contains: started\n",
        "    journal: a.service\n    message_id: 39f53479d3a045ac8e11786248231fbf\n",
        "    journal: a.service\n    severity: emerg\n    holds: false\n",
        "    journal: a.service\n    severity: debug\n    contains: x\n    message_id: \
         39f53479d3a045ac8e11786248231fbf\n",
    ] {
        alone(&tests(block))
            .unwrap_or_else(|error| panic!("{block}: {}", atomos_error::said(&error)));
    }
}

/// The key each kind says it is written under is the key it is read from:
/// one of each of the 28 kinds, read as a person writes it (the kinds'
/// table in docs/schema/README.md the oracle).
#[test]
fn every_kind_says_the_key_it_is_written_under() {
    use atomos_config::schema::operator_tests::{Kind, Test};
    for (key, value) in [
        ("command", "[/bin/true]"),
        ("file", "/a"),
        ("directory", "/a"),
        ("mount", "/a"),
        ("unit", "a.service"),
        ("process", "a"),
        ("sysctl", "a.b"),
        ("kernel", "a"),
        ("user", "a"),
        ("group", "a"),
        ("package", "a"),
        ("link", "/a"),
        ("listening", "tcp/22"),
        ("memory", "1MiB"),
        ("disk", "/a"),
        ("port", "tcp/22"),
        ("route", "lan"),
        ("ping", "lan"),
        ("resolves", "a.example"),
        ("http", "http://a.example/"),
        ("tls", "a.example"),
        ("ntp", "lan"),
        ("dhcp", "any"),
        ("reachable", "[]"),
        ("encrypted", "tcp/443"),
        ("audit", "ssh"),
        ("latency", "tcp/22"),
        ("journal", "a.service"),
    ] {
        let test: Test = atomos_yaml::read(&format!("name: t\n{key}: {value}\n")).expect("a test");
        assert_eq!(test.kind().map(Kind::key), Some(key));
    }
}

#[test]
fn a_test_of_steps_is_written_as_its_checks_and_acts_one_an_item() {
    // Decision 0277 §3: each step a check written as a test is, but its
    // name, or one act -- a unit restarted, a disturbance by its word --
    // and a journal asked not to log a line before an act, never after
    // one. A machine upgraded is an act nothing builds yet (roadmap
    // M3.158), refused at its line.
    let steps = "tests:\n  - name: restarted\n    steps:\n\
         \x20     - journal: readings.service\n        severity: err\n        holds: false\n\
         \x20     - restart: readings.service\n\
         \x20     - unit: readings.service\n\
         \x20     - disturb: disk\n\
         \x20     - command: [/usr/bin/curl, -fsS, http://localhost/seed]\n        timeout: 30s\n\
         \x20     - journal: readings.service\n        contains: seeded\n        holds: true\n\
         \x20     - file: /srv/readings/seed\n        contains: seeded\n";
    let upgraded = steps.replace(
        "      - file: /srv/readings/seed",
        "      - upgrade: readings\n      - file: /srv/readings/seed",
    );
    let Err(Error::Unbuilt(refused)) = alone(&upgraded) else {
        panic!("an upgrade among the steps taken");
    };
    assert_eq!(
        (refused.field.as_str(), refused.location.line, refused.row),
        ("tests.steps.upgrade", 15, "M3.158")
    );
    let config = alone(steps).expect("steps, each as the page writes it");
    // Each check reads as the test it is: named by the test's name and its
    // place among the steps; the acts are no checks.
    let names: Vec<String> = config.tests[0]
        .checks()
        .iter()
        .map(|check| check.name.value.clone())
        .collect();
    assert_eq!(
        names,
        [
            "restarted/1",
            "restarted/3",
            "restarted/5",
            "restarted/6",
            "restarted/7"
        ]
    );
    // A test of one kind is its own check.
    let one = alone("tests:\n  - name: one\n    unit: a.service\n").expect("one kind");
    assert_eq!(one.tests[0].checks()[0].name.value, "one");
}

/// Requirement decision 0277 §3: partition of the invalid classes of a
/// test of steps, each refused at its field. Oracle: docs/schema/README.md.
#[test]
fn a_test_of_steps_says_each_step_and_nothing_of_a_check_beside_them() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        ("  - name: x\n    steps: []\n", "tests.steps", "no step"),
        (
            "  - name: x\n    file: /a\n    steps:\n      - file: /b\n",
            "tests.file",
            "a check written on a test of steps",
        ),
        (
            "  - name: x\n    timeout: 5s\n    steps:\n      - file: /b\n",
            "tests",
            "a check written on a test of steps",
        ),
        (
            "  - name: x\n    steps:\n      - holds: false\n",
            "tests.steps",
            "no kind and no act",
        ),
        (
            "  - name: x\n    steps:\n      - file: /a\n        unit: a.service\n",
            "tests.steps",
            "more than one kind or act",
        ),
        (
            "  - name: x\n    steps:\n      - restart: a.service\n        disturb: dhcp\n",
            "tests.steps",
            "more than one kind or act",
        ),
        (
            "  - name: x\n    steps:\n      - restart: a.service\n        unit: a.service\n",
            "tests.steps",
            "more than one kind or act",
        ),
        (
            "  - name: x\n    steps:\n      - restart: a.service\n        timeout: 5s\n      \
             - unit: a.service\n",
            "tests.steps",
            "a check's field beside an act",
        ),
        (
            "  - name: x\n    steps:\n      - restart: a.service\n      - disturb: dhcp\n",
            "tests.steps",
            "ask nothing",
        ),
        (
            "  - name: x\n    steps:\n      - restart: readings\n      - unit: a.service\n",
            "tests.steps.restart",
            "not a name",
        ),
        (
            "  - name: x\n    steps:\n      - disturb: lightning\n      - unit: a.service\n",
            "tests.steps.disturb",
            "not a disturbance",
        ),
        (
            "  - name: x\n    steps:\n      - upgrade: Readings_1\n      - unit: a.service\n",
            "tests.steps.upgrade",
            "not a name",
        ),
        (
            "  - name: x\n    steps:\n      - file: srv/a\n",
            "tests.steps.file",
            "not a path",
        ),
        (
            "  - name: x\n    steps:\n      - unit: a.service\n        contains: y\n",
            "tests.steps.contains",
            "another kind",
        ),
        (
            "  - name: x\n    steps:\n      - restart: a.service\n      - journal: a.service\n        \
             severity: err\n        holds: false\n",
            "tests.steps.holds",
            "asked not to be logged after an act",
        ),
        (
            "  - name: x\n    steps:\n      - command: [/bin/true]\n      - journal: a.service\n        \
             contains: done\n        holds: false\n",
            "tests.steps.holds",
            "asked not to be logged after an act",
        ),
        (
            "  - name: x\n    steps:\n      - command: [/usr/bin/journalctl, --boot]\n",
            "tests.steps.command",
            "reads the journal itself",
        ),
    ] {
        let refused = expect_invalid(&tests(block));
        assert_eq!(refused.field, field, "{block}: {refused:?}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

/// Requirement decision 0277 §3: partition of the invalid classes of a
/// test of steps beyond its shape -- a page that acts before a journal
/// asked not to log, files on the test of steps, an act beside a check's
/// field. Oracle: docs/schema/README.md.
#[test]
fn a_test_of_steps_refuses_what_its_acts_and_files_cannot_say() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        // A page asked with a method that changes what it reaches is an act.
        (
            "  - name: x\n    steps:\n      - http: http://gw.example.com/r\n        method: PUT\n        \
             from: lan\n      - journal: a.service\n        severity: err\n        holds: false\n",
            "tests.steps.holds",
            "asked not to be logged after an act",
        ),
        (
            "  - name: x\n    files:\n      - from: a\n        to: /srv/a\n    steps:\n      - file: \
             /srv/a\n",
            "tests.files",
            "a check written on a test of steps",
        ),
        // A step of nothing at all, said where the steps are.
        (
            "  - name: x\n    steps:\n      - {}\n",
            "tests.steps",
            "no kind and no act",
        ),
        (
            "  - name: x\n    steps:\n      - disturb: dhcp\n        holds: false\n",
            "tests.steps",
            "a check's field beside an act",
        ),
        (
            "  - name: x\n    steps:\n      - upgrade: gw\n        timeout: 5s\n",
            "tests.steps",
            "a check's field beside an act",
        ),
    ] {
        let refused = expect_invalid(&tests(block));
        assert_eq!(refused.field, field, "{block}: {refused:?}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

/// Requirement decision 0277 §3: partition, every valid word -- of what
/// every machine has, and of what a machine on no network has none of.
/// Oracle: the words `atomos test --leave-out` takes (the manual's "How a
/// machine is tested"), and the
/// refusal docs/schema/README.md lists.
#[test]
fn every_disturbance_a_step_names_is_a_word_leave_out_takes() {
    // The words a step disturbs by are the run's: each refused but these.
    // A machine alone is on no network, so of those that take a network's
    // away there is nothing to do: the step is refused at its word.
    let networked = ["provider", "air", "uplink", "dhcp", "routes", "dns"];
    for word in atomos_config::schema::operator_tests::steps::DISTURBANCES {
        let read = alone(&format!(
            "tests:\n  - name: x\n    steps:\n      - disturb: {word}\n      - unit: a.service\n"
        ));
        if networked.contains(&word) {
            let Err(Error::Contradiction(refused)) = read else {
                panic!("{word}: {read:?}");
            };
            assert_eq!(refused.primary.field, "tests.steps.disturb", "{word}");
            assert!(
                refused.problem.contains("nothing to take away"),
                "{word}: {refused:?}"
            );
        } else {
            read.unwrap_or_else(|refused| panic!("{word}: {refused:?}"));
        }
    }
}

/// Requirement decision 0277 §3: error guessing, a command that races the
/// journal. Oracle: the refusal docs/schema/README.md lists.
#[test]
fn a_command_that_reads_the_journal_itself_is_refused_and_steps_are_said() {
    let refused =
        expect_invalid("tests:\n  - name: t\n    command: [/usr/bin/journalctl, --boot]\n");
    assert_eq!(refused.field, "tests.command");
    assert!(
        refused.remedy.contains("write the test as `steps:`"),
        "{}",
        refused.remedy
    );
    let refused = expect_invalid(
        "tests:\n  - name: t\n    command: [/usr/bin/sh, -c, \"journalctl -u unbound.service | \
         grep -q rpz\"]\n",
    );
    assert_eq!(refused.problem, "a command that reads the journal itself");
    alone("tests:\n  - name: t\n    command: [/usr/bin/journalctl, --sync]\n")
        .expect("a command that writes the journal");
}

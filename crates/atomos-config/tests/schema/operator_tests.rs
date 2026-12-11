// SPDX-License-Identifier: Apache-2.0

//! The operator's tests (Q-186, Q-254): each kind and what it takes.

use atomos_config::error::Error;
use atomos_config::read;

use super::{expect_invalid_body, expect_unreadable, with_preamble};

#[test]
fn every_kind_of_test_is_written_as_the_page_writes_it() {
    let tests = |block: &str| format!("tests:\n{block}");
    read(
        "test.yaml",
        &with_preamble(&tests(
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
        )),
    )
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
        let refused = expect_invalid_body(&tests(block));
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
            "  - name: x\n    file: /a\n    dnssec: true\n",
            "tests.dnssec",
            "another kind",
        ),
        (
            "  - name: x\n    resolves: bogus.example\n    dnssec: true\n    holds: false\n    \
             from: lan\n",
            "tests.dnssec",
            "not to resolve",
        ),
    ] {
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn a_page_is_asked_for_by_its_url_with_a_status_a_text_and_a_time() {
    let tests = |block: &str| format!("tests:\n{block}");
    // Every field of it holds on its own: what is refused is the file as a
    // whole, which declares neither network.
    let whole = read(
        "test.yaml",
        &with_preamble(&tests(
            "  - name: up\n    http: https://wiki.example.org:8443/health?full\n    status: 204\n    \
             contains: ok\n    timeout: 30s\n    network: lan\n    from: dmz\n",
        )),
    );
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
        let refused = expect_invalid_body(&tests(block));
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
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
}

#[test]
fn what_answers_what_speaks_tls_and_what_an_auditor_finds_are_asked_as_written() {
    let tests = |block: &str| format!("tests:\n{block}");
    for (block, field, said) in [
        (
            "  - name: x\n    exposed: [tcp/443, 80]\n    from: lan\n",
            "tests.port",
            "not a port",
        ),
        (
            "  - name: x\n    exposed: []\n    from: lan\n    holds: false\n",
            "tests.exposed",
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
        let refused = expect_invalid_body(&tests(block));
        assert_eq!(refused.field, field, "{block}");
        assert!(refused.problem.contains(said), "{block}: {refused:?}");
    }
    // A TLS server on a port of its own, as `tls` names one.
    read(
        "test.yaml",
        &with_preamble(&format!(
            "networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n{}",
            tests("  - name: x\n    audit: gw.example.org:4460\n    from: lan\n")
        )),
    )
    .expect("an audit of the clock's key exchange");
}

#[test]
fn not_is_read_as_the_former_spelling_of_holds() {
    // Q-337: a test said whether its claim holds, turned round, as `not`;
    // `not: true` is `holds: false`, and `not: false` `holds: true`.
    for (written, holds) in [("true", false), ("false", true)] {
        let config = read(
            "test.yaml",
            &with_preamble(&format!(
                "tests:\n  - name: gone\n    file: /usr/sbin/telnetd\n    not: {written}\n"
            )),
        )
        .expect("the former spelling");
        let test = &config.tests[0];
        assert_eq!(test.negated(), !holds, "{written}");
        assert!(test.not.is_none(), "read, and taken out");
        assert_eq!(
            test.holds
                .as_ref()
                .map(|said| (said.value, said.defined.line())),
            Some((holds, 5)),
            "at the line it was written on"
        );
        let said: Vec<String> = atomos_config::caveats::derive(&config)
            .iter()
            .filter(|warning| warning.id() == "former-spelling")
            .map(|warning| warning.text.clone())
            .collect();
        assert_eq!(
            said,
            [format!(
                "tests.not, line 5: `not: {written}` is a former spelling, read as `holds: \
                 {holds}`; write that instead"
            )]
        );
    }
    let config = read(
        "test.yaml",
        &with_preamble("tests:\n  - name: gone\n    file: /usr/sbin/telnetd\n    holds: false\n"),
    )
    .expect("the spelling it is read as");
    assert!(config.tests[0].negated());
    assert_eq!(config.translated, []);
    let Err(Error::Contradiction(both)) = read(
        "test.yaml",
        &with_preamble(
            "tests:\n  - name: gone\n    file: /usr/sbin/telnetd\n    not: true\n    holds: false\n",
        ),
    ) else {
        panic!("both spellings refused");
    };
    assert_eq!(
        (
            (both.primary.field.as_str(), both.primary.location.line),
            (
                both.related[0].field.as_str(),
                both.related[0].location.line
            )
        ),
        (("tests.not", 5), ("tests.holds", 6))
    );
}

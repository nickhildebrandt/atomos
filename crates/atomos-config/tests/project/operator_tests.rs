// SPDX-License-Identifier: Apache-2.0

//! A project's tests: said of the project file and claimed by the machine
//! that asks them.

use super::{DESK, KIOSK, ROUTER, SERVER, office, office_testing};

#[test]
fn a_project_s_test_is_its_machine_s_said_of_the_project_file() {
    let machines = office_testing(
        "tests:\n  - name: no-telnet\n    on: gw\n    port: tcp/23\n    from: lan\n    holds: \
         false\n",
        &[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    )
    .expect("the office assembles");
    // The router's, asked as its own tests are; nobody else's.
    let claim = atomos_config::expectations::derive(&machines[0])
        .into_iter()
        .find(|claim| claim.id == "tests:no-telnet")
        .expect("the router's test");
    assert_eq!(
        (
            claim.origin.file(),
            claim.origin.field(),
            claim.origin.line()
        ),
        ("atomos.project.yaml: ".to_owned(), "tests.port", Some(26))
    );
    assert!(machines[1..].iter().all(|machine| machine.tests.is_empty()));
}

#[test]
fn a_project_s_test_is_refused_of_the_project_file() {
    let files = [
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ];
    let refused = |tests: &str| {
        office_testing(tests, &files)
            .expect_err("refused")
            .to_string()
    };
    // Of no machine, of one the project does not have.
    let none = refused("tests:\n  - name: t\n    port: tcp/23\n    from: lan\n");
    assert!(none.contains("a project's test of no machine"), "{none}");
    let unknown = refused("tests:\n  - name: t\n    on: nas\n    port: tcp/23\n    from: lan\n");
    assert!(
        unknown.contains("a machine the project does not have"),
        "{unknown}"
    );
    // What the machine refuses of it, it refuses at the project's line.
    let elsewhere = refused("tests:\n  - name: t\n    on: gw\n    port: tcp/23\n    from: dmz\n");
    assert!(
        elsewhere.contains("atomos.project.yaml") && elsewhere.contains("dmz"),
        "{elsewhere}"
    );
    // And a machine's own test names no machine.
    let own = office(&[
        (
            "gw",
            &format!("{ROUTER}tests:\n  - name: t\n    on: gw\n    file: /etc/hostname\n"),
        ),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect_err("refused")
    .to_string();
    assert!(
        own.contains("a machine named in a machine's own test"),
        "{own}"
    );
}

#[test]
fn a_project_s_test_asked_from_a_machine_is_that_machine_s_claim() {
    use atomos_config::expectations::Breaker;
    use atomos_test_answer::Outcome;
    use atomos_test_world::claim::Check;

    let machines = office_testing(
        "tests:\n  - name: gw-answers\n    on: gw\n    port: tcp/443\n    by: desk\n  - \
         name: files-named\n    resolves: files.office.example.com\n    address: \
         192.168.10.5\n    by: desk\n  - name: wiki-trusted\n    tls: \
         wiki.office.example.com\n    by: desk\n  - name: wiki-answers\n    http: \
         https://wiki.office.example.com:8443/status?full#top\n    status: 204\n    by: desk\n",
        &[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    )
    .expect("the office assembles");
    // The desk's, asked on it; nobody else's.
    let claims = atomos_config::expectations::derive(&machines[2]);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| {
                panic!(
                    "{id}: {:?}",
                    claims.iter().map(|c| &c.id).collect::<Vec<_>>()
                )
            })
    };
    let asked = |id: &str| {
        let Check::CommandSucceeds { argv } = &claim(id).check else {
            panic!("a command: {:?}", claim(id).check);
        };
        argv[3..].to_vec()
    };
    // A port of the router by its whole name, said of the project's line,
    // broken by what the desk sends to it dropped.
    let port = claim("tests:gw-answers");
    assert_eq!(
        (port.origin.file(), port.origin.field(), port.origin.line()),
        ("atomos.project.yaml: ".to_owned(), "tests.port", Some(26))
    );
    assert_eq!(
        asked("tests:gw-answers"),
        ["gw.office.example.com", "443", "10", "0"]
    );
    let Breaker::Commands {
        breaks, outcome, ..
    } = &port.breaker
    else {
        panic!("broken by commands: {:?}", port.breaker);
    };
    assert_eq!(*outcome, Outcome::Otherwise);
    assert!(breaks.contains("tcp dport 443 drop"), "{breaks}");
    assert_eq!(
        asked("tests:files-named"),
        ["files.office.example.com", "192.168.10.5", "10", "0"]
    );
    // A certificate, asked by the test daemon as the prober judges one,
    // rather than a script.
    let Check::CommandSucceeds { argv } = &claim("tests:wiki-trusted").check else {
        panic!("a command: {:?}", claim("tests:wiki-trusted").check);
    };
    assert_eq!(
        argv[..],
        [
            atomos_config::expectations::reading::TESTD,
            "ask-certificate",
            "wiki.office.example.com",
            "443",
            "10",
            "/etc/ssl/certs/ca-certificates.crt",
        ]
    );
    // A page, asked by the test daemon's own client rather than a script.
    let Check::CommandSucceeds { argv } = &claim("tests:wiki-answers").check else {
        panic!("a command: {:?}", claim("tests:wiki-answers").check);
    };
    assert_eq!(
        argv[..],
        [
            atomos_config::expectations::reading::TESTD,
            "ask-https",
            "wiki.office.example.com",
            "8443",
            "/status?full",
            "10",
            "204",
            "",
            "0"
        ]
    );
    for machine in [&machines[0], &machines[1], &machines[3]] {
        assert!(
            atomos_config::expectations::derive(machine)
                .iter()
                .all(|claim| !claim.id.starts_with("tests:")),
            "{}",
            machine.name.value
        );
    }
}

#[test]
fn a_project_s_test_turned_round_is_asked_so_and_broken_as_it_can_be() {
    use atomos_config::expectations::Breaker;
    use atomos_test_answer::Outcome;
    use atomos_test_world::claim::Check;

    let machines = office_testing(
        "tests:\n  - name: no-telnet\n    on: gw\n    port: tcp/23\n    by: desk\n    holds: \
         false\n  - name: no-files\n    resolves: files.office.example.com\n    by: desk\n    \
         holds: false\n  - name: not-there\n    resolves: files.office.example.com\n    address: \
         192.168.10.9\n    by: desk\n    holds: false\n  - name: untrusted\n    tls: \
         wiki.office.example.com\n    by: desk\n    holds: false\n  - name: queried\n    http: \
         https://wiki.office.example.com?full\n    by: desk\n",
        &[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    )
    .expect("the office assembles");
    let claims = atomos_config::expectations::derive(&machines[2]);
    let claim = |id: &str| {
        claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    let asked = |id: &str| {
        let Check::CommandSucceeds { argv } = &claim(id).check else {
            panic!("a command: {:?}", claim(id).check);
        };
        argv[3..].to_vec()
    };
    // A port to be closed: nothing here opens it, so nothing breaks it.
    assert_eq!(
        asked("tests:no-telnet"),
        ["gw.office.example.com", "23", "10", "1"]
    );
    assert!(
        matches!(claim("tests:no-telnet").breaker, Breaker::Unbreakable(..)),
        "{:?}",
        claim("tests:no-telnet").breaker
    );
    // A name not to be answered: pointed somewhere for a moment -- where
    // the test says, or where nothing is.
    for (id, at) in [
        ("tests:no-files", "192.0.2.53"),
        ("tests:not-there", "192.168.10.9"),
    ] {
        let Breaker::Commands {
            breaks, outcome, ..
        } = &claim(id).breaker
        else {
            panic!("{id}: {:?}", claim(id).breaker);
        };
        assert_eq!(*outcome, Outcome::Otherwise, "{id}");
        assert!(breaks.contains(at), "{id}: {breaks}");
    }
    // A certificate not to be trusted: none the test could make trusted.
    assert!(
        matches!(claim("tests:untrusted").breaker, Breaker::Unbreakable(..)),
        "{:?}",
        claim("tests:untrusted").breaker
    );
    // A page asked by its query alone is asked at the root, by the test
    // daemon's own client.
    let Check::CommandSucceeds { argv } = &claim("tests:queried").check else {
        panic!("a command: {:?}", claim("tests:queried").check);
    };
    assert_eq!(
        argv[1..5],
        ["ask-https", "wiki.office.example.com", "443", "/?full"]
    );
}

/// Requirement M3.150 (`tls` with `valid_for`, asked by a machine): the
/// horizon in seconds is handed to the test daemon that asks the
/// certificate, which holds one it judged trusted first to it; the oracle
/// the daemon's words, `ask-certificate --valid-for=SECONDS`.
#[test]
fn a_certificate_a_machine_asks_is_held_to_its_horizon_by_the_test_daemon() {
    use atomos_test_world::claim::Check;

    let machines = office_testing(
        "tests:\n  - name: wiki-lasts\n    tls: wiki.office.example.com:8443\n    valid_for: \
         30d\n    by: desk\n",
        &[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    )
    .expect("the office assembles");
    let claims = atomos_config::expectations::derive(&machines[2]);
    let Some(Check::CommandSucceeds { argv }) = claims
        .iter()
        .find(|claim| claim.id == "tests:wiki-lasts")
        .map(|claim| &claim.check)
    else {
        panic!("{claims:?}");
    };
    assert_eq!(
        argv[..],
        [
            atomos_config::expectations::reading::TESTD,
            "ask-certificate",
            "--valid-for",
            "2592000",
            "wiki.office.example.com",
            "8443",
            "10",
            "/etc/ssl/certs/ca-certificates.crt",
        ]
    );
}

#[test]
fn a_test_asked_from_a_machine_is_refused_what_no_client_asks() {
    let files = [
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ];
    let refused = |test: &str| {
        office_testing(
            &format!("tests:\n  - name: t\n    by: desk\n{test}"),
            &files,
        )
        .expect_err("refused")
        .to_string()
    };
    for (test, said) in [
        ("    port: tcp/22\n", "a port of no machine"),
        (
            "    on: gw\n    port: udp/53\n",
            "a port over UDP asked from a machine",
        ),
        (
            "    on: kiosk\n    port: tcp/22\n",
            "a class's port asked by its name",
        ),
        (
            "    http: http://wiki.office.example.com/\n",
            "a page in the clear asked from a machine",
        ),
        (
            "    on: gw\n    tls: wiki.office.example.com\n",
            "a machine named beside a kind that names what it asks",
        ),
        (
            "    ping: 192.168.10.1\n",
            "a kind a machine does not ask of another",
        ),
        (
            "    on: gw\n    port: tcp/22\n    network: lan\n",
            "a field of a test the prober asks, in one a machine asks",
        ),
        (
            "    http: https://wiki.office.example.com/\n    method: PUT\n    body: x.json\n",
            "a request of an application's, in a test a machine asks",
        ),
        (
            "    http: https://wiki.office.example.com/\n    method: DELETE\n",
            "a request of an application's, in a test a machine asks",
        ),
        (
            "    http: https://wiki.office.example.com/\n    json: $.state\n",
            "a request of an application's, in a test a machine asks",
        ),
        (
            "    journal: nginx.service\n    severity: err\n",
            "a field of another kind",
        ),
    ] {
        let refusal = refused(test);
        assert!(
            refusal.contains(said) && refusal.contains("atomos.project.yaml"),
            "{test}: {refusal}"
        );
    }
    // Its name is the asking machine's claim's, which the machine's own
    // file may have taken.
    let twice = office_testing(
        "tests:\n  - name: t\n    by: desk\n    on: gw\n    port: tcp/22\n",
        &[
            ("gw", ROUTER),
            ("files", SERVER),
            (
                "desk",
                &format!("{DESK}tests:\n  - name: t\n    file: /etc/hostname\n"),
            ),
            ("kiosk", KIOSK),
        ],
    )
    .expect_err("refused")
    .to_string();
    assert!(
        twice.contains("the same test name twice") && twice.contains("atomos.project.yaml"),
        "{twice}"
    );
}

#[test]
fn a_project_s_test_another_machine_asks_places_no_file() {
    // Roadmap M3.151, decision 0277 §4: a file is placed on the machine whose
    // daemon asks the test, just before it asks; this one the desk asks, at a
    // moment the machine it is of does not know. Equivalence partition: a
    // test asked by a machine, with files.
    let refused = office_testing(
        "tests:\n  - name: wiki-trusted\n    tls: wiki.office.example.com\n    by: desk\n    \
         files:\n      - from: page.html\n        to: /srv/www/index.html\n",
        &[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ],
    )
    .expect_err("refused")
    .to_string();
    assert!(
        refused.contains("files placed for a test another machine asks"),
        "{refused}"
    );
}

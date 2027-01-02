// SPDX-License-Identifier: Apache-2.0

//! A program run as a native service of the operator's own (M3.22): what
//! the block refuses on its own terms and against the rest of the file, the
//! openings it makes, what a build decides for it without a line saying so,
//! and the claims it derives -- each of the last shown where it holds and
//! where it does not.

mod common;

use std::fmt::Write as _;

use atomos_config::expectations::{Argv, Breaker, Check, Level, Stopped, derive};
use atomos_config::openings::{Of, openings};
use atomos_config::protocols::{Assignment, CATALOGUE, Family, Judgement, Spoken};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{Port, Protocol};
use atomos_config::schema::secret_floor::SecretField;
use atomos_test_world::answer::Outcome;

use common::claims::{claim, held_under_its_ceiling};
use common::projects::on;
use common::refusals::{expect_contradiction, expect_contradiction_on, expect_invalid_on};

/// The project's two networks the test laptop is on: home, behind somebody
/// else's router (Q-332), and the lab beside it.
const NETWORKS: &str = "networks:\n  - name: home\n    internet: outbound\n    range: \
                        192.168.1.0/24\n  - name: lab\n    range: 192.168.30.0/24\n    internet: \
                        none\n";

/// The test laptop on both: the release page reached from home alone.
const HOME: &str = "networks:\n  - network: home\n  - network: lab\n    address: 192.168.30.5\n";

/// The release page, as Q-332 asks for it.
const RELEASES: &str = "services:\n  - name: releases\n    package: nginx\n    command: \
                        [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, \"daemon \
                        off;\"]\n    speaks: [http]\n    reachable_from: [home]\n    reads: \
                        [/srv/work/releases]\n";

/// The machine at home with `services` -- a block, as the file writes it.
fn at_home(services: &str) -> String {
    format!("{HOME}{services}")
}

/// The machine at home, its file `source`, accepted.
fn accepted_at_home(source: &str) -> Config {
    on(NETWORKS, source).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// The machine at home, its file `source`, refused for one field.
fn refused_at_home(source: &str) -> atomos_config::error::Invalid {
    expect_invalid_on(NETWORKS, source)
}

/// The machine at home, its file `source`, refused as a whole.
fn contradicted_at_home(source: &str) -> atomos_config::error::Contradiction {
    expect_contradiction_on(NETWORKS, source)
}

/// What the machine at home, its file `source`, is asked.
fn claims_at_home(source: &str) -> Vec<atomos_config::expectations::Expectation> {
    common::claims::claims_on(NETWORKS, source)
}

/// One service, `releases`, with `fields` after its name.
fn one(fields: &str) -> String {
    at_home(&format!("services:\n  - name: releases\n{fields}"))
}

/// A command that is one, for a case about something else.
const COMMAND: &str = "    command: [/usr/sbin/nginx]\n";

// --- level one ---------------------------------------------------------

#[test]
fn the_release_page_is_accepted_at_home() {
    let config = accepted_at_home(&at_home(RELEASES));
    let service = &config.services[0];
    assert_eq!(service.unit(), "releases.service");
    assert!(service.binds_privileged());
    assert_eq!(
        service.ports().map(|(port, _)| port).collect::<Vec<_>>(),
        [Port::tcp(80)]
    );
    // A service that answers on no port and reads nothing is one too.
    let quiet = accepted_at_home(&one(COMMAND));
    assert!(!quiet.services[0].binds_privileged());
}

#[test]
fn a_name_is_a_name_and_none_of_atomos_s_own() {
    for (name, problem) in [
        ("Releases", "not a name"),
        ("releases_page", "not a name"),
        ("atomos-web", "a name atomos's own units have"),
    ] {
        let refused = refused_at_home(&at_home(&format!("services:\n  - name: {name}\n{COMMAND}")));
        assert_eq!(refused.field, "services.name", "{name}");
        assert_eq!(refused.problem, problem, "{name}");
    }
    let refused = refused_at_home(&at_home(&format!(
        "services:\n  - name: web\n{COMMAND}  - name: web\n{COMMAND}"
    )));
    assert_eq!(refused.problem, "the same service twice");
    assert_eq!(refused.location.line, 8);
    // A name of AppArmor's directories or the kernel's own is the
    // service's too: no profile of an operator's service is laid under
    // /etc/apparmor.d, as none is enforced (the block enforcedonly).
    for name in ["abi", "local", "unconfined", "local-web", "cachet"] {
        assert_eq!(
            accepted_at_home(&at_home(&format!("services:\n  - name: {name}\n{COMMAND}"))).services
                [0]
            .name
            .value,
            name
        );
    }
}

#[test]
fn a_package_is_a_debian_package_s_name() {
    let refused = refused_at_home(&one(&format!("    package: Nginx\n{COMMAND}")));
    assert_eq!(refused.field, "services.package");
    assert_eq!(refused.problem, "not a Debian package name");
}

#[test]
fn a_command_is_a_program_by_its_absolute_path() {
    for command in ["[nginx, -g, \"daemon off;\"]", "/usr/sbin/nginx", "[]"] {
        let said = on(NETWORKS, &one(&format!("    command: {command}\n")))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("a program to run"), "{command}: {said}");
    }
}

/// Verifies: R18.7. Technique: partition. Oracle: specification.
///
/// A service's package is a package the image carries as its `packages`
/// are: one that ships a sound server other than PipeWire is refused at
/// the service's `package`, with the one sound stack and what serves its
/// programs instead; PipeWire's own layer is not.
#[test]
fn a_service_s_package_of_a_second_sound_server_is_refused_where_it_is_written() {
    let refused = refused_at_home(&one(
        "    package: jackd2\n    command: [/usr/bin/jackd, -d, alsa]\n",
    ));
    assert_eq!(refused.field, "services.package");
    assert_eq!(refused.problem, "a second sound server: JACK's server");
    assert_eq!(refused.found, "\"jackd2\"");
    assert_eq!(refused.location.line, 7);
    for part in ["Q-593", "R18.7", "pipewire-jack"] {
        assert!(
            format!("{} {}", refused.expected, refused.remedy).contains(part),
            "{part}: {refused}"
        );
    }
    accepted_at_home(&one(
        "    package: pipewire-jack\n    command: [/usr/bin/pw-jack, /usr/bin/true]\n",
    ));
}

#[test]
fn no_service_runs_a_postgresql_server_and_cloudnativepg_is_said() {
    // One way for one function (Q-362): PostgreSQL runs through
    // CloudNativePG in k3s alone. The server, by any path, and each program
    // that starts it are refused where the command is written, the decision
    // and its successor said.
    for program in [
        "/usr/lib/postgresql/17/bin/postgres",
        "/usr/local/bin/postgres",
        "/usr/lib/postgresql/17/bin/postmaster",
        "/usr/lib/postgresql/17/bin/pg_ctl",
        "/usr/bin/pg_ctlcluster",
        "/usr/bin/pg_createcluster",
    ] {
        let refused = refused_at_home(&one(&format!(
            "    package: postgresql-17\n    command: [{program}, -D, /srv/db]\n"
        )));
        assert_eq!(refused.field, "services.command", "{program}");
        assert_eq!(refused.problem, "a PostgreSQL server run natively");
        assert_eq!(refused.found, program);
        assert_eq!(refused.location.line, 8, "{program}");
        for part in [
            "CloudNativePG in k3s",
            "Q-362",
            "M5.9",
            "Take the service out",
        ] {
            assert!(refused.remedy.contains(part), "{part}: {}", refused.remedy);
        }
    }
    // A PostgreSQL package nothing starts stays a package, and a program
    // that only names the server among its arguments is no server.
    accepted_at_home(&one(
        "    package: postgresql-client-17\n    command: [/usr/bin/pg_isready, -U, postgres]\n",
    ));
    accepted_at_home(&at_home("packages:\n  - postgresql-17\n"));
}

/// Verifies: REQ-SERVICES-1, REQ-SERVICES-2, REQ-SERVICES-3. Technique:
/// partition. Oracle: specification.
///
/// Each kind of entry in one service -- a protocol of the catalogue, one
/// moved, one of two transports moved, software the catalogue does not
/// describe -- read into the ports their standards and the entries give,
/// in the order written.
#[test]
fn what_it_speaks_is_read_into_the_ports_its_protocols_give() {
    let config = accepted_at_home(&one(&format!(
        "{COMMAND}    speaks: [http, https/8443, dns/5353, tcp/7777]\n    reachable_from: [home]\n"
    )));
    assert_eq!(
        config.services[0]
            .ports()
            .map(|(port, _)| port)
            .collect::<Vec<_>>(),
        [
            Port::tcp(80),
            Port::tcp(8443),
            Port::udp(5353),
            Port::tcp(5353),
            Port::tcp(7777)
        ]
    );
}

/// Verifies: REQ-SERVICES-11. Technique: partition. Oracle: specification.
///
/// Each class of what is no entry, refused at its own line by the reader,
/// saying what to write: a port the other way round, a word the catalogue
/// does not know, a near miss, the standard port written, a protocol with
/// no port of its own without one, a number, and a value of another kind.
#[test]
fn what_is_no_entry_of_speaks_is_refused_at_its_line_saying_what_to_write() {
    for (written, said) in [
        ("80/tcp", "80/tcp"),
        ("ftp", "\"ftp\" is no application protocol atomos knows"),
        ("htps", "did you mean `https`?"),
        ("https/443", "write https alone"),
        ("administration", "administration/<port>"),
        ("80", "80 is a number and no protocol"),
        ("true", "an application protocol of atomos's catalogue"),
    ] {
        let said_now = on(
            NETWORKS,
            &one(&format!(
                "{COMMAND}    speaks: [{written}]\n    reachable_from: [home]\n"
            )),
        )
        .expect_err("refused")
        .to_string();
        assert!(said_now.contains(said), "{written}: {said_now}");
        assert!(
            said_now.contains(":8:"),
            "{written}: at its line: {said_now}"
        );
    }
}

/// Verifies: REQ-SERVICES-17. Technique: partition. Oracle: specification.
///
/// A port answers one program once: the same entry twice, two entries that
/// come to one port, refused at the second as what each is; the same
/// number over another transport is another port. And what it speaks and
/// the networks that reach it come together or not at all.
#[test]
fn what_it_speaks_names_no_port_twice_and_is_reached_from_a_network() {
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    speaks: [http, http]\n    reachable_from: [home]\n"
    )));
    assert_eq!(
        (
            refused.problem.as_str(),
            refused.found.as_str(),
            refused.location.line
        ),
        ("the same protocol twice", "\"http\"", 8)
    );
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    speaks: [https, tcp/443]\n    reachable_from: [home]\n"
    )));
    assert_eq!(
        (
            refused.field.as_str(),
            refused.problem.as_str(),
            refused.found.as_str()
        ),
        ("services.speaks", "the same port twice", "\"tcp/443\"")
    );
    assert!(
        refused
            .remedy
            .starts_with("https answers on tcp/443 already, at line 8"),
        "{}",
        refused.remedy
    );
    accepted_at_home(&one(&format!(
        "{COMMAND}    speaks: [https, http3]\n    reachable_from: [home]\n"
    )));
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    speaks: [http]\n    reachable_from: [home, home]\n"
    )));
    assert_eq!(refused.problem, "the same network twice");
    let refused = refused_at_home(&one(&format!("{COMMAND}    speaks: [http]\n")));
    assert_eq!(
        (refused.field.as_str(), refused.problem.as_str()),
        ("services.speaks", "a protocol no network reaches")
    );
    let refused = refused_at_home(&one(&format!("{COMMAND}    reachable_from: [home]\n")));
    assert_eq!(
        (refused.field.as_str(), refused.problem.as_str()),
        ("services.reachable_from", "a network that reaches nothing")
    );
}

/// Verifies: REQ-SERVICES-12. Technique: partition. Oracle: specification.
///
/// Services, never ports (Q-336), and nothing translated before 1.0
/// (decision 0082): a service's `ports` refused at its key,
/// whatever it holds -- a list, an empty one, a bare text.
#[test]
fn a_service_s_ports_are_no_key_and_q_336_and_decision_0082_are_said() {
    for ports in ["[tcp/80]", "[]", "tcp/80"] {
        let said = on(
            NETWORKS,
            &one(&format!(
                "{COMMAND}    ports: {ports}\n    reachable_from: [home]\n"
            )),
        )
        .expect_err("refused")
        .to_string();
        for part in [
            "a service's ports is no key any more",
            "Q-336",
            "decision 0082",
            "speaks",
        ] {
            assert!(said.contains(part), "{ports}: {part}: {said}");
        }
        assert!(said.contains(":8:"), "{ports}: at its line: {said}");
    }
}

#[test]
fn what_it_reads_is_data_and_not_what_every_service_reads_already() {
    for (read, problem) in [
        ("srv/releases", "not a usable absolute path"),
        ("/", "the whole file system"),
        ("\"/srv/my releases\"", "a path with whitespace in it"),
        ("/etc/releases", "a path under /etc"),
        ("/usr", "a path under /usr"),
        ("/home/nick/releases", "a path under /home"),
        ("/run/releases", "a path under /run"),
        ("/var/tmp/releases", "a path under /var/tmp"),
    ] {
        let refused = refused_at_home(&one(&format!("{COMMAND}    reads: [{read}]\n")));
        assert_eq!(refused.field, "services.reads", "{read}");
        assert_eq!(refused.problem, problem, "{read}");
    }
    // A tree's own name is no prefix of a path beside it.
    accepted_at_home(&one(&format!(
        "{COMMAND}    reads: [/etcetera, /usrdata]\n"
    )));
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    reads: [/srv/releases, /srv/releases]\n"
    )));
    assert_eq!(refused.problem, "the same path twice");
    // What says why /etc is refused says what /etc is.
    let refused = refused_at_home(&one(&format!("{COMMAND}    reads: [/etc/releases]\n")));
    assert!(
        refused.remedy.contains("every service reads already"),
        "{}",
        refused.remedy
    );
}

#[test]
fn a_field_the_block_does_not_have_is_refused() {
    let said = on(NETWORKS, &one("    run: [/usr/sbin/nginx]\n"))
        .expect_err("refused")
        .to_string();
    assert!(said.contains("run"), "{said}");
}

// --- level two ---------------------------------------------------------

#[test]
fn a_service_is_reached_from_a_declared_inward_network_alone() {
    let refused = contradicted_at_home(&one(&format!(
        "{COMMAND}    speaks: [http]\n    reachable_from: [guests]\n"
    )));
    assert_eq!(refused.primary.field, "services.reachable_from");
    assert!(
        refused.problem.contains("which is not declared"),
        "{}",
        refused.problem
    );
    assert_eq!(refused.remedy, "the declared networks are: home, lab");
    // A name a letter off a declared one is offered it first
    // (D-20261225-0413-6), as a machine's `- network:` is.
    let refused = contradicted_at_home(&one(&format!(
        "{COMMAND}    speaks: [http]\n    reachable_from: [hme]\n"
    )));
    assert_eq!(
        refused.remedy,
        "did you mean `home`? the declared networks are: home, lab"
    );
    let refused = expect_contradiction(
        "services:\n  - name: releases\n    command: [/usr/sbin/nginx]\n    speaks: [http]\n    \
         reachable_from: [home]\n",
    );
    assert!(
        refused.remedy.contains("no networks are declared at all"),
        "{}",
        refused.remedy
    );
    // The internet reaches a service like any other network (Q-336).
    let exposed = "networks:\n  - network: uplink\nservices:\n  - name: releases\n    command: \
                   [/usr/sbin/nginx]\n    speaks: [https]\n    reachable_from: [uplink]\n";
    let public = on(
        "networks:\n  - name: uplink\n    internet: exposed\n",
        exposed,
    )
    .expect("a public service is ordinary");
    assert_eq!(public.services[0].reachable_from[0].value, "uplink");
}

/// The line `releases`' protocol is written on in `at_home(RELEASES)`.
const PORT_LINE: u64 = 9;

/// Verifies: REQ-RESOURCE-22 (a port the machine's for one service, as the
/// overlap model judges two ports declared alone). Technique: scenario,
/// the same protocol moved and the same number over another transport
/// among its alternatives. Oracle: specification (a service binds its port
/// on every address of both families).
#[test]
fn a_port_is_the_machine_s_for_one_service_alone() {
    let second = format!(
        "{RELEASES}  - name: mirror\n    command: [/usr/sbin/nginx]\n    speaks: [http]\n    \
         reachable_from: [lab]\n"
    );
    let refused = contradicted_at_home(&at_home(&second));
    assert_eq!(refused.primary.field, "services.speaks");
    assert_eq!(refused.related[0].field, "services.speaks");
    assert_eq!(refused.related[0].location.line, PORT_LINE);
    // Said by the conflict of the two services' claims on the port, with
    // its why-path and its ways out.
    for said in [
        "the service releases",
        "the service mirror",
        " both claim listen:",
        " -- why: ",
    ] {
        assert!(
            refused.problem.contains(said),
            "{said}: {}",
            refused.problem
        );
    }
    assert!(
        refused.remedy.contains("ways out: give the addition up"),
        "{}",
        refused.remedy
    );
    // The same protocol moved, and the same number over another
    // transport, are other ports.
    for moved in ["http/8080", "udp/80"] {
        accepted_at_home(&at_home(&second.replace(
            "speaks: [http]\n    reachable_from: [lab]",
            &format!("speaks: [{moved}]\n    reachable_from: [lab]"),
        )));
    }
}

/// Verifies: REQ-RESOURCE-22 (a service's port against atomos's own
/// openings: SSH, a served network's resolver, a `WireGuard` access).
/// Technique: scenario. Oracle: specification (one program binds a port on
/// every address the machine has).
#[test]
fn a_port_atomos_answers_on_itself_is_not_a_service_s() {
    // SSH, on another network than the service: one program binds a port on
    // every address the machine has.
    let ssh = format!(
        "{}users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [lab]\n  users:\n    - user: nick\n      \
         keys: [generate]\n",
        one(&format!(
            "{COMMAND}    speaks: [ssh]\n    reachable_from: [home]\n"
        ))
    );
    let refused = contradicted_at_home(&ssh);
    assert_eq!(refused.related[0].field, "ssh.reachable_from");
    assert!(
        refused.problem.contains("ssh, which"),
        "{}",
        refused.problem
    );

    // The resolver of a network the machine serves.
    let lan = |domain: &str| {
        format!(
            "domain: {domain}\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
             10\n"
        )
    };
    let resolver = "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                    provider\nservices:\n  - name: names\n    command: [/usr/sbin/unbound]\n    \
                    speaks: [dns]\n    reachable_from: [lan]\n";
    let refused = expect_contradiction_on(&lan("home.arpa"), resolver);
    assert_eq!(refused.related[0].field, "networks.role");

    // A WireGuard access, which the exposed network reaches.
    let tunnelled = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                     name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      peers:\n        - \
                     name: phone\n          address: 10.99.0.2\n          key: \
                     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
    let tunnel = "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\ndns:\n  \
                  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nservices:\n  \
                  - name: beacon\n    command: [/usr/bin/beacon]\n    speaks: [wireguard]\n    \
                  reachable_from: [vpn]\n";
    let refused = expect_contradiction_on(tunnelled, tunnel);
    // The tunnel is the project's network's, said at its line there.
    assert_eq!(
        (
            refused.related[0].qualified_field().as_str(),
            refused.related[0].location.line
        ),
        ("atomos.project.yaml: networks.name", 5)
    );
}

/// Verifies: REQ-RESOURCE-22 (a service's port against a site link's).
/// Technique: scenario. Oracle: specification (one program binds a port on
/// every address the machine has).
#[test]
fn a_port_a_link_of_the_project_answers_on_is_not_a_service_s() {
    // A link is the project's: no line of the machine's file to name. Its
    // port is the one `ber-ham` leads to, udp/64505.
    let source = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                  timezone: Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: exposed\n  - name: uplink-ham\n    internet: \
                  exposed\n  - name: lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: \
                  lan-ham\n    range: 192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: \
                  gw-berlin\n    instances: one\n  - name: gw-hamburg\n    instances: one\nlinks:\n  \
                  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n    networks: [lan-ber, \
                  lan-ham]\n";
    let router = |lan: &str, uplink: &str, services: &str| {
        format!(
            "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
             consumer\n    address: dhcp\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
             unlock: passphrase\n{services}"
        )
    };
    let files = [
        router(
            "lan-ber",
            "uplink-ber",
            "services:\n  - name: beacon\n    command: [/usr/bin/beacon]\n    speaks: \
             [udp/64505]\n    reachable_from: [lan-ber]\n",
        ),
        router("lan-ham", "uplink-ham", ""),
    ];
    let texts: Vec<&str> = files.iter().map(String::as_str).collect();
    let said = atomos_config::recommended::every(source, &texts)
        .expect_err("refused")
        .to_string();
    assert!(
        said.contains("the service beacon and WireGuard link ber-ham to gw-hamburg both claim"),
        "{said}"
    );
}

#[test]
fn the_package_is_said_in_one_place() {
    let refused = contradicted_at_home(&format!("{}packages: [nginx]\n", at_home(RELEASES)));
    assert_eq!(refused.primary.field, "services.package");
    assert_eq!(refused.related[0].field, "packages");
    // Another package beside it is no contradiction.
    accepted_at_home(&format!("{}packages: [curl]\n", at_home(RELEASES)));
}

#[test]
fn a_service_is_named_as_no_account_the_machine_has() {
    // One the file declares, and one Debian makes: the service would run
    // as it, rather than as an account of its own.
    let declared = format!(
        "{}users:\n  - name: releases\n    service: false\n",
        at_home(RELEASES)
    );
    let refused = contradicted_at_home(&declared);
    assert_eq!(refused.primary.field, "services.name");
    assert_eq!(refused.related[0].field, "users.name");
    let debian = at_home(&RELEASES.replace("name: releases", "name: www-data"));
    let refused = contradicted_at_home(&debian);
    assert_eq!(refused.primary.field, "services.name");
    assert_eq!(refused.related.len(), 0, "{:?}", refused.related);
    // A group alone, a device's: the account's group of its name would be
    // that group, and its members the service's peers.
    let group = at_home(&RELEASES.replace("name: releases", "name: dialout"));
    let refused = contradicted_at_home(&group);
    assert_eq!(refused.primary.field, "services.name");
    assert!(
        refused.problem.contains("an account or a group"),
        "{}",
        refused.problem
    );
}

/// Requirement: decision 0094 with §12b -- a service's name becomes its
/// account's, and its state directory is its alone. Technique: boundary
/// (32 characters and 33, an account's longest) and partition over the
/// image's and atomos's own places under /var/lib (the place itself, one
/// that holds another, one beside them) -- a state place's, the image's,
/// one a unit makes again at each start (`colord`), and a module's own
/// service's dataset (`postgresql`). Oracle: useradd's limit, and the
/// state model's lists of every state directory.
#[test]
fn a_service_s_name_is_an_account_s_and_its_directory_no_system_s() {
    let named = |name: &str| at_home(&RELEASES.replace("name: releases", &format!("name: {name}")));
    let longest = format!("a{}", "b".repeat(31));
    accepted_at_home(&named(&longest));
    let refused = refused_at_home(&named(&format!("{longest}c")));
    assert_eq!(refused.field, "services.name");
    assert_eq!(refused.problem, "not a name");
    for (name, system) in [
        ("kea", "/var/lib/kea"),
        ("dpkg", "/var/lib/dpkg"),
        ("systemd", "/var/lib/systemd/timesync"),
        ("private", "/var/lib/private"),
        ("colord", "/var/lib/colord"),
        ("postgresql", "/var/lib/postgresql"),
    ] {
        let refused = refused_at_home(&named(name));
        assert_eq!(refused.field, "services.name", "{name}");
        assert_eq!(refused.location.line, 6, "{name}");
        assert_eq!(
            refused.problem,
            format!("a state directory, /var/lib/{name}, at the image's or atomos's own {system}")
        );
    }
    // Beside them, a name of its own.
    accepted_at_home(&named("kea-reports"));
}

/// Requirement M3.22 with decision 0094: a service's state directory is
/// checked against the very list the machine's datasets are made from
/// ([`Config::kept`]) -- every place in it, a second service's among them,
/// is a directory the service's may not meet, and the service's own alone
/// is not -- and every dataset atomos mounts is one the configuration
/// declares or one of that list. Technique: breaker -- a second service,
/// whose directory is in the first's list -- over a machine with a pool
/// and one without. Oracle: [`Config::datasets`], as the storage module
/// mounts them.
#[test]
fn a_service_s_directory_is_checked_against_the_list_the_datasets_are_made_from() {
    let two = format!("{RELEASES}  - name: store\n    command: [/usr/bin/true]\n");
    for source in [format!("{POOL}{}", at_home(&two)), at_home(&two)] {
        let config = accepted_at_home(&source);
        let beside = config.state_directories_beside("releases");
        assert!(
            beside.iter().any(|kept| kept == "/var/lib/store"),
            "{beside:?}"
        );
        assert!(
            !beside.iter().any(|kept| kept == "/var/lib/releases"),
            "{beside:?}"
        );
        for kept in config.kept() {
            let path = kept.path().into_owned();
            assert!(
                path == "/var/lib/releases" || beside.contains(&path),
                "{path}: {beside:?}"
            );
        }
        let declared: Vec<String> = config.mounted().into_iter().map(|one| one.path).collect();
        let kept: Vec<_> = config
            .kept()
            .into_iter()
            .map(atomos_config::schema::storage::Kept::path)
            .collect();
        for dataset in config.datasets() {
            assert!(
                declared.contains(&dataset.path.to_string()) || kept.contains(&dataset.path),
                "{} at {}",
                dataset.name,
                dataset.path
            );
        }
    }
}

// --- openings and decisions -------------------------------------------

#[test]
fn each_port_is_opened_on_each_network_it_is_reached_from_and_on_no_other() {
    let config = accepted_at_home(&at_home(RELEASES));
    let opened: Vec<_> = openings(&config)
        .into_iter()
        .filter(|opening| *opening.of() == Of::Service("releases".to_owned()))
        .collect();
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert_eq!(opened[0].network(), "home");
    assert_eq!(
        (opened[0].protocol(), opened[0].port()),
        (Protocol::Tcp, 80)
    );
    assert_eq!(
        opened[0].because(),
        "service releases (http), which this file asked for"
    );
    // Accepted from home's own subnet alone, as every opening on a network
    // the internet is behind is.
    assert_eq!(
        atomos_config::openings::within(&config, "home").as_deref(),
        Some("192.168.1.0/24")
    );
}

#[test]
fn what_a_service_runs_as_is_said_among_the_build_s_decisions() {
    let decided = atomos_config::decisions::derive(&accepted_at_home(&at_home(RELEASES)));
    let service = decided
        .iter()
        .find(|decision| decision.about == "service")
        .expect("a decision about the service");
    assert_eq!(
        service.decided,
        "releases runs as an account of its own, releases, under atomos's baseline, granted the \
         one capability that binds a port below 1024; the units nginx enables do not start"
    );
    assert!(service.because.contains("line 6"), "{}", service.because);
    assert!(
        service
            .because
            .contains("a user of the moment would leave it"),
        "{}",
        service.because
    );
    assert!(service.because.contains("tcp/80"), "{}", service.because);
    let decided = atomos_config::decisions::derive(&accepted_at_home(&one(&format!(
        "{COMMAND}    speaks: [http/8080]\n    reachable_from: [home]\n"
    ))));
    let service = decided
        .iter()
        .find(|decision| decision.about == "service")
        .expect("a decision about the service");
    assert_eq!(
        service.decided,
        "releases runs as an account of its own, releases, under atomos's baseline"
    );
}

// --- claims ------------------------------------------------------------

#[test]
fn a_service_is_claimed_enabled_running_its_program_and_confined() {
    let claims = claims_at_home(&at_home(RELEASES));
    let enabled = claim(&claims, "services:enabled/releases");
    assert_eq!(enabled.level, Level::Two);
    assert_eq!(enabled.origin.field(), "services.name");
    let Check::CommandSucceeds { argv } = &enabled.check else {
        panic!("{enabled:?}");
    };
    assert!(
        argv[2].contains("systemctl is-enabled 'releases.service'"),
        "{argv:?}"
    );
    assert!(
        matches!(&enabled.breaker, Breaker::Commands { breaks, outcome: Outcome::Otherwise, .. }
        if breaks == "systemctl disable --quiet 'releases.service'")
    );

    let running = claim(&claims, "services:running/releases");
    assert_eq!(running.level, Level::Three);
    // Read of its manager, once an ask, as `steady` reads it.
    assert_eq!(
        running.check,
        Check::UnitActive {
            unit: "releases.service".to_owned()
        }
    );
    // Stopped, held stopped while it is asked, and started again.
    assert_eq!(
        running.breaker,
        Breaker::Stopped(Stopped::units(["releases.service"], Outcome::Otherwise))
    );

    let command = claim(&claims, "services:command/releases");
    assert_eq!(command.origin.field(), "services.command");
    assert!(
        matches!(&command.check, Check::CommandOutputContains { needle, .. }
        if needle == "path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -e stderr -c \
                     /etc/releases/nginx.conf -g daemon off; ;")
    );
    assert!(
        matches!(&command.breaker, Breaker::Commands { breaks, outcome: Outcome::Otherwise, .. }
        if breaks.contains("ExecStart=/bin/true"))
    );

    let confined = claim(&claims, "services:confined/releases");
    assert_eq!(confined.level, Level::Three);
    // Under the ceiling its unit says, which the unit builder derived.
    assert!(held_under_its_ceiling(&confined.check, "releases.service"));
    assert!(matches!(&confined.breaker, Breaker::Commands {
            breaks,
            outcome: atomos_test_world::answer::Outcome::Otherwise,
            ..
        } if breaks.contains("ProtectSystem=no")));
}

/// Verifies: REQ-SERVICES-35, REQ-SERVICES-36. Technique: partition. Oracle: specification.
/// A service that restarts within the boot, and a
/// port `speaks` declares that none of its sockets holds, are each a claim
/// of their own, the latter one a port at its own line: an entry of
/// `speaks` that is its protocol's port, one with a port written, one over
/// UDP, and a service that speaks nothing.
#[test]
fn a_service_is_claimed_never_restarted_and_listening_at_every_port_it_speaks() {
    let claims = claims_at_home(&one(&format!(
        "{COMMAND}    speaks: [http, http/8080, udp/5683]\n    reachable_from: [home]\n"
    )));
    let steady = claim(&claims, "services:steady/releases");
    assert_eq!(steady.level, Level::Three);
    assert_eq!(steady.origin.field(), "services.name");
    assert_eq!(
        steady.check,
        Check::UnitSteady {
            unit: "releases.service".to_owned()
        }
    );
    // Broken as its kind is: by the daemon's ending each run of it.
    assert_eq!(steady.breaker, Breaker::OfItsKind);

    for (port, written, declared) in [
        (Port::tcp(80), "tcp/80", "http"),
        (Port::tcp(8080), "tcp/8080", "http/8080"),
        (Port::udp(5683), "udp/5683", "udp/5683"),
    ] {
        let listens = claim(&claims, &format!("services:listens/releases/{written}"));
        assert_eq!(listens.level, Level::Three);
        assert_eq!(listens.origin.field(), "services.speaks");
        // `speaks` is the service's eighth line here.
        assert_eq!(listens.origin.line(), Some(8));
        assert_eq!(
            listens.check,
            Check::UnitListens {
                unit: "releases.service".to_owned(),
                port,
                declared: declared.to_owned(),
            }
        );
        // Its unit stopped, nothing of its listens.
        assert_eq!(
            listens.breaker,
            Breaker::Stopped(Stopped::units(["releases.service"], Outcome::Otherwise))
        );
    }
    assert_eq!(
        claims
            .iter()
            .filter(|claim| claim.id.starts_with("services:listens/"))
            .count(),
        3
    );
    // A service that speaks nothing is asked to listen nowhere.
    let silent = claims_at_home(&one(COMMAND));
    claim(&silent, "services:steady/releases");
    assert!(
        !silent
            .iter()
            .any(|claim| claim.id.starts_with("services:listens/"))
    );
}

#[test]
fn its_package_and_what_it_reads_are_claimed_where_they_are_said() {
    let claims = claims_at_home(&at_home(RELEASES));
    let package = claim(&claims, "services:package/releases");
    assert_eq!(package.origin.field(), "services.package");
    assert!(
        matches!(&package.check, Check::FileContains { path, needle }
        if path == "/usr/lib/atomos/packages" && needle == "Package: nginx\n")
    );
    assert!(
        matches!(&package.breaker, Breaker::Commands { breaks, outcome: Outcome::Otherwise, .. }
        if breaks.contains("'/^Package: nginx$/,/^$/d'"))
    );
    let reads = claim(&claims, "services:reads/releases/srv/work/releases");
    assert_eq!(reads.origin.field(), "services.reads");
    assert!(matches!(&reads.check, Check::CommandSucceeds { argv }
        if argv[2].contains("--property=ReadOnlyPaths") && argv[2].contains("'/srv/work/releases'")));
    assert!(
        matches!(&reads.breaker, Breaker::Commands { breaks, outcome: Outcome::Otherwise, .. }
        if breaks.contains("ReadOnlyPaths="))
    );
    // Neither, where the block says neither.
    let quiet = derive(&accepted_at_home(&one(COMMAND)));
    assert!(
        !quiet
            .iter()
            .any(|claim| claim.id.starts_with("services:package/")
                || claim.id.starts_with("services:reads/"))
    );
}

#[test]
fn a_port_answers_from_the_networks_it_names_and_from_no_other() {
    let claims = claims_at_home(&at_home(RELEASES));
    let reachable = claim(&claims, "services:reachable/releases/home/tcp/80");
    assert_eq!(reachable.level, Level::Four);
    assert_eq!(reachable.origin.field(), "services.reachable_from");
    assert!(matches!(reachable.breaker, Breaker::OfItsKind));
    assert_eq!(
        reachable.check,
        Check::PortReachableFrom {
            network: "home".to_owned(),
            on: "home".to_owned(),
            port: Port::tcp(80),
        }
    );
    let unreachable = claim(&claims, "services:unreachable/releases/lab/tcp/80");
    assert_eq!(unreachable.origin.field(), "services.speaks");
    assert_eq!(unreachable.origin.line(), Some(PORT_LINE));
    assert_eq!(
        unreachable.check,
        Check::PortNotReachableFrom {
            network: "lab".to_owned(),
            on: "lab".to_owned(),
            port: Port::tcp(80),
        }
    );
    assert!(!claims.iter().any(
        |claim| claim.id == "services:unreachable/releases/home/tcp/80"
            || claim.id == "services:reachable/releases/lab/tcp/80"
    ));
    // The firewall's claims of the opening: accepted from home's subnet,
    // and from nowhere beyond it.
    for id in [
        "firewall:within/home/tcp/80",
        "firewall:not_beyond/home/tcp/80",
    ] {
        claim(&claims, id);
    }
}

#[test]
fn a_port_over_udp_is_claimed_closed_where_it_is_and_not_asked_where_it_is_open() {
    // A program that answers in its own protocol answers a scanner nothing.
    let claims = claims_at_home(&one(&format!(
        "{COMMAND}    speaks: [udp/5683]\n    reachable_from: [home]\n"
    )));
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.starts_with("services:reachable/"))
    );
    claim(&claims, "services:unreachable/releases/lab/udp/5683");
    // Nor is it among the ports a scan of home is to find open.
    let answers = claim(&claims, "firewall:answers/home");
    let Check::Exposed { ports, .. } = &answers.check else {
        panic!("{answers:?}");
    };
    assert!(!ports.contains(&Port::udp(5683)), "{ports:?}");
}

#[test]
fn a_service_on_the_receiver_s_port_of_a_machine_pushed_to_is_refused_naming_its_network() {
    // Decision 0098: a machine of a project that admits an administrator,
    // its vault opened at boot, answers pushes on 7443 on the networks its
    // `updates.reachable_from` names -- the lab, here, which nobody of the
    // project runs and so is named; a service there is refused, the line
    // that names the network for the receiver beside it.
    let mut config = accepted_at_home(&one(
        "    command: [/usr/sbin/nginx]\n    speaks: [https/7443]\n    reachable_from: [lab]\n",
    ));
    // As the machine's file says the vault and `updates`, which read alone,
    // and as the project's administrators make the machine one pushed to.
    let read = atomos_config::project::image(
        "gw.atomos.yaml",
        "vault:\n  unlock: passphrase\nupdates:\n  reachable_from: [lab]\n",
    )
    .expect("it reads");
    config.vault = read.vault;
    config.updates = read.updates;
    config.published = Some(atomos_config::schema::update::Published {
        project: "home".to_owned(),
        at: atomos_config::error::Location { line: 4, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        config.validate("gw.atomos.yaml")
    else {
        panic!("a service on the receiver's port taken");
    };
    assert!(
        refused
            .problem
            .contains(" both claim listen:inet:host:tcp/7443:[::]"),
        "{}",
        refused.problem
    );
    assert_eq!(refused.related.len(), 1, "{:?}", refused.related);
    assert_eq!(refused.related[0].field, "updates.reachable_from");
    assert_eq!(
        refused.related[0].note,
        "the receiver of pushed versions answers on 7443"
    );
    // Left out, nothing is derived on networks somebody else runs: the
    // receiver answers on none, and the service is taken.
    config.updates = None;
    assert_eq!(config.pushed_from(), Vec::<&str>::new());
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        config.validate("gw.atomos.yaml")
    else {
        panic!("a vault opened for nothing taken");
    };
    assert_eq!(refused.primary.field, "vault.unlock");
}

// --- what the internet reaches (Q-336) ---------------------------------

/// A project whose `uplink` the internet reaches into, and a network of
/// its own beside it.
const EXPOSED: &str = "networks:\n  - name: uplink\n    internet: exposed\n  - name: home\n    \
                       range: 192.168.1.0/24\n    internet: none\n";

/// Where a service is reached from: the network the internet reaches
/// into, or the machine's own alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// From `uplink`, and `home` beside it.
    FromTheInternet,
    /// From `home` alone.
    FromItsOwnNetwork,
}

impl Reached {
    /// As `reachable_from` writes it.
    fn written(self) -> &'static str {
        match self {
            Self::FromTheInternet => "uplink, home",
            Self::FromItsOwnNetwork => "home",
        }
    }
}

/// The findings `reached-from-the-internet` of a machine on [`EXPOSED`]
/// whose `services` are each a name and what it speaks, reached as
/// `reached` says.
fn reached_from_the_internet(
    services: &[(&str, &str)],
    reached: Reached,
) -> Vec<atomos_config::warnings::Warning> {
    let mut listed = String::new();
    for (name, speaks) in services {
        write!(
            listed,
            "  - name: {name}\n    command: [/usr/bin/{name}]\n    speaks: [{speaks}]\n    \
             reachable_from: [{}]\n",
            reached.written()
        )
        .expect("a text takes what is written to it");
    }
    let source = format!(
        "networks:\n  - network: uplink\n  - network: home\n    address: \
         192.168.1.5\nservices:\n{listed}"
    );
    let config =
        on(EXPOSED, &source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_config::caveats::derive(&config)
        .into_iter()
        .filter(|warning| warning.id() == "reached-from-the-internet")
        .collect()
}

/// The digest a `reached-from-the-internet` of `service` is acknowledged by
/// whose facts are the protocols `judged`, as the finding's page says them:
/// each once, in order of their names, never a port number or a line.
fn judged_facts(service: &str, judged: &[&str]) -> Option<String> {
    atomos_config::warnings::Warning::held(
        &atomos_config::warnings::REACHED_FROM_THE_INTERNET,
        format!("speaks: {}", judged.join(", ")),
        "",
    )
    .of(format!("service {service}"))
    .digest()
}

/// The oracle: what Q-336 says of `spoken`, by its protocol's row of the
/// catalogue -- never by its port -- and of software nobody has judged.
fn judged(spoken: &Spoken) -> Option<&'static str> {
    match spoken.protocol().map(|protocol| protocol.internet) {
        Some(Judgement::Ordinary) => None,
        Some(Judgement::NoBusiness(why)) => Some(why),
        None => Some(atomos_config::protocols::UNLISTED),
    }
}

/// Verifies: REQ-SERVICES-13, REQ-SERVICES-14. Technique: combinatorial
/// (exhaustive over the catalogue). Oracle: specification.
///
/// Every protocol of the catalogue on its standard ports and moved, and
/// software the catalogue does not describe, each reached from the
/// internet and from its own network alone: a finding exactly where the
/// internet reaches what has no business there, saying why, its subject
/// the service, its facts what the entry is judged as -- its protocol,
/// wherever it listens.
#[test]
fn the_internet_reaching_a_service_is_judged_by_its_protocol_wherever_it_listens() {
    let mut entries: Vec<String> = Vec::new();
    for protocol in CATALOGUE {
        if protocol.standard_number().is_some() || protocol.standard_ports().is_empty() {
            entries.push(format!("{}/40000", protocol.name));
        }
        if !protocol.standard_ports().is_empty() {
            entries.push(protocol.name.to_owned());
        }
    }
    entries.extend(["tcp/5432".to_owned(), "udp/40000".to_owned()]);
    for written in &entries {
        let spoken: Spoken = written
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for reached in [Reached::FromTheInternet, Reached::FromItsOwnNetwork] {
            let found = reached_from_the_internet(&[("app", written)], reached);
            match (reached, judged(&spoken)) {
                (Reached::FromTheInternet, Some(why)) => {
                    assert_eq!(found.len(), 1, "{written}: {found:?}");
                    assert!(found[0].text.ends_with(why), "{written}: {}", found[0].text);
                    assert_eq!(found[0].subject.as_deref(), Some("service app"));
                    assert_eq!(
                        found[0].digest(),
                        judged_facts("app", &[&spoken.judged_as()]),
                        "{written}"
                    );
                }
                _ => assert_eq!(found, Vec::new(), "{written} {reached:?}"),
            }
        }
    }
}

/// Verifies: REQ-SERVICES-13. Technique: boundary. Oracle: specification.
///
/// The case of Q-336's finding (archreview-r11 R11-10): a database moved to
/// the web's port is still a database, and the web moved to a database's
/// port is still the web.
#[test]
fn a_database_on_the_web_s_port_is_a_database_and_the_web_on_a_database_s_port_is_the_web() {
    let moved = reached_from_the_internet(&[("db", "postgresql/443")], Reached::FromTheInternet);
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert!(
        moved[0].text.contains("postgresql/443 on tcp/443"),
        "{}",
        moved[0].text
    );
    assert_eq!(
        reached_from_the_internet(&[("web", "https/5432")], Reached::FromTheInternet),
        Vec::new()
    );
}

/// Verifies: REQ-SERVICES-14. Technique: metamorphic. Oracle: relation.
///
/// Q-617, one finding per root cause: protocols that have no business on
/// the internet, added to a service that speaks one, add no finding but
/// are said in the one with their ports, and the ordinary beside them is
/// not; a second such service is a finding of its own.
#[test]
fn a_service_is_one_finding_whatever_number_of_misplaced_protocols_it_speaks() {
    let one = reached_from_the_internet(&[("db", "postgresql")], Reached::FromTheInternet);
    let more = reached_from_the_internet(
        &[("db", "https, postgresql, redis, tcp/9999")],
        Reached::FromTheInternet,
    );
    assert_eq!((one.len(), more.len()), (1, 1), "{more:?}");
    assert_eq!(more[0].subject.as_deref(), Some("service db"));
    assert_eq!(
        more[0].digest(),
        judged_facts("db", &["postgresql", "redis", "tcp/9999"])
    );
    for said in [
        "postgresql on tcp/5432 (line ",
        "redis on tcp/6379 (line ",
        "tcp/9999 (line ",
    ] {
        assert!(more[0].text.contains(said), "{said}: {}", more[0].text);
    }
    assert!(!more[0].text.contains("https"), "{}", more[0].text);
    let two = reached_from_the_internet(
        &[("db", "postgresql"), ("sessions", "memcache")],
        Reached::FromTheInternet,
    );
    let subjects: Vec<_> = two
        .iter()
        .map(|warning| warning.subject.as_deref())
        .collect();
    assert_eq!(subjects, [Some("service db"), Some("service sessions")]);
}

/// The machine on [`EXPOSED`] whose service `game` speaks `speaks` to the
/// internet, with `acknowledged` beside it.
fn game(speaks: &str, acknowledged: &str) -> Config {
    let source = format!(
        "networks:\n  - network: uplink\n  - network: home\n    address: \
         192.168.1.5\nservices:\n  - name: game\n    command: [/usr/bin/game]\n    speaks: \
         [{speaks}]\n    reachable_from: [uplink]\n{acknowledged}"
    );
    on(EXPOSED, &source).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Whether `game`'s `reached-from-the-internet` still holds its build where
/// it speaks `speaks`, acknowledged as the refusal said it of the same
/// service speaking `acknowledged_for`: its digest copied.
fn holds_game(speaks: &str, acknowledged_for: &str) -> bool {
    let acknowledgement = common::acknowledging(
        &game(acknowledged_for, ""),
        "reached-from-the-internet",
        Some("service game"),
        "a game server, public by design",
    );
    let config = game(speaks, &format!("acknowledge:\n{acknowledgement}"));
    match atomos_config::warnings::acknowledged("game.atomos.yaml", &config.clone().into()) {
        Ok(()) => false,
        Err(atomos_config::error::Error::Unacknowledged(unacknowledged)) => unacknowledged
            .findings
            .iter()
            .any(|stopped| stopped.warning.id() == "reached-from-the-internet"),
        Err(other) => panic!("{}", atomos_error::said(&other)),
    }
}

/// Verifies: REQ-SERVICES-14. Technique: state-transition. Oracle:
/// specification.
///
/// Acknowledged for the service and what it speaks, the finding is
/// answered; once the service speaks one thing more that has no business
/// there, the same acknowledgement answers it no more, and the build is
/// held again (Q-479).
#[test]
fn a_service_s_finding_is_answered_for_what_it_was_acknowledged_and_held_again_when_it_grows() {
    assert!(!holds_game("udp/27015", "udp/27015"));
    assert!(holds_game("udp/27015, tcp/27016", "udp/27015"));
}

/// Verifies: REQ-SERVICES-14. Technique: metamorphic. Oracle: relation.
///
/// What an acknowledgement answers depends on the protocols judged and
/// never on the port numbers or the order they are written in: the same
/// protocols moved to another port, written in another order, or one of
/// them twice on two ports, are answered by the one acknowledgement; and
/// software the catalogue does not describe, which is its port, is
/// answered on that port alone.
#[test]
fn a_service_s_acknowledgement_holds_wherever_its_protocols_listen_and_however_they_are_ordered() {
    for speaks in [
        "postgresql, redis",
        "postgresql/15433, redis",
        "redis/16379, postgresql",
        "redis, postgresql, postgresql/15432, https",
    ] {
        assert!(!holds_game(speaks, "postgresql, redis"), "{speaks}");
    }
    assert!(holds_game("udp/27016", "udp/27015"));
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SERVICES-13. Technique: property. Oracle: invariant.
    ///
    /// Whether the internet reaching a service is a finding, and what it
    /// says why, depend on its protocol's judgement and where it is
    /// reached from alone -- never on the port it listens on, the
    /// well-known ones below 1024 among them.
    #[test]
    fn the_finding_depends_on_the_protocol_and_the_reach_never_on_the_port(
        index in 0..CATALOGUE.len(),
        port in 1_u16..,
        from_the_internet in proptest::bool::ANY,
    ) {
        let protocol = &CATALOGUE[index];
        proptest::prop_assume!(
            protocol.standard_number().is_some_and(|standard| standard != port)
                || protocol.standard_ports().is_empty()
        );
        let reached = if from_the_internet {
            Reached::FromTheInternet
        } else {
            Reached::FromItsOwnNetwork
        };
        let written = format!("{}/{port}", protocol.name);
        let spoken: Spoken = written.parse().expect("a protocol moved");
        let found = reached_from_the_internet(&[("app", &written)], reached);
        let expected = judged(&spoken).filter(|_| from_the_internet);
        proptest::prop_assert_eq!(found.len(), usize::from(expected.is_some()));
        if let Some(why) = expected {
            proptest::prop_assert!(found[0].text.ends_with(why), "{}", found[0].text);
        }
    }
}

/// Verifies: REQ-SERVICES-16, REQ-SERVICES-18. Technique: exhaustive.
/// Oracle: specification.
///
/// docs/schema/protocols.md, a row for each protocol of the catalogue --
/// its name, what it is, a server's ports, its registered ports, its
/// family, its standard and its
/// judgement -- and one for each family, and no row besides.
#[test]
fn the_catalogue_s_page_lists_each_protocol_as_atomos_knows_it() {
    let page = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/schema/protocols.md"
    ))
    .expect("the catalogue's page");
    let (_, listed) = page
        .split_once("## The catalogue\n")
        .expect("the catalogue's section");
    for protocol in CATALOGUE {
        let ports = match protocol.assignment {
            Assignment::Ports(ports) => ports
                .iter()
                .map(|port| port.written())
                .collect::<Vec<_>>()
                .join(", "),
            Assignment::Unassigned(transport) => {
                format!("none of its own: {}, written", transport.word())
            }
        };
        let judged = match protocol.internet {
            Judgement::Ordinary => "ordinary".to_owned(),
            Judgement::NoBusiness(why) => format!("no business there: {why}"),
        };
        let registered = if protocol.registered.is_empty() {
            "none".to_owned()
        } else {
            protocol
                .registered
                .iter()
                .map(|port| port.written())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let row = format!(
            "| `{}` | {} | {ports} | {registered} | {} | {} | {judged} |",
            protocol.name,
            protocol.title,
            protocol.family.word(),
            protocol.standard
        );
        assert!(listed.lines().any(|line| line == row), "no row {row}");
    }
    assert_eq!(
        listed
            .lines()
            .filter(|line| line.starts_with("| `"))
            .count(),
        CATALOGUE.len()
    );
    for family in Family::ALL {
        let row = format!("| `{}` | ", family.word());
        assert!(
            page.lines().any(|line| line.starts_with(&row)),
            "no row {row}"
        );
    }
}

// --- devices and requirements (M3.22's second slice) -------------------

/// Requirement Q-193 (one device vocabulary): each word is read as its
/// row of the one table. Technique: partition over every word, and the
/// words outside the list; oracle: the decision's list of words.
#[test]
fn a_service_s_devices_are_words_of_the_one_vocabulary() {
    use atomos_config::schema::devices::Device;
    for word in Device::ALL {
        let config = accepted_at_home(&one(&format!("{COMMAND}    devices: [{word}]\n")));
        assert_eq!(
            config.services[0]
                .devices
                .iter()
                .map(|said| said.value)
                .collect::<Vec<_>>(),
            [word]
        );
    }
    // A word the vocabulary does not have, and a device file: refused at
    // the line, as every closed list is.
    for unknown in ["usb", "/dev/gpiochip0", "GPIO"] {
        let said = on(
            NETWORKS,
            &one(&format!("{COMMAND}    devices: [{unknown:?}]\n")),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            said.contains("expected one of gpu, audio, microphone, camera, serial, kvm, tun, gpio"),
            "{unknown}: {said}"
        );
    }
    // Each once.
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    devices: [gpio, serial, gpio]\n"
    )));
    assert_eq!(refused.field, "services.devices");
    assert_eq!(refused.problem, "the same device twice");
    assert_eq!(refused.found, "\"gpio\"");
}

/// Requirement Q-193 as amended by the owner's answer of 2026-12-29
/// (D-20261229-2152-8): only atomos's own units talk to the TPM, and a
/// service's keys are atomos's to give -- `tpm` is no word of the
/// vocabulary, refused at its line by `validate`, saying why, the record,
/// and the way a service's keys come: the device signer. Technique:
/// equivalence classes over `services[].devices` -- `tpm` alone, and
/// beside a word that stays, which does not carry it; the words that stay
/// and a word nobody knows are the vocabulary's test's above. Oracle: the
/// decision's refusal, and the diagnostic `validate` shows (golden).
#[test]
fn a_service_naming_tpm_is_refused_at_its_line_naming_the_device_signer() {
    use atomos_config::error::Error;
    use atomos_config::schema::devices::TPM_REMOVED;
    let refused = |devices: &str| {
        let source = one(&format!("{COMMAND}    devices: {devices}\n"));
        let refused = on(NETWORKS, &source).expect_err("refused");
        let Error::Parse {
            location: Some(at),
            field,
            message,
            ..
        } = &refused
        else {
            panic!("refused otherwise: {}", atomos_error::said(&refused));
        };
        assert_eq!(
            (&**field, &**message),
            ("services.devices", TPM_REMOVED),
            "{devices}"
        );
        let shown = refused
            .diagnostics()
            .iter()
            .fold(String::new(), |mut shown, said| {
                let _ = writeln!(shown, "{}", said.rendered(&|_: &str| Some(source.clone())));
                shown
            });
        ((at.line, at.column), shown)
    };
    assert_eq!(refused("[tpm]").0, (8, 15));
    let (at, shown) = refused("[serial, tpm]");
    assert_eq!(at, (8, 23));
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/services/devices-tpm.txt"),
        shown,
    );
}

/// Requirement M3.22 (dependencies between services): a requirement names
/// another declared service, once, never itself. Technique: partition -- a
/// declared service, an undeclared one, itself, twice, a name that is none.
#[test]
fn a_service_requires_other_declared_services_by_name() {
    let two = |required: &str| {
        at_home(&format!(
            "services:\n  - name: web\n{COMMAND}    requires: {required}\n  - name: store\n{COMMAND}"
        ))
    };
    let config = accepted_at_home(&two("[store]"));
    assert_eq!(config.services[0].requires[0].value, "store");
    let refused = refused_at_home(&two("[web]"));
    assert_eq!(refused.field, "services.requires");
    assert_eq!(refused.problem, "a service that requires itself");
    let refused = refused_at_home(&two("[store, store]"));
    assert_eq!(refused.problem, "the same service twice");
    let refused = refused_at_home(&two("[Store]"));
    assert_eq!(refused.field, "services.requires");
    assert_eq!(refused.problem, "not a name");
    let refused = contradicted_at_home(&two("[cache]"));
    assert_eq!(refused.primary.field, "services.requires");
    assert_eq!(refused.primary.location.line, 8);
    assert!(
        refused.problem.contains("\"cache\", which is not declared"),
        "{}",
        refused.problem
    );
    assert!(refused.remedy.contains("store"), "{}", refused.remedy);
    assert!(!refused.remedy.contains("web,"), "{}", refused.remedy);
    // The one service, using one that is not there.
    let alone = contradicted_at_home(&one(&format!("{COMMAND}    requires: [cache]\n")));
    assert!(
        alone.remedy.contains("the one service declared"),
        "{}",
        alone.remedy
    );
}

/// Requirement M3.22 with decision 0159: requirements that go round are
/// refused, naming the way round, each requirement at its line. Technique: state space --
/// a chain (accepted), a cycle of two, a cycle of three behind a service
/// that waits for it; oracle: the cycle as written.
#[test]
fn requirements_that_go_round_are_refused_naming_the_way_round() {
    let services = |entries: &[(&str, &str)]| {
        let mut out = String::from("services:\n");
        for (name, required) in entries {
            let _ = write!(
                out,
                "  - name: {name}\n{COMMAND}    requires: [{required}]\n"
            );
        }
        at_home(&out)
    };
    // A chain: accepted.
    accepted_at_home(&format!(
        "{}  - name: c\n{COMMAND}",
        services(&[("a", "b"), ("b", "c")])
    ));
    // Two that require each other.
    let refused = contradicted_at_home(&services(&[("a", "b"), ("b", "a")]));
    assert_eq!(
        refused.problem,
        "the services' requirements go round: a requires b, b requires a, so that none of them could be \
         started first"
    );
    assert_eq!(refused.primary.field, "services.requires");
    assert_eq!(
        (
            refused.primary.location.line,
            refused.related[0].location.line
        ),
        (8, 11)
    );
    assert_eq!(refused.related.len(), 1);
    // Three round, and one on no cycle that waits for them.
    let refused =
        contradicted_at_home(&services(&[("d", "e"), ("e", "f"), ("f", "g"), ("g", "e")]));
    assert!(
        refused
            .problem
            .contains("e requires f, f requires g, g requires e"),
        "{}",
        refused.problem
    );
    assert_eq!(refused.related.len(), 2);
}

/// Requirements Q-193 and M3.22: each granted word and each requirement is
/// claimed
/// on the running machine, with its breaker. Technique: partition -- a
/// service with neither, with both; oracle: the vocabulary's row.
#[test]
fn a_service_s_devices_and_requirements_are_claimed_where_they_are_said() {
    let source = at_home(&format!(
        "services:\n  - name: sensors\n{COMMAND}    devices: [gpio, serial]\n    requires: \
         [store]\n  - name: store\n{COMMAND}"
    ));
    let claims = claims_at_home(&source);
    let gpio = claim(&claims, "services:device/sensors/gpio");
    assert_eq!(gpio.origin.field(), "services.devices");
    assert_eq!(gpio.level, Level::Two);
    assert!(
        matches!(&gpio.check, Check::CommandOutputContains { argv, needle }
        if argv[2] == "--property=DeviceAllow" && needle == "char-gpiochip rw")
    );
    assert!(matches!(&gpio.breaker, Breaker::Commands { breaks, .. }
        if breaks.contains("DeviceAllow=") && breaks.contains("sensors.service.d")));
    let serial = claim(&claims, "services:device/sensors/serial");
    assert!(
        matches!(&serial.check, Check::CommandOutputContains { needle, .. }
        if needle == "/dev/ttyS1 rw")
    );
    let required = claim(&claims, "services:requires/sensors/store");
    assert_eq!(required.origin.field(), "services.requires");
    // The check judged, by the shell it runs in, against two lists systemd
    // could answer: the required unit among others, and only a unit whose name
    // ends as its name does -- a word matched whole, never a part of one.
    let Check::CommandSucceeds { argv } = &required.check else {
        panic!("a command that succeeds: {:?}", required.check)
    };
    let asked = "systemctl show --property=Requires --value 'sensors.service'";
    assert!(argv[2].starts_with(asked), "{}", argv[2]);
    let judged = |requires: &str| {
        atomos_testkit::run::command("sh")
            .arg("-c")
            .arg(argv[2].replacen(asked, &format!("echo '{requires}'"), 1))
            .status()
            .expect("sh runs")
            .success()
    };
    assert!(judged("network.target store.service sysinit.target"));
    assert!(!judged("mystore.service network.target"));
    assert!(
        matches!(&required.breaker, Breaker::Commands { breaks, mends, outcome: Outcome::Otherwise }
        if breaks.contains("grep -v '^Requires=' '/etc/systemd/system/sensors.service' > \
                            '/run/systemd/system.control/sensors.service'")
            && mends == "rm '/run/systemd/system.control/sensors.service' && systemctl \
                         daemon-reload")
    );
    // The groups its devices' files are of, and atomos's own group's rule.
    let groups = claim(&claims, "services:groups/sensors");
    assert!(
        matches!(&groups.check, Check::CommandOutputContains { argv, needle }
        if argv[2] == "--property=SupplementaryGroups"
            && needle == "SupplementaryGroups=atomos-gpio dialout")
    );
    assert!(matches!(&groups.breaker, Breaker::Commands { breaks, .. }
        if breaks.contains("SupplementaryGroups=")));
    let rules = claim(&claims, "services:device_rules");
    assert_eq!(rules.breaker, Breaker::OfItsKind);
    assert!(matches!(&rules.check, Check::FileEquals { path, content }
        if path == "/etc/udev/rules.d/70-atomos-devices.rules"
            && content.ends_with("GROUP=\"atomos-gpio\", MODE=\"0660\"")));
    // Granted only what the distribution's groups hold: no rules of
    // atomos's to claim.
    let serial = claims_at_home(&at_home(&format!(
        "services:\n  - name: sensors\n{COMMAND}    devices: [serial]\n"
    )));
    assert_eq!(claim(&serial, "services:groups/sensors").level, Level::Two);
    assert!(
        serial
            .iter()
            .all(|claim| claim.id != "services:device_rules")
    );
    // Neither, where the block says neither.
    let quiet = derive(&accepted_at_home(&one(COMMAND)));
    assert!(
        !quiet
            .iter()
            .any(|claim| claim.id.starts_with("services:device")
                || claim.id.starts_with("services:groups/")
                || claim.id.starts_with("services:requires/"))
    );
}

// --- what a service keeps (decision 0094) ------------------------------

/// A pool the machine keeps its state on, with a dataset of the
/// configuration's own.
const POOL: &str = "target: vm\npools:\n  - name: data\n    disks: 1\n    capacity: 8GiB\n    \
                    datasets:\n      - name: srv\n        path: /srv\n";

/// Requirement M3.22 with decisions 0054 and 0094: on a machine with a
/// pool, what a service keeps is a dataset named by it on the pool that
/// holds the state, mounted at its state directory, its own account's,
/// nothing run from it, under the pool's own key, and backed up with the
/// pool. Technique: partition -- a machine with a pool, one without;
/// oracle: the state model.
#[test]
fn what_a_service_keeps_is_a_dataset_named_by_it_on_the_state_pool() {
    use atomos_config::schema::storage::Owner;
    let config = accepted_at_home(&format!("{POOL}{}", at_home(RELEASES)));
    let datasets = config.datasets();
    let kept = datasets
        .iter()
        .find(|dataset| dataset.name == "releases")
        .expect("the service's dataset");
    assert_eq!(kept.pool.name.value, "data");
    assert_eq!(kept.path, "/var/lib/releases");
    assert!(kept.noexec);
    assert_eq!(
        kept.owner,
        Owner {
            user: "releases",
            group: "releases",
            mode: 0o700
        }
    );
    assert_eq!(kept.zfs_name(), "data/releases");
    assert!(kept.because.contains("What the service releases keeps"));
    assert!(
        config
            .made()
            .iter()
            .any(|made| made.name == "data/releases" && made.path == "/var/lib/releases")
    );
    assert!(
        config
            .backed_up("data")
            .iter()
            .any(|(name, path)| *name == "releases" && path == "/var/lib/releases")
    );
    // Its claim: the dataset's root its account's, seen at its place.
    let claims = derive(&config);
    let owned = claim(&claims, "storage:owned/var/lib/releases");
    assert!(matches!(&owned.check, Check::CommandSucceeds { argv }
        if argv[2].contains("'data/releases'") && argv[2].contains("'releases:releases 700'")));
    // Said among the build's decisions, kept or lost.
    let decided = atomos_config::decisions::derive(&config);
    let state = decided
        .iter()
        .find(|decision| decision.about == "state")
        .expect("where the state is");
    assert!(
        state.decided.ends_with("what the service releases keeps")
            && state.because.contains("data/releases at /var/lib/releases"),
        "{state:?}"
    );
    let without = accepted_at_home(&at_home(RELEASES));
    assert!(without.datasets().is_empty());
    let decided = atomos_config::decisions::derive(&without);
    let state = decided
        .iter()
        .find(|decision| decision.about == "state")
        .expect("where the state is");
    assert!(
        state.decided.starts_with("in memory, lost at every boot")
            && state
                .because
                .contains("the service releases loses what it wrote into /var/lib/releases"),
        "{state:?}"
    );
}

/// Requirement decision 0094 with M3.22: a pool of no datasets of its own
/// is in use where it keeps what a service keeps, and claims its disks for
/// nothing where the machine has no service and no place to keep.
/// Technique: partition -- with a service, without. Oracle: the state
/// model, a dataset named by each service on the pool that holds state.
#[test]
fn a_pool_that_keeps_a_service_s_data_is_one_the_machine_uses() {
    let bare = "target: vm\npools:\n  - name: data\n    disks: 1\n    capacity: 8GiB\n";
    let config = accepted_at_home(&format!("{bare}{}", at_home(RELEASES)));
    assert!(
        config
            .datasets()
            .iter()
            .any(|kept| kept.name == "releases" && kept.path == "/var/lib/releases")
    );
    let refused = contradicted_at_home(&format!("{bare}{HOME}"));
    assert_eq!(refused.problem, "pool \"data\" is never mounted");
}

/// Requirement: decision 0094 with the rule of rules.md, "a place one
/// program fills and another reads is the filler's": what a service keeps
/// is its own alone to enter (0700), so another service reading inside it
/// is refused at the line it says so, naming whose it is. Technique:
/// boundary -- the directory itself, a path below it, and one beside it
/// whose name only begins alike. Oracle: the mode `StateDirectoryMode=0700`
/// gives the directory, which nobody but its owner enters.
#[test]
fn a_service_reads_nothing_another_service_keeps() {
    let reading = |read: &str| {
        at_home(&format!(
            "{}  - name: builder\n{COMMAND}",
            RELEASES.replace("[/srv/work/releases]", &format!("[{read}]"))
        ))
    };
    for read in ["/var/lib/builder", "/var/lib/builder/out"] {
        let refused = contradicted_at_home(&reading(read));
        assert_eq!(refused.primary.field, "services.reads", "{read}");
        assert_eq!(refused.primary.location.line, 11, "{read}");
        assert_eq!(refused.related[0].field, "services.name", "{read}");
        assert_eq!(refused.related[0].location.line, 12, "{read}");
        assert_eq!(
            refused.problem,
            format!(
                "the service releases reads {read}, inside the service builder's state \
                 directory, /var/lib/builder, which is builder's alone to enter"
            )
        );
    }
    accepted_at_home(&reading("/var/lib/builder-old"));
}

/// Requirement decision 0094: a service's dataset is its own -- refused
/// where the state pool declares a dataset of its name, or a dataset lies
/// at its state directory or below it. Technique: partition --
/// each collision, and a declared dataset beside it that collides with
/// nothing (accepted); oracle: the state model.
#[test]
fn what_a_service_keeps_is_no_other_dataset_s_name_and_nothing_mounts_over_it() {
    let named = format!(
        "{}{}",
        POOL.replace("name: srv", "name: releases"),
        at_home(RELEASES)
    );
    let refused = contradicted_at_home(&named);
    assert_eq!(refused.primary.field, "services.name");
    assert_eq!(refused.related[0].field, "pools.datasets.name");
    assert!(
        refused
            .problem
            .contains("which declares a dataset releases of its own"),
        "{}",
        refused.problem
    );
    for path in ["/var/lib/releases", "/var/lib/releases/cache"] {
        let over = format!(
            "{}{}",
            POOL.replace("path: /srv", &format!("path: {path}")),
            at_home(RELEASES)
        );
        let refused = contradicted_at_home(&over);
        assert_eq!(refused.related[0].field, "pools.datasets.path", "{path}");
        assert!(
            refused
                .problem
                .contains("state directory, /var/lib/releases"),
            "{}",
            refused.problem
        );
    }
    // A dataset beside it, another name and another path: accepted.
    accepted_at_home(&format!(
        "{}{}",
        POOL.replace("path: /srv", "path: /var/lib/releases-old"),
        at_home(RELEASES)
    ));
}

// --- what a project's own service is handed, keeps and is granted -------
// (M3.193, M3.242: the owner's F2 of 2026-12-22 22:23, Q-128, decision
// 0033, the foreign-software report's D-26 and D-30)

/// The tunnel of the owner's F2: a program the project brings itself, with
/// `fields` after its command.
fn tunnel(fields: &str) -> String {
    // A vault where a field refers to a secret in it, and none otherwise.
    let vault = if fields.contains("vault:") {
        "vault:\n  unlock: passphrase\n"
    } else {
        ""
    };
    at_home(&format!(
        "{vault}services:\n  - name: tunnel\n    command: [/usr/local/bin/tunnel, --interface, \
         tun0]\n{fields}"
    ))
}

/// The findings `source` raises of `id`, each by its subject.
fn subjects_raised(source: &str, id: &str) -> Vec<String> {
    atomos_config::warnings::of_the_configuration(&accepted_at_home(source).into())
        .into_iter()
        .filter(|warning| warning.id() == id)
        .map(|warning| warning.subject.unwrap_or_default())
        .collect()
}

/// Requirement M3.193 (credentials): a credential is a name its program
/// reads and a vault reference; each name once and one a file can have, the
/// secret a reference and never a value, and every one among the
/// configuration's references, which the vault is held to. Technique:
/// partition over the name (usable, empty, a slash, a space, a leading dot,
/// a colon, a specifier, 256 bytes, twice) and the secret (a reference, a value); oracle: Q-128,
/// decision 0033 and systemd.exec(5)'s credential names.
#[test]
fn a_service_is_handed_its_credentials_by_name_from_the_vault() {
    let config = accepted_at_home(&tunnel(
        "    credentials:\n      - name: auth-key\n        secret: vault:tunnel-auth\n      - \
         name: peer.pem\n        secret: vault:tunnel-peer\n",
    ));
    let service = &config.services[0];
    assert_eq!(service.credentials[0].value.name.value, "auth-key");
    assert_eq!(
        service.credentials[1].value.secret.value.entry(),
        "tunnel-peer"
    );
    let references: Vec<(&str, String)> = config
        .references()
        .into_iter()
        .filter(|reference| reference.field == SecretField::ServicesCredentialsSecret)
        .map(|reference| (reference.field.path(), reference.entry.into_owned()))
        .collect();
    assert_eq!(
        references,
        [
            ("services.credentials.secret", "tunnel-auth".to_owned()),
            ("services.credentials.secret", "tunnel-peer".to_owned())
        ]
    );
    let long = "a".repeat(256);
    for name in [
        "\"\"",
        "a/b",
        "\"a b\"",
        ".hidden",
        "a:b",
        "\"%n\"",
        long.as_str(),
    ] {
        let refused = refused_at_home(&tunnel(&format!(
            "    credentials:\n      - name: {name}\n        secret: vault:tunnel-auth\n"
        )));
        assert_eq!(refused.field, "services.credentials.name", "{name}");
        assert_eq!(refused.problem, "not a credential's name", "{name}");
        assert_eq!(refused.location.line, 11, "{name}");
    }
    // 255 bytes, the most a file's name has, is one.
    accepted_at_home(&tunnel(&format!(
        "    credentials:\n      - name: {}\n        secret: vault:tunnel-auth\n",
        "a".repeat(255)
    )));
    let refused = refused_at_home(&tunnel(
        "    credentials:\n      - name: auth-key\n        secret: vault:a\n      - name: \
         auth-key\n        secret: vault:b\n",
    ));
    assert_eq!(refused.problem, "the same credential's name twice");
    assert_eq!(refused.location.line, 13);
    // A secret typed where its reference belongs is refused, and never said.
    let refused = refused_at_home(&tunnel(
        "    credentials:\n      - name: auth-key\n        secret: hunter2hunter2\n",
    ));
    assert_eq!(refused.field, "services.credentials.secret");
    assert!(!refused.found.contains("hunter2"), "{}", refused.found);
}

/// Verifies: M3.193, M3.242. Technique: partition. Oracle: specification.
/// A service granted root is handed no credential, refused at the
/// credential's line: the keyring takes a process of root's that asks it for
/// systemd setting a unit's credentials up and gives a unit of root's none
/// (CONTRIBUTING §12b, the finished image's audit `no_root_asks_the_keyring`)
/// -- the same service as its own account is handed it, and root without a
/// credential is taken.
#[test]
fn a_service_granted_root_is_handed_no_credential() {
    const HANDED: &str =
        "    credentials:\n      - name: auth-key\n        secret: vault:tunnel-auth\n";
    let refused = refused_at_home(&tunnel(&format!("{HANDED}    root: true\n")));
    assert_eq!(refused.field, "services.credentials.name");
    assert_eq!(
        refused.problem,
        "a credential handed to a service granted root"
    );
    assert_eq!(refused.location.line, 11);
    assert!(
        refused.remedy.contains("instead of root"),
        "{}",
        refused.remedy
    );
    accepted_at_home(&tunnel(HANDED));
    accepted_at_home(&tunnel("    root: true\n"));
}

/// Requirement M3.193 (state, D-26): a path the program makes at its first
/// start is a file or a directory in the directory of the service's name
/// in a tree the image lays, kept at the same path below the state
/// directory, the directory it lies in made there. Technique: partition
/// over the kind (file, directory, both, neither) and the place (each
/// tree's own directory and that directory itself, a tree itself, a tree's
/// lookalike, a lookalike of its name, a directory root's programs read,
/// the rest of `/usr`, /var, /run, a space, a specifier, `..`, a file that
/// is its own directory, inside another, beneath a file's link, twice);
/// oracle: D-26, decision 0094 and systemd.unit(5)'s specifiers.
#[test]
fn what_its_program_makes_at_its_first_start_is_kept_in_its_state_directory() {
    use atomos_config::schema::services::KeptAt;
    const OUTSIDE: &str = "a path outside the service's own directories";
    const UNSAYABLE: &str = "a path with a character a unit's list of directories cannot say";
    const FOLDER: &str = "a file that is the service's own directory itself";
    let config = accepted_at_home(&tunnel(
        "    state:\n      - file: /etc/tunnel/node.key\n      - directory: /opt/tunnel/peers\n      \
         - file: /usr/lib/tunnel/seed\n",
    ));
    let kept: Vec<KeptAt<'_>> = config.services[0].kept().collect();
    assert_eq!(
        kept,
        [
            KeptAt::File("/etc/tunnel/node.key"),
            KeptAt::Directory("/opt/tunnel/peers"),
            KeptAt::File("/usr/lib/tunnel/seed")
        ]
    );
    assert_eq!(
        kept[0].kept_in("tunnel"),
        "/var/lib/tunnel/etc/tunnel/node.key"
    );
    assert_eq!(kept[0].directory("tunnel"), "tunnel/etc/tunnel");
    assert_eq!(kept[1].directory("tunnel"), "tunnel/opt/tunnel/peers");
    // Its own directory itself.
    accepted_at_home(&tunnel("    state:\n      - directory: /etc/tunnel\n"));
    for (written, problem) in [
        ("{file: /etc/a, directory: /etc/b}", "not one kind of path"),
        ("{}", "not one kind of path"),
        ("{file: /etc}", OUTSIDE),
        ("{file: /etcetera/a}", OUTSIDE),
        ("{file: /etc/tunnels/a}", OUTSIDE),
        ("{file: /etc/udev/rules.d/99-tunnel.rules}", OUTSIDE),
        ("{file: /usr/share/tunnel/seed}", OUTSIDE),
        ("{file: /usr/tunnel/seed}", OUTSIDE),
        ("{file: /var/lib/tunnel/key}", OUTSIDE),
        ("{directory: /run/tunnel}", OUTSIDE),
        ("{file: \"/etc/tunnel/a b\"}", UNSAYABLE),
        ("{file: /etc/tunnel/%n}", UNSAYABLE),
        ("{file: etc/a}", "not a usable absolute path"),
        (
            "{file: /etc/tunnel/../shadow}",
            "not a usable absolute path",
        ),
        ("{file: /etc/tunnel}", FOLDER),
        ("{file: /opt/tunnel}", FOLDER),
        ("{file: /usr/lib/tunnel}", FOLDER),
    ] {
        let refused = refused_at_home(&tunnel(&format!("    state:\n      - {written}\n")));
        assert_eq!(refused.problem, problem, "{written}");
        assert_eq!(refused.location.line, 9, "{written}");
    }
    for second in [
        "{directory: /etc/tunnel}",
        "{file: /etc/tunnel/a/b}",
        "{directory: /etc/tunnel/a}",
    ] {
        let refused = refused_at_home(&tunnel(&format!(
            "    state:\n      - directory: /etc/tunnel/a\n      - {second}\n"
        )));
        assert_eq!(refused.problem, "a path kept twice", "{second}");
        assert_eq!(refused.location.line, 10, "{second}");
    }
    // A path beneath a file kept: the file is a link out of the directory,
    // to the state directory, and nothing is kept through it.
    let refused = refused_at_home(&tunnel(
        "    state:\n      - file: /etc/tunnel/a\n      - file: /etc/tunnel/a/b\n",
    ));
    assert_eq!(refused.problem, "a path kept twice");
    assert_eq!(refused.location.line, 10);
    // Beside one another, neither inside the other.
    accepted_at_home(&tunnel(
        "    state:\n      - directory: /etc/tunnel/a\n      - file: /etc/tunnel/ab\n",
    ));
}

/// Requirement M3.242 (D-30): a service's program lies where the image lays
/// code, and its unit runs code from there alone. Technique: boundary on
/// the trees (`/usr/`, `/opt/`, `/usr` itself, a lookalike) and partition
/// over the places a program fetched lies; oracle: D-30.
#[test]
fn a_service_s_program_is_one_the_image_lays() {
    for program in [
        "/usr/bin/socat",
        "/opt/tunnel/bin/tunnel",
        "/usr/local/bin/tunnel",
    ] {
        accepted_at_home(&one(&format!("    command: [{program}]\n")));
    }
    for program in [
        "/var/lib/releases/bin/server",
        "/srv/tunnel",
        "/home/admin/server",
        "/tmp/server",
        "/run/server",
        "/bin/sh",
        "/usrlocal/server",
        "/optional/server",
    ] {
        let refused = refused_at_home(&one(&format!("    command: [{program}]\n")));
        assert_eq!(refused.field, "services.command", "{program}");
        assert_eq!(
            refused.problem, "a program outside the trees the image lays code in",
            "{program}"
        );
        assert_eq!(refused.found, format!("{program:?}"));
        assert!(refused.remedy.contains("D-30"), "{}", refused.remedy);
        assert!(refused.remedy.contains("native code"), "{}", refused.remedy);
    }
}

/// Requirement M3.242 (the owner's F2, "always points out", before Q-193's
/// devices granted without a finding: the coordinator's ruling of
/// 2026-12-29 11:15): each capability, family and device word is a held
/// finding of its own, by the service and the grant, and root the critical
/// one; a service granted nothing raises none. Technique: partition over
/// the grants (none, each capability, each family, each device word,
/// root); oracle: F2 and the baseline.
#[test]
fn each_grant_beyond_the_baseline_is_a_held_finding_of_its_own() {
    use atomos_config::schema::devices::Device;
    use atomos_config::schema::services::{GrantedCapability, GrantedFamily};
    // None.
    let plain = tunnel("");
    assert_eq!(
        subjects_raised(&plain, "service-granted"),
        Vec::<String>::new()
    );
    assert_eq!(
        subjects_raised(&plain, "service-as-root"),
        Vec::<String>::new()
    );
    // Each capability, each family.
    for capability in GrantedCapability::ALL {
        let word = capability.word();
        // Raw I/O stands only beside the device it reaches, its finding
        // of its own beside the device's.
        let (device, devices) = if capability == GrantedCapability::SysRawio {
            (
                "    devices: [serial]\n",
                vec!["tunnel device serial".to_owned()],
            )
        } else {
            ("", Vec::new())
        };
        let mut expected = vec![format!("tunnel {word}")];
        expected.extend(devices);
        let mut raised = subjects_raised(
            &tunnel(&format!("    capabilities: [{word}]\n{device}")),
            "service-granted",
        );
        raised.sort();
        expected.sort();
        assert_eq!(raised, expected, "{word}");
    }
    for family in GrantedFamily::ALL {
        let word = family.word();
        assert_eq!(
            subjects_raised(
                &tunnel(&format!("    families: [{word}]\n")),
                "service-granted"
            ),
            [format!("tunnel {word}")]
        );
    }
    // Each device word.
    for device in Device::ALL {
        let word = device.word();
        assert_eq!(
            subjects_raised(
                &tunnel(&format!("    devices: [{word}]\n")),
                "service-granted"
            ),
            [format!("tunnel device {word}")]
        );
    }
    // Several, and root.
    let all = tunnel(
        "    capabilities: [CAP_NET_ADMIN]\n    families: [AF_NETLINK]\n    devices: [tun, \
         serial]\n    root: true\n",
    );
    assert_eq!(
        subjects_raised(&all, "service-granted"),
        [
            "tunnel CAP_NET_ADMIN",
            "tunnel AF_NETLINK",
            "tunnel device tun",
            "tunnel device serial"
        ]
    );
    assert_eq!(subjects_raised(&all, "service-as-root"), ["tunnel"]);
    let config = accepted_at_home(&all);
    let root = atomos_config::warnings::of_the_configuration(&config.clone().into())
        .into_iter()
        .find(|warning| warning.id() == "service-as-root")
        .expect("raised");
    assert_eq!(
        root.entry.impact,
        Some(atomos_catalogue::Severity::Critical)
    );
    assert!(root.text.contains("full root"), "{}", root.text);
    assert_eq!(
        root.at.as_ref().map(|(field, _)| field.as_str()),
        Some("services.root")
    );
}

/// Requirement M3.242 (the owner's F2, "full root only as an acknowledged
/// finding with its reason"): each grant and root hold the build until
/// acknowledged, each acknowledgement answers its own grant to its own
/// program alone, and one without a reason is refused. Technique: state
/// transition (raised, acknowledged, the grant or the program changed) and
/// a breaker, root acknowledged with an empty reason; oracle: F2 and
/// S-ACK-2.
#[test]
fn each_grant_is_held_until_acknowledged_with_its_reason() {
    let all = tunnel(
        "    capabilities: [CAP_NET_ADMIN]\n    families: [AF_NETLINK]\n    devices: [tun, \
         serial]\n    root: true\n",
    );
    let config = accepted_at_home(&all);
    // Each holds the build until it is acknowledged, and the
    // acknowledgement of each, by its digest, answers it alone.
    assert!(common::projects::held_by(&config, "service-as-root").is_some());
    let acknowledged = format!(
        "{all}acknowledge:\n{}{}{}{}{}",
        common::acknowledging(
            &config,
            "service-granted",
            Some("tunnel CAP_NET_ADMIN"),
            "it sets its tunnel's routes"
        ),
        common::acknowledging(
            &config,
            "service-granted",
            Some("tunnel AF_NETLINK"),
            "it hears its addresses come"
        ),
        common::acknowledging(
            &config,
            "service-granted",
            Some("tunnel device tun"),
            "its tunnel's device it is"
        ),
        common::acknowledging(
            &config,
            "service-granted",
            Some("tunnel device serial"),
            "its modem answers on a serial line"
        ),
        common::acknowledging(
            &config,
            "service-as-root",
            Some("tunnel"),
            "it starts as nobody else"
        ),
    );
    let answered = accepted_at_home(&acknowledged);
    assert!(common::projects::held_by(&answered, "service-granted").is_none());
    assert!(common::projects::held_by(&answered, "service-as-root").is_none());
    // A grant changed, or the same grants to another program, is a finding
    // the acknowledgement does not answer.
    let changed = acknowledged.replace(
        "capabilities: [CAP_NET_ADMIN]",
        "capabilities: [CAP_NET_RAW]",
    );
    assert!(common::projects::held_by(&accepted_at_home(&changed), "service-granted").is_some());
    let another = acknowledged.replace("/usr/local/bin/tunnel", "/usr/local/bin/other");
    let another = accepted_at_home(&another);
    assert!(common::projects::held_by(&another, "service-granted").is_some());
    assert!(common::projects::held_by(&another, "service-as-root").is_some());
    // Root acknowledged without its reason is no acknowledgement: refused.
    let unreasoned = format!(
        "{all}acknowledge:\n{}",
        common::acknowledging(&config, "service-as-root", Some("tunnel"), "unsaid")
            .replace("unsaid", "\"\"")
    );
    let refused = contradicted_at_home(&unreasoned);
    assert_eq!(refused.primary.field, "acknowledge.because", "{refused:?}");
    assert!(
        refused.problem.contains("without a reason"),
        "{}",
        refused.problem
    );
}

/// Requirement M3.242 (the owner's F2, "atomos points out every one"): a
/// capability that comes close to root's power -- administering the kernel,
/// raw I/O, reading or owning every file, loading programs into the kernel
/// -- weighs high whatever the machine, a device low but `kvm` and `tun`,
/// which open the kernel's own hypervisor and network stack, high, and
/// every other grant as the risk analysis weighs the entry's own impact
/// there. Technique: partition over the capabilities (those six, the rest)
/// against a family's weight, and over the device words; oracle:
/// capabilities(7), the coordinator's ruling of 2026-12-29 11:15 and the
/// risk analysis (Q-617).
/// Verifies: REQ-PERIPHERAL-133. Technique: partition -- the family the
/// test daemon's claims unit alone asks the kernel for (the coordinator's
/// ruling of 2027-01-02), written where a service's grants go. Oracle:
/// decision 0406, no Bluetooth in atomos 1.0: a project's service is not
/// granted `AF_BLUETOOTH`, a word the families a service is granted do
/// not hold, refused at its field as the file is read.
#[test]
fn a_service_is_refused_bluetooth_s_family() {
    let Err(refused) = on(NETWORKS, &tunnel("    families: [AF_BLUETOOTH]\n")) else {
        panic!("a service granted AF_BLUETOOTH was taken");
    };
    let atomos_config::error::Error::Parse { field, .. } = &refused else {
        panic!(
            "refused otherwise than as it is read: {}",
            atomos_error::said(&refused)
        );
    };
    assert!(
        field.ends_with("families"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_grant_close_to_root_s_power_or_the_kernel_s_weighs_high() {
    use atomos_config::schema::services::GrantedCapability;
    let weighed = |source: &str| {
        atomos_config::warnings::of_the_configuration(&accepted_at_home(source).into())
            .into_iter()
            .find(|warning| warning.id() == "service-granted")
            .and_then(|warning| warning.severity)
    };
    let judged = weighed(&tunnel("    families: [AF_ALG]\n"));
    assert_ne!(judged, Some(atomos_catalogue::Severity::High));
    for capability in GrantedCapability::ALL {
        let word = capability.word();
        let near_root = [
            "CAP_SYS_ADMIN",
            "CAP_SYS_RAWIO",
            "CAP_DAC_OVERRIDE",
            "CAP_DAC_READ_SEARCH",
            "CAP_CHOWN",
            "CAP_BPF",
        ]
        .contains(&word);
        let expected = if near_root {
            Some(atomos_catalogue::Severity::High)
        } else {
            judged
        };
        // Raw I/O stands only beside the device it reaches; the
        // capability's finding comes first.
        let device = if word == "CAP_SYS_RAWIO" {
            "    devices: [serial]\n"
        } else {
            ""
        };
        assert_eq!(
            weighed(&tunnel(&format!("    capabilities: [{word}]\n{device}"))),
            expected,
            "{word}"
        );
    }
    // A device low, but the two that open a subsystem of the kernel itself.
    for device in atomos_config::schema::devices::Device::ALL {
        let word = device.word();
        let expected = if ["kvm", "tun"].contains(&word) {
            atomos_catalogue::Severity::High
        } else {
            atomos_catalogue::Severity::Low
        };
        assert_eq!(
            weighed(&tunnel(&format!("    devices: [{word}]\n"))),
            Some(expected),
            "{word}"
        );
    }
}

/// Verifies: M3.242. Technique: partition. Oracle: specification.
/// `CAP_SYS_RAWIO` stands only beside a device word, which names the
/// hardware it reaches (the coordinator's ruling of 2026-12-30 05:10):
/// alone it is refused at its line, with the reason -- a service granted no
/// device has a /dev of its own, which takes the capability out of its
/// bounding set again (systemd.exec(5)) -- and beside any device word it is
/// taken; every other capability is taken alone.
#[test]
fn raw_hardware_access_stands_only_beside_its_device() {
    let refused = refused_at_home(&tunnel(
        "    capabilities: [CAP_NET_ADMIN, CAP_SYS_RAWIO]\n",
    ));
    assert_eq!(refused.field, "services.capabilities");
    assert_eq!(refused.problem, "CAP_SYS_RAWIO granted with no device");
    assert_eq!(refused.location.line, 8);
    assert!(
        refused.remedy.contains("name the device"),
        "{}",
        refused.remedy
    );
    for device in atomos_config::schema::devices::Device::ALL {
        accepted_at_home(&tunnel(&format!(
            "    capabilities: [CAP_SYS_RAWIO]\n    devices: [{}]\n",
            device.word()
        )));
    }
    accepted_at_home(&tunnel("    capabilities: [CAP_NET_ADMIN]\n"));
}

/// Requirement M3.242: the grants are closed lists by the kernel's names,
/// each once, and root is written only as `true`. Technique: partition --
/// a name outside the list (the port's capability, which `speaks` derives,
/// the pair that changes users, a lower-case one, a family the network
/// gives), twice, `root: false`; oracle: the program manifest's closed lists.
#[test]
fn the_grants_are_closed_lists_and_root_is_written_true() {
    for unknown in [
        "CAP_NET_BIND_SERVICE",
        "CAP_SETUID",
        "cap_net_admin",
        "CAP_ALL",
    ] {
        let said = on(
            NETWORKS,
            &tunnel(&format!("    capabilities: [{unknown}]\n")),
        )
        .expect_err("refused")
        .to_string();
        assert!(said.contains("CAP_NET_ADMIN"), "{unknown}: {said}");
    }
    for unknown in ["AF_INET", "AF_UNIX", "AF_INET6", "netlink"] {
        let said = on(NETWORKS, &tunnel(&format!("    families: [{unknown}]\n")))
            .expect_err("refused")
            .to_string();
        assert!(said.contains("AF_NETLINK"), "{unknown}: {said}");
    }
    let refused = refused_at_home(&tunnel(
        "    capabilities: [CAP_NET_ADMIN, CAP_NET_ADMIN]\n",
    ));
    assert_eq!(refused.problem, "the same capability twice");
    let refused = refused_at_home(&tunnel("    families: [AF_PACKET, AF_PACKET]\n"));
    assert_eq!(refused.problem, "the same family twice");
    let refused = refused_at_home(&tunnel("    root: false\n"));
    assert_eq!(refused.field, "services.root");
    assert_eq!(refused.problem, "root written as false");
    assert_eq!(refused.location.line, 8);
}

/// Requirement M3.193 (credentials): what a service is handed is claimed
/// where its program reads it -- its own credentials directory, not empty,
/// broken by the unit stopped -- with the keyring's table that gives it and
/// the order that starts the unit after the keyring. Technique: partition
/// over the three places a credential's delivery is held; oracle:
/// systemd.exec(5) (`$CREDENTIALS_DIRECTORY`) and the keyring's table
/// (decision 0033).
#[test]
fn its_credentials_are_claimed_where_its_program_reads_them() {
    let claims = claims_at_home(&tunnel(
        "    credentials:\n      - name: auth-key\n        secret: vault:tunnel-auth\n",
    ));
    let delivered = claim(&claims, "services:credential/tunnel/auth-key");
    assert_eq!(delivered.level, Level::Three);
    assert_eq!(
        delivered.check,
        Check::CommandSucceeds {
            argv: Argv::new(["test", "-s", "/run/credentials/tunnel.service/auth-key"])
        }
    );
    assert_eq!(
        delivered.breaker,
        Breaker::Stopped(Stopped::units(
            ["tunnel.service".to_owned()],
            Outcome::Otherwise
        ))
    );
    assert_eq!(
        claim(&claims, "services:after_the_keyring/tunnel").check,
        Check::CommandOutputContains {
            argv: Argv::new([
                "timeout",
                "5",
                "systemctl",
                "show",
                "--property=After",
                "--value",
                "tunnel.service",
            ]),
            needle: "atomos-keyring.service".to_owned()
        }
    );
    assert_eq!(
        claim(&claims, "services:given/tunnel/auth-key").check,
        Check::FileContains {
            path: "/etc/atomos/credentials.d/services".to_owned(),
            needle: "give\ttunnel.service\tauth-key\ttunnel-auth\n".to_owned()
        }
    );
}

/// Requirement M3.193, M3.242: the claims a project's service's grants and
/// state derive, each held where it should be and broken as it says --
/// root among the grants, which is handed no credential
/// (`a_service_granted_root_is_handed_no_credential`; the credentials'
/// claims are `its_credentials_are_claimed_where_its_program_reads_them`'s).
/// Technique: partition over each field written and not; oracle: the unit
/// the module writes (systemd.exec(5)) and the keyring's table (decision
/// 0033).
#[test]
fn its_grants_and_state_are_claimed_on_the_running_machine() {
    let claims = claims_at_home(&tunnel(
        "    speaks: [https]\n    reachable_from: [home]\n    state:\n      - file: \
         /etc/tunnel/node.key\n      - directory: /etc/tunnel/peers\n    capabilities: \
         [CAP_NET_ADMIN]\n    families: [AF_NETLINK]\n    root: true\n",
    ));
    assert_eq!(
        claim(&claims, "services:kept/tunnel/etc/tunnel/node.key").check,
        Check::SymlinkTargetEndsWith {
            path: "/etc/tunnel/node.key".to_owned(),
            suffix: "/var/lib/tunnel/etc/tunnel/node.key".to_owned()
        }
    );
    for directory in ["tunnel/etc/tunnel", "tunnel/etc/tunnel/peers"] {
        let made = claim(&claims, &format!("services:kept_in/{directory}"));
        let Check::CommandSucceeds { argv } = &made.check else {
            panic!("{:?}", made.check)
        };
        assert!(
            argv[2].ends_with(&format!("grep -qxF '{directory}'")),
            "{argv:?}"
        );
    }
    // Its capabilities exactly: the one granted and the port's, sorted.
    let Check::CommandSucceeds { argv } = &claim(&claims, "services:capabilities/tunnel").check
    else {
        panic!("a command")
    };
    assert!(
        argv[2].ends_with("= 'cap_net_admin cap_net_bind_service\n.'"),
        "{argv:?}"
    );
    let Check::CommandSucceeds { argv } =
        &claim(&claims, "services:family/tunnel/AF_NETLINK").check
    else {
        panic!("a command")
    };
    assert!(argv[2].ends_with("grep -qxF 'AF_NETLINK'"), "{argv:?}");
    assert_eq!(
        claim(&claims, "services:root/tunnel").check,
        Check::CommandOutputContains {
            argv: Argv::new(["systemctl", "show", "--property=User", "tunnel.service"]),
            needle: "User=root\n".to_owned()
        }
    );
    let Check::CommandSucceeds { argv } = &claim(&claims, "services:executes/tunnel").check else {
        panic!("a command")
    };
    // Each path list of write-xor-execute as systemd shows it, holding
    // the closure's words wherever and however often they stand: never `/`
    // alone (services.rs's own spelling before), nor the closure's words
    // first (d7c40979d5f7's), which a project service's walls, saying
    // `NoExecPaths=/` before the closure, broke.
    code_places_judged(argv);
    // A service granted nothing, handed nothing and keeping nothing outside
    // its state directory is claimed none of them, but its code's place.
    let plain = claims_at_home(&tunnel(""));
    let ids: Vec<&str> = plain
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("services:"))
        .collect();
    assert!(ids.contains(&"services:executes/tunnel"), "{ids:?}");
    for prefix in [
        "services:credential/",
        "services:given/",
        "services:after_the_keyring/",
        "services:kept",
        "services:capabilities/",
        "services:family/",
        "services:root/",
    ] {
        assert!(
            !ids.iter().any(|id| id.starts_with(prefix)),
            "{prefix} in {ids:?}"
        );
    }
}

/// That `argv`, the claim of a service's code places, holds against what
/// `systemctl show` says of the two path lists where the closure's words
/// stand in them whole, in any place and number, and fails where one is
/// missing. Oracle: systemd 257's shown value of a project service's unit,
/// the walls' `NoExecPaths=/` and `ExecPaths=/usr -/opt` before the
/// closure's lines (atomos-build2, 2027-01-02), and the breaker's emptied
/// list.
fn code_places_judged(argv: &Argv) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-systemctl-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let stand_in = temporary.path();
    atomos_testkit::executable::write(
        stand_in.join("systemctl"),
        "#!/bin/sh\ncase \"$1 $2 $3\" in\n  'show -P NoExecPaths') printf '%s\\n' \"$NOEXEC\" \
         ;;\n  'show -P ExecPaths') printf '%s\\n' \"$EXEC\" ;;\n  *) exit 9 ;;\nesac\n",
        0o755,
    );
    for (no_exec, exec, holds, what) in [
        (
            "/ / /dev /tmp /var/tmp /var/lib/tunnel /run/tunnel",
            "/usr -/opt /usr",
            true,
            "the walls' lists before the closure's",
        ),
        (
            "/ /dev /tmp /var/tmp",
            "/usr",
            true,
            "the closure's lists alone",
        ),
        (
            "/var/tmp /tmp /dev /",
            "-/opt /usr",
            true,
            "the words in another order",
        ),
        ("", "/usr -/opt /usr", false, "the breaker's emptied list"),
        ("/ /tmp /var/tmp", "/usr", false, "a list without /dev"),
        (
            "/ /dev /tmp /var/tmp",
            "/usr/bin -/opt",
            false,
            "no /usr among the places",
        ),
        (
            "/devices /tmp /var/tmp /",
            "/usr",
            false,
            "a word that only begins with one of the closure's",
        ),
    ] {
        let ran = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
            .env("NOEXEC", no_exec)
            .env("EXEC", exec)
            .output()
            .expect("sh runs");
        assert_eq!(
            ran.status.success(),
            holds,
            "{what}: {}",
            String::from_utf8_lossy(&ran.stdout)
        );
    }
}

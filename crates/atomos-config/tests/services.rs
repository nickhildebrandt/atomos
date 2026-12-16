// SPDX-License-Identifier: Apache-2.0

//! A program run as a native service of the operator's own (M3.22): what
//! the block refuses on its own terms and against the rest of the file, the
//! openings it makes, what a build decides for it without a line saying so,
//! and the claims it derives -- each of the last shown where it holds and
//! where it does not.

mod common;

use atomos_config::expectations::{Breaker, Check, Level, derive};
use atomos_config::openings::{Of, openings};
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{Port, Protocol};

use common::claims::claim;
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
                        off;\"]\n    ports: [tcp/80]\n    reachable_from: [home]\n    reads: \
                        [/srv/work/releases]\n";

/// The machine at home with `services` -- a block, as the file writes it.
fn at_home(services: &str) -> String {
    format!("{HOME}{services}")
}

/// The machine at home, its file `source`, accepted.
fn accepted_at_home(source: &str) -> Config {
    on(NETWORKS, source)
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error)))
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

#[test]
fn a_port_is_a_port_once_and_reached_from_a_network() {
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    ports: [80/tcp]\n    reachable_from: [home]\n"
    )));
    assert_eq!(
        (refused.field.as_str(), refused.problem.as_str()),
        ("services.ports", "not a port")
    );
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    ports: [tcp/80, tcp/80]\n    reachable_from: [home]\n"
    )));
    assert_eq!(refused.problem, "the same port twice");
    let refused = refused_at_home(&one(&format!(
        "{COMMAND}    ports: [tcp/80]\n    reachable_from: [home, home]\n"
    )));
    assert_eq!(refused.problem, "the same network twice");
    let refused = refused_at_home(&one(&format!("{COMMAND}    ports: [tcp/80]\n")));
    assert_eq!(
        (refused.field.as_str(), refused.problem.as_str()),
        ("services.ports", "a port no network reaches")
    );
    let refused = refused_at_home(&one(&format!("{COMMAND}    reachable_from: [home]\n")));
    assert_eq!(
        (refused.field.as_str(), refused.problem.as_str()),
        ("services.reachable_from", "a network that reaches no port")
    );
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
        "{COMMAND}    ports: [tcp/80]\n    reachable_from: [guests]\n"
    )));
    assert_eq!(refused.primary.field, "services.reachable_from");
    assert!(
        refused.problem.contains("which is not declared"),
        "{}",
        refused.problem
    );
    assert_eq!(refused.remedy, "the declared networks are: home, lab");
    let refused = expect_contradiction(
        "services:\n  - name: releases\n    command: [/usr/sbin/nginx]\n    ports: [tcp/80]\n    \
         reachable_from: [home]\n",
    );
    assert!(
        refused.remedy.contains("no networks are declared at all"),
        "{}",
        refused.remedy
    );
    // The internet reaches a service like any other network (Q-336).
    let exposed = "networks:\n  - network: uplink\nservices:\n  - name: releases\n    command: \
                   [/usr/sbin/nginx]\n    ports: [tcp/443]\n    reachable_from: [uplink]\n";
    let public = on(
        "networks:\n  - name: uplink\n    internet: exposed\n",
        exposed,
    )
    .expect("a public service is ordinary");
    assert_eq!(public.services[0].reachable_from[0].value, "uplink");
}

/// The line `releases`' port is written on in `at_home(RELEASES)`.
const PORT_LINE: u64 = 9;

#[test]
fn a_port_is_the_machine_s_for_one_service_alone() {
    let second = format!(
        "{RELEASES}  - name: mirror\n    command: [/usr/sbin/nginx]\n    ports: [tcp/80]\n    \
         reachable_from: [lab]\n"
    );
    let refused = contradicted_at_home(&at_home(&second));
    assert_eq!(refused.primary.field, "services.ports");
    assert_eq!(refused.related[0].field, "services.ports");
    assert_eq!(refused.related[0].location.line, PORT_LINE);
    assert!(
        refused
            .problem
            .contains("the service releases answers on already"),
        "{}",
        refused.problem
    );
    // Another protocol on the same number is another port.
    accepted_at_home(&at_home(&second.replace(
        "ports: [tcp/80]\n    reachable_from: [lab]",
        "ports: [udp/80]\n    reachable_from: [lab]",
    )));
}

#[test]
fn a_port_atomos_answers_on_itself_is_not_a_service_s() {
    // SSH, on another network than the service: one program binds a port on
    // every address the machine has.
    let ssh = format!(
        "{}users:\n  - name: nick\nssh:\n  reachable_from: [lab]\n  users:\n    - user: nick\n      \
         keys: [generate]\n",
        one(&format!(
            "{COMMAND}    ports: [tcp/22]\n    reachable_from: [home]\n"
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
                    ports: [tcp/53]\n    reachable_from: [lan]\n";
    let refused = expect_contradiction_on(&lan("home.arpa"), resolver);
    assert_eq!(refused.related[0].field, "networks.role");

    // A WireGuard access, which the exposed network reaches.
    let tunnelled = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                     name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - \
                     name: phone\n          address: 10.99.0.2\n          key: \
                     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
    let tunnel = "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\ndns:\n  \
                  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nservices:\n  \
                  - name: beacon\n    command: [/usr/bin/beacon]\n    ports: [udp/51820]\n    \
                  reachable_from: [vpn]\n";
    let refused = expect_contradiction_on(tunnelled, tunnel);
    // The tunnel is the project's network's, said at its line there.
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("atomos.project.yaml: networks.name", 5)
    );
}

#[test]
fn a_port_a_link_of_the_project_answers_on_is_not_a_service_s() {
    // A link is the project's: no line of the machine's file to name.
    let source = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                  timezone: Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: exposed\n  - name: uplink-ham\n    internet: \
                  exposed\n  - name: lan-ber\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: \
                  lan-ham\n    range: 192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: \
                  gw-berlin\n    instances: one\n  - name: gw-hamburg\n    instances: one\nlinks:\n  \
                  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n";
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
            "services:\n  - name: beacon\n    command: [/usr/bin/beacon]\n    ports: \
             [udp/51820]\n    reachable_from: [lan-ber]\n",
        ),
        router("lan-ham", "uplink-ham", ""),
    ];
    let office = project::read("atomos.project.yaml", source).expect("the project");
    let read = office
        .machines
        .iter()
        .zip(&files)
        .map(|(entry, text)| {
            let machine = project::machine(&entry.file(), text).expect("read");
            (entry, entry.file(), machine)
        })
        .collect();
    let said = project::assemble_every(&office, "atomos.project.yaml", read)
        .expect_err("refused")
        .to_string();
    assert!(
        said.contains("which WireGuard link ber-ham to gw-hamburg answers on already"),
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
    // One the file declares, and one Debian makes: systemd would run the
    // service as it, rather than as a user of its own.
    let declared = format!("{}users:\n  - name: releases\n", at_home(RELEASES));
    let refused = contradicted_at_home(&declared);
    assert_eq!(refused.primary.field, "services.name");
    assert_eq!(refused.related[0].field, "users.name");
    let debian = at_home(&RELEASES.replace("name: releases", "name: www-data"));
    let refused = contradicted_at_home(&debian);
    assert_eq!(refused.primary.field, "services.name");
    assert_eq!(refused.related.len(), 0, "{:?}", refused.related);
}

// --- openings and decisions -------------------------------------------

#[test]
fn each_port_is_opened_on_each_network_it_is_reached_from_and_on_no_other() {
    let config = accepted_at_home(&at_home(RELEASES));
    let opened: Vec<_> = openings(&config)
        .into_iter()
        .filter(|opening| opening.of == Of::Service("releases".to_owned()))
        .collect();
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert_eq!(opened[0].from, "home");
    assert_eq!((opened[0].protocol, opened[0].port), (Protocol::Tcp, 80));
    assert_eq!(
        opened[0].because,
        "service releases, which this file asked for"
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
        "releases runs as a user systemd makes up for it, under atomos's baseline, granted the \
         one capability that binds a port below 1024; the units nginx enables do not start"
    );
    assert!(service.because.contains("line 6"), "{}", service.because);
    assert!(service.because.contains("tcp/80"), "{}", service.because);
    let decided = atomos_config::decisions::derive(&accepted_at_home(&one(&format!(
        "{COMMAND}    ports: [tcp/8080]\n    reachable_from: [home]\n"
    ))));
    let service = decided
        .iter()
        .find(|decision| decision.about == "service")
        .expect("a decision about the service");
    assert_eq!(
        service.decided,
        "releases runs as a user systemd makes up for it, under atomos's baseline"
    );
}

// --- claims ------------------------------------------------------------

#[test]
fn a_service_is_claimed_enabled_running_its_program_and_confined() {
    let claims = claims_at_home(&at_home(RELEASES));
    let enabled = claim(&claims, "services:enabled/releases");
    assert_eq!(enabled.level, Level::Two);
    assert_eq!(enabled.origin.field, "services.name");
    let Check::CommandSucceeds { argv } = &enabled.check else {
        panic!("{enabled:?}");
    };
    assert!(
        argv[2].contains("systemctl is-enabled 'releases.service'"),
        "{argv:?}"
    );
    assert!(matches!(&enabled.breaker, Breaker::Commands { breaks, .. }
        if breaks == "systemctl disable --quiet 'releases.service'"));

    let running = claim(&claims, "services:running/releases");
    assert_eq!(running.level, Level::Three);
    assert!(
        matches!(&running.check, Check::CommandOutputContains { needle, .. }
        if needle == "ActiveState=active")
    );
    assert!(
        matches!(&running.breaker, Breaker::Commands { breaks, mends }
        if breaks == "systemctl stop 'releases.service'"
            && mends == "systemctl start 'releases.service'")
    );

    let command = claim(&claims, "services:command/releases");
    assert_eq!(command.origin.field, "services.command");
    assert!(
        matches!(&command.check, Check::CommandOutputContains { needle, .. }
        if needle == "path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -e stderr -c \
                     /etc/releases/nginx.conf -g daemon off; ;")
    );
    assert!(matches!(&command.breaker, Breaker::Commands { breaks, .. }
        if breaks.contains("ExecStart=/bin/true")));

    let confined = claim(&claims, "services:confined/releases");
    assert_eq!(confined.level, Level::Three);
    assert!(matches!(&confined.check, Check::CommandSucceeds { argv }
        if argv == &["systemd-analyze", "security", "--threshold=20", "releases.service"]));
    assert!(matches!(&confined.breaker, Breaker::Commands { breaks, .. }
        if breaks.contains("ProtectSystem=no")));
}

#[test]
fn its_package_and_what_it_reads_are_claimed_where_they_are_said() {
    let claims = claims_at_home(&at_home(RELEASES));
    let package = claim(&claims, "services:package/releases");
    assert_eq!(package.origin.field, "services.package");
    assert!(
        matches!(&package.check, Check::FileContains { path, needle }
        if path == "/usr/lib/atomos/packages" && needle == "Package: nginx\n")
    );
    assert!(matches!(&package.breaker, Breaker::Commands { breaks, .. }
        if breaks.contains("'/^Package: nginx$/,/^$/d'")));
    let reads = claim(&claims, "services:reads/releases/srv/work/releases");
    assert_eq!(reads.origin.field, "services.reads");
    assert!(matches!(&reads.check, Check::CommandSucceeds { argv }
        if argv[2].contains("--property=ReadOnlyPaths") && argv[2].contains("'/srv/work/releases'")));
    assert!(matches!(&reads.breaker, Breaker::Commands { breaks, .. }
        if breaks.contains("ReadOnlyPaths=")));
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
    assert_eq!(reachable.origin.field, "services.reachable_from");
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
    assert_eq!(unreachable.origin.field, "services.ports");
    assert_eq!(unreachable.origin.line, Some(PORT_LINE));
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
        "{COMMAND}    ports: [udp/5683]\n    reachable_from: [home]\n"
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
        "    command: [/usr/sbin/nginx]\n    ports: [tcp/7443]\n    reachable_from: [lab]\n",
    ));
    // As the machine's file says the vault and `updates`, which read alone,
    // and as the project's administrators make the machine one pushed to.
    let read = atomos_config::project::machine(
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
        recovery: None,
        brake: atomos_brake::limits::Limits::default(),
    });
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        config.validate("gw.atomos.yaml")
    else {
        panic!("a service on the receiver's port taken");
    };
    assert!(
        refused.problem.contains("answers on tcp/7443"),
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

#[test]
fn a_service_on_the_receiver_s_port_of_a_network_the_machine_runs_is_refused_naming_the_administrators()
 {
    // Decision 0098: on a network the machine provides, the receiver
    // answers without a line saying so -- derived -- and a service there on
    // 7443 is refused, beside it the line that admits the administrators
    // who make the machine one pushed to, as no line names the network.
    let mut config = on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "networks:\n  - network: lan\n    role: provider\nservices:\n  - name: releases\n    \
         command: [/usr/sbin/nginx]\n    ports: [tcp/7443]\n    reachable_from: [lan]\nvault:\n  \
         unlock: passphrase\n",
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error)));
    config.published = Some(atomos_config::schema::update::Published {
        project: "home".to_owned(),
        at: atomos_config::error::Location { line: 4, column: 1 },
        administrators: Vec::new(),
        recovery: None,
        brake: atomos_brake::limits::Limits::default(),
    });
    assert_eq!(config.pushed_from(), vec!["lan"]);
    let Err(atomos_config::error::Error::Contradiction(refused)) =
        config.validate("gw.atomos.yaml")
    else {
        panic!("a service on the receiver's port taken");
    };
    assert!(
        refused.problem.contains("answers on tcp/7443"),
        "{}",
        refused.problem
    );
    assert_eq!(refused.related.len(), 1, "{:?}", refused.related);
    assert_eq!(refused.related[0].field, "administrators");
    assert_eq!(
        refused.related[0].location,
        atomos_config::error::Location { line: 4, column: 1 }
    );
    assert_eq!(
        refused.related[0].note,
        "the receiver of pushed versions answers on 7443"
    );
}

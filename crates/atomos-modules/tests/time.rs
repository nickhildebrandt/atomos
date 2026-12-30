// SPDX-License-Identifier: Apache-2.0

//! The clock, which nobody configures.
//!
//! A network of machines that disagree about the time is a network where every
//! certificate is arguable and every log is unorderable, and it produces a
//! dozen symptoms with no obvious cause. So every machine keeps time with the
//! time service of atomos's own, `atomos-time` (decision 0207), and a machine
//! that tells a network "the clock is here" serves it there, with
//! `atomos-time serve` (roadmap M5.155).

mod common;

use atomos_config::schema::time::{
    ACCOUNT, PROGRAM, SERVER_ACCOUNT, SERVER_UNIT, STEERER_UNIT, SYNCHRONISED_TARGET,
    SYNCHRONISED_WAITER_UNIT, SYNCHRONISER_SOCKET, SYNCHRONISER_UNIT, WAITER_UNIT,
};
use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::download::Downloads;
use atomos_modulekit::facility::Facility;
use atomos_modulekit::packages::Packages;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::sources::Sources;
use atomos_time::configuration::{
    Configuration, Hypervisor, NamesOverTls, ResolverOverTls, Server,
};
use atomos_time::hypervisor::KVM_CLOCK;

use common::files::text;
use common::sandboxes::Recording;

/// A router of two networks, beside an uplink of somebody else's and its
/// way out.
const GATEWAY: common::Case<'static> = (
    "domain: home.arpa
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
  - name: guest
    range: 10.20.16.0/20
    vlan: 20
  - name: external
    internet: none
  - name: wan
    internet: exposed
",
    "vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
  - network: guest
    role: provider
    address: 10.20.30.1
  - network: external
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
",
);

/// A machine on a network it only uses, behind which the internet is: its
/// project keeps time from the servers atomos recommends, and it serves no
/// time.
const LAPTOP: common::Case<'static> = (
    "networks:\n  - name: office\n    internet: outbound\n",
    "networks:\n  - network: office\n",
);

/// A virtual machine and nothing else to it.
const GUEST: common::Case<'static> = ("", "target: vm\n");

/// [`GATEWAY`], as a virtual machine.
const SERVING_GUEST: common::Case<'static> = (
    GATEWAY.0,
    "target: vm\nvault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
     provider\n  - network: guest\n    role: provider\n    address: 10.20.30.1\n  - network: \
     external\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
);

/// The server's socket unit, where systemd reads it.
const SOCKETS: &str = "/etc/systemd/system/atomos-time-serve.socket";

/// The values `text` sets `key` to, each line that begins with `key=`
/// without it, in order.
fn values_set<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    text.lines()
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .collect()
}

// --- every machine -----------------------------------------------------

#[test]
fn every_machine_keeps_time_without_being_asked() {
    // There is no field for this, and the master prompt says there will not be
    // one: time is configured without the user having to do anything for it.
    // Every machine keeps it with the time service -- one that serves time
    // as one that does not -- which reads the Public Suffix List and checks
    // a server's certificate against the authorities.
    for source in [GATEWAY, LAPTOP] {
        let sandbox = Recording::default();
        let image = common::build_case(source, &sandbox);
        let asked = sandbox.installed();
        for package in ["publicsuffix", "ca-certificates"] {
            assert!(asked.contains(&package.to_owned()), "{asked:?}");
        }
        assert_eq!(
            image
                .entry(&format!(
                    "/etc/systemd/system/multi-user.target.wants/{SYNCHRONISER_UNIT}"
                ))
                .expect("enabled")
                .content,
            Content::Symlink(format!("../{SYNCHRONISER_UNIT}"))
        );
    }
}

/// Verifies: REQ-NET-638. Technique: partition. Oracle: specification.
///
/// The list the time service reads on every machine -- the path its unit
/// is given read-only -- is a file a recipe of the base line ships, root's
/// and `0644`: libpsl's, laid from its signed release (D-20261229-0227), so
/// that an image whose base is laid from the recipes has it where the
/// service reads it. Its breaker is libpsl's recipe file with the
/// output's lines left out: read, it ships nothing at the path -- and the
/// service refuses to start naming the path (`atomos-time`'s
/// `a_public_suffix_list_missing_or_none_is_refused_with_its_cause`).
#[test]
fn the_list_the_time_service_reads_is_shipped_by_the_line_s_libpsl() {
    let read = atomos_time::program::Context::of_the_machine().suffixes;
    let path = read.to_str().expect("a path in UTF-8");
    let line = atomos_base_line::recipes().expect("the line's recipes");
    assert_eq!(
        shipping(&line, path),
        [("libpsl".to_owned(), "0644".to_owned())]
    );
    // The breaker: libpsl's recipe as its file is written, read by the one
    // reader, ships the list; the same text with the output's lines left
    // out ships nothing at the path.
    let text = include_str!("../../atomos-base-line/data/recipes/libpsl.yaml");
    let output = "    - file: /usr/share/publicsuffix/public_suffix_list.dat\n      \
                  mode: \"0644\"\n      from: list/public_suffix_list.dat\n      \
                  reason: {decision: D-20261229-0227}\n      licence: MPL-2.0\n";
    assert!(
        text.contains(output),
        "libpsl's output as the breaker takes it out"
    );
    let read = |text: &str| vec![atomos_recipe::read("libpsl", text).expect("libpsl's recipe")];
    assert_eq!(
        shipping(&read(text), path),
        [("libpsl".to_owned(), "0644".to_owned())]
    );
    assert_eq!(
        shipping(&read(&text.replace(output, "")), path),
        Vec::<(String, String)>::new()
    );
}

/// Each recipe of `recipes` that ships a file of root's at `path`, by its
/// name, with the file's mode.
fn shipping(recipes: &[atomos_recipe::Recipe], path: &str) -> Vec<(String, String)> {
    recipes
        .iter()
        .flat_map(|recipe| {
            recipe
                .outputs
                .runtime
                .iter()
                .filter(|output| output.path.as_str() == path && output.owner.is_none())
                .filter_map(|output| match output.kind {
                    atomos_recipe::outputs::Kind::File { mode, .. } => {
                        Some((recipe.name.to_string(), mode.to_string()))
                    }
                    _ => None,
                })
        })
        .collect()
}

#[test]
fn the_clock_comes_from_five_operators_over_nts() {
    // Q-150, decision 0207 as amended 2026-12-25 and 2026-12-31: the servers
    // of five operators, each proving who it is -- on the router as on every machine.
    let written = text(
        &common::build_case(GATEWAY, &Recording::default()),
        TIME_SERVICE_FILE,
    );
    let read = Configuration::read(&written).expect("its file");
    let names: Vec<&str> = read
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect();
    assert_eq!(names, atomos_config::choices::TIME_SERVERS);
    // Counted as the service counts them, by Debian's Public Suffix List:
    // nine servers of five operators, none unattributed, and a quorum of
    // two known operators -- besides more than half of those that answer
    // (decision 0207) -- so one operator unreachable leaves four that
    // still set the clock.
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("time.yaml");
    std::fs::write(&file, &written).expect("written");
    let mut journal = Vec::new();
    assert_eq!(
        atomos_time::program::check(
            &file,
            &atomos_time::program::Context::of_the_machine().suffixes,
            &mut journal,
        ),
        std::process::ExitCode::SUCCESS
    );
    let said = String::from_utf8(journal).expect("text");
    assert!(
        said.contains(
            "9 server(s) of 5 known operator(s), 0 of none known, 2 known operator(s) and 0 of \
             none known to agree"
        ),
        "{said}"
    );
}

#[test]
fn a_network_with_its_own_clock_names_it_and_never_plain_ntp() {
    let configuration = Configuration::read(&text(
        &common::build_case(
            (
                &format!(
                    "{}time:\n  servers: [clock.example.net, 10.0.0.123]\n",
                    GATEWAY.0
                ),
                GATEWAY.1,
            ),
            &Recording::default(),
        ),
        TIME_SERVICE_FILE,
    ))
    .expect("its file");
    let names: Vec<&str> = configuration
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect();
    assert_eq!(names, ["clock.example.net", "10.0.0.123"], "in their place");

    // And never over plain NTP (Q-243): there is no way to say it.
    let plain = common::projects::on("time:\n  servers: [10.0.0.123]\n  nts: false\n", "")
        .expect_err("refused");
    assert!(
        plain.to_string().contains("unknown field `nts`"),
        "{}",
        atomos_error::said(&plain)
    );
}

// --- a machine that serves ---------------------------------------------

#[test]
fn a_machine_serves_time_exactly_where_it_serves_addresses() {
    // The DHCP option says "the clock is here", so here is where it has to
    // be: on its address on each network it runs, NTP and NTS's key
    // exchange each, bound whether the address is there yet or not, and
    // open to those networks alone -- the network around the address, its
    // host part cleared rather than trusted to be zero.
    let image = common::build_case(GATEWAY, &Recording::default());
    let sockets = text(&image, SOCKETS);
    assert_eq!(
        values_set(&sockets, "ListenDatagram"),
        ["192.168.10.1:123", "10.20.30.1:123"],
        "{sockets}"
    );
    assert_eq!(
        values_set(&sockets, "ListenStream"),
        ["192.168.10.1:4460", "10.20.30.1:4460"],
        "{sockets}"
    );
    for line in [
        "FreeBind=yes",
        "IPAddressAllow=192.168.10.0/24 10.20.16.0/20",
        "IPAddressDeny=any",
        "Accept=no",
        "WantedBy=sockets.target",
    ] {
        assert!(
            sockets.contains(&format!("\n{line}\n")),
            "{line}: {sockets}"
        );
    }
    assert!(
        image
            .entry("/etc/systemd/system/sockets.target.wants/atomos-time-serve.socket")
            .is_some()
    );
}

#[test]
fn the_server_binds_nothing_holds_nothing_and_is_issued_its_certificate() {
    // Roadmap M5.155: an account of its own, which holds the key its
    // certificate is for; no capability, no network of its own -- its
    // sockets systemd's, open to the served networks alone, for anything
    // it would open itself too; its certificate and key the keyring issues
    // at its start, for the names the machine is served under (Q-263).
    let image = common::build_case(GATEWAY, &Recording::default());
    let serving = text(&image, &unit(SERVER_UNIT));
    for line in [
        &format!("ExecStart={PROGRAM} serve"),
        "Type=exec",
        &format!("User={SERVER_ACCOUNT}"),
        &format!("Group={SERVER_ACCOUNT}"),
        "Restart=on-failure",
        // What the time service knows it follows over its interface: after
        // the interface's socket, wanting it, and after the service.
        "Wants=atomos-time.socket",
        "After=atomos-time.socket atomos-time.service",
        "Requires=atomos-time-serve.socket",
        "After=atomos-time-serve.socket",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "IPAddressAllow=192.168.10.0/24 10.20.16.0/20",
        "IPAddressDeny=any",
        "CapabilityBoundingSet=",
        "PrivateDevices=yes",
        "ProtectClock=yes",
        "NoNewPrivileges=yes",
        "LoadCredential=nts.pem:/run/atomos-keyring/give",
        "LoadCredential=nts.key:/run/atomos-keyring/give",
        "WantedBy=multi-user.target",
    ] {
        assert!(
            serving.contains(&format!("\n{line}\n")),
            "{line}: {serving}"
        );
    }
    let table = text(&image, &atomos_config::schema::time::server_table());
    assert!(
        table.ends_with(
            "\nissue\tatomos-time-serve.service\tnts.pem\tnts.key\tca_issuing_gw\tgw.home.arpa\n"
        ),
        "{table}"
    );
    let entry = image
        .entry(&atomos_config::schema::time::server_table())
        .expect("the table");
    assert_eq!(entry.mode, 0o600);
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with(&format!("{SERVER_ACCOUNT}:x:"))
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
}

#[test]
fn a_step_that_names_no_names_to_serve_nts_under_serves_plain_ntp_alone() {
    // Equivalence class of the serving step with no names (`nts` empty),
    // which the planner writes where no CA vouches for this machine
    // (Q-278): the server binds no key exchange's port, is handed no
    // certificate and asks the keyring for none, and the devices that speak
    // no NTS are still answered (Q-263) -- where GATEWAY's step, with its
    // names, has all three.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = atomos_modules::systemd::Failed::Said.carry(
        Step::new(
            atomos_modules::time::ID,
            "keep and serve the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("servers", "ptbtime1.ptb.de")
        .with("routers", "")
        .with("settable", "true")
        .with("served", "192.168.10.1 10.20.30.1")
        .with("networks", "192.168.10.0/24 10.20.16.0/20")
        .with("nts", ""),
    );
    atomos_modules::time::Time
        .run(&step, &mut build)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let sockets = text(&image, SOCKETS);
    assert_eq!(
        values_set(&sockets, "ListenDatagram"),
        ["192.168.10.1:123", "10.20.30.1:123"],
        "{sockets}"
    );
    assert_eq!(values_set(&sockets, "ListenStream"), Vec::<&str>::new());
    let serving = text(&image, &unit(SERVER_UNIT));
    assert_eq!(values_set(&serving, "LoadCredential"), Vec::<&str>::new());
    assert_eq!(
        values_set(&serving, "Requires"),
        ["atomos-time-serve.socket"],
        "{serving}"
    );
    let served = common::build_case(GATEWAY, &Recording::default());
    assert_eq!(
        values_set(&text(&served, SOCKETS), "ListenStream"),
        ["192.168.10.1:4460", "10.20.30.1:4460"]
    );
}

#[test]
fn a_network_this_machine_only_uses_is_not_served_even_at_a_fixed_address() {
    // Serving follows the role, not whether there is a subnet to name: an
    // uplink with an address of its own is the provider's network, and a
    // time server open to it is open to whoever else is on it.
    let image = common::build_case(
        (
            "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
             vlan: 10\n  - name: external\n    internet: none\n  - name: wan\n    internet: \
             exposed\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
             provider\n  - network: external\n    address: 203.0.113.5/24\n  - network: \
             wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        ),
        &Recording::default(),
    );
    let sockets = text(&image, SOCKETS);
    assert_eq!(values_set(&sockets, "ListenDatagram"), ["192.168.10.1:123"]);
    assert_eq!(values_set(&sockets, "IPAddressAllow"), ["192.168.10.0/24"]);
}

#[test]
fn a_router_pair_s_members_serve_on_their_own_addresses_and_the_pair_s() {
    // Decision 0128: the clients are told the pair's virtual address, which
    // one member holds at a time; each binds it all the same (FreeBind), and
    // answers on it the moment it takes it over -- and on its own address
    // too. Its certificate is for the pair's name and its own.
    let (a, _) = common::pair();
    let shared: Vec<(String, String)> = a
        .pair
        .as_ref()
        .expect("a member")
        .networks
        .iter()
        .map(|network| (network.own.clone(), network.address.clone()))
        .collect();
    let built = common::built_assembled(a);
    let sockets = text(&built.image, SOCKETS);
    let expected: Vec<String> = shared
        .iter()
        .flat_map(|(own, address)| [format!("{own}:123"), format!("{address}:123")])
        .collect();
    assert_eq!(
        values_set(&sockets, "ListenDatagram"),
        expected,
        "{sockets}"
    );
    assert!(sockets.contains("\nFreeBind=yes\n"), "{sockets}");
    let names = atomos_config::schema::time::certified_names(&built.config).expect("served");
    assert!(
        names.iter().any(|name| name.starts_with("gw.")),
        "the pair's name: {names:?}"
    );
    assert!(
        names.iter().any(|name| name.starts_with("gw-a.")),
        "its own: {names:?}"
    );
}

#[test]
fn the_step_says_what_it_serves() {
    for (source, expected) in [
        (
            LAPTOP,
            "Configure time synchronisation over NTS (atomos-time)",
        ),
        (
            GATEWAY,
            "Configure time synchronisation over NTS (atomos-time), serving 192.168.10.0/24, \
             10.20.16.0/20",
        ),
    ] {
        let config = common::assembled_case(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

        // Its install, its place of the clock's last known time, laid once
        // the accounts' composer made the synchronising account, and its
        // declared accounts' action.
        let steps = plan::steps_of(&plan, atomos_modules::time::ID);
        assert_eq!(steps.len(), 3);
        assert!(
            steps.iter().any(|planned| planned.step.summary == expected),
            "{steps:?}"
        );
        assert!(
            steps.iter().any(|planned| planned.step.summary
                == "Lay the place the clock's last known time is kept, the synchronising \
                        account's"),
            "{steps:?}"
        );
    }
}

// --- the clock of the machine that runs the network ---------------------

/// Requirement: Q-499 and the coordinator's ruling of 2026-12-24 -- a
/// machine whose vault did not open keeps its clock and serves it: the
/// time server is given the certificate and key it serves NTS with by the
/// keyring where the vault opened, and words that are neither where it did
/// not, and starts either way, once the vault's gate looked -- wanting it,
/// never requiring it, nor conditioned on the keyring's socket. Technique:
/// equivalence partitioning -- a router that serves its networks the time,
/// with a vault. Oracle: systemd.exec(5) -- `SetCredential=` is the value
/// of a credential `LoadCredential=` could not load, and one with no value
/// is ignored ("Invalid syntax", read on systemd 257's boot of the vaulted
/// machine, 2026-12-24) -- and systemd.unit(5).
#[test]
fn the_server_serves_the_clock_where_the_vault_gives_it_no_certificate() {
    let image = common::build_case(GATEWAY, &Recording::default());
    let serving = text(&image, &unit(SERVER_UNIT));
    for line in [
        "Wants=atomos-vault-opened.service",
        "After=atomos-vault-opened.service",
        "LoadCredential=nts.pem:/run/atomos-keyring/give",
        "LoadCredential=nts.key:/run/atomos-keyring/give",
        "SetCredential=nts.pem:not given: its source gave nothing at this start",
        "SetCredential=nts.key:not given: its source gave nothing at this start",
    ] {
        assert!(
            serving.contains(&format!("\n{line}\n")),
            "{line}: {serving}"
        );
    }
    for line in [
        "Requires=atomos-vault-opened.service",
        "ConditionPathExists=",
        "atomos-keyring.service",
    ] {
        assert!(!serving.contains(line), "{line}: {serving}");
    }
}

#[test]
fn a_machine_asks_its_router_s_clock_first_over_nts_where_it_serves_one() {
    // Q-243: by its name on the network, which its certificate is for, and
    // nearby -- asked from every sixteen seconds on.
    let asked = |config: atomos_config::schema::Config| {
        let built = common::built_assembled(config);
        Configuration::read(&text(&built.image, TIME_SERVICE_FILE)).expect("its file")
    };
    // The router of this project has no way out, and so no clock of its own
    // to serve: nobody asks it first.
    assert!(
        !asked(common::the_router_s_neighbour())
            .servers
            .iter()
            .any(|server| server.nearby)
    );
    // One that keeps a clock, as the project tells its neighbours of it.
    let mut told = common::the_router_s_neighbour();
    told.networks[0]
        .named_by
        .as_mut()
        .expect("told who runs lan")
        .clock = Some("gw.lan.office.example.com".to_owned());
    let named = asked(told);
    assert_eq!(
        named.servers,
        [Server {
            name: "gw.lan.office.example.com".to_owned(),
            nearby: true
        }],
        "and no server of the internet, which nothing of the project reaches: its \
         project writes none"
    );
    // A machine that serves time, told of another's: the same, first.
    let mut serving = common::assembled_case(GATEWAY);
    if let Some(named_by) = serving.networks[0].named_by.as_mut() {
        named_by.clock = Some("gw.lan.office.example.com".to_owned());
    } else {
        serving.networks[0].named_by = Some(atomos_config::project::NamedBy {
            address: "10.0.0.1".to_owned(),
            resolver: Some("10.0.0.1".to_owned()),
            name: "gw.lan.office.example.com".to_owned(),
            entered: atomos_config::error::Location { line: 1, column: 1 },
            also: Vec::new(),

            hardware: None,
            domain: None,
            clock: Some("gw.lan.office.example.com".to_owned()),
        });
    }
    assert_eq!(
        asked(serving).servers[0],
        Server {
            name: "gw.lan.office.example.com".to_owned(),
            nearby: true
        }
    );
}

/// Verifies: REQ-TIME-286. Technique: partition. Oracle: specification.
///
/// Decision 0207, "names over TLS" (the coordinator's ruling of
/// 2026-12-29): a machine whose own resolver asks every name of the
/// project's resolvers over TLS, its image holding the project's root,
/// tells its time service those resolvers -- each its address and the name
/// it proves -- and that root, which the synchronising process does not
/// start without. Nothing where the image holds no root yet, and nothing on
/// the router, which asks no project's resolver.
#[test]
fn a_client_of_the_project_s_resolvers_asks_its_servers_names_of_them_over_tls() {
    let root =
        atomos_cryptography::tls::Server::self_certified("Office Test Root").expect("a root");
    let mut desk = common::the_router_s_neighbour();
    desk.trust.as_mut().expect("the project's trust").root = Some(root.certificate().to_owned());
    let resolvers: Vec<ResolverOverTls> = desk
        .project_resolvers()
        .into_iter()
        .map(|resolver| ResolverOverTls {
            address: resolver.address,
            name: resolver.name,
        })
        .collect();
    assert_ne!(
        resolvers,
        Vec::new(),
        "the router is the project's resolver"
    );
    let built = common::built_assembled(desk);
    let read = Configuration::read(&text(&built.image, TIME_SERVICE_FILE)).expect("its file");
    assert_eq!(
        read.names_over_tls,
        Some(NamesOverTls {
            root: atomos_config::project::Trust::FILE.to_owned(),
            resolvers,
        })
    );
    let synchronising = text(&built.image, &unit(SYNCHRONISER_UNIT));
    assert!(
        synchronising.contains(&format!(
            "\nReadOnlyPaths=/etc/atomos/time.yaml /usr/share/publicsuffix/public_suffix_list.dat \
             {}\n",
            atomos_config::project::Trust::FILE
        )),
        "{synchronising}"
    );
    // No root in the image yet: the machine's resolver is asked, as before.
    let unrooted = common::built_assembled(common::the_router_s_neighbour());
    let read = Configuration::read(&text(&unrooted.image, TIME_SERVICE_FILE)).expect("its file");
    assert_eq!(read.names_over_tls, None);
    // The router answers its own names, and asks no project's resolver.
    let mut router = common::neighbouring_router();
    if let Some(trust) = router.trust.as_mut() {
        trust.root = Some(root.certificate().to_owned());
    }
    let built = common::built_assembled(router);
    let read = Configuration::read(&text(&built.image, TIME_SERVICE_FILE)).expect("its file");
    assert_eq!(read.names_over_tls, None);
}

// --- a virtual machine -------------------------------------------------

#[test]
fn a_virtual_machine_s_step_is_not_a_real_machine_s() {
    // As the kernel's: what the step does differs, so its key does.
    let input = |source: common::Case<'_>| {
        let config = common::assembled_case(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::time::ID)[0]
            .step
            .inputs
            .get("hypervisor")
            .cloned()
    };
    assert_eq!(input(GUEST).as_deref(), Some("kvm"));
    assert_eq!(input(LAPTOP), None);
}

// --- the time service, on every machine ------------------------------

/// Where the time service's file is, as its program reads it.
const TIME_SERVICE_FILE: &str = atomos_time::configuration::FILE;

/// Where the image carries `unit`.
fn unit(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}")
}

#[test]
fn a_machine_that_serves_no_time_answers_on_no_port_and_its_interface_is_a_path() {
    // Decision 0207 and the owner's D-20261224-1329-4: the time service
    // listens on no port. Its sockets are paths under /run: the steerer's,
    // of records, and its interface's, a stream of Varlink everyone on the
    // machine may connect to -- the service judges each caller by its
    // user -- which systemd listens on and hands the synchronising process
    // at the first connection.
    let image = common::build_case(LAPTOP, &Recording::default());
    let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
    assert!(!synchronising.contains("Listen"), "{synchronising}");
    let socket = text(&image, "/etc/systemd/system/atomos-time-steer.socket");
    assert!(
        socket.contains("\nListenSequentialPacket=/run/atomos-time/steer\n"),
        "{socket}"
    );
    assert_eq!(socket.matches("Listen").count(), 1, "{socket}");
    let interface = text(&image, &unit(SYNCHRONISER_SOCKET));
    for line in [
        "ListenStream=/run/atomos-time/de.ts13.atomos.Time",
        "SocketMode=0666",
        "DirectoryMode=0755",
        "Accept=no",
        "WantedBy=sockets.target",
    ] {
        assert!(
            interface.contains(&format!("\n{line}\n")),
            "{line}: {interface}"
        );
    }
    for absent in ["SocketUser", "SocketGroup"] {
        assert!(!interface.contains(absent), "{absent}: {interface}");
    }
    assert_eq!(interface.matches("Listen").count(), 1, "{interface}");
    assert_eq!(
        image
            .entry(&format!(
                "/etc/systemd/system/sockets.target.wants/{SYNCHRONISER_SOCKET}"
            ))
            .expect("enabled")
            .content,
        Content::Symlink(format!("../{SYNCHRONISER_SOCKET}"))
    );
}

#[test]
fn the_time_service_asks_the_routers_first_then_the_project_s_servers_each_once() {
    // Q-243: the clock of the machine that runs a network this one is on,
    // nearby; then the project's servers -- one the router's name besides
    // counted once, as the file refuses a server named twice.
    let mut told = common::the_router_s_neighbour();
    told.networks[0]
        .named_by
        .as_mut()
        .expect("told who runs lan")
        .clock = Some("gw.lan.office.example.com".to_owned());
    told.time = atomos_config::recommended::on(
        "time:\n  servers: [GW.lan.office.example.com, clock.example.net, 10.0.0.123]\n",
        "",
    )
    .expect("a project's servers")
    .time;
    let read = Configuration::read(&text(
        &common::built_assembled(told).image,
        TIME_SERVICE_FILE,
    ))
    .expect("the program reads its file");
    assert_eq!(
        read.servers,
        [
            Server {
                name: "gw.lan.office.example.com".to_owned(),
                nearby: true
            },
            Server {
                name: "clock.example.net".to_owned(),
                nearby: false
            },
            Server {
                name: "10.0.0.123".to_owned(),
                nearby: false
            },
        ]
    );
}

#[test]
fn the_time_service_s_file_is_written_with_the_writer_its_program_reads() {
    // One format, both sides (CONTRIBUTING §7): the module writes the file
    // through the program's own writer, everyone's to read, root's.
    let image = common::build_case(LAPTOP, &Recording::default());
    let written = text(&image, TIME_SERVICE_FILE);
    let read = Configuration::read(&written).expect("the program reads its file");
    assert_eq!(written, read.written());
    assert!(written.starts_with("# Written by atomos"), "{written}");
    assert_eq!(
        written.matches("# Written by atomos").count(),
        1,
        "{written}"
    );
    let entry = image.entry(TIME_SERVICE_FILE).expect("the file");
    assert_eq!(entry.mode, 0o644);
    assert_eq!(entry.owner, atomos_modulekit::rootfs::Owner::ROOT);
    // The recommended servers, none of them nearby.
    let names: Vec<&str> = read
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect();
    assert_eq!(names, atomos_config::choices::TIME_SERVERS);
    assert!(read.servers.iter().all(|server| !server.nearby));
}

/// [`Recording`], standing for a build that knows the archive's state:
/// the moment it stamps.
struct Dated(Recording);

impl Sandbox for Dated {
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        self.0.run(image, grant)
    }

    fn facility(&self) -> Option<&dyn Facility> {
        self.0.facility()
    }

    fn packages(&self) -> Option<&dyn Packages> {
        self.0.packages()
    }

    fn downloads(&self) -> Option<&dyn Downloads> {
        self.0.downloads()
    }

    fn moment(&self) -> Option<u64> {
        Some(1_796_774_400)
    }
}

#[test]
fn the_image_s_date_bounds_the_clock_as_the_build_stamps_it() {
    // Q-244, Q-277: the moment the build stamps its programs with is the
    // image's date, before which no clock is set; where a build knows no
    // state of the archive, trixie's release, before which no image of this
    // atomos was built.
    let epoch = |sandbox: &dyn Sandbox| {
        Configuration::read(&text(
            &common::build_case(LAPTOP, sandbox),
            TIME_SERVICE_FILE,
        ))
        .expect("its file")
        .epoch
    };
    assert_eq!(epoch(&Dated(Recording::default())), 1_796_774_400);
    assert_eq!(
        epoch(&Recording::default()),
        atomos_config::debian::RELEASED.at
    );
}

#[test]
fn the_clock_starts_no_earlier_than_the_image_s_date_and_keeps_the_last_time_it_knew() {
    // Q-244: PID 1 reads the image's date from /usr/lib/clock-epoch as it
    // starts -- an empty file, which the packed image dates. The time
    // service keeps the last time it knew the clock in systemd-timesyncd's
    // place, its account's, which the image carries so that it is there to
    // write in memory, and which its unit may write without waiting for it.
    for source in [LAPTOP, GATEWAY] {
        let image = common::build_case(source, &Recording::default());
        let epoch = image
            .entry(atomos_config::schema::time::CLOCK_EPOCH)
            .expect("the image's date");
        assert_eq!(epoch.content, Content::File(Vec::new()));
        assert_eq!(epoch.mode, 0o644);
        assert_eq!(epoch.owner, atomos_modulekit::rootfs::Owner::ROOT);
        let saved = image
            .entry(atomos_config::schema::time::SAVED_TIME)
            .expect("the place");
        assert_eq!(saved.content, Content::Directory);
        assert_eq!(saved.mode, 0o755);
        let uid = atomos_modules::account::uid(&image, ACCOUNT)
            .expect("the databases read")
            .expect("the account");
        assert_eq!(saved.owner.uid, uid);
        let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
        assert!(
            synchronising.contains("\nReadWritePaths=-/var/lib/systemd/timesync\n"),
            "{synchronising}"
        );
        assert_eq!(
            values_set(&synchronising, "StateDirectory"),
            Vec::<&str>::new()
        );
    }
    // And the place is the state model's, as the unit reaches it.
    assert_eq!(
        atomos_config::state::CLOCK.path,
        atomos_config::schema::time::SAVED_TIME
    );
    assert_eq!(atomos_config::state::CLOCK.unit, Some(SYNCHRONISER_UNIT));
}

#[test]
fn the_steerer_holds_the_clock_alone_and_nothing_else_and_starts_once_a_boot() {
    // Decision 0207: CAP_SYS_TIME and the clock's calls, no network but
    // local sockets, its socket the synchronising account's alone, and one
    // start a boot -- its socket's next connection starts no second one.
    // Decision 0295 as amended 2026-12-26: an account of its own, numbered
    // by its name, whose number the retention takes its records by -- with
    // every wall `DynamicUser=` gave it written out. Decision 0207 as
    // amended 2026-12-29: the TPM's resource manager the one device it
    // reaches, in the TPM's group, after the TPM's target -- the record of
    // the latest time the machine vouches for is its alone.
    let image = common::build_case(LAPTOP, &Recording::default());
    let steering = text(&image, &unit(STEERER_UNIT));
    for line in [
        &format!("ExecStart={PROGRAM} steer"),
        "Type=exec",
        "Requires=atomos-time-steer.socket",
        "StandardInput=socket",
        "User=atomos-time-steer",
        "Group=atomos-time-steer",
        "Restart=no",
        "StartLimitIntervalSec=infinity",
        "StartLimitBurst=1",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "CapabilityBoundingSet=CAP_SYS_TIME",
        "AmbientCapabilities=CAP_SYS_TIME",
        "SystemCallFilter=@clock",
        "DeviceAllow=/dev/tpmrm0 rw",
        "SupplementaryGroups=tss",
        "After=tpm2.target",
        "ReadOnlyPaths=/etc/atomos/time.yaml",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=disconnected",
        "RemoveIPC=yes",
        "RestrictSUIDSGID=yes",
    ] {
        assert!(
            steering.contains(&format!("\n{line}\n")),
            "{line}: {steering}"
        );
    }
    assert!(
        text(&image, "/etc/passwd").contains(
            "\natomos-time-steer:x:469:469:atomos-time-steer:/nonexistent:/usr/sbin/nologin\n"
        ),
        "the steerer's account, at the number its name leads to"
    );
    assert!(!steering.contains("ProtectClock=yes"), "{steering}");
    assert!(!steering.contains("PrivateDevices=yes"), "{steering}");
    // The synchronising process reaches no TPM.
    let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
    for granted in ["/dev/tpmrm0", "SupplementaryGroups=tss"] {
        assert!(
            !synchronising.contains(granted),
            "{granted}: {synchronising}"
        );
    }
    assert!(
        steering.contains("# ProtectClock= left out: setting the clock is what this unit is for"),
        "{steering}"
    );
    assert!(
        !steering.contains("[Install]"),
        "its socket starts it: {steering}"
    );
    let socket = text(&image, "/etc/systemd/system/atomos-time-steer.socket");
    for line in [
        "SocketMode=0600",
        &format!("SocketUser={ACCOUNT}"),
        &format!("SocketGroup={ACCOUNT}"),
        "Accept=no",
        "WantedBy=sockets.target",
    ] {
        assert!(socket.contains(&format!("\n{line}\n")), "{line}: {socket}");
    }
    assert!(
        image
            .entry("/etc/systemd/system/sockets.target.wants/atomos-time-steer.socket")
            .is_some()
    );
}

#[test]
fn the_synchronising_process_reaches_the_internet_with_no_capability_at_all() {
    // Decision 0207: the process that parses what the internet sends holds
    // nothing; it reads the kernel's discipline of the clock, and changes it
    // only by asking the steerer. Its own account, which the steerer's
    // socket belongs to; its runtime directory, where both sockets are,
    // kept when it stops, so that no socket is taken away with it; started
    // by its interface's socket, which it is handed as its standard input,
    // and by the boot.
    let image = common::build_case(LAPTOP, &Recording::default());
    let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
    for line in [
        &format!("ExecStart={PROGRAM} synchronise"),
        "Type=exec",
        &format!("User={ACCOUNT}"),
        "Restart=on-failure",
        // The servers, and the kernel's announcements of its routes.
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "CapabilityBoundingSet=",
        "SystemCallFilter=@clock",
        "RuntimeDirectory=atomos-time",
        "RuntimeDirectoryPreserve=yes",
        "ReadOnlyPaths=/etc/atomos/time.yaml /usr/share/publicsuffix/public_suffix_list.dat",
        "ReadWritePaths=-/var/lib/systemd/timesync",
        // Never after the network, which the boot would wait for with it.
        "After=nss-lookup.target",
        "Requires=atomos-time.socket",
        "After=atomos-time.socket",
        "StandardInput=socket",
        "WantedBy=multi-user.target",
    ] {
        assert!(
            synchronising.contains(&format!("\n{line}\n")),
            "{line}: {synchronising}"
        );
    }
    for absent in ["AmbientCapabilities", "ProtectClock=yes", "PrivateNetwork"] {
        assert!(!synchronising.contains(absent), "{absent}: {synchronising}");
    }
    // Its account, a service account of its own (§12b).
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with(&format!("{ACCOUNT}:x:"))
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    // A check of the boot's assessment, as the clock's keeper is (Q-383).
    assert_eq!(
        image
            .entry(&format!(
                "/etc/systemd/system/boot-complete.target.requires/{SYNCHRONISER_UNIT}"
            ))
            .expect("required")
            .content,
        Content::Symlink(format!("../{SYNCHRONISER_UNIT}"))
    );
}

#[test]
fn time_sync_target_is_reached_once_the_time_service_says_the_clock_is_set() {
    // systemd.special(7): a provider pulls the target in and orders itself
    // before it; consumers order after it alone -- not multi-user.target,
    // which the default dependencies would hold back while it waits, as
    // systemd-time-wait-sync has none. Bounded, as Debian bounds its own waits,
    // and a wait whose time ran out no failure of the unit's, which a boot's
    // assessment would count; local sockets alone and no capability. It
    // asks the time service's interface (D-20261224-1329-4): after its
    // socket, wanting it, and after the service, so that its first question
    // is answered within the client's bound; the clock's discipline it
    // never reads itself, and so is refused it.
    let image = common::build_case(LAPTOP, &Recording::default());
    let waiting = text(&image, &unit(WAITER_UNIT));
    for line in [
        &format!("ExecStart={PROGRAM} wait 180"),
        "Type=oneshot",
        "RemainAfterExit=yes",
        "TimeoutStartSec=200s",
        "Wants=time-sync.target atomos-time.socket",
        "Before=time-sync.target shutdown.target",
        // Stopped at the machine's stop, as systemd-time-wait-sync is.
        "Conflicts=shutdown.target",
        "After=atomos-time.socket atomos-time.service",
        "WantedBy=multi-user.target",
        "DefaultDependencies=no",
        // The status the program ends a wait whose time ran out with.
        &format!("SuccessExitStatus={}", atomos_time::program::NOT_YET),
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "CapabilityBoundingSet=",
        "ProtectClock=yes",
        "DynamicUser=yes",
        "Restart=no",
    ] {
        assert!(
            waiting.contains(&format!("\n{line}\n")),
            "{line}: {waiting}"
        );
    }
}

/// A machine on a network the internet is not on, which no machine of its
/// project runs: no server it reaches and no hypervisor's clock -- nothing
/// sets its clock (`settable` false), as the installed machine of the QEMU
/// tier.
const UNREACHED: common::Case<'static> = (
    "networks:\n  - name: lab\n    internet: none\n",
    "networks:\n  - network: lab\n",
);

#[test]
fn a_machine_nothing_can_set_the_clock_of_waits_for_no_clock() {
    // Requirement: the wait for the clock where anything can set it
    // (`atomos_config::schema::time::settable`), and nowhere else: a wait
    // that can only run out holds `time-sync.target` -- and every
    // calendar timer and unit ordered after it -- back for three minutes at
    // every boot, a verdict delayed and never changed, as the updater
    // already reads it. Its claims follow it. Technique: equivalence
    // classes -- a machine with a server, one with a hypervisor's clock,
    // one with neither. Oracle: the image's units and the claims derived.
    for (case, waits) in [(LAPTOP, true), (GUEST, true), (UNREACHED, false)] {
        let config = common::assembled_case(case);
        assert_eq!(
            atomos_config::schema::time::settable(&config),
            waits,
            "{case:?}"
        );
        let image = common::build_case(case, &Recording::default());
        assert_eq!(image.entry(&unit(WAITER_UNIT)).is_some(), waits, "{case:?}");
        let claims = atomos_config::expectations::derive(&config);
        let about_the_wait = claims
            .iter()
            .filter(|claim| {
                claim.id == "time:sync_target"
                    || claim.id == format!("hardening:running/{WAITER_UNIT}")
                    || claim.id == format!("hardening:confined/{WAITER_UNIT}")
            })
            .count();
        assert_eq!(about_the_wait, if waits { 3 } else { 0 }, "{case:?}");
        // The time service itself everywhere.
        assert!(image.entry(&unit(SYNCHRONISER_UNIT)).is_some(), "{case:?}");
    }
}

#[test]
fn the_target_of_the_clock_synchronised_is_reached_by_its_waiter_s_success_on_every_machine() {
    // Decision 0207 as amended 2026-12-26 (the coordinator's ruling: no
    // mark file, for systemd either): `atomos-time-synchronised.target` is
    // reached by `atomos-time wait` with no bound, which ends well only once
    // the time service says the clock synchronised, its success starting the
    // target (`OnSuccess=`). Up once executed and wanted by
    // `multi-user.target`, so that no job of the boot waits for it; started
    // again where it failed, never given up; killed at a stop, which is so
    // no success and reaches nothing; the waiter's account and walls -- a
    // user of the moment, local sockets alone, no capability -- after the
    // interface's socket and the service, never wanting the socket, so that
    // its start again never starts a socket somebody stopped. No path unit,
    // and no file it watches. On every machine, one nothing is thought to
    // set the clock of among them, as a clock judged unsettable may still
    // be set. Technique: equivalence classes -- a machine with a server, one
    // with a hypervisor's clock, one with neither. Oracle: systemd.unit(5)
    // and systemd.service(5) of systemd 257: `OnSuccess=`, `Type=exec`,
    // `Restart=on-failure`, `KillSignal=`.
    for case in [LAPTOP, GUEST, UNREACHED] {
        let image = common::build_case(case, &Recording::default());
        let target = text(&image, &unit(SYNCHRONISED_TARGET));
        assert!(
            target.contains("[Unit]\nDescription=The clock synchronised by the time service\n"),
            "{case:?}: {target}"
        );
        assert!(!target.contains("[Install]"), "{case:?}: {target}");
        let waiting = text(&image, &unit(SYNCHRONISED_WAITER_UNIT));
        for line in [
            &format!("ExecStart={PROGRAM} wait"),
            &format!("OnSuccess={SYNCHRONISED_TARGET}"),
            "Type=exec",
            "Restart=on-failure",
            "RestartSec=1s",
            "RestartMaxDelaySec=1min",
            "StartLimitIntervalSec=0",
            "KillSignal=SIGKILL",
            "After=atomos-time.socket atomos-time.service",
            "WantedBy=multi-user.target",
            "PrivateNetwork=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=",
            "ProtectClock=yes",
            "DynamicUser=yes",
        ] {
            assert!(
                waiting.contains(&format!("\n{line}\n")),
                "{case:?}: {line}: {waiting}"
            );
        }
        // Up once executed, and nothing but 0 a success; wanting nothing
        // but the one loader of its enforced profile.
        for absent in [
            "RemainAfterExit=",
            "SuccessExitStatus=",
            "DefaultDependencies=",
        ] {
            assert!(!waiting.contains(absent), "{case:?}: {absent}: {waiting}");
        }
        let loader = atomos_config::expectations::profiles_loader_unit();
        assert!(
            waiting
                .lines()
                .filter(|line| line.starts_with("Wants="))
                .all(|line| line == format!("Wants={loader}")),
            "{case:?}: {waiting}"
        );
        assert_eq!(
            image
                .entry(&format!(
                    "/etc/systemd/system/multi-user.target.wants/{SYNCHRONISED_WAITER_UNIT}"
                ))
                .expect("enabled")
                .content,
            Content::Symlink(format!("../{SYNCHRONISED_WAITER_UNIT}"))
        );
        for gone in [
            "/etc/systemd/system/atomos-time-synchronised.path",
            "/etc/systemd/system/paths.target.wants/atomos-time-synchronised.path",
        ] {
            assert!(image.entry(gone).is_none(), "{case:?}: {gone}");
        }
    }
}

/// Verifies: D-20261230-0038-3 (a new unit brings its own confinement
/// profile), M4.9 -- the waiter that reaches the target of the clock
/// synchronised runs under its own `AppArmor` profile, enforced, on every
/// machine: its unit names the profile and wants and starts after the one
/// loader of every enforced profile, which runs the parser on it; the
/// profile, compiled from its manifest, lets it map its program and speak
/// over local sockets -- what asking the interface takes -- and grants no
/// capability, no other family of sockets and nothing its trace recorded;
/// the claims ask the profile enforced and the unit after its loader, and
/// hold no debt row for it. Technique: equivalence classes -- a machine
/// with a server, one with a hypervisor's clock, one with neither.
/// Oracle: the claims' own list (`atomos_config::expectations::ENFORCED`)
/// and `systemd.exec(5)` (`AppArmorProfile=` without `-`).
#[test]
fn the_waiter_of_the_clock_synchronised_runs_under_its_own_profile_enforced() {
    use atomos_config::expectations::{
        Check, UNPROFILED, derive, enforced_on, is_enforced, profiles_loader_unit,
    };
    let profile = SYNCHRONISED_WAITER_UNIT.trim_end_matches(".service");
    let loader = profiles_loader_unit();
    assert!(is_enforced(SYNCHRONISED_WAITER_UNIT));
    assert!(
        UNPROFILED
            .iter()
            .all(|debt| debt.unit != SYNCHRONISED_WAITER_UNIT)
    );
    for case in [LAPTOP, GUEST, UNREACHED] {
        let image = common::build_case(case, &Recording::default());
        let waiting = text(&image, &unit(SYNCHRONISED_WAITER_UNIT));
        for line in [
            format!("AppArmorProfile={profile}"),
            format!("Wants={loader}"),
            format!("After={loader}"),
        ] {
            assert!(
                waiting.lines().any(|said| said == line),
                "{case:?}: {line}: {waiting}"
            );
        }
        let loading = text(&image, &unit(&loader));
        assert!(
            loading.lines().any(|said| said
                .starts_with("ExecStart=/usr/sbin/apparmor_parser --replace --skip-cache -- ")
                && said
                    .split(' ')
                    .any(|word| word == format!("/etc/apparmor.d/{profile}"))),
            "{case:?}: {loading}"
        );
        let rules = text(&image, &format!("/etc/apparmor.d/{profile}"));
        for rule in [
            format!("profile \"{profile}\" {{"),
            format!("  {PROGRAM} mr,"),
            "  network unix stream,".to_owned(),
            "  unix,".to_owned(),
        ] {
            assert!(
                rules.lines().any(|said| said == rule),
                "{case:?}: {rule}: {rules}"
            );
        }
        // Nothing beyond what asking the interface takes: no capability,
        // no family of sockets but the local one, nothing traced.
        for refused in ["capability", "network inet", "network netlink"] {
            assert!(
                !rules
                    .lines()
                    .any(|said| said.trim_start().starts_with(refused)),
                "{case:?}: {refused}: {rules}"
            );
        }
        assert!(
            !rules.contains("What its trace recorded"),
            "{case:?}: {rules}"
        );
        let config = common::assembled_case(case);
        assert!(
            enforced_on(&config)
                .iter()
                .any(|unit| unit == SYNCHRONISED_WAITER_UNIT),
            "{case:?}"
        );
        let claims = derive(&config);
        let enforced = claims
            .iter()
            .find(|claim| claim.id == format!("hardening:apparmor/enforced/{profile}"))
            .unwrap_or_else(|| panic!("{case:?}: its profile is claimed enforced"));
        assert_eq!(
            enforced.check,
            Check::ProfileEnforced {
                profile: profile.to_owned()
            }
        );
        assert!(
            claims.iter().any(|claim| claim.id
                == format!("hardening:apparmor/loaded_before/{SYNCHRONISED_WAITER_UNIT}")),
            "{case:?}"
        );
    }
}

#[test]
fn a_virtual_machine_s_time_service_reads_its_hypervisor_s_clock_where_that_is_kvm() {
    // Round 16, M5.7: the driver loaded where the hypervisor is KVM, before
    // the synchronising process starts, by systemd's own unit as systemd
    // ships it, which the synchronising process wants and starts after --
    // what the time module writes for a virtual machine is stated whole by
    // its golden copy (`golden.rs`, `time/kvm-guest`); the clock's class
    // read, nothing else; the file says the hypervisor -- on a machine that
    // serves time as on one that does not.
    for source in [GUEST, SERVING_GUEST] {
        let image = common::build_case(source, &Recording::default());
        let read = Configuration::read(&text(&image, TIME_SERVICE_FILE)).expect("its file");
        assert_eq!(read.hypervisor, Some(Hypervisor::Kvm));
        let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
        for line in [
            "DeviceAllow=char-ptp r",
            "Wants=modprobe@ptp_kvm.service",
            "After=nss-lookup.target modprobe@ptp_kvm.service",
        ] {
            assert!(
                synchronising.contains(&format!("\n{line}\n")),
                "{line}: {synchronising}"
            );
        }
        // Debian leaves the clock's device root's alone, 0600: the account's
        // group is given it to read, by a rule of udev's that names the
        // clock as Debian's own rule does, and nobody else.
        let readers = text(&image, "/etc/udev/rules.d/70-atomos-ptp-kvm.rules");
        assert!(
            readers.ends_with(
                "SUBSYSTEM==\"ptp\", ATTR{clock_name}==\"KVM virtual PTP\", \
                 GROUP=\"atomos-time\", MODE=\"0640\"\n"
            ),
            "{readers}"
        );
        // The rule names the clock by the name the time service looks for
        // it by in the kernel's list: one fact, written once.
        assert!(
            readers.contains(&format!("ATTR{{clock_name}}==\"{KVM_CLOCK}\"")),
            "{readers}"
        );
    }
}

#[test]
fn a_real_machine_s_time_service_reads_its_own_clock_alone() {
    // No hypervisor in its file, and a /dev of its own.
    let laptop = common::build_case(LAPTOP, &Recording::default());
    assert_eq!(
        Configuration::read(&text(&laptop, TIME_SERVICE_FILE))
            .expect("its file")
            .hypervisor,
        None
    );
    let synchronising = text(&laptop, &unit(SYNCHRONISER_UNIT));
    assert!(
        synchronising.contains("\nPrivateDevices=yes\n"),
        "{synchronising}"
    );
    assert_eq!(
        values_set(&synchronising, "DeviceAllow"),
        Vec::<&str>::new()
    );
}

#[test]
fn a_file_the_time_service_would_refuse_is_refused_by_the_build() {
    // What the program would refuse at its start, the build refuses first:
    // a name no server has, which the configuration's check lets by.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = Step::new(
        atomos_modules::time::ID,
        "keep the clock",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("servers", "clock_one.example.net")
    .with("routers", "")
    .with("settable", "true");
    let error = atomos_modules::time::Time
        .run(&step, &mut build)
        .expect_err("refused");
    assert!(
        error
            .to_string()
            .contains("the time service would refuse the file this build writes for it"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };

    let step = || {
        Step::new(
            atomos_modules::time::ID,
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    let kept = || {
        step()
            .with("servers", "")
            .with("routers", "")
            .with("settable", "true")
    };
    for (step, said) in [
        (step(), "not even none"),
        (step().with("servers", ""), "not even none"),
        (step().with("routers", ""), "not even none"),
        (
            step().with("servers", "").with("routers", ""),
            "or whether anything can set the clock",
        ),
        (
            kept().with("served", "192.168.10.1"),
            "without both the addresses it serves on and the networks it serves",
        ),
        (
            kept().with("networks", "192.168.10.0/24"),
            "without both the addresses it serves on and the networks it serves",
        ),
    ] {
        let Err(error) = atomos_modules::time::Time.run(&step, &mut build) else {
            panic!("a step that does not even say \"no servers\" should be refused");
        };
        assert!(
            error.to_string().contains(said),
            "{said}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_clock_that_cannot_be_installed_is_not_a_clock() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = Step::new(
        atomos_modules::time::ID,
        "keep the clock",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("servers", "ptbtime1.ptb.de")
    .with("routers", "")
    .with("settable", "true");
    let Err(error) = atomos_modules::time::Time.run(&step, &mut build) else {
        panic!("a machine whose clock could not be installed is not a machine");
    };
    assert!(
        atomos_error::said(&error).contains("verified no index of the archive"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_places_the_claims_read_are_the_program_s_own() {
    // The claims name the time service's interface's socket unit by a
    // constant of their own: held here, where both are known, to the unit
    // this module writes for the place the program is handed; its file by
    // the program's own name of it (decision 0367).
    let machine = atomos_time::program::Context::of_the_machine();
    assert_eq!(
        machine.configuration,
        std::path::Path::new(atomos_time::configuration::FILE)
    );
    let image = common::build_case(LAPTOP, &Recording::default());
    assert!(
        text(&image, &unit(SYNCHRONISER_SOCKET))
            .contains(&format!("\nListenStream={}\n", machine.interface.display()))
    );
}

// SPDX-License-Identifier: Apache-2.0

//! Serving a network we run, and not serving one we joined.
//!
//! The second is the half that matters and the half nobody would notice: a
//! DHCP server answering on somebody else's uplink breaks *their* network, and
//! nothing on ours would say so.

mod common;

use atomos_config::read;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;

use common::build;
use common::files::text;
use common::sandboxes::Nothing;

const GATEWAY: &str = "\
name: gw
domain: office.example.com
dns:
  upstream: [9.9.9.9, 149.112.112.112]
networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
    subdomain: lan
    dhcp:
      range: 192.168.10.100-192.168.10.200
  - name: external
    role: consumer
    address: dhcp
    internet: exposed
vault:
  unlock: passphrase
";

// --- a network we run --------------------------------------------------

#[test]
fn a_network_we_run_is_served_on_that_network_and_no_other() {
    // `bind-dynamic` with one interface: what a server is not on, it cannot
    // answer on.
    let served = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/10-private.conf");
    assert!(served.contains("interface=private"), "{served}");
    assert!(served.contains("bind-dynamic"), "{served}");
    assert!(!served.contains("external"), "{served}");
}

#[test]
fn of_several_ways_out_one_whose_cable_is_out_is_left_off_the_routes() {
    // Multi-WAN (Q-272): the kernel leaves a route whose link is down aside
    // on each way out, so that the next is taken -- a fixed address keeps
    // its route while its cable is out otherwise. One way out has nothing
    // to be left aside for.
    let ordered = GATEWAY.replace(
        "    internet: exposed\n",
        "    internet: exposed\n    priority: 1\n  - name: lte\n    role: consumer\n    \
         address: dhcp\n    internet: outbound\n    priority: 2\n",
    );
    let image = build(&ordered, &Nothing);
    assert_eq!(
        text(&image, "/etc/sysctl.d/70-atomos-ways-out.conf")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        [
            "net.ipv4.conf.external.ignore_routes_with_linkdown = 1",
            "net.ipv4.conf.lte.ignore_routes_with_linkdown = 1",
        ]
    );
    assert!(!build(GATEWAY, &Nothing).exists("/etc/sysctl.d/70-atomos-ways-out.conf"));
}

/// What makes the gateway's private network one a `WireGuard` access joins
/// (Q-132).
const JOINED: &str = "users:\n  - name: nick\nwireguard:\n  - \
     network: private\n    peers:\n      - name: branch-office\n        \
     address: 192.168.10.20\n        key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";

#[test]
fn a_network_an_access_joins_is_served_to_its_peers_beside_the_wire() {
    // The peers are the network's clients and ask its resolver over the
    // tunnel; nothing there is handed an address.
    let served = text(
        &build(&format!("{GATEWAY}{JOINED}"), &Nothing),
        "/etc/dnsmasq.d/10-private.conf",
    );
    for line in [
        "interface=private\n",
        "interface=private-wg\n",
        "no-dhcp-interface=private-wg\n",
    ] {
        assert!(served.contains(line), "{line:?} in:\n{served}");
    }
    let alone = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/10-private.conf");
    assert!(!alone.contains("-wg"), "{alone}");
}

#[test]
fn the_pool_the_configuration_wrote_is_the_pool_that_is_handed_out() {
    let served = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/10-private.conf");
    assert!(
        served.contains("dhcp-range=set:private,192.168.10.100,192.168.10.200,12h"),
        "{served}"
    );
    assert!(served.contains("dhcp-authoritative"), "{served}");
}

#[test]
fn a_client_is_told_where_its_router_its_names_and_its_time_come_from() {
    // The time is the one nobody asked for: a network of machines with
    // different ideas of the clock is one where every certificate and every
    // log is arguable.
    let served = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/10-private.conf");
    for option in [
        "dhcp-option=tag:private,option:router,192.168.10.1",
        "dhcp-option=tag:private,option:dns-server,192.168.10.1",
        "dhcp-option=tag:private,option:ntp-server,192.168.10.1",
    ] {
        assert!(served.contains(option), "{option} is missing:\n{served}");
    }
    assert!(
        !served.contains("192.168.10.1/24"),
        "a client is told where to send packets, not how large the network is:\n{served}"
    );
}

#[test]
fn the_names_on_a_network_we_run_are_answered_here() {
    // A query that leaves for a name under our own domain is a name somebody
    // else gets to see.
    let served = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/10-private.conf");
    assert!(
        served.contains("domain=lan.office.example.com,192.168.10.0/24"),
        "{served}"
    );
    assert!(
        served.contains("local=/lan.office.example.com/"),
        "{served}"
    );
}

#[test]
fn two_networks_we_run_each_tell_their_own_clients_their_own_things() {
    // Every file in /etc/dnsmasq.d is one configuration: what is not tied to
    // its network is everybody's, and dnsmasq keeps the first of each and
    // ignores the rest -- the guests would be told to route through the
    // private network's address.
    let source = GATEWAY.replace(
        "  - name: external\n",
        "  - name: guest\n    role: provider\n    vlan: 40\n    address: 10.20.30.1/24\n    \
         subdomain: guest\n    dhcp:\n      range: 10.20.30.50-10.20.30.150\n  - name: external\n",
    );
    let image = build(&source, &Nothing);
    let guest = text(&image, "/etc/dnsmasq.d/10-guest.conf");
    for line in [
        "dhcp-range=set:guest,10.20.30.50,10.20.30.150,12h",
        "dhcp-option=tag:guest,option:router,10.20.30.1",
        "domain=guest.office.example.com,10.20.30.0/24",
    ] {
        assert!(guest.contains(line), "{line} is missing:\n{guest}");
    }
    assert!(!guest.contains("192.168.10"), "{guest}");
}

#[test]
fn this_machine_s_name_is_its_address_on_the_network_that_asks() {
    // /etc/hosts says 127.0.1.1, which on a client is the client: each
    // network answers the name with the address this machine has there.
    let image = build(GATEWAY, &Nothing);
    let served = text(&image, "/etc/dnsmasq.d/10-private.conf");
    let host = text(&image, "/etc/hostname");
    let host = host.trim();
    assert!(
        served.contains(&format!("interface-name={host},private\n")),
        "{served}"
    );
    assert!(
        served.contains(&format!(
            "interface-name={host}.lan.office.example.com,private\n"
        )),
        "{served}"
    );
    // And its whole name, which /etc/hosts gives the loopback address too.
    assert!(
        served.contains(&format!(
            "interface-name={host}.office.example.com,private\n"
        )),
        "{served}"
    );
    let itself = text(&image, "/etc/dnsmasq.d/01-the-machine-itself.conf");
    assert!(itself.contains("localise-queries"), "{itself}");
}

// --- a network we joined -----------------------------------------------

#[test]
fn a_network_we_only_joined_is_not_served() {
    let image = build(GATEWAY, &Nothing);
    assert!(
        !image.exists("/etc/dnsmasq.d/10-external.conf"),
        "a DHCP server on somebody else's uplink breaks their network"
    );
    assert_eq!(
        image
            .entries()
            .keys()
            .filter(|path| path.starts_with("etc/dnsmasq.d/10-"))
            .count(),
        1,
        "one served-network file, for the one network this machine runs"
    );
}

#[test]
fn a_machine_that_runs_no_network_serves_nothing() {
    let image = build(
        "name: laptop\nnetworks:\n  - name: office\n    role: consumer\n    address: dhcp\n",
        &Nothing,
    );
    assert!(!image.exists("/etc/dnsmasq.d"));
}

// --- what a step is ----------------------------------------------------

#[test]
fn every_served_network_is_a_step_of_its_own() {
    // Adding a second network does not redo the first.
    let config = read(
        "gw.yaml",
        "name: gw\ndomain: home.arpa\nvault:\n  unlock: passphrase\nnetworks:\n  \
         - name: private\n    role: provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: guest\n    \
         role: provider\n    vlan: 20\n    address: 192.168.20.1/24\n",
    )
    .expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let summaries: Vec<&str> = plan::steps_of(&plan, "networks")
        .iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(
        summaries,
        [
            // The backend first, because there is nothing to serve a network on
            // until something owns the interfaces -- and once for the machine.
            "Install NetworkManager to manage the interfaces",
            // Then where to ask: a served network whose resolver has nowhere to
            // forward to answers only for the names it knows.
            "Configure DNS for this machine's own names alone (dnsmasq): it has no way out",
            "Configure DHCP and DNS for network private",
            "Configure DHCP and DNS for network guest"
        ]
    );
}

#[test]
fn a_served_network_s_step_without_the_domain_is_refused_rather_than_guessed_at() {
    // The instance's domain, and the machine's whole name under it, which a
    // served network always has (Q-278).
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    for missing in ["instance", "full_name"] {
        let mut step = Step::new(
            "networks",
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan")
        .with("address", "192.168.10.1/24")
        .with("host", "gw")
        .with("instance", "office.example.com")
        .with("full_name", "gw.office.example.com");
        step.inputs.remove(missing);
        let Err(error) = atomos_modules::networks::Networks.run(&step, &mut build) else {
            panic!("a step with no {missing} in it should be refused");
        };
        assert!(
            error.to_string().contains(&format!("no {missing} in it")),
            "{error}"
        );
    }
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            "networks",
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut build,
    ) else {
        panic!("a step with no network in it should be refused");
    };
    assert!(error.to_string().contains("no network"), "{error}");
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            "networks",
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan"),
        &mut build,
    ) else {
        panic!("a step with no address in it should be refused");
    };
    assert!(error.to_string().contains("no address"), "{error}");
    // And the backend's step without the one thing that decides what it writes.
    // A machine whose resolver file was picked by a default is a machine that
    // asks somewhere nobody chose (Q-053), so it is refused rather than guessed.
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            "networks",
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager"),
        &mut build,
    ) else {
        panic!("a backend step with no resolution in it should be refused");
    };
    assert!(error.to_string().contains("resolution"), "{error}");

    // Nor whether it dials, which decides what NetworkManager may open (Q-112).
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            "networks",
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers"),
        &mut build,
    ) else {
        panic!("a backend step that does not say whether it dials should be refused");
    };
    assert!(error.to_string().contains("dialling"), "{error}");

    // Nor whether a network is a WLAN, which decides whether its radios are
    // NetworkManager's at all (CIS 3.1.2).
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            "networks",
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers")
        .with("dials", "nothing"),
        &mut build,
    ) else {
        panic!("a backend step that does not say whether there is a WLAN should be refused");
    };
    assert!(error.to_string().contains("wireless"), "{error}");

    // Nor which networks keep their addresses while their cables are out:
    // left out, a served network's resolver could be gone after a cable was
    // pulled (measurement 0058).
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            "networks",
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers")
        .with("dials", "nothing")
        .with("wireless", "none"),
        &mut build,
    ) else {
        panic!("a backend step that does not say which addresses are written should be refused");
    };
    assert!(error.to_string().contains("addresses written"), "{error}");
}

#[test]
fn the_base_module_says_so_if_a_step_ever_reaches_it() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::dnsmasq::Dnsmasq.run(
        &Step::new(
            "dnsmasq",
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut build,
    ) else {
        panic!("a step for a module with no steps should be refused");
    };
    assert!(error.to_string().contains("contributes none"), "{error}");
    assert!(error.to_string().contains("dnsmasq::serve"), "{error}");
}

// --- where it asks about the rest --------------------------------------

#[test]
fn the_resolvers_the_operator_named_are_the_ones_that_are_asked() {
    // Their network, their contract, their decision -- this module writes it
    // down and does not second-guess it.
    let upstream = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/00-upstream.conf");
    assert!(upstream.contains("server=9.9.9.9"), "{upstream}");
    assert!(upstream.contains("server=149.112.112.112"), "{upstream}");
}

#[test]
fn nothing_else_is_asked() {
    // Without `no-resolv`, dnsmasq adds whatever /etc/resolv.conf says -- and
    // on a machine with a DHCP uplink that is a resolver nobody chose.
    let upstream = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/00-upstream.conf");
    assert!(upstream.contains("no-resolv"), "{upstream}");
    assert!(
        !upstream.contains("resolv-file"),
        "and it does not learn them from a file either: {upstream}"
    );
}

#[test]
fn they_are_asked_in_the_order_they_were_written() {
    // So that "the first one" means something, and a slow second resolver is a
    // fallback rather than half the queries.
    let upstream = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/00-upstream.conf");
    assert!(upstream.contains("strict-order"), "{upstream}");

    let first = upstream.find("9.9.9.9").expect("the first resolver");
    let second = upstream.find("149.112.112.112").expect("the second");
    assert!(
        first < second,
        "in the order the file wrote them:\n{upstream}"
    );
}

#[test]
fn the_resolver_is_cut_to_atomos_with_a_cache_and_answers_that_cross_any_network() {
    // §12e, the module's page: a cache for a day's names rather than
    // Debian's 150, and EDNS answers no larger than DNS Flag Day 2020's 1232.
    let upstream = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/00-upstream.conf");
    assert!(upstream.contains("\ncache-size=10000\n"), "{upstream}");
    assert!(upstream.contains("\nedns-packet-max=1232\n"), "{upstream}");
}

#[test]
fn an_answer_from_the_internet_naming_a_private_address_is_refused() {
    // Every resolver on the internet, which never honestly answers with an
    // address of a private network: rebinding is refused, the loopback not.
    let upstream = text(&build(GATEWAY, &Nothing), "/etc/dnsmasq.d/00-upstream.conf");
    assert!(upstream.contains("\nstop-dns-rebind\n"), "{upstream}");
    assert!(upstream.contains("\nrebind-localhost-ok\n"), "{upstream}");

    // An office's own resolver answers with the office's addresses, and is
    // not doubted -- one such resolver among the two is enough.
    let office = text(
        &build(
            &GATEWAY.replace("upstream: [9.9.9.9,", "upstream: [10.0.0.53,"),
            &Nothing,
        ),
        "/etc/dnsmasq.d/00-upstream.conf",
    );
    assert!(office.contains("server=10.0.0.53"), "{office}");
    assert!(!office.contains("stop-dns-rebind"), "{office}");
    assert!(office.contains("are not refused"), "and says why: {office}");
}

#[test]
fn every_answer_is_checked_unless_the_configuration_says_not() {
    // Q-151: against the root's keys, before it is passed on; and where
    // `dns.dnssec: false` says otherwise, the file says that, and nothing of
    // the checking is left in it.
    let checked = text(
        &build(GATEWAY, &Nothing),
        "/etc/dnsmasq.d/02-validating.conf",
    );
    assert!(checked.contains("\ndnssec\n"), "{checked}");
    let off = text(
        &build(
            &GATEWAY.replace(
                "upstream: [9.9.9.9, 149.112.112.112]\n",
                "upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n",
            ),
            &Nothing,
        ),
        "/etc/dnsmasq.d/02-validating.conf",
    );
    assert!(off.contains("answers are passed on unchecked"), "{off}");
    assert!(
        off.lines()
            .all(|line| line.is_empty() || line.starts_with('#')),
        "{off}"
    );
}

#[test]
fn a_machine_that_serves_nothing_asks_nothing() {
    // The check step refuses resolvers on a machine that serves no network, so
    // this is the other side of that: nothing is written either.
    let image = build(
        "name: laptop\nnetworks:\n  - name: office\n    role: consumer\n    \
         address: dhcp\n",
        &Nothing,
    );
    assert!(!image.exists("/etc/dnsmasq.d/00-upstream.conf"));
}

// --- an address that was written down ----------------------------------

#[test]
fn a_client_whose_address_was_written_down_keeps_it() {
    // A firewall rule naming an address that DHCP might hand to somebody else
    // protects a machine nobody meant. The address is written once, in the
    // firewall group, and the reservation follows from it (§11c).
    let image = build(
        "\
name: gw
domain: home.arpa
vault:
  unlock: passphrase
networks:
  - name: private
    role: provider
    vlan: 20
    address: 192.168.10.1/24
    dhcp:
      range: 192.168.10.100-192.168.10.200
  - name: wan
    role: consumer
    address: dhcp
    internet: exposed
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  groups:
    - name: printers
      network: private
      clients:
        - address: 192.168.10.50
          mac: \"aa:bb:cc:dd:ee:ff\"
        - address: 192.168.10.51
    - name: office
      network: private
      clients:
        - address: 192.168.10.50
          mac: \"aa:bb:cc:dd:ee:ff\"
",
        &Nothing,
    );

    let served = text(&image, "/etc/dnsmasq.d/10-private.conf");
    assert!(
        served.contains("dhcp-host=aa:bb:cc:dd:ee:ff,192.168.10.50"),
        "{served}"
    );
    assert_eq!(
        served.matches("dhcp-host=").count(),
        1,
        "the printer in two groups is one reservation, which dnsmasq takes once:\n{served}"
    );
    assert!(
        !served.contains("192.168.10.51"),
        "a client with no hardware address is not something DHCP can recognise:\n{served}"
    );
}

#[test]
fn a_resolver_that_cannot_be_installed_is_not_a_resolver() {
    // A configuration file for a program that is not there is a file nothing
    // reads, and a served network whose resolver was never installed is a
    // network whose clients are told to ask a machine that answers nothing.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::sandbox::Refusing;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::dnsmasq::ask(
        &mut build,
        &atomos_modules::dnsmasq::Upstream {
            resolvers: vec!["9.9.9.9".to_owned(), "149.112.112.112".to_owned()],
            refuse_rebinding: true,
            validate: true,
        },
    ) else {
        panic!("a resolver that could not be installed is not a resolver");
    };
    assert!(
        atomos_journal::said(&error).contains("verified no index of the archive"),
        "{error}"
    );
    assert!(
        !image.exists("/etc/dnsmasq.d/00-upstream.conf"),
        "and nothing was written for it"
    );
}

#[test]
fn a_tree_that_will_not_take_what_the_resolver_reads_says_which_file() {
    // Each file the resolver needs, refused where something else stands:
    // a resolver written down in part is one that does what nobody decided.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::rootfs::Owner;

    for path in [
        "/etc/dnsmasq.d/00-upstream.conf",
        "/etc/tmpfiles.d/atomos-dnsmasq.conf",
        "/etc/dnsmasq.d/02-validating.conf",
    ] {
        let mut image = common::image();
        image
            .directory(path, 0o755, Owner::ROOT)
            .expect("something else is there");
        let sandbox = common::sandboxes::Recording::default();
        let mut build = Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        };
        let Err(error) = atomos_modules::dnsmasq::ask(
            &mut build,
            &atomos_modules::dnsmasq::Upstream {
                resolvers: vec!["9.9.9.9".to_owned()],
                refuse_rebinding: true,
                validate: true,
            },
        ) else {
            panic!("a directory where {path} goes is not that file");
        };
        assert!(
            atomos_journal::said(&error).contains(path),
            "{path}: {error}"
        );
    }
}

// --- the machine's own name resolution ---------------------------------

#[test]
fn a_machine_that_serves_a_network_asks_its_own_resolver() {
    // Q-053, and it is the one machine that should not have to ask somebody
    // else's: its dnsmasq knows the names of the networks it serves and the
    // upstream knows none of them.
    let image = build(GATEWAY, &Nothing);

    let resolver = text(&image, "/etc/resolv.conf");
    assert!(resolver.contains("nameserver 127.0.0.1"), "{resolver}");

    let loopback = text(&image, "/etc/dnsmasq.d/01-the-machine-itself.conf");
    assert!(loopback.contains("interface=lo"), "{loopback}");
    assert!(
        loopback.contains("no-dhcp-interface=lo"),
        "and no DHCP there, which would be a server nobody can use:\n{loopback}"
    );

    let backend = text(&image, "/etc/NetworkManager/conf.d/90-atomos.conf");
    assert!(
        backend.contains("dns=none"),
        "NetworkManager does not write the file on this machine:\n{backend}"
    );
    assert!(backend.contains("rc-manager=unmanaged"), "{backend}");
}

#[test]
fn a_machine_that_only_joins_networks_takes_what_it_is_offered() {
    // The other right answer. There is no resolver of its own to point at, and
    // the one DHCP names is something the machine learns at runtime: written
    // by NetworkManager under /run, where its confinement lets it write, and
    // the machine's resolver file is a link to it (Q-091).
    let image = build(
        "name: laptop\nnetworks:\n  - name: office\n    role: consumer\n    \
         address: dhcp\n",
        &Nothing,
    );
    assert!(
        matches!(
            image.entry("/etc/resolv.conf").map(|entry| &entry.content),
            Some(atomos_modulekit::rootfs::Content::Symlink(target))
                if target == "../run/NetworkManager/resolv.conf"
        ),
        "{:?}",
        image.entry("/etc/resolv.conf")
    );
    let backend = text(&image, "/etc/NetworkManager/conf.d/90-atomos.conf");
    assert!(backend.contains("dns=default"), "{backend}");
    assert!(backend.contains("rc-manager=symlink"), "{backend}");
    assert!(
        !image.exists("/etc/dnsmasq.d/01-the-machine-itself.conf"),
        "and there is no resolver here to listen on the loopback"
    );
}

// --- what dnsmasq itself says (§7) ---------------------------------------

/// dnsmasq's own reading of every file this build writes for it.
///
/// `--test` parses every line and starts nothing, as any user. It does not ask
/// whether the interfaces exist -- that is the machine's to say, and the
/// network phase's (Q-052) -- only whether dnsmasq understands what it was
/// told: a misspelt option is a resolver that does not start, and the first
/// to find out would be every client of the network.
#[test]
#[ignore = "an oracle: needs dnsmasq, and the mechanism stage runs it"]
fn dnsmasq_reads_every_file_this_build_writes_for_it() {
    // Every shape a served network takes: a pool with a subdomain, a network
    // served without a pool, two pools side by side, and a client whose
    // address is reserved.
    let source = GATEWAY.replace(
        "  - name: external\n",
        "  - name: guests\n    role: provider\n    vlan: 20\n    address: 192.168.20.1/24\n    \
         subdomain: guest\n    dhcp:\n      range: 192.168.20.50-192.168.20.150\n  \
         - name: lab\n    role: provider\n    vlan: 30\n    address: 192.168.30.1/24\n  \
         - name: external\n",
    ) + "firewall:\n  groups:\n    - name: printers\n      network: private\n      clients:\n        \
         - address: 192.168.10.50\n          mac: \"aa:bb:cc:dd:ee:ff\"\n";
    // And the private network joined by WireGuard peers beside the wire.
    let image = build(&format!("{source}{JOINED}"), &Nothing);

    let temporary = tempfile::Builder::new()
        .prefix("atomos-dnsmasq-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let mut written = 0;
    for path in image.entries().keys() {
        let Some(name) = path.strip_prefix("etc/dnsmasq.d/") else {
            continue;
        };
        let contents = image.read(&format!("/{path}")).expect("a file");
        std::fs::write(directory.join(name), contents).expect("written");
        written += 1;
    }
    assert!(
        written >= 5,
        "the upstream, the machine and three networks: {written}"
    );
    dnsmasq_reads(directory);
    // And a router whose neighbour leases on both networks it runs, the
    // neighbour's whole name an alias once (Q-278).
    for named in [false, true] {
        let built = common::built_assembled(common::router_of_two(named));
        let temporary = tempfile::Builder::new()
            .prefix("atomos-dnsmasq-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        for path in built.image.entries().keys() {
            if let Some(name) = path.strip_prefix("etc/dnsmasq.d/") {
                let contents = built.image.read(&format!("/{path}")).expect("a file");
                std::fs::write(temporary.path().join(name), contents).expect("written");
            }
        }
        dnsmasq_reads(temporary.path());
    }
}

/// dnsmasq's `--test` of every file in `directory`, which passes.
fn dnsmasq_reads(directory: &std::path::Path) {
    let main = directory.join("dnsmasq.conf");
    std::fs::write(&main, format!("conf-dir={},*.conf\n", directory.display())).expect("written");

    let asked = std::process::Command::new("/usr/sbin/dnsmasq")
        .arg("--test")
        .arg(format!("--conf-file={}", main.display()))
        .output()
        .expect("dnsmasq is installed; the mechanism stage checks for it");
    assert!(
        asked.status.success(),
        "dnsmasq refused what this build wrote for it:\n{}",
        String::from_utf8_lossy(&asked.stderr)
    );
}

#[test]
fn a_router_of_a_network_without_a_subdomain_answers_its_neighbours_under_the_domain() {
    // No subdomain: the whole names are under the domain alone, and the
    // lease of one on DHCP answers its short name, which its whole name
    // points at.
    let built = common::built_assembled(common::router_of(false));
    let served = built
        .image
        .read("/etc/dnsmasq.d/10-lan.conf")
        .expect("the network's file");
    let told: Vec<String> = String::from_utf8_lossy(served)
        .lines()
        .filter(|line| line.starts_with("host-record=") || line.starts_with("cname="))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        told,
        [
            "host-record=files,files.office.example.com,192.168.10.5",
            "cname=desk.office.example.com,desk"
        ]
    );
}

#[test]
fn a_neighbour_that_leases_on_two_served_networks_has_its_whole_name_aliased_once() {
    // An alias is one name's for every network dnsmasq serves: the desk's
    // whole name is pointed at its lease on the first network alone, as a
    // second alias of the same name is a resolver that refuses to start.
    for named in [false, true] {
        let built = common::built_assembled(common::router_of_two(named));
        let aliases = |network: &str| -> Vec<String> {
            let served = built
                .image
                .read(&format!("/etc/dnsmasq.d/10-{network}.conf"))
                .expect("the network's file");
            String::from_utf8_lossy(served)
                .lines()
                .filter(|line| line.starts_with("cname="))
                .map(str::to_owned)
                .collect()
        };
        let leased = if named {
            "desk.lan.office.example.com"
        } else {
            "desk"
        };
        assert_eq!(
            aliases("lan"),
            [format!("cname=desk.office.example.com,{leased}")],
            "named: {named}"
        );
        assert!(aliases("guests").is_empty(), "named: {named}");
    }
}

/// dnsmasq itself, running, asked the names a router is told of its
/// project's other machines: one at an address of its own by its record, and
/// one that takes its address by DHCP by the name its lease answers -- which a hosts file stands for here, as a lease is a name
/// dnsmasq knows by the same table.
#[test]
#[ignore = "an oracle: needs dnsmasq and dig, and the mechanism stage runs it"]
fn dnsmasq_answers_the_project_s_other_machines_as_it_is_told() {
    let built = common::built_assembled(common::neighbouring_router());
    let served = built
        .image
        .read("/etc/dnsmasq.d/10-lan.conf")
        .expect("the network's file");
    let told: String = String::from_utf8_lossy(served)
        .lines()
        .filter(|line| line.starts_with("host-record=") || line.starts_with("cname="))
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_eq!(told.lines().count(), 2, "{told}");

    let temporary = tempfile::Builder::new()
        .prefix("atomos-dnsmasq-told-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    std::fs::write(directory.join("told.conf"), &told).expect("written");
    std::fs::write(
        directory.join("leases"),
        "192.168.10.130 desk.lan.office.example.com desk\n",
    )
    .expect("written");
    // On a port proven its own before it is asked: one found free can be
    // taken before dnsmasq binds it, and the answer is then somebody else's.
    let (mut dnsmasq, port) = atomos_testkit::listening::started(
        atomos_testkit::listening::Transport::Udp,
        |port| {
            std::process::Command::new("/usr/sbin/dnsmasq")
                .args([
                    "--keep-in-foreground",
                    "--no-resolv",
                    "--no-hosts",
                    "--bind-interfaces",
                ])
                .args(["--listen-address=127.0.0.1", "--pid-file="])
                .arg(format!("--port={port}"))
                .arg(format!(
                    "--addn-hosts={}",
                    directory.join("leases").display()
                ))
                .arg(format!(
                    "--conf-file={}",
                    directory.join("told.conf").display()
                ))
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("dnsmasq is installed; the mechanism stage checks for it")
        },
        std::process::Child::id,
    )
    .expect("dnsmasq listens on a port of its own");
    // Asked once each: dnsmasq listens before anything is asked.
    let ask = |name: &str| {
        let asked = std::process::Command::new("dig")
            .args(["+short", "+time=5", "+tries=1", "-p", &port.to_string()])
            .args(["@127.0.0.1", name, "A"])
            .output()
            .expect("dig runs");
        String::from_utf8_lossy(&asked.stdout).trim().to_owned()
    };
    let answers: Vec<(String, String)> = [
        "files",
        "files.office.example.com",
        "desk.office.example.com",
    ]
    .iter()
    .map(|name| ((*name).to_owned(), ask(name)))
    .collect();
    let _ = dnsmasq.kill();
    let _ = dnsmasq.wait();
    let lease = "desk.lan.office.example.com.\n192.168.10.130";
    assert_eq!(
        answers,
        [
            ("files".to_owned(), "192.168.10.5".to_owned()),
            (
                "files.office.example.com".to_owned(),
                "192.168.10.5".to_owned()
            ),
            ("desk.office.example.com".to_owned(), lease.to_owned()),
        ]
    );
}

/// A machine's own name, as its claim asks it on the machine (round 15, the
/// project's test world, step 4): the router's dnsmasq, told what the build
/// tells it, in a network namespace of its own across a pair of cards from
/// the machine's -- which asks it past its hosts file, breaks the claim by
/// dropping what it asks on the way out, and mends it.
#[test]
#[ignore = "an oracle: needs dnsmasq, nft, nsenter and unshare, and the mechanism stage runs it"]
fn a_machine_s_own_name_is_answered_by_the_router_as_its_claim_asks() {
    use atomos_config::expectations::{Breaker, Check, derive};

    let built = common::built_assembled(common::neighbouring_router());
    let served = built
        .image
        .read("/etc/dnsmasq.d/10-lan.conf")
        .expect("the network's file");
    let told: String = String::from_utf8_lossy(served)
        .lines()
        .filter(|line| line.starts_with("host-record=") || line.starts_with("cname="))
        .flat_map(|line| [line, "\n"])
        .collect();
    let temporary = tempfile::Builder::new()
        .prefix("atomos-named-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    std::fs::write(at.join("told.conf"), told).expect("written");
    std::fs::write(at.join("hosts"), "127.0.0.1 localhost\n").expect("written");
    // The machine's resolvers, which are some other network's: the claim
    // asks the network's own, the router's address on it, past them.
    std::fs::write(at.join("resolv.conf"), "nameserver 192.0.2.1\n").expect("written");

    let files = common::the_router_s_neighbour();
    let claim = derive(&files)
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("files asks its name on lan");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("broken by commands: {:?}", claim.breaker);
    };
    let asked = argv
        .iter()
        .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ");
    let held = |status: &str| {
        format!("if {asked}; then echo {status}=held; else echo {status}=failed; fi")
    };
    // The router across the pair, in a namespace a process of its own
    // holds; dnsmasq told no user and no group to become, as it is root
    // there already and the kernel refuses it the groups it would drop to.
    let router = format!(
        "ip link set lo up && ip address add 192.168.10.1/24 dev router && ip link set router \
         up && (/usr/sbin/dnsmasq --keep-in-foreground --conf-file={at}/told.conf --no-resolv \
         --no-hosts --listen-address=192.168.10.1 --bind-interfaces --pid-file= --user= \
         --group= >/dev/null 2>&1 &)",
        at = at.display()
    );
    let script = format!(
        "mount --bind {at}/hosts /etc/hosts && mount --bind {at}/resolv.conf /etc/resolv.conf && \
         mount -t tmpfs tmpfs /run && ip link set lo up && ip link add lan type veth peer name router && \
         {{ unshare --net sleep 600 & }} && sleep 0.5 && ip link set router netns $! && \
         nsenter -t $! -n sh -c '{router}' && \
         ip address add 192.168.10.5/24 dev lan && ip link set lan up && sleep 2 && \
         {} && {breaks} && {} ; {mends} && {}",
        held("before"),
        held("broken"),
        held("mended"),
        at = at.display(),
    );
    let out = std::process::Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
        ])
        .arg(format!("PATH=/usr/sbin:/usr/bin:/sbin:/bin; {script}"))
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.contains("before=held")
            && said.contains("broken=failed")
            && said.contains("mended=held"),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// --- bound to one machine ----------------------------------------------

#[test]
fn a_machine_with_no_network_is_bound_to_nothing_and_built() {
    // `--settings` for a configuration that declares no network: there is
    // nothing to bind, and no step that binds it.
    use atomos_config::machine::Machine;
    let mut config = read("kiosk.yaml", "name: kiosk\n").expect("the fixture parses");
    config
        .bind(Machine {
            hostname: "kiosk".to_owned(),
            profiles: Vec::new(),
            bound: Vec::new(),
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: Vec::new(),
        })
        .expect("bound");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert!(
        !plan
            .steps
            .iter()
            .any(|planned| planned.step.summary.starts_with("Bind networks")),
        "nothing to bind"
    );
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
}

/// The gateway, bound to a machine whose wiring the build is given (Q-052):
/// what the profiles say is `atomos-settings`' to test, and what this module
/// owes them is that each lands where it goes, with its mode.
fn bound() -> Rootfs {
    use atomos_config::machine::{Machine, Profile};
    let profile = |path: &str, mode: u32, contents: &str| Profile {
        path: path.to_owned(),
        mode,
        contents: contents.to_owned(),
    };
    let mut config = read("gw.yaml", GATEWAY).expect("the fixture parses");
    config
        .bind(Machine {
            hostname: "gw".to_owned(),
            profiles: vec![
                profile(
                    "etc/NetworkManager/system-connections/private.nmconnection",
                    0o600,
                    "[ipv4]\nmethod=manual\naddress1=192.168.10.1/24\n",
                ),
                profile(
                    "etc/systemd/network/10-atomos-private.link",
                    0o644,
                    "[Match]\nMACAddress=52:54:00:00:00:01\n\n[Link]\nName=private\n",
                ),
            ],
            bound: vec!["private".to_owned()],
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: Vec::new(),
        })
        .expect("bound");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    assert!(
        plan.steps
            .iter()
            .any(|planned| planned.step.summary == "Bind networks to the interfaces of gw"),
        "a step of its own"
    );
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

#[test]
fn a_machine_s_networks_are_bound_to_its_sockets_by_their_profiles() {
    let image = bound();
    let link = text(&image, "/etc/systemd/network/10-atomos-private.link");
    assert!(link.contains("MACAddress=52:54:00:00:00:01"), "{link}");
    assert!(link.contains("Name=private"), "{link}");
    let keyfile = "/etc/NetworkManager/system-connections/private.nmconnection";
    let profile = text(&image, keyfile);
    assert!(profile.contains("address1=192.168.10.1/24"), "{profile}");
    assert_eq!(
        image.entry(keyfile).expect("there").mode & 0o777,
        0o600,
        "NetworkManager reads no keyfile anybody else can"
    );
    assert_eq!(
        image
            .entry("/etc/systemd/network/10-atomos-private.link")
            .expect("there")
            .mode
            & 0o777,
        0o644
    );
}

#[test]
fn an_image_for_no_machine_in_particular_binds_nothing() {
    let image = build(GATEWAY, &Nothing);
    assert!(
        image
            .read("/etc/NetworkManager/system-connections/private.nmconnection")
            .is_none()
    );
    assert!(
        image
            .read("/etc/systemd/network/10-atomos-private.link")
            .is_none()
    );
}

#[test]
fn a_binding_step_the_planner_did_not_make_is_refused_naming_the_file() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;
    let run = |key: &str, value: &str| {
        let mut image = common::image();
        let step = Step::new(
            "networks",
            "bind the networks",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with(key, value);
        atomos_modules::networks::Networks
            .run(
                &step,
                &mut Build {
                    image: &mut image,
                    sources: &Sources::new("/nonexistent"),
                    sandbox: &common::sandboxes::Nothing,
                    written: &atomos_modulekit::written::Written::default(),
                },
            )
            .map_err(|error| atomos_journal::said(&error))
    };
    let said = run("profile:etc/x.link", "no mode here").expect_err("no mode");
    assert!(said.contains("etc/x.link"), "{said}");
    // Beneath a file is nowhere a file can go.
    let said = run("profile:etc/passwd/x.link", "644\nbody").expect_err("not a directory");
    assert!(said.contains("/etc/passwd/x.link"), "{said}");
}

// SPDX-License-Identifier: Apache-2.0

//! Serving a network we run, and not serving one we joined.
//!
//! The second is the half that matters and the half nobody would notice: a
//! DHCP server answering on somebody else's uplink breaks *their* network, and
//! nothing on ours would say so.

mod common;
// The machine's own name resolution, by each kind of machine.
#[path = "networks/asking.rs"]
mod asking;
// The ways out's kernel parameters, refused where the step's input names a
// key the kernel has not.
#[path = "networks/kernel_parameters.rs"]
mod kernel_parameters;
// The observer of the networks kept apart, on a client of one.
#[path = "networks/observing.rs"]
mod observing;

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_testkit::timeout::Timeout;

use common::files::text;
use common::oracle::{contained, laid_out, scratch};
use common::sandboxes::Nothing;
use common::units::{confined, unbound_unit};

/// The gateway's project: the private network it runs, with a pool, under
/// a subdomain of its own, and the uplink the internet reaches into.
const PROJECT: &str = "\
domain: office.example.com
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: external
    internet: exposed
";

/// The gateway's own file: it runs `private` and goes out by `external`.
const GATEWAY: &str = "\
dns:
  upstream: [9.9.9.9, 149.112.112.112]
networks:
  - network: private
    role: provider
  - network: external
vault:
  unlock: passphrase
";

/// [`GATEWAY`] asking its resolvers in the clear, as only `tls_name: none`
/// says.
fn in_the_clear() -> String {
    GATEWAY.replace(
        "upstream: [9.9.9.9, 149.112.112.112]\n",
        "upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
    )
}

/// `source`, the gateway's file, in the project whose blocks are `project`,
/// built.
fn gateway(project: &str, source: &str) -> Rootfs {
    common::build_on(project, source, &Nothing)
}

/// A machine that joins a network somebody else runs, and runs none.
fn joining() -> Rootfs {
    gateway(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\n",
    )
}

// --- a network we run --------------------------------------------------

/// The file Unbound reads for the gateway's private network.
const SERVED: &str = "/etc/unbound/atomos.d/10-private.conf";

/// Kea's part for it.
const POOL: &str = "/etc/kea/subnets/private.json";

#[test]
fn a_wired_network_kept_apart_is_never_answered_for_by_proxy() {
    // The coordinator's decision of 2026-12-22 on Q-492's first slice: on a
    // wire behind a switch that does not keep its ports apart, answering for
    // every address of the network (`proxy_arp_pvlan`, RFC 3069) sends a
    // client's traffic to a peer one way through this machine while the
    // answer comes back past it -- a connection its tracking drops as
    // invalid -- and keeps nobody apart besides. Until the wiring is known
    // (M5.74), no file of the image turns it on: the gateway's `private`,
    // kept apart by default, is answered for by nobody but its hosts.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let answering: Vec<&String> = image
        .entries()
        .keys()
        .filter(|path| {
            image
                .read(path)
                .is_some_and(|bytes| String::from_utf8_lossy(bytes).contains("proxy_arp_pvlan"))
        })
        .collect();
    assert!(answering.is_empty(), "{answering:?}");
}

#[test]
fn a_network_we_run_is_served_on_that_network_and_no_other() {
    // Unbound on the address this machine has there, to the network's own
    // clients; Kea on its interface, by name, and on no other.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let served = text(&image, SERVED);
    assert!(
        served.contains("\n    interface: 192.168.10.1\n"),
        "{served}"
    );
    assert!(
        served.contains("\n    access-control: 192.168.10.0/24 allow\n"),
        "{served}"
    );
    assert!(!served.contains("external"), "{served}");
    let kea = text(&image, "/etc/kea/kea-dhcp4-private.conf");
    // The network's interface, by name, and no other (decision 0086).
    assert!(kea.contains("\"interfaces\": [ \"private\" ],"), "{kea}");
    assert!(!kea.contains("external"), "{kea}");
}

#[test]
fn each_network_s_kea_is_bound_to_the_network_s_unit_and_no_other() {
    // Decision 0086 and the resilience research's G2: one Kea for each
    // network, started once the program protects it, stopped whenever it
    // does not -- the interface gone with its device -- and never waiting
    // for, or stopped with, another network's.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let unit = text(&image, "/etc/systemd/system/atomos-kea@private.service");
    for line in [
        "\nBindsTo=atomos-ingress@private.service\n",
        "\nAfter=atomos-ingress@private.service\n",
        "\nStartLimitIntervalSec=0\n",
        "\nExecStart=/usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4-private.conf\n",
        "\nRestart=on-failure\n",
        "\nUser=_kea\n",
        "\nEnvironment=KEA_LOCKFILE_DIR=none\n",
        "\nEnvironment=KEA_PIDFILE_DIR=/run/kea/private\n",
        "\nStateDirectory=kea\n",
        "\nRuntimeDirectory=kea/private\n",
        "\nStateDirectoryMode=0750\n",
        "\nUMask=0027\n",
        "\nRestrictAddressFamilies=AF_UNIX AF_INET AF_PACKET AF_NETLINK\n",
        "\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW\n",
        "\nWantedBy=atomos-ingress@private.service\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(!unit.contains("PrivateNetwork="), "{unit}");
    assert!(
        image.exists(
            "/etc/systemd/system/atomos-ingress@private.service.wants/atomos-kea@private.service"
        ),
        "wanted by the network's unit"
    );
    let protecting = text(&image, "/etc/systemd/system/atomos-ingress@private.service");
    assert!(
        protecting.contains("\nBindsTo=sys-subsystem-net-devices-private.device\n"),
        "{protecting}"
    );
    // Debian's one Kea for every network, never enabled; nothing laid over
    // it. The device's unit only upholds the network's: it waits no longer
    // than systemd waits for any.
    assert!(!image.exists("/etc/systemd/system/multi-user.target.wants/kea-dhcp4-server.service"));
    assert!(!image.exists("/etc/systemd/system/kea-dhcp4-server.service.d"));
    assert!(!image.exists("/etc/kea/kea-dhcp4.conf"));
    assert_eq!(
        text(
            &image,
            &atomos_ingress_definition::units::upholding("private")
        )
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect::<Vec<_>>(),
        ["[Unit]", "Upholds=atomos-ingress@private.service"],
        "the device waited for as long as systemd waits for any"
    );
    assert_eq!(
        atomos_ingress_definition::units::device("lan-ber"),
        "sys-subsystem-net-devices-lan\\x2dber.device",
        "a hyphen, as systemd escapes a path"
    );
}

#[test]
fn of_several_ways_out_one_whose_cable_is_out_is_left_off_the_routes() {
    // Multi-WAN (Q-272): the kernel leaves a route whose link is down aside
    // on each way out, so that the next is taken -- a fixed address keeps
    // its route while its cable is out otherwise. One way out has nothing
    // to be left aside for.
    let ordered = GATEWAY.replace(
        "  - network: external\n",
        "  - network: external\n    priority: 1\n  - network: lte\n    priority: 2\n",
    );
    let image = gateway(
        &format!("{PROJECT}  - name: lte\n    internet: outbound\n"),
        &ordered,
    );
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
    assert!(
        !common::build_on(PROJECT, GATEWAY, &Nothing)
            .exists("/etc/sysctl.d/70-atomos-ways-out.conf")
    );
}

/// `project` with what makes the gateway's private network one a
/// `WireGuard` access joins (Q-132).
fn joined(project: &str) -> String {
    project.replacen(
        "    subdomain: lan\n",
        "    subdomain: lan\n    wireguard:\n      peers:\n        - name: branch-office\n          \
         address: 192.168.10.20\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        1,
    )
}

/// What the gateway's file says beside an access: a user.
const JOINED: &str = "users:\n  - name: nick\n    service: false\n";

#[test]
fn a_network_an_access_joins_is_served_to_its_peers_beside_the_wire() {
    // The peers hold addresses of the network and ask its resolver at the
    // network's address over the tunnel: Unbound answers an address, not an
    // interface, so the network's own file serves them as it is. Nothing on
    // the tunnel is handed an address.
    let joined = gateway(&joined(PROJECT), &format!("{GATEWAY}{JOINED}"));
    let alone = common::build_on(PROJECT, GATEWAY, &Nothing);
    assert_eq!(text(&joined, SERVED), text(&alone, SERVED));
    let kea = text(&joined, "/etc/kea/kea-dhcp4-private.conf");
    assert!(!kea.contains("-wg"), "{kea}");
}

#[test]
fn the_pool_the_configuration_wrote_is_the_pool_that_is_handed_out() {
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let pooled = text(&image, POOL);
    assert!(
        pooled.contains("\"pools\": [ { \"pool\": \"192.168.10.100 - 192.168.10.200\" } ]"),
        "{pooled}"
    );
    assert!(
        pooled.contains("\"subnet\": \"192.168.10.0/24\""),
        "{pooled}"
    );
    let kea = text(&image, "/etc/kea/kea-dhcp4-private.conf");
    assert!(kea.contains("\"authoritative\": true"), "{kea}");
    // Its sockets opened once, on its own interface, or it ends: never tried
    // again, which in Kea 2.6.3 opens every interface made since as its own.
    assert!(
        kea.contains(
            "\n        \"service-sockets-require-all\": true, \"service-sockets-max-retries\": \
             0\n    },\n"
        ),
        "{kea}"
    );
    assert!(kea.contains("\"valid-lifetime\": 43200,"), "{kea}");
    assert!(
        kea.contains("<?include \"/etc/kea/subnets/private.json\"?>"),
        "{kea}"
    );
}

#[test]
fn the_bound_the_state_warning_gives_a_held_address_is_the_one_kea_is_configured_to() {
    // Requirement: decision 0094's warning `state-in-memory` says what a
    // router without a pool risks, bounded by what its server does
    // (archreview-r25 R25-2). Technique: partition -- a lone router, which
    // the warning is raised for; a pair's members load the failover's
    // hooks (decision 0128), neither of them a probe. Oracle: Kea 2.6
    // probes an address before an offer only through its ping-check hook,
    // and with `calculate-tee-times` a client renews at half its lease (RFC
    // 2131, section 4.4.5), when a server that forgot it knows it again.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let kea = text(&image, "/etc/kea/kea-dhcp4-private.conf");
    // The hook libraries a lone router's Kea loads: exactly none.
    let libraries: Vec<&str> = kea
        .lines()
        .filter_map(|line| Some(line.split_once("\"library\": \"")?.1))
        .collect();
    assert_eq!(libraries, Vec::<&str>::new(), "{kea}");
    assert!(kea.contains("\"calculate-tee-times\": true,"), "{kea}");
    let lease = atomos_modules::kea::LEASE;
    assert!(
        kea.contains(&format!("\"valid-lifetime\": {lease},")),
        "{kea}"
    );
    let hours = |seconds: u32| match seconds / 3600 {
        6 => "six hours",
        12 => "twelve hours",
        other => panic!("no words written for {other} hours"),
    };
    let lost = atomos_config::state::LEASES.lost;
    for said in [
        "probes no address before it offers it".to_owned(),
        format!(
            "until its holder next renews -- up to {} after",
            hours(lease / 2)
        ),
        format!("half the lease of {}", hours(lease)),
    ] {
        assert!(lost.contains(&said), "{said}: {lost}");
    }
}

#[test]
fn a_network_s_number_is_its_first_address() {
    // The same at every build, which a lease is kept against.
    let pooled = text(&common::build_on(PROJECT, GATEWAY, &Nothing), POOL);
    assert!(pooled.contains("\"id\": 3232238080,"), "{pooled}");
}

#[test]
fn a_client_is_told_where_its_router_its_names_and_its_time_come_from() {
    // The time is the one nobody asked for: a network of machines with
    // different ideas of the clock is one where every certificate and every
    // log is arguable.
    let pooled = text(&common::build_on(PROJECT, GATEWAY, &Nothing), POOL);
    for option in [
        "{ \"name\": \"routers\", \"data\": \"192.168.10.1\" }",
        "{ \"name\": \"domain-name-servers\", \"data\": \"192.168.10.1\" }",
        "{ \"name\": \"ntp-servers\", \"data\": \"192.168.10.1\" }",
    ] {
        assert!(pooled.contains(option), "{option} is missing:\n{pooled}");
    }
    assert!(
        !pooled.contains("192.168.10.1/24"),
        "a client is told where to send packets, not how large the network is:\n{pooled}"
    );
}

#[test]
fn the_names_on_a_network_we_run_are_answered_here() {
    // A query that leaves for a name under our own domain is a name somebody
    // else gets to see: the subdomain is a zone of its own, answered here or
    // refused here, and the name a client asks for is qualified with it.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let served = text(&image, SERVED);
    assert!(
        served.contains("\n    local-zone: \"lan.office.example.com.\" static\n"),
        "{served}"
    );
    let pooled = text(&image, POOL);
    for line in [
        "{ \"name\": \"domain-name\", \"data\": \"lan.office.example.com\" }",
        "\"ddns-qualifying-suffix\": \"lan.office.example.com\"",
    ] {
        assert!(pooled.contains(line), "{line} is missing:\n{pooled}");
    }
}

#[test]
fn two_networks_we_run_each_tell_their_own_clients_their_own_things() {
    // Each network's part is its own subnet's, and each resolver file its
    // own address's: the guests are told to route through theirs.
    let project = PROJECT.replace(
        "  - name: external\n",
        "  - name: guest\n    range: 10.20.30.0/24\n    vlan: 40\n    subdomain: guest\n    \
         dhcp: 10.20.30.50-10.20.30.150\n  - name: external\n",
    );
    let source = GATEWAY.replace(
        "  - network: external\n",
        "  - network: guest\n    role: provider\n  - network: external\n",
    );
    let image = gateway(&project, &source);
    let guest = text(&image, "/etc/kea/subnets/guest.json");
    for line in [
        "\"pool\": \"10.20.30.50 - 10.20.30.150\"",
        "{ \"name\": \"routers\", \"data\": \"10.20.30.1\" }",
        "\"ddns-qualifying-suffix\": \"guest.office.example.com\"",
    ] {
        assert!(guest.contains(line), "{line} is missing:\n{guest}");
    }
    assert!(!guest.contains("192.168.10"), "{guest}");
    let served = text(&image, "/etc/unbound/atomos.d/10-guest.conf");
    assert!(served.contains("\n    interface: 10.20.30.1\n"), "{served}");
    assert!(!served.contains("192.168.10"), "{served}");
    // Each its own Kea's, on its interface alone and into a file of its
    // own.
    for network in ["private", "guest"] {
        let read = text(&image, &format!("/etc/kea/kea-dhcp4-{network}.conf"));
        for line in [
            format!("\n        \"interfaces\": [ \"{network}\" ],\n"),
            format!("\n        \"name\": \"/var/lib/kea/kea-leases4-{network}.csv\",\n"),
            format!("\n        <?include \"/etc/kea/subnets/{network}.json\"?>\n"),
        ] {
            assert!(read.contains(&line), "{line:?} in:\n{read}");
        }
        assert!(image.exists(&format!("/etc/systemd/system/atomos-kea@{network}.service")));
    }
}

#[test]
fn this_machine_s_name_is_its_address_on_the_network_that_asks() {
    // /etc/hosts says 127.0.1.1, which on a client is the client: each
    // network answers the name with the address this machine has there, from
    // a view of its own that the network's clients are answered from first.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let served = text(&image, SERVED);
    let host = text(&image, "/etc/hostname");
    let host = host.trim();
    let view = served
        .split_once("\nview:\n")
        .map(|(_, view)| view)
        .expect("a view");
    for name in [
        format!("{host}."),
        format!("{host}.lan.office.example.com."),
        // And its whole name, which /etc/hosts gives the loopback address too.
        format!("{host}.office.example.com."),
    ] {
        let line = format!("    local-data: \"{name} 300 IN A 192.168.10.1\"\n");
        assert!(view.contains(&line), "{line:?} in:\n{view}");
    }
    assert!(
        view.starts_with("    name: \"private\"\n    view-first: yes\n"),
        "{view}"
    );
    assert!(
        served.contains("\n    access-control-view: 192.168.10.0/24 private\n"),
        "{served}"
    );
    // Its address answers its whole name, in reverse.
    assert!(
        served.contains(&format!(
            "\n    local-data-ptr: \"192.168.10.1 300 {host}.office.example.com.\"\n"
        )),
        "{served}"
    );
}

// --- a network we joined -----------------------------------------------

#[test]
fn a_network_we_only_joined_is_not_served() {
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    assert!(
        !image.exists("/etc/unbound/atomos.d/10-external.conf"),
        "a resolver on somebody else's uplink answers their network"
    );
    assert!(
        !image.exists("/etc/kea/subnets/external.json"),
        "a DHCP server on somebody else's uplink breaks their network"
    );
    assert_eq!(
        image
            .entries()
            .keys()
            .filter(|path| path.starts_with("etc/unbound/atomos.d/10-"))
            .count(),
        1,
        "one served-network file, for the one network this machine runs"
    );
}

#[test]
fn a_machine_that_runs_no_network_serves_nothing() {
    let image = joining();
    assert!(!image.exists("/etc/unbound"));
    assert!(!image.exists("/etc/kea"));
}

#[test]
fn a_network_served_without_a_pool_hands_nothing_out() {
    // Its names answered, and no DHCP server anywhere: Kea is installed for
    // a pool, and there is none.
    let image = gateway(
        &PROJECT.replace("    dhcp: 192.168.10.100-192.168.10.200\n", ""),
        GATEWAY,
    );
    assert!(image.exists(SERVED));
    assert!(!image.exists("/etc/kea"));
    assert!(!image.exists("/etc/systemd/system/atomos-kea@private.service"));
}

// --- what a step is ----------------------------------------------------

#[test]
fn every_served_network_is_a_step_of_its_own() {
    // Adding a second network does not redo the first.
    let config = common::on(
        "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
         vlan: 10\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: guest\n    range: \
         192.168.20.0/24\n    vlan: 20\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  \
         - network: guest\n    role: provider\n",
    );
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let summaries: Vec<&str> = plan::steps_of(&plan, atomos_modules::networks::ID)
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
            "Configure DNS for this machine's own names alone (Unbound): it has no way out",
            // Then the one DHCP server, which each network with a pool adds
            // its part to.
            "Configure DHCP (Kea) on: private",
            "Configure DHCP and DNS for network private",
            "Configure DNS for network guest"
        ]
    );
}

#[test]
fn a_served_network_s_step_without_the_domain_is_refused_rather_than_guessed_at() {
    // The instance's domain, and the machine's whole name under it, which a
    // served network always has (Q-278).
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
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
            atomos_modules::networks::ID,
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
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_pooled_network_s_step_without_its_subdomain_is_refused_rather_than_named_under_the_domain() {
    // Decision 0076: a lease's name is under its network's own subdomain,
    // which a network with a pool always has -- never the instance's domain,
    // where a client's name could be a public one.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = Step::new(
        atomos_modules::networks::ID,
        "serve something",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("network", "lan")
    .with("address", "192.168.10.1/24")
    .with("host", "gw")
    .with("instance", "office.example.com")
    .with("full_name", "gw.office.example.com")
    .with("pool", "192.168.10.100-192.168.10.200");
    let Err(error) = atomos_modules::networks::Networks.run(&step, &mut build) else {
        panic!("a pooled step with no domain in it should be refused");
    };
    assert!(
        error.to_string().contains("no domain in it"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_neighbour_without_its_card_s_field_is_refused_rather_than_named_for_anybody() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    // A neighbour as a step held one before its card was said: refused, as a
    // name bound to nothing would be a name anybody takes (decision 0076).
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan")
        .with("address", "192.168.10.1/24")
        .with("host", "gw")
        .with("instance", "office.example.com")
        .with("full_name", "gw.office.example.com")
        .with("neighbours", "desk -"),
        &mut build,
    ) else {
        panic!("a neighbour without its card's field should be refused");
    };
    assert!(
        error
            .to_string()
            .contains("\"desk -\" is no neighbour as a step holds one"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_served_network_without_a_fixed_address_is_refused_rather_than_served_at_none() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    // A network the machine serves is at the address its configuration
    // fixes; one handed out is no address a resolver or a pool is on.
    let Err(error) = atomos_modules::networks::Networks.run(
        &Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan")
        .with("address", "dhcp")
        .with("host", "gw")
        .with("instance", "office.example.com")
        .with("full_name", "gw.office.example.com"),
        &mut build,
    ) else {
        panic!("a served network handed its address should be refused");
    };
    assert!(
        error
            .to_string()
            .contains("\"dhcp\" is no served network's address with its prefix length"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    // A step run and refused, `saying` what it lacks.
    let mut refused = |step: Step, refusal: &str, saying: &str| {
        let Err(error) = atomos_modules::networks::Networks.run(&step, &mut build) else {
            panic!("{refusal}");
        };
        assert!(
            error.to_string().contains(saying),
            "{}",
            atomos_error::said(&error)
        );
    };

    refused(
        Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        "a step with no network in it should be refused",
        "no network",
    );
    refused(
        Step::new(
            atomos_modules::networks::ID,
            "serve something",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("network", "lan"),
        "a step with no address in it should be refused",
        "no address",
    );
    // And the backend's step without the one thing that decides what it writes.
    // A machine whose resolver file was picked by a default is a machine that
    // asks somewhere nobody chose (Q-053), so it is refused rather than guessed.
    refused(
        Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager"),
        "a backend step with no resolution in it should be refused",
        "resolution",
    );

    // Nor whether it dials, which decides what NetworkManager may open (Q-112).
    refused(
        Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers"),
        "a backend step that does not say whether it dials should be refused",
        "dialling",
    );

    // Nor whether a network is a WLAN, which decides whether its radios are
    // NetworkManager's at all (CIS 3.1.2).
    refused(
        Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers")
        .with("dials", "nothing"),
        "a backend step that does not say whether there is a WLAN should be refused",
        "wireless",
    );

    // Nor which networks keep their addresses while their cables are out:
    // left out, a served network's resolver could be gone after a cable was
    // pulled (measurement 0058).
    refused(
        Step::new(
            atomos_modules::networks::ID,
            "let NetworkManager own the interfaces",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("backend", "networkmanager")
        .with("resolution", "whoever answers")
        .with("dials", "nothing")
        .with("wireless", "none"),
        "a backend step that does not say which addresses are written should be refused",
        "addresses written",
    );
}

#[test]
fn the_base_modules_have_no_legacy_part() {
    // Nothing produces a step of their own: a served network's names are
    // asked for through `unbound::serve`, its addresses through
    // `kea::hand_out` and `kea::pool`. They have no legacy part, so a step
    // naming one reaches no module: the build refuses it.
    use atomos_modulekit::module::Module as _;

    assert!(atomos_modules::unbound::Unbound.legacy().is_none());
    assert!(atomos_modules::kea::Kea.legacy().is_none());
}

// --- where it asks about the rest --------------------------------------

/// The file Unbound reads for the machine.
const RESOLVER: &str = "/etc/unbound/unbound.conf";

#[test]
fn the_resolvers_the_operator_named_are_the_ones_that_are_asked() {
    // Their network, their contract, their decision -- this module writes it
    // down and does not second-guess it.
    let upstream = text(&gateway(PROJECT, &in_the_clear()), RESOLVER);
    assert!(
        upstream.contains(
            "\nforward-zone:\n    name: \".\"\n    # These resolvers and nothing else: never \
             the root's servers, when they\n    # do not answer.\n    forward-first: no\n    \
             forward-addr: 9.9.9.9\n    forward-addr: 149.112.112.112\n"
        ),
        "{upstream}"
    );
}

#[test]
fn nothing_else_is_asked() {
    // `forward-first: no`: a forwarder that does not answer is not a reason to
    // ask the root's servers, which the operator did not name.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let upstream = text(&image, RESOLVER);
    assert!(upstream.contains("\n    forward-first: no\n"), "{upstream}");
    assert!(!upstream.contains("auto-trust-anchor-file"), "{upstream}");
}

#[test]
fn the_resolver_reads_what_atomos_writes_and_nothing_debian_left_beside_it() {
    // Debian's fragments track the root's keys by RFC 5011, which a static
    // anchor cannot sit beside: the configuration is ours, whole, and reads
    // our directory alone -- root's, with a pool or without: the names of
    // the leases are told it, never read from a file anybody else writes
    // (decision 0076).
    for shape in [
        PROJECT.to_owned(),
        PROJECT.replace("    dhcp: 192.168.10.100-192.168.10.200\n", ""),
    ] {
        let read: Vec<String> = text(&gateway(&shape, GATEWAY), RESOLVER)
            .lines()
            .filter(|line| line.starts_with("include"))
            .map(str::to_owned)
            .collect();
        assert_eq!(read, ["include-toplevel: \"/etc/unbound/atomos.d/*.conf\""]);
    }
}

#[test]
fn the_resolvers_are_asked_by_how_fast_they_answer() {
    // Unbound picks among a zone's forwarders by their measured round trip,
    // not by the order they were written in: each is written, in the order
    // the configuration gives, and none is a fallback for another.
    let upstream = text(&common::build_on(PROJECT, GATEWAY, &Nothing), RESOLVER);
    let first = upstream.find("9.9.9.9").expect("the first resolver");
    let second = upstream.find("149.112.112.112").expect("the second");
    assert!(first < second, "{upstream}");
    assert!(!upstream.contains("strict-order"), "{upstream}");
}

#[test]
fn the_resolver_is_cut_to_atomos_with_answers_that_cross_any_network() {
    // §12e, the module's page: EDNS answers no larger than DNS Flag Day
    // 2020's 1232, on the loopback and bound before an address is there,
    // with nothing said about itself, and no IPv6 while the stack is off.
    let upstream = text(&common::build_on(PROJECT, GATEWAY, &Nothing), RESOLVER);
    for line in [
        "\n    interface: 127.0.0.1\n",
        "\n    ip-freebind: yes\n",
        "\n    do-ip6: no\n",
        // Its unit starts it as its own account: nobody to become.
        "\n    username: \"\"\n",
        "\n    hide-identity: yes\n",
        "\n    hide-version: yes\n",
        "\n    edns-buffer-size: 1232\n",
        "\n    control-interface: /run/unbound/control\n",
        // And what it refuses of an answer, said rather than defaulted
        // (the module's page).
        "\n    harden-glue: yes\n",
        "\n    harden-unknown-additional: yes\n",
        "\n    harden-dnssec-stripped: yes\n",
        "\n    harden-below-nxdomain: yes\n",
        "\n    harden-large-queries: yes\n",
        "\n    harden-short-bufsize: yes\n",
        "\n    unwanted-reply-threshold: 10000000\n",
        "\n    aggressive-nsec: yes\n",
        // Why it answered so, said to the client that asked (RFC 8914) and
        // reported to nobody else (RFC 9567): the module's page, roadmap
        // M5.199.
        "\n    ede: yes\n",
        "\n    dns-error-reporting: no\n",
    ] {
        assert!(upstream.contains(line), "{line:?} in:\n{upstream}");
    }
}

#[test]
fn an_answer_from_the_internet_naming_a_private_address_is_refused() {
    // Every resolver on the internet, which never honestly answers with an
    // address of a private network: such an answer is refused.
    let upstream = text(&common::build_on(PROJECT, GATEWAY, &Nothing), RESOLVER);
    let private_addresses: Vec<atomos_ip_address::Prefix> = upstream
        .lines()
        .filter_map(|line| line.trim().strip_prefix("private-address: "))
        .map(|network| network.parse().expect("a prefix"))
        .collect();
    let refuses = |address: &str| {
        let address = address.parse().expect("an address");
        private_addresses
            .iter()
            .any(|network| network.contains(address))
    };
    for address in [
        // The networks of somebody's own (RFC 1918, RFC 6598, RFC 3927).
        "10.0.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.1.1",
        // And what nobody's network is, which no answer names honestly
        // (RFC 6890): "this network" and the loopback among them, at which a
        // browser reaches the machine itself, the documentation's networks,
        // and the broadcast address.
        "0.0.0.0",
        "127.0.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "255.255.255.255",
        // IPv6's in an AAAA answer: every IPv4-mapped address above all,
        // which a dual-stack socket reaches over IPv4 (RFC 4291).
        "::",
        "::1",
        "::ffff:192.168.1.1",
        "fe80::1",
        "fec0::1",
        "fc00::1",
        "2001:db8::1",
    ] {
        assert!(refuses(address), "{address}:\n{upstream}");
    }
    // An address the internet routes to is never refused: a public one, and
    // the Port Control Protocol's anycast inside IANA's own block (RFC 7723);
    // nor one of the benchmarks' networks, which is nobody's network and
    // where the test world stands its servers (RFC 2544), nor a multicast
    // group.
    for address in [
        "9.9.9.9",
        "192.0.0.9",
        "198.19.0.1",
        "224.0.0.1",
        "2001:4860:4860::8888",
    ] {
        assert!(!refuses(address), "{address}:\n{upstream}");
    }

    // An office's own resolver answers with the office's addresses, and is
    // not doubted -- one such resolver among the two is enough.
    let office = text(
        &common::build_on(
            PROJECT,
            &GATEWAY.replace(
                "upstream: [9.9.9.9, 149.112.112.112]\n",
                "upstream: [10.0.0.53, 149.112.112.112]\n  tls_name: none\n",
            ),
            &Nothing,
        ),
        RESOLVER,
    );
    assert!(
        office.contains("\n    forward-addr: 10.0.0.53\n"),
        "{office}"
    );
    assert!(!office.contains("private-address"), "{office}");
    assert!(office.contains("are not refused"), "and says why: {office}");
}

#[test]
fn every_answer_is_checked_unless_the_configuration_says_not() {
    // Q-151: against the root's keys, before it is passed on; and where
    // `dns.dnssec: false` says otherwise, the file says that, and nothing of
    // the checking is left in it.
    let checked = text(&common::build_on(PROJECT, GATEWAY, &Nothing), RESOLVER);
    assert!(
        checked.contains("\n    trust-anchor-file: \"/usr/share/dns/root.key\"\n"),
        "{checked}"
    );
    // Held to the threat feeds' zones first, then checked (decision 0089).
    assert!(
        checked.contains("\n    module-config: \"respip validator iterator\"\n"),
        "{checked}"
    );
    let off = text(
        &common::build_on(
            PROJECT,
            &GATEWAY.replace(
                "upstream: [9.9.9.9, 149.112.112.112]\n",
                "upstream: [9.9.9.9, 149.112.112.112]\n  dnssec: false\n",
            ),
            &Nothing,
        ),
        RESOLVER,
    );
    assert!(off.contains("answers are passed on unchecked"), "{off}");
    assert!(
        off.contains("\n    module-config: \"respip iterator\"\n"),
        "{off}"
    );
    assert!(!off.contains("validator"), "{off}");
    assert!(!off.contains("trust-anchor"), "{off}");
    // A resolver that asks nobody upstream holds nothing to a policy's zone.
    let alone = atomos_modules::unbound::configuration(&atomos_modules::unbound::Upstream {
        resolvers: atomos_modules::unbound::Resolvers {
            addresses: Vec::new(),
            tls: None,
        },
        refuse_rebinding: false,
        validate: false,
        protected: false,
        project: Vec::new(),
    });
    assert!(
        alone.contains("unchecked.\n    module-config: \"iterator\"\n"),
        "{alone}"
    );
    assert!(!alone.contains("respip"), "{alone}");
}

#[test]
fn no_question_goes_upstream_in_the_clear_unless_the_file_says_so() {
    // M3.55: every resolver atomos knows, grouped by the name its
    // certificate proves, is asked over TLS under that name without a word
    // of the file's; one it does not know, under the name the file writes.
    let mut proving: std::collections::BTreeMap<&str, Vec<&str>> =
        std::collections::BTreeMap::new();
    for (address, name) in atomos_config::schema::dns::KNOWN {
        proving.entry(name).or_default().push(address);
    }
    let mut cases: Vec<(String, Vec<String>)> = proving
        .iter()
        .map(|(name, addresses)| {
            (
                format!("upstream: [{}]\n", addresses.join(", ")),
                addresses
                    .iter()
                    .map(|address| format!("{address}@853#{name}"))
                    .collect(),
            )
        })
        .collect();
    cases.push((
        "upstream: [192.0.2.53, 192.0.2.54]\n  tls_name: dns.example.net\n".to_owned(),
        vec![
            "192.0.2.53@853#dns.example.net".to_owned(),
            "192.0.2.54@853#dns.example.net".to_owned(),
        ],
    ));
    for (upstream, asked) in cases {
        let source = GATEWAY.replace("upstream: [9.9.9.9, 149.112.112.112]\n", &upstream);
        let resolver = text(&gateway(PROJECT, &source), RESOLVER);
        assert!(
            resolver.contains("\n    forward-tls-upstream: yes\n"),
            "{resolver}"
        );
        let forwarded: Vec<&str> = resolver
            .lines()
            .filter_map(|line| line.trim().strip_prefix("forward-addr: "))
            .collect();
        assert_eq!(forwarded, asked, "{upstream}");
    }
    // Only `tls_name: none` asks in the clear, which the file says in so
    // many words, and the analysis weighs (`dns-in-the-clear`).
    let resolver = text(&gateway(PROJECT, &in_the_clear()), RESOLVER);
    assert!(!resolver.contains("tls"), "{resolver}");
    assert!(
        resolver.contains("\n    forward-addr: 9.9.9.9\n"),
        "{resolver}"
    );
}

/// The gateway, asking its resolvers over TLS, under the name atomos knows
/// their certificate proves.
fn over_tls() -> Rootfs {
    common::build_on(PROJECT, GATEWAY, &Nothing)
}

#[test]
fn resolvers_named_over_tls_are_asked_over_tls_1_3_proving_that_name() {
    // `dns.tls_name` (M5.4): port 853, each resolver proving the one name against
    // the machine's trust store -- TLS 1.3 with its 256-bit suites alone, as
    // the crypto policy has every client of atomos's, is the machine's
    // OpenSSL configuration's
    // (`unbound_asks_over_tls_as_the_build_says_or_not_at_all`): Unbound's
    // `tls-protocols` and `tls-ciphersuites` hold only the TLS it serves,
    // and the file says neither.
    let upstream = text(&over_tls(), RESOLVER);
    for line in [
        "\n    forward-tls-upstream: yes\n",
        "\n    forward-addr: 9.9.9.9@853#dns.quad9.net\n",
        "\n    forward-addr: 149.112.112.112@853#dns.quad9.net\n",
        "\n    tls-cert-bundle: \"/etc/ssl/certs/ca-certificates.crt\"\n",
    ] {
        assert!(upstream.contains(line), "{line:?} in:\n{upstream}");
    }
    let said: Vec<&str> = upstream
        .lines()
        .filter_map(|line| line.trim().split_once(':').map(|(name, _)| name))
        .filter(|name| name.starts_with("tls-"))
        .collect();
    assert_eq!(said, ["tls-cert-bundle"], "{upstream}");
    let plain = gateway(PROJECT, &in_the_clear());
    assert!(!text(&plain, RESOLVER).contains("tls"));
}

/// Verifies: REQ-SEC-248. Technique: partition -- a machine that asks
/// over TLS and one that asks in the clear. Oracle: the
/// cryptography standard's section 3.5 -- Unbound has no option for its
/// groups (`unbound.conf(5)` at 1.26.3, Debian 13's package of it, names
/// none among its `tls-*` options), so OpenSSL reads them, as it reads them for every program, from
/// the machine's one configuration: the file the policy renders, where
/// Debian's libssl reads it, on a machine that asks over TLS as on one that
/// asks in the clear; and Unbound's unit hands OpenSSL nothing of its own,
/// its environment none.
#[test]
fn unbound_s_tls_has_the_machine_s_openssl_policy_and_no_other() {
    let policy = atomos_cryptography::tls::system::configuration();
    for image in [over_tls(), gateway(PROJECT, &in_the_clear())] {
        let written = text(&image, atomos_modules::openssl::CONFIGURATION);
        assert!(
            written.starts_with("# Written by atomos") && written.ends_with(&policy),
            "{written}"
        );
        assert_eq!(
            image
                .entry(atomos_modules::openssl::DEBIAN_S_LINK)
                .map(|entry| entry.content.clone()),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                atomos_modules::openssl::CONFIGURATION.to_owned()
            ))
        );
        let unit = text(&image, &unbound_unit());
        let environment: Vec<&str> = unit
            .lines()
            .filter(|line| line.starts_with("Environment="))
            .collect();
        assert_eq!(environment, Vec::<&str>::new(), "{unit}");
    }
}

#[test]
fn a_machine_that_serves_nothing_asks_nothing() {
    // The check step refuses resolvers on a machine that serves no network, so
    // this is the other side of that: nothing is written either.
    let image = joining();
    assert!(!image.exists(RESOLVER));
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

    let Err(error) = atomos_modules::unbound::resolve(
        &mut build,
        &atomos_modules::unbound::Upstream {
            resolvers: atomos_modules::unbound::Resolvers {
                addresses: vec!["9.9.9.9".to_owned(), "149.112.112.112".to_owned()],
                tls: None,
            },
            refuse_rebinding: true,
            validate: true,
            protected: true,
            project: Vec::new(),
        },
        atomos_modules::systemd::Failed::Said,
    ) else {
        panic!("a resolver that could not be installed is not a resolver");
    };
    assert!(
        atomos_error::said(&error).contains("verified no index of the archive"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(!image.exists(RESOLVER), "and nothing was written for it");
}

#[test]
fn a_tree_that_will_not_take_what_the_resolver_reads_says_which_file() {
    // Each file the resolver needs, refused where something else stands:
    // a resolver written down in part is one that does what nobody decided.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::rootfs::Owner;

    for path in [unbound_unit().as_str(), RESOLVER] {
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
        let Err(error) = atomos_modules::unbound::resolve(
            &mut build,
            &atomos_modules::unbound::Upstream {
                resolvers: atomos_modules::unbound::Resolvers {
                    addresses: vec!["9.9.9.9".to_owned()],
                    tls: Some("dns.quad9.net".to_owned()),
                },
                refuse_rebinding: true,
                validate: true,
                protected: true,
                project: Vec::new(),
            },
            atomos_modules::systemd::Failed::Said,
        ) else {
            panic!("a directory where {path} goes is not that file");
        };
        assert!(
            atomos_error::said(&error).contains(path),
            "{path}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_server_asked_for_what_the_check_step_refuses_says_so_and_writes_nothing() {
    // The check step refuses both before a build; a call that reaches Kea
    // anyway is refused by Kea too, rather than written into a configuration
    // it would not read: a network that is no interface's name, and a subnet
    // that is no network.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::rootfs::Owner;

    let mut image = common::image();
    let sandbox = common::sandboxes::Recording::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let Err(error) = atomos_modules::kea::hand_out(&mut build, &["lan/../x".to_owned()], &[])
    else {
        panic!("a network that is no interface's name should be refused");
    };
    assert!(
        error.to_string().contains("is not an interface's name"),
        "{}",
        atomos_error::said(&error)
    );
    let Err(error) = atomos_modules::kea::pool(
        &mut build,
        &atomos_modules::kea::Pooled {
            network: "lan".to_owned(),
            address: "192.168.10.1".to_owned(),
            subnet: "no network".to_owned(),
            pool: ("192.168.10.100".to_owned(), "192.168.10.200".to_owned()),
            domain: "lan.office.example.com".to_owned(),
            members: Vec::new(),
            taken: Vec::new(),
        },
    ) else {
        panic!("a subnet that is no network should be refused");
    };
    assert!(
        error.to_string().contains("which is no network"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        !image.exists(&atomos_config::expectations::kea_subnet_file("lan")),
        "and nothing was written for it"
    );

    // And the program that names the leases, refused where something else
    // stands, says which file: a server whose leases are named by nothing is
    // one whose names nobody answers.
    let mut image = common::image();
    image
        .directory(atomos_modules::kea::PROGRAM, 0o755, Owner::ROOT)
        .expect("something else is there");
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };
    let Err(error) = atomos_modules::kea::hand_out(&mut build, &["lan".to_owned()], &[]) else {
        panic!("a directory where the program goes is not that program");
    };
    assert!(
        atomos_error::said(&error).contains(atomos_modules::kea::PROGRAM),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_machine_that_serves_a_network_asks_its_own_resolver_and_serves_no_dhcp_on_the_loopback() {
    // Its resolver listens on the loopback as well as on the networks it
    // serves; its DHCP server only on those.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let kea = text(&image, "/etc/kea/kea-dhcp4-private.conf");
    assert!(
        !kea.contains("\"lo\""),
        "and no DHCP there, which would be a server nobody can use:\n{kea}"
    );
    let backend = text(&image, "/etc/NetworkManager/conf.d/90-atomos.conf");
    assert!(backend.contains("rc-manager=unmanaged"), "{backend}");
    let joining = joining();
    let backend = text(&joining, "/etc/NetworkManager/conf.d/90-atomos.conf");
    assert!(backend.contains("rc-manager=symlink"), "{backend}");
}

// --- the names of the leases --------------------------------------------

/// The unit of the service that names the leases.
const NAMING: &str = "/etc/systemd/system/atomos-lease-names.service";

#[test]
fn the_leases_are_named_by_a_service_of_their_own_and_kea_tells_nobody() {
    // Decision 0076: Kea runs no program and reaches nothing of Unbound's;
    // what its leases are named is read from its file by a service of its
    // own, as a user of its own, in Kea's group to read the file and in
    // Unbound's to reach its control socket, and nothing else.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let program = text(&image, atomos_modules::kea::PROGRAM);
    assert!(program.starts_with("#!/bin/sh\n"), "{program}");
    for place in ["@LEASES@", "@NAMES@", "@TTL@"] {
        assert!(
            !program.contains(place),
            "{place} left unfilled:\n{program}"
        );
    }
    for line in [
        "\nleases='/var/lib/kea/kea-leases4-private.csv'\n",
        "\nnames=/etc/atomos/lease-names\n",
        "\nttl=300\n",
    ] {
        assert!(program.contains(line), "{line:?} in:\n{program}");
    }
    assert_eq!(
        image
            .entry(atomos_modules::kea::PROGRAM)
            .expect("there")
            .mode
            & 0o777,
        0o755
    );
    let kea = text(&image, "/etc/kea/kea-dhcp4-private.conf");
    assert!(!kea.contains("hooks-libraries"), "{kea}");
    assert!(kea.contains("\"ddns-send-updates\": false,"), "{kea}");
    assert!(
        !image.exists("/etc/systemd/system/kea-dhcp4-server.service.d/20-atomos-names.conf"),
        "Kea is in no group of Unbound's"
    );

    let unit = text(&image, NAMING);
    for line in [
        "\nBindsTo=unbound.service\n",
        "\nAfter=unbound.service\n",
        "\nExecStart=/usr/lib/atomos/lease-names\n",
        // Reloaded with the resolver, which forgets what it was told at a
        // reload: told again, and nothing told while nothing changed.
        "\nReloadPropagatedFrom=unbound.service\n",
        "\nExecReload=/usr/lib/atomos/lease-names again\n",
        "\nRuntimeDirectory=atomos-lease-names\n",
        "\nDynamicUser=yes\n",
        "\nSupplementaryGroups=_kea unbound\n",
        "\nStateDirectory=atomos-lease-names\n",
        "\nPrivateNetwork=yes\n",
        "\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
        "\nMemoryMax=64M\n",
        "\nWantedBy=unbound.service\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(
        image.exists("/etc/systemd/system/unbound.service.wants/atomos-lease-names.service"),
        "started with the resolver"
    );
}

#[test]
fn a_lease_is_named_under_its_network_s_subdomain_and_never_alone() {
    // A client names itself, so what it may be called is written down per
    // network: one label under the network's subdomain -- or, without one,
    // under its name below the instance's domain, which its clients are
    // told: never directly under the instance's domain, where a public name
    // is, and never a label alone, which would be a name at the top of the
    // tree (decision 0076). And never a name the configuration gives
    // already.
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
    let names = text(
        &image,
        &atomos_config::expectations::lease_names_file("private"),
    );
    assert!(
        names.contains("\nnetwork 3232238080 192.168.10.0 24 lan.office.example.com\n"),
        "{names}"
    );
    assert!(
        names.contains("\ntaken gw.lan.office.example.com\n"),
        "{names}"
    );
    assert!(!names.contains("alias"), "{names}");

    let bare = gateway(&PROJECT.replace("    subdomain: lan\n", ""), GATEWAY);
    let names = text(
        &bare,
        &atomos_config::expectations::lease_names_file("private"),
    );
    assert!(
        names.contains("\nnetwork 3232238080 192.168.10.0 24 private.office.example.com\n"),
        "{names}"
    );
    assert!(
        names.contains("\ntaken gw.private.office.example.com\n"),
        "{names}"
    );
    let pooled = text(&bare, POOL);
    for line in [
        "{ \"name\": \"domain-name\", \"data\": \"private.office.example.com\" }",
        "\"ddns-qualifying-suffix\": \"private.office.example.com\"",
    ] {
        assert!(pooled.contains(line), "{line:?} in:\n{pooled}");
    }
    // And the subdomain of its name is a zone of its own, answered here.
    let served = text(&bare, "/etc/unbound/atomos.d/10-private.conf");
    assert!(
        served.contains("    local-zone: \"private.office.example.com.\" static\n"),
        "{served}"
    );
}

#[test]
fn a_router_of_a_network_without_a_subdomain_answers_its_neighbours_under_the_domain() {
    // No subdomain: the whole names are under the domain alone, and the
    // lease of one on DHCP is under the network's name -- its whole name
    // answered besides, and the names of the machines with addresses of
    // their own taken there.
    let built = common::built_assembled(common::router_of(false));
    let served = String::from_utf8_lossy(
        built
            .image
            .read("/etc/unbound/atomos.d/10-lan.conf")
            .expect("the network's file"),
    )
    .into_owned();
    for line in [
        "    local-data: \"files. 300 IN A 192.168.10.5\"\n",
        "    local-data: \"files.office.example.com. 300 IN A 192.168.10.5\"\n",
        "    local-data-ptr: \"192.168.10.5 300 files.office.example.com.\"\n",
    ] {
        assert!(served.contains(line), "{line:?} in:\n{served}");
    }
    assert!(
        !served.contains("desk"),
        "a lease's, not the file's:\n{served}"
    );
    let names = String::from_utf8_lossy(
        built
            .image
            .read(&atomos_config::expectations::lease_names_file("lan"))
            .expect("the network's names"),
    )
    .into_owned();
    // No label never given, no name published and no machine of the
    // project's but by its card -- the desk's.
    let lines: Vec<&str> = names
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "network 3232238080 192.168.10.0 24 lan.office.example.com",
            "refused wpad",
            "refused isatap",
            "refused localhost",
            "taken files.lan.office.example.com",
            "taken gw.lan.office.example.com",
            "reserved desk.lan.office.example.com 02:00:00:00:00:0a",
            "alias desk.lan.office.example.com desk.office.example.com",
        ],
        "{names}"
    );
}

#[test]
fn a_neighbour_that_leases_on_two_served_networks_has_its_whole_name_aliased_once() {
    // A name is one address's: the desk's whole name is pointed at its lease
    // on the first network alone -- with subdomains declared or of the
    // networks' names alike. Its card is not known, so its name is no
    // client's on either (decision 0076).
    for named in [false, true] {
        let built = common::built_assembled(common::router_of_two(named));
        let names = |network: &str| -> Vec<String> {
            let names = built
                .image
                .read(&atomos_config::expectations::lease_names_file(network))
                .expect("the network's names");
            String::from_utf8_lossy(names)
                .lines()
                .filter(|line| line.starts_with("alias ") || line.starts_with("reserved "))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            names("lan"),
            [
                "reserved desk.lan.office.example.com -",
                "alias desk.lan.office.example.com desk.office.example.com"
            ]
        );
        assert_eq!(
            names("guests"),
            ["reserved desk.guests.office.example.com -"]
        );
    }
}

#[test]
fn a_network_s_unit_and_kea_after_it_start_again_when_its_interface_appears_anew() {
    // Measured (kea.md): a socket bound to an interface made again answers
    // nobody until Kea starts again; and an interface made again is another
    // one, which the program is attached for anew. The interface gone stops
    // the network's unit bound to it, and Kea bound to that; appearing, it
    // wants the unit, which systemd starts once it has the device -- the
    // router's boot found a restart run from the rule failing its binding --
    // and Kea, wanted by the unit, after it.
    let (project, source) = every_served_shape();
    let image = gateway(&project, &source);
    // Upheld by its device, whenever it is there: never a start run from
    // a rule as udev handles the interface's appearance.
    for network in ["private", "guests", "lab"] {
        let upholding = text(
            &image,
            &atomos_ingress_definition::units::upholding(network),
        );
        assert!(
            upholding.contains(&format!("\nUpholds=atomos-ingress@{network}.service\n")),
            "{upholding}"
        );
    }
}

#[test]
fn kea_answers_only_where_the_ingress_program_protects() {
    // Decision 0086: each served network's Kea bound to the network's unit
    // of the program -- the VLAN's among them -- and to no other.
    let (project, source) = every_served_shape();
    let image = gateway(&project, &source);
    for network in ["private", "guests"] {
        let unit = text(
            &image,
            &format!("/etc/systemd/system/atomos-kea@{network}.service"),
        );
        let bound: Vec<&str> = unit
            .lines()
            .filter(|line| line.starts_with("BindsTo=") || line.starts_with("After="))
            .collect();
        assert_eq!(
            bound,
            [
                format!("BindsTo=atomos-ingress@{network}.service"),
                format!("After=atomos-ingress@{network}.service"),
            ],
            "{unit}"
        );
    }
}

// --- what Unbound and Kea themselves say (§7) ---------------------------

/// The gateway in every shape a served network takes: a pool with a
/// subdomain, a network served without a pool, two pools side by side, and
/// the private network joined by `WireGuard` peers beside the wire: its
/// project, and the gateway's file.
fn every_served_shape() -> (String, String) {
    let project = joined(&PROJECT.replace(
        "  - name: external\n",
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    subdomain: guest\n    \
         dhcp: 192.168.20.50-192.168.20.150\n  - name: lab\n    range: 192.168.30.0/24\n    \
         vlan: 30\n  - name: external\n",
    ));
    let source = GATEWAY.replace(
        "  - network: external\n",
        "  - network: guests\n    role: provider\n  - network: lab\n    role: provider\n  \
         - network: external\n",
    ) + JOINED;
    (project, source)
}

/// Unbound's own reading of every file this build writes for it.
///
/// `unbound-checkconf` parses the configuration and every file it includes,
/// and starts nothing: a misspelt option is a resolver that does not start,
/// and the first to find out would be every client of the network. Read
/// where the files are -- the paths are absolute -- in a mount namespace
/// that puts them there, and on a test image the world's key beside the
/// root's.
#[test]
#[ignore = "an oracle: needs the pinned unbound-checkconf and unshare, and the mechanism stage runs it"]
fn unbound_reads_every_file_this_build_writes_for_it() {
    let (project, shape) = every_served_shape();
    let images = [
        gateway(&project, &shape),
        gateway(
            &project,
            &shape.replace(
                "upstream: [9.9.9.9, 149.112.112.112]\n",
                "upstream: [9.9.9.9, 149.112.112.112]\n  tls_name: none\n",
            ),
        ),
        gateway(
            &project,
            &shape.replace(
                "upstream: [9.9.9.9, 149.112.112.112]\n",
                "upstream: [10.0.0.53, 10.0.0.54]\n  tls_name: none\n  dnssec: false\n",
            ),
        ),
        // A router with no way out, and one whose neighbour leases on both
        // networks it runs, the neighbour's whole name an alias once.
        common::built_assembled(common::router_of(true)).image,
        common::built_assembled(common::router_of_two(false)).image,
        common::built_assembled(common::router_of_two(true)).image,
        // A member of a cluster, whose pods ask it on its address on the
        // cluster's network (roadmap M5.245).
        common::built_assembled(common::cluster_asking().swap_remove(1)).image,
    ];
    for (shape, image) in images.iter().enumerate() {
        let temporary = scratch("atomos-unbound-");
        let at = temporary.path();
        assert!(laid_out(image, &["etc/unbound/"], at) >= 2, "shape {shape}");
        std::fs::write(
            at.join("etc/unbound/atomos.d/90-atomos-test-world.conf"),
            atomos_engine::world::ANCHOR,
        )
        .expect("written");
        // The user it becomes, which Debian's package makes as it is
        // installed, is the oracles' environment's (decision 0077).
        let (read, said) = contained(
            &[],
            &format!(
                "mount --bind {at}/etc/unbound /etc/unbound && mount -t tmpfs tmpfs /run && \
                 unbound-checkconf",
                at = at.display()
            ),
        );
        assert!(
            read && said.contains("no errors in /etc/unbound/unbound.conf"),
            "shape {shape}: Unbound refused what this build wrote for it:\n{said}"
        );
    }
}

/// Every breaker of a claim that tells the resolver a fragment of its own
/// leaves a configuration Unbound reads (Q-230): a breaker Unbound refused
/// would stop the resolver, and every claim asked after it would fail for
/// that alone -- stage 3 at 28ae9d3e found the validator's breaker leaving
/// out `respip`, which the response policy zones need. Each fragment laid
/// beside what the build wrote, as the breaker lays it, read by
/// `unbound-checkconf`, and taken away: the machine that validates, and the
/// one that does not, both protected.
#[test]
#[ignore = "an oracle: needs the pinned unbound-checkconf and unshare, and the mechanism stage runs it"]
fn every_breaker_of_the_resolver_leaves_a_configuration_unbound_reads() {
    use std::fmt::Write as _;

    use atomos_config::expectations::{Breaker, derive};
    let (project, shape) = every_served_shape();
    let unchecked = shape.replace(
        "upstream: [9.9.9.9, 149.112.112.112]\n",
        "upstream: [10.0.0.53, 10.0.0.54]\n  tls_name: none\n  dnssec: false\n",
    );
    let mut told = 0;
    for source in [&shape, &unchecked] {
        let config = common::on(&project, source);
        let image = gateway(&project, source);
        let temporary = scratch("atomos-unbound-broken-");
        let at = temporary.path();
        assert!(laid_out(&image, &["etc/unbound/"], at) >= 2);
        // Each breaker's own writing of its fragment, the reload after it
        // left out: `printf ... > zz-atomos-broken.conf`.
        let mut script = format!(
            "mount --bind {at}/etc/unbound /etc/unbound && mount -t tmpfs tmpfs /run",
            at = at.display()
        );
        for claim in derive(&config) {
            let Breaker::Commands { breaks, .. } = &claim.breaker else {
                continue;
            };
            if !breaks.contains("zz-atomos-broken.conf") || !breaks.contains("reload unbound") {
                continue;
            }
            let (writing, _) = breaks
                .split_once(" && chmod")
                .unwrap_or_else(|| panic!("{}: a fragment written, then its mode", claim.id));
            told += 1;
            let _ = write!(
                script,
                " && {writing} && {{ unbound-checkconf > /dev/null 2>&1 || {{ echo 'refused: {id}'; \
                 unbound-checkconf; }}; }} && rm /etc/unbound/atomos.d/zz-atomos-broken.conf",
                id = claim.id
            );
        }
        script.push_str(" && unbound-checkconf");
        let (read, said) = contained(&[], &script);
        assert!(
            read && !said.contains("refused: ")
                && said.contains("no errors in /etc/unbound/unbound.conf"),
            "a breaker of the resolver leaves a configuration Unbound refuses:\n{said}"
        );
    }
    // The validator's two, and a feed's two, at the least.
    assert!(told >= 4, "only {told} breaker(s) of the resolver");
}

/// Kea's own reading of every file this build writes for it.
///
/// `kea-dhcp4 -t` parses the configuration and every part it includes, and
/// starts nothing; Kea running on it is [`a_client_s_lease_is_named_as_kea_hands_it_out`]'s
/// to run. Kea refuses an interface it cannot find, so each is made in a
/// network namespace of the check's own, as the machine's would be there.
#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4 and ip, and unshare, and the mechanism stage runs it"]
fn kea_reads_every_file_this_build_writes_for_it() {
    let (project, shape) = every_served_shape();
    let images = [
        gateway(&project, &shape),
        common::built_assembled(common::router_of_two(false)).image,
        common::built_assembled(common::router_of_two(true)).image,
    ];
    for (shape, image) in images.iter().enumerate() {
        let temporary = scratch("atomos-kea-");
        let at = temporary.path();
        laid_out(image, &["etc/kea/"], at);
        std::fs::create_dir(at.join("run")).expect("a directory");
        let networks: Vec<String> = image
            .entries()
            .keys()
            .filter_map(|path| path.strip_prefix("etc/kea/subnets/")?.strip_suffix(".json"))
            .map(str::to_owned)
            .collect();
        let interfaces: Vec<String> = networks
            .iter()
            .map(|network| format!("ip link add {network} type dummy && ip link set {network} up"))
            .collect();
        assert!(!interfaces.is_empty(), "shape {shape}");
        // Each network's Kea's configuration, as its unit starts it.
        let tested: Vec<String> = networks
            .iter()
            .map(|network| {
                format!(
                    "KEA_LOCKFILE_DIR=none KEA_PIDFILE_DIR={}/run kea-dhcp4 -t \
                     /etc/kea/kea-dhcp4-{network}.conf",
                    at.display()
                )
            })
            .collect();
        let (read, said) = contained(
            &[],
            &format!(
                "mount --bind {at}/etc/kea /etc/kea && {} && {}",
                interfaces.join(" && "),
                tested.join(" && "),
                at = at.display(),
            ),
        );
        assert!(
            read,
            "shape {shape}: Kea refused what this build wrote for it:\n{said}"
        );
    }
}

/// Each network's Kea, as this build configures it, holds its own
/// interface's socket and no other, whatever is made beside it and in
/// whatever order (keavlan): Kea 2.6.3 run on what this build writes for a
/// router of two networks, in a network namespace of the check's own. The
/// first network's Kea is started before its interface has its address,
/// as a unit started by the interface's appearing starts it, and ends,
/// failing; the second network's interface is made, with its address, and
/// then the first's is given its own -- the order of the gateway whose
/// `private` Kea took the `voice` VLAN -- and the first's Kea, started
/// again as its unit starts it, holds its port. Then, for longer than a Kea
/// waits between tries at its sockets, nobody holds the second's port; its
/// own Kea takes it, is stopped, nobody takes it meanwhile, and started
/// again takes it back. Who holds a port is what `ss` says of the
/// namespace's sockets, by process.
///
/// Measured on the configuration before keavlan (retries every five
/// seconds): the first Kea ran on without its address, opened the second
/// interface at its next try as its own, and held its port -- this test's
/// `made-after=lan`.
#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip and ss, and unshare, and the mechanism stage runs it"]
fn each_network_s_kea_holds_its_own_interface_s_port_and_no_other_s() {
    let image = common::built_assembled(common::router_of_two(false)).image;
    let temporary = scratch("atomos-kea-apart-");
    let at = temporary.path();
    laid_out(&image, &["etc/kea/"], at);
    // A tenth of a second each, within a program's start.
    let tries = Timeout::Start.duration().as_millis() / 100;
    let script = format!(
        "\
mount -t tmpfs tmpfs /run && mkdir -p /run/kea/lan /run/kea/guests
mount -t tmpfs tmpfs /var/lib && mkdir -p /var/lib/kea
mount --bind {at}/etc/kea /etc/kea
dhcp() {{ env KEA_LOCKFILE_DIR=none KEA_PIDFILE_DIR=/run/kea/$1 kea-dhcp4 -c \
/etc/kea/kea-dhcp4-$1.conf >>/run/kea-$1.log 2>&1 & eval \"kea_$1=$!\"; }}
holder() {{ held=$(ss -H -lunp \"src $1:67\" | sed -n 's/.*pid=\\([0-9]*\\),.*/\\1/p' | head -n 1); \
if [ -z \"$held\" ]; then echo none; elif [ \"$held\" = \"$kea_lan\" ]; then echo lan; elif \
[ \"$held\" = \"$kea_guests\" ]; then echo guests; else echo \"pid-$held\"; fi; }}
until_held() {{ i=0; until [ \"$(holder $2)\" = \"$3\" ] || [ $i -ge {tries} ]; do i=$((i + 1)); \
sleep 0.1; done; echo \"$1=$(holder $2)\"; }}
kea_lan=none; kea_guests=none
ip link set lo up
ip link add lan type dummy && ip link set lan up
dhcp lan
i=0; while kill -0 $kea_lan 2>/dev/null && [ $i -lt 30 ]; do i=$((i + 1)); sleep 0.1; done
if kill -0 $kea_lan 2>/dev/null; then echo unaddressed=ran-on; else status=0; wait $kea_lan || \
status=$?; if [ $status -eq 0 ]; then echo unaddressed=ended-well; else echo \
unaddressed=ended-failing; fi; fi
ip link add guests type dummy && ip address add 192.168.20.1/24 dev guests && ip link set guests up
ip address add 192.168.10.1/24 dev lan
kill -0 $kea_lan 2>/dev/null || dhcp lan
until_held lan 192.168.10.1 lan
sleep 6
echo \"made-after=$(holder 192.168.20.1)\"
dhcp guests
until_held guests 192.168.20.1 guests
kill $kea_guests && wait $kea_guests || :
sleep 6
echo \"stopped=$(holder 192.168.20.1)\"
dhcp guests
until_held restarted 192.168.20.1 guests
kill $kea_lan $kea_guests; wait || :
cat /run/kea-lan.log /run/kea-guests.log",
        at = at.display(),
    );
    let (ran, said) = contained(&[], &script);
    assert!(ran, "{said}");
    let answers: Vec<&str> = said
        .lines()
        .filter(|line| !line.contains(' ') && line.contains('='))
        .collect();
    assert_eq!(
        answers,
        [
            // Its sockets not opened, it ends: its unit starts it again.
            "unaddressed=ended-failing",
            "lan=lan",
            // The interface made while it ran is not its own.
            "made-after=none",
            "guests=guests",
            // Nobody takes it while its own Kea is stopped.
            "stopped=none",
            "restarted=guests",
        ],
        "{said}"
    );
}

/// The router's resolver, DHCP server and the service between them, each
/// started on what this build wrote for it, as the machine starts them --
/// laid over the environment in a mount namespace, the resolver as root of
/// the namespace rather than its own user, which the namespace has not --
/// and a client of the network asking Kea for an address and a name with
/// busybox's DHCP client, over a pair of cards from a network namespace of
/// its own. Each daemon is started in its unit's sandbox as far as the
/// address families it may open (`RestrictAddressFamilies=`, as the seccomp
/// filter systemd installs for it, written into `at`): a family its unit
/// leaves out fails it here, as it failed Unbound on the first router booted
/// (stage 3 at 0637d332). The files a breaker of a lease's name changes are
/// written over, as `/etc` is on a running machine, before anything reads
/// them; and `systemctl restart` of Kea's unit, which a breaker runs,
/// restarts the Kea the script started.
///
/// Kea is started again as systemd starts it again: once the Kea before it
/// has ended -- told to stop itself, and waited for through bubblewrap,
/// which ends with it. Bubblewrap stopped instead leaves Kea to the
/// kernel's death signal, and Kea still held its port when the next one
/// bound it: "failed to bind fallback socket to address 192.168.10.1, port
/// 67 ... Address already in use", and no socket again for the five seconds
/// of `service-sockets-retry-wait-time`, which 44 of 56 restarts on a build
/// machine waited out and the client's five tries a second apart did not
/// always (`mail-broken=` in 14 stage-2 runs of 9 lanes, 2026-12-21/22);
/// since keavlan such a Kea ends instead, as it tries no socket again.
/// And a Kea started is one that listens: its socket at 192.168.10.1:67,
/// as the kernel lists the namespace's sockets. Unbound and the naming
/// service are stopped the same way, waited for to their end: Unbound
/// started again while the one before still held port 53 would not bind
/// it, and the naming service still running would see what it is to find
/// when it starts again.
fn serving_router_script(image: &Rootfs, at: &std::path::Path) -> String {
    let unbound = confined(image, &unbound_unit(), &at.join("unbound.bpf"));
    let kea = confined(
        image,
        "/etc/systemd/system/atomos-kea@lan.service",
        &at.join("kea.bpf"),
    );
    let naming = confined(image, NAMING, &at.join("naming.bpf"));
    // A tenth of a second each, within a program's start.
    let tries = Timeout::Start.duration().as_millis() / 100;
    format!(
        "\
start() {{ {unbound} unbound -d >/run/unbound.log 2>&1 & unbound=$!; i=0; until unbound-control \
status >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || {{ cat /run/unbound.log; exit 1; }}; \
sleep 0.1; done; }}
stop() {{ unbound-control stop >/dev/null && {{ wait $unbound || :; }}; }}
name() {{ setsid {naming} env STATE_DIRECTORY=/var/lib/names RUNTIME_DIRECTORY=/run/names \
/usr/lib/atomos/lease-names >>/run/names.log 2>&1 & naming=$!; }}
renamed() {{ {naming} env STATE_DIRECTORY=/var/lib/names RUNTIME_DIRECTORY=/run/names \
/usr/lib/atomos/lease-names again; }}
unname() {{ kill -s TERM -- -$naming; wait $naming || :; }}
client() {{ nsenter -t $client -n \"$@\"; }}
lease() {{ client ip address flush dev client && client ip link set client address $1 && client \
busybox udhcpc -i client -q -n -t 5 -T 1 -x hostname:$2 -s /run/bound >/dev/null 2>&1; }}
release() {{ client ip address flush dev client && client ip link set client address $1 && {{ \
nsenter -t $client -n busybox udhcpc -i client -f -R -n -t 5 -T 1 -x hostname:$2 -s /run/bound \
>/dev/null 2>&1 & }} && releasing=$! && i=0 && until client ip -br address show client | grep -q \
192.168; do i=$((i + 1)); [ $i -lt 100 ] || break; sleep 0.1; done; kill $releasing; wait \
$releasing || :; }}
asked() {{ dig +short +time=1 +tries=1 -b 192.168.10.1 @192.168.10.1 $* | tr '\\n' ' '; }}
until_said() {{ i=0; until grep -q \"$2\" /run/names.log || [ $i -ge 200 ]; do i=$((i + 1)); \
sleep 0.1; done; if grep -q \"$2\" /run/names.log; then echo \"$1=said\"; else echo \"$1=unsaid\"; fi; }}
until_asked() {{ i=0; while [ \"$(asked $2)\" != \"$3\" ] && [ $i -lt 200 ]; do i=$((i + 1)); \
sleep 0.1; done; echo \"$1=$(asked $2)\"; }}
held() {{ if unbound-control list_local_data | grep -q \"$2\"; then echo \"$1=held\"; else echo \
\"$1=none\"; fi; }}
mount -t tmpfs tmpfs /run && mkdir -p /run/unbound /run/kea/lan /run/names
printf '#!/bin/sh\\n[ \"$1\" = bound ] && ip address replace \"$ip/$mask\" dev \"$interface\"\\nexit 0\\n' \
> /run/bound && chmod 755 /run/bound
mount -t tmpfs tmpfs /var/lib && mkdir -p /var/lib/kea /var/lib/names
for kept in /etc/atomos/lease-names /etc/kea/subnets; do mkdir -p /run/kept$kept && cp -a $kept/. \
/run/kept$kept/ && mount -t tmpfs tmpfs $kept && cp -a /run/kept$kept/. $kept/; done
ip link set lo up && ip link add lan type veth peer name client
namespaced client unshare --net sleep 600
ip link set client netns $client
ip address add 192.168.10.1/24 dev lan && ip link set lan up
nsenter -t $client -n ip link set lo up && nsenter -t $client -n ip link set client up
dhcp() {{ {kea} env KEA_LOCKFILE_DIR=none KEA_PIDFILE_DIR=/run/kea/lan \
kea-dhcp4 -c /etc/kea/kea-dhcp4-lan.conf \
>>/run/kea.log 2>&1 & kea=$!; i=0; until grep -q ' 010AA8C0:0043 ' /proc/net/udp; do \
i=$((i + 1)); [ $i -lt {tries} ] || {{ echo 'kea: not listening at 192.168.10.1:67'; \
cat /run/kea.log; exit 1; }}; sleep 0.1; done; }}
systemctl() {{ [ \"$*\" = 'restart atomos-kea@lan.service' ] || return 1; \
own=$(cat /proc/$kea/task/$kea/children 2>/dev/null); [ -n \"$own\" ] || {{ \
echo 'kea: ended before it was restarted'; cat /run/kea.log; exit 1; }}; kill $own; \
wait $kea || :; rm -f /run/kea/lan/*.pid; dhcp; }}
start
dhcp
sleep 1 && name"
    )
}

#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, kea-dhcp4, ip, busybox, dig and bwrap, and nsenter and unshare, and the mechanism stage runs it"]
fn a_client_s_lease_is_named_as_kea_hands_it_out() {
    // Decision 0076, end to end: a lease's name answered as Kea hands it out
    // -- the project's machine that leases by its whole name too, and its
    // address by its name -- through nothing but Kea's file; a name the
    // configuration gives, a name of somebody else's domain and a name at
    // the top of the tree answered as nobody's; the project's machine's
    // name asked for from another card, wpad, and a name another lease
    // holds, each refused, and said in the journal with the card that asked
    // for it; a name answered again after a reload of the resolver, which
    // forgets what it was told, and every name once the resolver and the
    // service are started again; and a name taken back as its lease is
    // released, though the service was not running when it was. And a
    // client calling itself `mail` named under its network's subdomain --
    // of its name, `lan`, as the network declares none -- and the public
    // `mail` under the instance's domain held by no lease (decision 0076).
    let built = common::built_assembled(common::router_of(false));
    let temporary = scratch("atomos-leases-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/", "usr/lib/atomos/"], at);
    // Released: Kea's last line for the address -- its first field the
    // address itself, compared whole -- says the lease is no longer held
    // -- no lifetime, or a state but the default's --, as the naming
    // service reads it, so that the service starts after the release is
    // written, not before. A tenth of a second each, within a program's
    // start; a release never written is said as that, with the file.
    let tries = Timeout::Start.duration().as_millis() / 100;
    let script = format!(
        "{}\n\
         released() {{ i=0; until awk -F, -v address=\"$1\" '$1 == address {{ seen = 1; \
         released = $4 == 0 || $10 != 0 }} END {{ exit !(seen && released) }}' \
         /var/lib/kea/kea-leases4-lan.csv; do i=$((i + 1)); [ $i -lt {tries} ] || {{ echo \
         \"kea: the lease of $1 was never released\"; tail -n 5 /var/lib/kea/kea-leases4-lan.csv; \
         exit 1; }}; sleep 0.1; done; }}\n\
         lease 02:00:00:00:00:0a desk\n\
         until_asked desk desk.lan.office.example.com '192.168.10.100 '\n\
         until_asked whole desk.office.example.com '192.168.10.100 '\n\
         until_asked reverse '-x 192.168.10.100' 'desk.lan.office.example.com. '\n\
         lease 02:00:00:00:00:0b gw && lease 02:00:00:00:00:0c Com. && lease 02:00:00:00:00:0d \
         www.example.org && lease 02:00:00:00:00:0e LAPTOP.lan.office.example.com.\n\
         until_asked laptop laptop.lan.office.example.com '192.168.10.104 '\n\
         until_asked com com.lan.office.example.com '192.168.10.102 '\n\
         echo \"router=$(asked gw.lan.office.example.com)\"\n\
         held top '^com\\.[[:space:]]' && held elsewhere 'example\\.org'\n\
         lease 02:00:00:00:00:0f desk && lease 02:00:00:00:00:10 wpad && lease 02:00:00:00:00:11 \
         laptop\n\
         until_said impostor 'refused desk.lan.office.example.com to 02:00:00:00:00:0f at \
         192.168.10.105: the name of a machine of the project'\n\
         until_said wpad 'refused wpad.lan.office.example.com to 02:00:00:00:00:10 at \
         192.168.10.106: a name no client is given'\n\
         until_said second 'refused laptop.lan.office.example.com to 02:00:00:00:00:11 at \
         192.168.10.107: held by another lease while it lasts'\n\
         until_asked kept desk.lan.office.example.com '192.168.10.100 '\n\
         until_asked unnamed wpad.lan.office.example.com ''\n\
         until_asked first laptop.lan.office.example.com '192.168.10.104 '\n\
         lease 02:00:00:00:00:12 mail\n\
         until_asked mail mail.lan.office.example.com '192.168.10.108 '\n\
         held public '^mail\\.office\\.example\\.com\\.[[:space:]]'\n\
         unbound-control reload >/dev/null && renamed\n\
         until_asked reloaded desk.lan.office.example.com '192.168.10.100 '\n\
         stop && unname && start && name\n\
         until_asked restarted desk.lan.office.example.com '192.168.10.100 '\n\
         unname && release 02:00:00:00:00:0a desk && released 192.168.10.100 && name\n\
         until_asked released desk.lan.office.example.com ''\n\
         until_asked unaliased desk.office.example.com ''\n\
         echo \"refusals=$(grep -c '^<4>refused' /run/names.log)\"\n\
         unbound-control stop >/dev/null; unname; kill $client",
        serving_router_script(&built.image, at)
    );
    let (ran, said) = contained(&[at], &script);
    let answers: Vec<&str> = said.lines().filter(|line| line.contains('=')).collect();
    assert!(ran, "{said}");
    assert_eq!(
        answers,
        [
            "desk=192.168.10.100 ",
            "whole=192.168.10.100 ",
            "reverse=desk.lan.office.example.com. ",
            "laptop=192.168.10.104 ",
            "com=192.168.10.102 ",
            "router=192.168.10.1 ",
            "top=none",
            "elsewhere=none",
            "impostor=said",
            "wpad=said",
            "second=said",
            "kept=192.168.10.100 ",
            "unnamed=",
            "first=192.168.10.104 ",
            "mail=192.168.10.108 ",
            "public=none",
            "reloaded=192.168.10.100 ",
            "restarted=192.168.10.100 ",
            "released=",
            "unaliased=",
            // Each refusal said once -- the router's own name, asked for at
            // the start, and the three after -- though the service read the
            // leases again and again, and was started again.
            "refusals=4",
        ],
        "{said}"
    );
}

/// What a script of [`serving_router_script`]'s runs last to keep its
/// Kea's and its naming service's logs in `at`, beside the test's own.
fn keeping_logs(at: &std::path::Path) -> String {
    format!("cp /run/kea.log /run/names.log {}/; ", at.display())
}

/// The logs [`keeping_logs`] kept in `at`, for a failure to say.
fn kept_logs(at: &std::path::Path) -> String {
    use std::fmt::Write as _;

    let mut said = String::new();
    for log in ["kea.log", "names.log"] {
        let kept = std::fs::read_to_string(at.join(log)).unwrap_or_default();
        let _ = write!(said, "--- {log}:\n{kept}");
    }
    said
}

#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, kea-dhcp4, ip, busybox, dig and bwrap, and nsenter and unshare, and the mechanism stage runs it"]
fn a_breaker_of_a_lease_s_name_gives_the_name_it_refuses_and_its_mending_takes_it_back() {
    // Q-230 for decision 0076: each claim that a client is refused a name,
    // broken by its own breaker as the breaking run breaks it -- the
    // client then given the name, asked as the prober asks it -- and mended
    // -- refused again. Stage 3 at 4ddb22d9 found the claim that a name is
    // under its network's subdomain held while broken: its breaker changed
    // the domain the service names leases under, and not the one Kea
    // qualifies a client's label with, and a lease under no domain of the
    // service's own is named nothing. `systemctl` stands for Kea's unit,
    // restarting the Kea the script started.
    use atomos_config::expectations::{ASKING, Breaker, derive};

    let config = common::router_of(false);
    let claims = derive(&config);
    let built = common::built_assembled(config);
    let temporary = scratch("atomos-broken-names-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/", "usr/lib/atomos/"], at);
    let mut script = serving_router_script(&built.image, at);
    for (id, label, name, asking) in [
        (
            "networks:lease_name_in_its_subdomain/lan",
            "mail",
            "mail.office.example.com",
            ASKING.published,
        ),
        (
            "networks:lease_name_never_given/lan",
            "wpad",
            "wpad.lan.office.example.com",
            ASKING.never_given,
        ),
    ] {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("the router claims {id}"));
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{id} is broken by commands: {:?}", claim.breaker);
        };
        // Asked as the prober asks: a lease from the claim's own address,
        // for the label, and the name asked of the router until it is
        // answered or the service has had its time -- it tells the resolver
        // at each line Kea writes, within a second.
        let asked = |step: &str| {
            format!(
                "lease {asking} {label} && i=0 && while [ -z \"$(asked {name})\" ] && [ $i -lt 50 ]; \
                 do i=$((i + 1)); sleep 0.1; done; echo \"{step}=$(asked {name})\"\n"
            )
        };
        // Mended, the name the broken service gave is taken back: asked
        // until it is no longer answered, within an answer's bound. Asked
        // as above, the name the resolver still held from the broken step
        // was read at once, before the mending reached it (waylandgen's
        // stage 2, 2026-12-21: `mail-mended=192.168.10.100`).
        let taken_back = |step: &str| {
            format!(
                "lease {asking} {label} && i=0 && while [ -n \"$(asked {name})\" ] && [ $i -lt {bound} ]; \
                 do i=$((i + 1)); sleep 0.1; done; echo \"{step}=$(asked {name})\"\n",
                bound = Timeout::Answer.duration().as_millis() / 100
            )
        };
        script.push('\n');
        script.push_str(&asked(&format!("{label}-before")));
        script.push_str(breaks);
        script.push('\n');
        script.push_str(&asked(&format!("{label}-broken")));
        script.push_str(mends);
        script.push('\n');
        script.push_str(&taken_back(&format!("{label}-mended")));
        if label == "mail" {
            // Kea's subnet file drifted from the form the breaker edits: it
            // stops before Kea starts again, rather than break nothing and
            // let the claim hold. Mended, and the file put back.
            let subnet = atomos_config::expectations::kea_subnet_file("lan");
            let drifted = format!(
                "cp -p {subnet} /run/drifted.json && sed -i '/ddns-qualifying-suffix/d' {subnet} \
                 && {{ {breaks}; echo \"drifted=$?\"; }}; {mends}; mv /run/drifted.json {subnet} \
                 && systemctl restart atomos-kea@lan.service\n"
            );
            script.push_str(&drifted);
        }
    }
    script.push_str(&keeping_logs(at));
    script.push_str("unbound-control stop >/dev/null; unname; kill $client $kea");
    let (ran, said) = contained(&[at], &script);
    let logs = || kept_logs(at);
    let answers: Vec<&str> = said.lines().filter(|line| line.contains('=')).collect();
    assert!(ran, "{said}\n{}", logs());
    // Each claim's client leased an address of its own, and given the
    // name while broken alone.
    let leased = |label: &str| {
        let leased = answers
            .iter()
            .find_map(|line| line.strip_prefix(&format!("{label}-broken=")))
            .unwrap_or_default();
        assert!(
            leased.starts_with("192.168.10."),
            "{label} not given while broken: {said}\n{}",
            logs()
        );
        leased
    };
    let (mail, wpad) = (leased("mail"), leased("wpad"));
    assert_ne!(mail, wpad, "{said}");
    assert_eq!(
        answers,
        [
            "mail-before=".to_owned(),
            format!("mail-broken={mail}"),
            "mail-mended=".to_owned(),
            "drifted=1".to_owned(),
            "wpad-before=".to_owned(),
            format!("wpad-broken={wpad}"),
            "wpad-mended=".to_owned(),
        ],
        "{said}\n{}",
        logs()
    );
}

/// A file of leases of `lan` as an adversary writes it, every lease's card
/// `card` but where it says otherwise: for
/// [`the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named`].
fn hostile_leases(card: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let later = now + 3600;
    let id = 0xC0A8_0A00_u32;
    let lease = |(address, card): (&str, &str), name: &str, expire: u64, subnet: u32, state: u8| {
        format!("{address},{card},,43200,{expire},{subnet},0,0,{name},{state},,0\n")
    };
    let desk = "02:00:00:00:00:0a";
    let mut leases = String::from(
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,\
         state,user_context,pool_id\n",
    );
    for ((address, card), name, expire, subnet, state) in [
        // Answered: a label, the project's machine's from its card, a whole
        // name in any case, a trailing dot.
        (("192.168.10.100", desk), "desk", later, id, 0),
        (
            ("192.168.10.101", card),
            "Laptop.LAN.office.example.com.",
            later,
            id,
            0,
        ),
        // The same name given twice: the first keeps it -- and where one
        // held it before, that one, though it was given later.
        (("192.168.10.102", card), "printer", later - 60, id, 0),
        (("192.168.10.103", card), "printer", later, id, 0),
        (("192.168.10.104", card), "scanner", later - 60, id, 0),
        (("192.168.10.105", card), "scanner", later, id, 0),
        // Refused and said: never given, in any case; published; the
        // project's machine's from another card, or from no card at all.
        (("192.168.10.106", card), "wpad", later, id, 0),
        (
            ("192.168.10.107", card),
            "ISATAP.lan.office.example.com",
            later,
            id,
            0,
        ),
        (("192.168.10.108", card), "localhost", later, id, 0),
        (("192.168.10.109", card), "desk", later, id, 0),
        (("192.168.10.126", "&#x2c;"), "desk", later, id, 0),
        // Refused, each for one reason.
        (("192.168.10.110", card), "gw", later, id, 0),
        (("192.168.10.111", card), "files", later, id, 0),
        (("192.168.10.112", card), "www.example.org", later, id, 0),
        (
            ("192.168.10.113", card),
            "a.b.lan.office.example.com",
            later,
            id,
            0,
        ),
        (("192.168.10.114", card), "-x", later, id, 0),
        (("192.168.10.115", card), "x-", later, id, 0),
        (("192.168.10.116", card), "a_b", later, id, 0),
        (("192.168.10.117", card), &"a".repeat(64), later, id, 0),
        (
            ("192.168.10.118", card),
            "evil&#x2c 300 IN A 1.2.3.4",
            later,
            id,
            0,
        ),
        (("192.168.10.119", card), "\"quoted\"", later, id, 0),
        (("192.168.10.120", card), "old", now - 1, id, 0),
        (("192.168.10.121", card), "declined", later, id, 1),
        (("192.168.10.122", card), "reclaimed", later, id, 2),
        (("192.168.10.123", card), "elsewhere", later, 7, 0),
        (("10.0.0.1", card), "outside", later, id, 0),
        (("192.168.10.300", card), "nonsense", later, id, 0),
        (("192.168.10", card), "short", later, id, 0),
        (("", card), "empty", later, id, 0),
    ] {
        leases.push_str(&lease((address, card), name, expire, subnet, state));
    }
    // A line of another length than the header's, and a lease of the
    // address the next line takes back.
    leases.push_str("192.168.10.124,02:00:00:00:00:01,,43200\n");
    leases.push_str(&lease(("192.168.10.125", card), "gone", later, id, 0));
    leases.push_str(&lease(("192.168.10.125", card), "", later, id, 2));
    leases
}

/// When the service that names the leases tells Unbound: at its start and
/// for the line of Kea's it starts on, then for nothing while nothing
/// changes -- longer than the ten seconds it told everything again before,
/// eight programs started each time (the long run at ea0d39c0) -- and at a
/// reload of Unbound's, which systemd hands on to it as its own: at once,
/// and once more [`atomos_modules::kea::RETOLD`] seconds later, by when
/// Unbound has read its configuration again and forgotten the first.
#[test]
#[ignore = "an oracle: needs the pinned awk, sort, comm, tail and bwrap, and unshare, and the mechanism stage runs it"]
fn the_names_are_told_again_at_a_reload_of_unbound_s_and_never_while_nothing_changes() {
    let built = common::built_assembled(common::neighbouring_router());
    let temporary = scratch("atomos-retold-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/atomos/", "usr/lib/atomos/"], at);
    std::fs::write(at.join("leases.csv"), hostile_leases("02:00:00:00:00:01")).expect("written");
    atomos_testkit::executable::write(
        at.join("unbound-control"),
        "#!/bin/sh\n[ \"$1\" = local_datas ] && echo told >> /run/told; cat > /dev/null\n",
        0o755,
    );
    let naming = confined(&built.image, NAMING, &at.join("naming.bpf"));
    let retold = atomos_modules::kea::RETOLD;
    let script = format!(
        "mount -t tmpfs tmpfs /run && mount --bind {at}/unbound-control /usr/sbin/unbound-control \
         && mount -t tmpfs tmpfs /var/lib && mkdir -p /var/lib/kea /var/lib/names /run/names && \
         cp {at}/leases.csv /var/lib/kea/kea-leases4-lan.csv && \
         told() {{ echo \"$1=$(grep -c told /run/told)\"; }} && \
         named() {{ {naming} env STATE_DIRECTORY=/var/lib/names RUNTIME_DIRECTORY=/run/names \
         /usr/lib/atomos/lease-names \"$@\"; }} && \
         {{ named 2> /dev/null & }} && sleep 2 && told started && sleep {idle} && told idle && \
         named again && sleep 1 && told reloaded && sleep {retold} && told again && \
         sleep {idle} && told after",
        at = at.display(),
        idle = retold + 2,
    );
    let (ran, said) = contained(&[at], &script);
    let counts: Vec<&str> = said.lines().filter(|line| line.contains('=')).collect();
    assert!(ran, "{said}");
    // Two at the start: its own reading, and the line of Kea's `tail`
    // starts on; none while nothing changes; one at the reload, one more
    // after it, and none after that.
    assert_eq!(
        counts,
        ["started=2", "idle=2", "reloaded=3", "again=4", "after=4"],
        "{said}"
    );
}

/// What the service that names the leases tells Unbound of a file of
/// leases written by anybody -- Kea, or what took Kea over -- read by the
/// program as the image has it with Unbound's control program stood in for
/// by one that writes down what it is told: everything but a lease Kea
/// still holds, under its network's domain, at an address of its network,
/// and named by one label, refused; a name never given, a name published, a
/// machine of the project's name from another card, and a name another
/// lease holds, refused and said once, with the card; the first given, or
/// the one that held it before, keeping a name; and what is told, said in
/// nothing but the grammar of a record.
#[test]
#[ignore = "an oracle: needs the pinned awk, sort, comm, tail and bwrap, and unshare, and the mechanism stage runs it"]
fn the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named() {
    let built = common::built_assembled(common::neighbouring_router());
    let temporary = scratch("atomos-hostile-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/atomos/", "usr/lib/atomos/"], at);
    let card = "02:00:00:00:00:01";
    std::fs::write(at.join("leases.csv"), hostile_leases(card)).expect("written");
    // Unbound's control program, standing in: what it is told, written down.
    atomos_testkit::executable::write(
        at.join("unbound-control"),
        "#!/bin/sh\necho \"$1\" >> /run/told; cat >> /run/told; echo end >> /run/told\n",
        0o755,
    );
    let naming = confined(&built.image, NAMING, &at.join("naming.bpf"));
    let script = format!(
        "mount -t tmpfs tmpfs /run && mount --bind {at}/unbound-control /usr/sbin/unbound-control && mount -t tmpfs tmpfs /var/lib && \
         mkdir -p /var/lib/kea /var/lib/names /run/names && cp {at}/leases.csv /var/lib/kea/kea-leases4-lan.csv \
         && echo 'scanner.lan.office.example.com. 300 IN A 192.168.10.105' > \
         /var/lib/names/answered && ({naming} env STATE_DIRECTORY=/var/lib/names \
         RUNTIME_DIRECTORY=/run/names timeout 3 /usr/lib/atomos/lease-names 2> /run/refused || true) && cat /run/told && echo said && cat \
         /run/refused",
        at = at.display()
    );
    let (ran, said) = contained(&[at], &script);
    assert!(ran, "{said}");
    let told: Vec<&str> = said
        .split("local_datas\n")
        .nth(1)
        .and_then(|rest| rest.split("\nend").next())
        .expect("told the names once at least")
        .lines()
        .collect();
    assert_eq!(
        told,
        [
            "100.10.168.192.in-addr.arpa. 300 IN PTR desk.lan.office.example.com.",
            "101.10.168.192.in-addr.arpa. 300 IN PTR laptop.lan.office.example.com.",
            "102.10.168.192.in-addr.arpa. 300 IN PTR printer.lan.office.example.com.",
            "105.10.168.192.in-addr.arpa. 300 IN PTR scanner.lan.office.example.com.",
            "desk.lan.office.example.com. 300 IN A 192.168.10.100",
            "desk.office.example.com. 300 IN A 192.168.10.100",
            "laptop.lan.office.example.com. 300 IN A 192.168.10.101",
            "printer.lan.office.example.com. 300 IN A 192.168.10.102",
            "scanner.lan.office.example.com. 300 IN A 192.168.10.105",
        ],
        "{said}"
    );
    // Each refusal said once at the journal's warning, though the leases
    // were read twice: what was validated, the card as `-` where it is none.
    let machine = "the name of a machine of the project, bound to another hardware address or \
                   to none";
    let refused: Vec<&str> = said
        .split("\nsaid\n")
        .nth(1)
        .expect("the refusals")
        .lines()
        .collect();
    assert_eq!(
        refused,
        [
            format!("<4>refused desk.lan.office.example.com to - at 192.168.10.126: {machine}"),
            format!(
                "<4>refused desk.lan.office.example.com to {card} at 192.168.10.109: {machine}"
            ),
            format!(
                "<4>refused files.lan.office.example.com to {card} at 192.168.10.111: a name the \
                 network publishes already"
            ),
            format!(
                "<4>refused gw.lan.office.example.com to {card} at 192.168.10.110: a name the \
                 network publishes already"
            ),
            format!(
                "<4>refused isatap.lan.office.example.com to {card} at 192.168.10.107: a name no \
                 client is given"
            ),
            format!(
                "<4>refused localhost.lan.office.example.com to {card} at 192.168.10.108: a name \
                 no client is given"
            ),
            format!(
                "<4>refused printer.lan.office.example.com to {card} at 192.168.10.103: held by \
                 another lease while it lasts"
            ),
            format!(
                "<4>refused scanner.lan.office.example.com to {card} at 192.168.10.104: held by \
                 another lease while it lasts"
            ),
            format!(
                "<4>refused wpad.lan.office.example.com to {card} at 192.168.10.106: a name no \
                 client is given"
            ),
        ],
        "{said}"
    );
}

/// Verifies: REQ-SEC-248. Technique: scenario, against a stand-in server
/// that says what the client's hello offered, and differential, the
/// machine's file read and hidden. Oracle: `openssl s_server`'s
/// report of the hello's supported groups, in the hello's order -- the
/// policy's `GROUPS`, the hybrid first, where OpenSSL's defaults offer more
/// and in another order.
///
/// The resolvers asked over TLS (`dns.tls_name`, M5.4), by Unbound itself on what
/// this build wrote for it -- its configuration, and the machine's OpenSSL
/// configuration, which Debian's libssl reaches by the oracle's own link to
/// it as by the image's, and which its unit names
/// nothing beside -- of a resolver of the test's own, another Unbound,
/// serving over TLS what it is told to: answered where it proves the name
/// with a certificate of the authority the machine trusts and agrees TLS 1.3
/// in the hybrid group alone; and nothing answered where it offers TLS 1.2
/// alone, a group or a suite the policy leaves out though OpenSSL's defaults
/// take it, a certificate for another name or of an authority nobody trusts
/// -- or no TLS at all. And last, Debian's link to the machine's file
/// hidden (an empty file system over `/usr/lib/ssl`): the server of TLS 1.2
/// alone and the one of a 128-bit suite alone answered, so that it is the
/// file that refuses them -- Unbound's `tls-protocols` and
/// `tls-ciphersuites` hold only the TLS it serves (`unbound.conf(5)`, 1.26.3).
/// What it answers is read for an address alone: nothing, said, is a
/// failure as much as a time out.
#[test]
#[ignore = "an oracle: needs the pinned unbound, openssl, dig, ip and bwrap, and unshare, and the mechanism stage runs it"]
fn unbound_asks_over_tls_as_the_build_says_or_not_at_all() {
    let image = common::build_on(
        PROJECT,
        &GATEWAY.replace(
            "upstream: [9.9.9.9, 149.112.112.112]\n",
            "upstream: [10.0.0.53, 10.0.0.54]\n  tls_name: dns.test.example\n",
        ),
        &Nothing,
    );
    let temporary = scratch("atomos-tls-");
    let at = temporary.path();
    laid_out(&image, &["etc/"], at);
    let unbound = confined(&image, &unbound_unit(), &at.join("unbound.bpf"));
    // Root of the namespace already, and the world's name under no
    // signature: a name of the test's own, which nothing above it proves
    // absent or present.
    std::fs::write(
        at.join("etc/unbound/atomos.d/99-contained.conf"),
        "server:\n    domain-insecure: \"example.net\"\n",
    )
    .expect("written");
    // The stand-in that reports the hello, `hello`, is `openssl s_server`,
    // which reads its standard input as an operator's and stops at its end
    // before any client is answered: a `sleep` holds it open for as long as
    // the server may run, and `timeout` bounds the server.
    let script = format!(
        "mount -t tmpfs tmpfs /run && mkdir /run/unbound /run/up && cd /run/up\n\
         ip link set lo up && ip link add world type dummy && ip address add 10.0.0.53/24 dev world && \
         ip address add 10.0.0.54/24 dev world && ip link set world up\n\
         authority() {{ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
         -keyout $1.key -out $1.pem -subj /CN=$1 -days 1 -addext \
         basicConstraints=critical,CA:TRUE 2>/dev/null; }}\n\
         certified() {{ openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout \
         $2.key -out $2.csr -subj /CN=$1 2>/dev/null && printf 'subjectAltName=DNS:%s\\n' $1 > \
         $2.ext && openssl x509 -req -in $2.csr -CA $3.pem -CAkey $3.key -CAcreateserial -out \
         $2.pem -days 1 -extfile $2.ext 2>/dev/null; }}\n\
         authority trusted && authority stranger && certified dns.test.example right trusted && \
         certified other.test.example other trusted && certified dns.test.example forged \
         stranger\n\
         mount --bind /run/up/trusted.pem /etc/ssl/certs/ca-certificates.crt\n\
         serve() {{ printf 'server:\\n  interface: 10.0.0.53@853\\n  interface: \
         10.0.0.54@853\\n  tls-port: %s\\n  \
         tls-service-key: /run/up/%s.key\\n  tls-service-pem: /run/up/%s.pem\\n  \
         access-control: 0.0.0.0/0 allow\\n  username: \"\"\\n  chroot: \"\"\\n  pidfile: \"\"\\n  \
         use-syslog: no\\n  module-config: iterator\\n  local-zone: \"example.net.\" static\\n  \
         local-data: \"dot.example.net. 300 IN A 198.18.0.7\"\\nremote-control:\\n  \
         control-enable: no\\n' $1 $2 $2 > up.conf && printf \
         'openssl_conf = up\\n[up]\\nssl_conf = tls\\n[tls]\\nsystem_default = defaults\\n[defaults]\\n%s\\n' \
         \"$3\" > up.cnf && {{ OPENSSL_CONF=/run/up/up.cnf unbound -d -c up.conf > up.log 2>&1 & \
         }} && upstream=$! && sleep 0.5; }}\n\
         hello() {{ sleep 20 | timeout 20 openssl s_server -accept 10.0.0.53:853 -cert \
         /run/up/right.pem -key /run/up/right.key -naccept 1 > /run/up/hello.log 2>&1 & \
         hello=$! && upstream= && sleep 0.5; }}\n\
         asked() {{ {unbound} unbound -d > /run/router.log 2>&1 & router=$!; i=0; until \
         unbound-control status > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || exit 1; \
         sleep 0.1; done; echo \"$1=$(dig +short +time=3 +tries=1 @127.0.0.1 dot.example.net | \
         grep -E '^[0-9.]+$' | tr '\\n' ' ')\"; kill $router $upstream; wait $router $upstream 2> /dev/null; \
         sleep 0.3; }}\n\
         serve 853 right 'MinProtocol = TLSv1.2' && asked proven\n\
         serve 853 right 'Groups = X25519MLKEM768' && asked hybrid\n\
         serve 853 right 'MaxProtocol = TLSv1.2' && asked older\n\
         serve 853 right 'Groups = ffdhe2048' && asked weaker\n\
         serve 853 right 'Ciphersuites = TLS_AES_128_GCM_SHA256' && asked shorter\n\
         serve 853 other 'MinProtocol = TLSv1.2' && asked misnamed\n\
         serve 853 forged 'MinProtocol = TLSv1.2' && asked forged\n\
         serve 8853 right 'MinProtocol = TLSv1.2' && asked plain\n\
         hello && asked offered && wait $hello; echo \"offered: $(grep -a '^Supported groups' \
         /run/up/hello.log)\"; sed 's/^/hello: /' /run/up/hello.log\n\
         mount -t tmpfs tmpfs /usr/lib/ssl && serve 853 right 'MaxProtocol = TLSv1.2' && asked \
         unlinked_older\n\
         serve 853 right 'Ciphersuites = TLS_AES_128_GCM_SHA256' && asked unlinked_shorter"
    );
    let (ran, said) = contained(&[at], &script);
    // The stand-in server's own words are said after the answers, each
    // marked, for a reader of a failure: they are no answer.
    let answers: Vec<&str> = said
        .lines()
        .filter(|line| line.contains('=') && !line.starts_with("hello: "))
        .collect();
    assert!(ran, "{said}");
    assert_eq!(
        answers,
        [
            "proven=198.18.0.7 ",
            "hybrid=198.18.0.7 ",
            "older=",
            "weaker=",
            "shorter=",
            "misnamed=",
            "forged=",
            "plain=",
            "offered=",
            "unlinked_older=198.18.0.7 ",
            "unlinked_shorter=198.18.0.7 ",
        ],
        "{said}"
    );
    // The policy's groups, in its order, the hybrid first: OpenSSL names
    // x25519 in lower case.
    assert!(
        said.contains("\noffered: Supported groups: X25519MLKEM768:x25519:secp384r1:secp256r1\n"),
        "{said}"
    );
}

/// A machine's own name, as its claim asks it on the machine (round 15, the
/// project's test world, step 4): the router's Unbound, told what the build
/// tells it, in a network namespace of its own across a pair of cards from
/// the machine's -- which asks it past its hosts file, breaks the claim by
/// dropping what it asks on the way out, and mends it.
#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, nft and bwrap, and nsenter and unshare, and the mechanism stage runs it"]
fn a_machine_s_own_name_is_answered_by_the_router_as_its_claim_asks() {
    use atomos_config::expectations::{Breaker, Check, derive};

    let built = common::built_assembled(common::neighbouring_router());
    let temporary = scratch("atomos-named-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/unbound/"], at);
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
    // The router across the pair, in a network namespace a process of its
    // own holds, sharing this one's mounts.
    let unbound = confined(&built.image, &unbound_unit(), &at.join("unbound.bpf"));
    let router = format!(
        "ip link set lo up && ip address add 192.168.10.1/24 dev router && ip link set router up \
         && ({unbound} unbound -d >/dev/null 2>&1 &) && i=0 && until unbound-control status \
         >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done"
    );
    let script = format!(
        "mount --bind {at}/etc/unbound /etc/unbound && mount --bind {at}/hosts /etc/hosts && \
         mount --bind {at}/resolv.conf /etc/resolv.conf && mount -t tmpfs tmpfs /run && \
         mkdir /run/unbound && ip link set lo up && ip link add lan type veth peer name router \
         && namespaced router_namespace unshare --net sleep 600 && ip link set router netns $router_namespace && \
         nsenter -t $router_namespace -n sh -c '{router}' && \
         ip address add 192.168.10.5/24 dev lan && ip link set lan up && sleep 1 && \
         {} && {breaks} && {} ; {mends} && {}",
        held("before"),
        held("broken"),
        held("mended"),
        at = at.display(),
    );
    let (_, said) = contained(&[], &script);
    assert!(
        said.contains("before=held")
            && said.contains("broken=failed")
            && said.contains("mended=held"),
        "{said}"
    );
}

/// The names a router answers of another machine of its project on a
/// network it runs, as their claims ask them from that network (round 15,
/// Q-230): the router's Unbound, told what the build tells it, in a network
/// namespace of its own across a pair of cards from a client on `lan` --
/// whose questions Unbound answers from `lan`'s view first. Each name asked,
/// broken by its claim's breaker, asked again, mended and asked once more:
/// answered with the neighbour's address, then as a name that does not
/// exist -- an answer, never a resolver gone quiet -- then with it again,
/// and the view's zones and records once more as they were written.
#[test]
#[ignore = "an oracle: needs the pinned unbound, unbound-control, dig, sort, cmp and diff, and nsenter and unshare, and the mechanism stage runs it"]
fn a_neighbour_s_names_fail_from_the_network_while_their_breakers_hold() {
    use std::fmt::Write as _;

    use atomos_config::expectations::{Breaker, Check, derive};

    let built = common::built_assembled(common::neighbouring_router());
    let temporary = scratch("atomos-answered-");
    let at = temporary.path();
    laid_out(&built.image, &["etc/unbound/"], at);
    let unbound = confined(&built.image, &unbound_unit(), &at.join("unbound.bpf"));
    let serving = format!(
        "ip link set lo up && ip address add 192.168.10.1/24 dev router && ip link set router up \
         && ({unbound} unbound -d >/dev/null 2>&1 &) && i=0 && until unbound-control status \
         >/dev/null 2>&1; do i=$((i + 1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done"
    );
    let mut script = format!(
        "mount --bind {at}/etc/unbound /etc/unbound && mount -t tmpfs tmpfs /run && \
         mkdir /run/unbound && ip link set lo up && ip link add lan type veth peer name router \
         && namespaced router_namespace unshare --net sleep 600 && ip link set router netns \
         $router_namespace && nsenter -t $router_namespace -n sh -c '{serving}' && \
         ip address add 192.168.10.7/24 dev lan && ip link set lan up && sleep 1 && \
         asked() {{ dig +time=2 +tries=1 @192.168.10.1 \"$1\" A | awk '/ status: / {{ sub(/,.*/, \
         \"\", $6); printf \"%s \", $6 }} $1 !~ /^;/ && $4 == \"A\" {{ printf \"%s \", $5 }}'; }} && \
         view() {{ {{ unbound-control view_list_local_zones lan && unbound-control \
         view_list_local_data lan; }} | sort; }} && view > /run/view.written",
        at = at.display(),
    );
    let mut names = Vec::new();
    for claim in derive(&common::neighbouring_router())
        .into_iter()
        .filter(|claim| claim.id.starts_with("networks:answers/lan/"))
    {
        let Check::Resolves(asked) = &claim.check else {
            panic!("{}: a name asked: {:?}", claim.id, claim.check);
        };
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("{}: broken by commands: {:?}", claim.id, claim.breaker);
        };
        assert_eq!(
            asked.address.as_deref(),
            Some("192.168.10.5"),
            "{}",
            claim.id
        );
        let _ = write!(
            script,
            " && echo \"{name} before=$(asked {name})\" && {breaks} && echo \"{name} \
             broken=$(asked {name})\" && {mends} && echo \"{name} mended=$(asked {name})\" && \
             if view | cmp -s - /run/view.written; then echo \"{name} view=as written\"; \
             else echo \"{name} view=changed\"; view | diff /run/view.written - || true; fi",
            name = asked.name,
        );
        names.push(asked.name.clone());
    }
    assert_eq!(names, ["files", "files.office.example.com"]);
    let (ran, said) = contained(&[], &script);
    let answers: Vec<&str> = said.lines().filter(|line| line.contains('=')).collect();
    assert!(ran, "{said}");
    assert_eq!(
        answers,
        [
            "files before=NOERROR 192.168.10.5 ",
            "files broken=NXDOMAIN ",
            "files mended=NOERROR 192.168.10.5 ",
            "files view=as written",
            "files.office.example.com before=NOERROR 192.168.10.5 ",
            "files.office.example.com broken=NXDOMAIN ",
            "files.office.example.com mended=NOERROR 192.168.10.5 ",
            "files.office.example.com view=as written",
        ],
        "{said}"
    );
}

// --- bound to one machine ----------------------------------------------

#[test]
fn a_machine_with_no_network_is_bound_to_nothing_and_built() {
    // `--settings` for a configuration that declares no network: there is
    // nothing to bind, and no step that binds it.
    use atomos_config::machine::Machine;
    let mut config = atomos_config::recommended::alone("kiosk.atomos.yaml", "kiosk", "")
        .expect("the fixture parses");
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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
    let mut config = common::on(PROJECT, GATEWAY);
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
                    "[Match]\nPermanentMACAddress=52:54:00:00:00:01\n\n[Link]\nName=private\n",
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    image
}

#[test]
fn a_machine_s_networks_are_bound_to_its_sockets_by_their_profiles() {
    let image = bound();
    let link = text(&image, "/etc/systemd/network/10-atomos-private.link");
    assert!(
        link.contains("PermanentMACAddress=52:54:00:00:00:01"),
        "{link}"
    );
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
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;
    let run = |key: &str, value: &str| {
        let mut image = common::image();
        let step = Step::new(
            atomos_modules::networks::ID,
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
            .map_err(|error| atomos_error::said(&error))
    };
    let why = run("profile:etc/x.link", "no mode here").expect_err("no mode");
    assert!(why.contains("etc/x.link"), "{why}");
    // Beneath a file is nowhere a file can go.
    let why = run("profile:etc/passwd/x.link", "644\nbody").expect_err("not a directory");
    assert!(why.contains("/etc/passwd/x.link"), "{why}");
}

/// The lab's machine `name`: its router runs `lan` with no way out
/// (Q-268); `gw2` runs `bench` and joins `lan`; `files` is on `lan` and goes
/// out by somebody else's router, its resolvers in its `dns` block.
fn of_the_lab(name: &str) -> atomos_config::schema::Config {
    atomos_config::recommended::by_name(
        "name: lab\ndomain: lab.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  \
         - name: bench\n    range: 192.168.30.0/24\n    vlan: 30\n  - name: isp\n    internet: outbound\n    \
         range: 203.0.113.0/24\nmachines:\n  - name: gw\n    instances: one\n  - name: \
         gw2\n    instances: one\n  - name: files\n    instances: one\n",
        &[
            (
                "gw",
                "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
            ),
            (
                "gw2",
                "networks:\n  - network: bench\n    role: provider\n  - network: lan\n    \
                 role: consumer\n    address: 192.168.10.2\nvault:\n  unlock: passphrase\n",
            ),
            (
                "files",
                "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n  \
                 - network: isp\n    role: consumer\n    address: 203.0.113.5\n    \
                 gateway: 203.0.113.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
            ),
        ],
    )
    .unwrap_or_else(|error| panic!("the lab: {}", atomos_error::said(&error)))
    .into_iter()
    .find(|config| config.name.value == name)
    .unwrap_or_else(|| panic!("the lab has {name}"))
}

#[test]
fn a_machine_s_own_resolver_is_told_the_project_s_zones_and_whom_to_ask_them_of() {
    // The owner's answer of 2026-12-22 (item 11.8): a machine that runs its
    // own resolver and is on a network a machine of its project runs asks
    // that one's resolver for the project's names. Partitioned by what else
    // it asks: Quad9, refusing private addresses in the internet's answers
    // -- the project's let through -- or nobody (Q-268), every other name
    // refused at once. Oracle: each claim the build derives of the zones
    // holds on the image, and Unbound holds each zone apart from what it
    // answers itself.
    for (name, refusing) in [("files", true), ("gw2", false)] {
        let config = of_the_lab(name);
        let image = common::build_config(&config, &Nothing);
        let unbound = text(&image, RESOLVER);
        let claims: Vec<_> = atomos_config::expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("dns:asks_the_project/"))
            .collect();
        assert_eq!(
            claims
                .iter()
                .map(|claim| claim.id.as_str())
                .collect::<Vec<_>>(),
            [
                "dns:asks_the_project/lab.example.com",
                "dns:asks_the_project/10.168.192.in-addr.arpa"
            ],
            "{name}"
        );
        for claim in &claims {
            let atomos_config::expectations::Check::FileContains { path, needle } = &claim.check
            else {
                panic!("{name}: {:?}", claim.check);
            };
            assert_eq!(path, RESOLVER, "{name}");
            assert!(
                unbound.contains(needle.as_str()),
                "{name}: {needle}\n{unbound}"
            );
        }
        for zone in ["lab.example.com", "10.168.192.in-addr.arpa"] {
            assert!(
                unbound.contains(&format!(
                    "    local-zone: \"{zone}.\" transparent\n    domain-insecure: \"{zone}.\"\n"
                )),
                "{name}: {unbound}"
            );
            assert_eq!(
                unbound.contains(&format!("    private-domain: \"{zone}.\"\n")),
                refusing,
                "{name}: {unbound}"
            );
        }
        assert_eq!(
            unbound.contains("local-zone: \".\" refuse"),
            !refusing,
            "{name}: {unbound}"
        );
    }
    // The router that runs `lan` asks itself for its names: nothing apart.
    let router = common::build_config(&of_the_lab("gw"), &Nothing);
    assert!(!text(&router, RESOLVER).contains("transparent"));
}

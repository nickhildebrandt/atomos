// SPDX-License-Identifier: Apache-2.0

//! The names of the leases: a service of their own names them, under each
//! network's subdomain, and Kea tells nobody.

use super::common;
use super::common::files::text;
use super::common::sandboxes::Nothing;
use super::{GATEWAY, NAMING, POOL, PROJECT, gateway};

#[test]
fn the_leases_are_named_by_a_service_of_their_own_and_kea_tells_nobody() {
    // Decision 0076: Kea runs no program and reaches nothing of Unbound's;
    // what its leases are named is read from its files by a service of its
    // own, atomos-lease-names, as a user of its own, in Kea's group to read
    // the files and in Unbound's to reach its control socket, and nothing
    // else -- reloaded by systemd once Unbound's reload is done, and done
    // once it told Unbound every name again (`Type=notify-reload`).
    let image = common::build_on(PROJECT, GATEWAY, &Nothing);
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
        "\nType=notify-reload\n",
        "\nExecStart=/usr/lib/atomos/atomos-lease-names private\n",
        "\nReloadPropagatedFrom=unbound.service\n",
        "\nDynamicUser=yes\n",
        "\nSupplementaryGroups=_kea unbound\n",
        "\nStateDirectory=atomos-lease-names\n",
        "\nPrivateNetwork=yes\n",
        "\nRestrictAddressFamilies=AF_UNIX\n",
        "\nRestart=on-failure\n",
        // Throttled above its peak and a quarter (measurement 0570), and
        // ended above it: the names it parses are any client's.
        "\nMemoryHigh=9M\n",
        "\nMemoryMax=64M\n",
        "\nTasksMax=4\n",
        "\nWantedBy=unbound.service\n",
    ] {
        assert!(unit.contains(line), "{line:?} in:\n{unit}");
    }
    assert!(
        image.exists("/etc/systemd/system/unbound.service.wants/atomos-lease-names.service"),
        "started with the resolver"
    );
    // The program, carried where a machine hands addresses out alone.
    let registry = atomos_modules::registry()
        .unwrap_or_else(|error| panic!("it registers: {}", atomos_error::said(&error)));
    let carried = |config: &atomos_config::schema::Config| {
        registry
            .runs(config)
            .iter()
            .any(|runs| runs.program.name == atomos_programs::LEASE_NAMES.name)
    };
    assert!(carried(&common::on(PROJECT, GATEWAY)));
    assert!(!carried(&common::on(
        "networks:\n  - name: office\n    internet: none\n",
        "networks:\n  - network: office\n",
    )));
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

// SPDX-License-Identifier: Apache-2.0

//! Where the print service's devices are written and where each lies
//! (roadmap M12.103; the owner's D-20261224-1340-2, -1431, -1431-2): on
//! the one machine of a site that provides it, in a project with a plane,
//! each inside a network of the project its machine is not on -- each
//! refusal at its line. Technique: equivalence partitioning of where the
//! devices are written and where each says it is; the oracle the
//! decisions' words, as the brief restates them.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use atomos_config::error::{Contradiction, Error, Location};
use atomos_config::expectations::print_service_claims;
use atomos_config::printing;
use atomos_config::schema::Config;
use atomos_config::schema::hardcopy::{Place, Placed};

use crate::common::refusals::line_holding;
use crate::pair::{FILES, PAIR, PAIRED};
use crate::{LINKED, office_of, refused, router, two_sites_and};

/// The office of a router, a file server, a second single machine and a
/// class of desks, with a network of its own for the devices beside its
/// people's, both provided by the router.
const PRINTING: &str = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    subdomain: lan
    dhcp: 192.168.10.100-192.168.10.200
  - name: printers
    range: 10.231.0.0/24
    vlan: 31
    subdomain: printers
    dhcp: 10.231.0.100-10.231.0.200
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
  - name: annex
    instances: one
  - name: desk
    instances: many
plane: files
";

/// The router, which provides both networks.
const GW: &str = "\
networks:
  - network: lan
    role: provider
  - network: printers
    role: provider
  - network: uplink
    role: consumer
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// A resolver of the machine's own, forwarding to the router's on `lan`.
const RESOLVING: &str =
    "dns:\n  upstream: [192.168.10.1, 192.168.10.2]\n  tls_name: gw.lan.office.example.com\n";

/// A machine on `lan` at `192.168.10.<host>`, with `rest` after.
fn at_lan_host(host: u8, rest: &str) -> String {
    format!(
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.{host}\n{rest}"
    )
}

/// The devices `entries`, each `(name, place)` with `place` a field and its
/// value, written as a machine's file writes them.
fn devices(entries: &[(&str, &str)]) -> String {
    let mut text = "hardcopy_devices:\n".to_owned();
    for (name, place) in entries {
        writeln!(text, "  - name: {name}\n    {place}").expect("a string takes every write");
    }
    text
}

/// The configuration of `machine` among [`PRINTING`]'s, `files` beside the
/// router.
fn printing_office_machine(files: &[(&str, &str)], machine: &str) -> Result<Config, Error> {
    let mut written = vec![("gw", GW)];
    written.extend(files.iter().filter(|(name, _)| *name != "gw").copied());
    if let Some((_, gw)) = files.iter().find(|(name, _)| *name == "gw") {
        written[0] = ("gw", gw);
    }
    Ok(office_of(PRINTING, &written)?
        .into_iter()
        .find(|config| config.name.value == machine)
        .unwrap_or_else(|| panic!("the office has no machine called {machine:?}")))
}

/// The refusal of a contradiction, `result`'s.
fn contradiction<T: std::fmt::Debug>(result: Result<T, Error>) -> Contradiction {
    match result {
        Err(Error::Contradiction(contradiction)) => *contradiction,
        other => panic!("expected a contradiction, got {other:?}"),
    }
}

/// The line `location` points at.
fn line(location: &Location) -> u64 {
    location.line
}

/// Verifies: D-20261224-1340-2 (the configuration says where each device
/// is; the print service's reach is derived to exactly them) and the
/// brief's item 3 (each device's network derived). Technique: the one
/// case of each kind of place -- an address, a name in its network's zone
/// -- with a key and without. Oracle: the networks' ranges as written.
#[test]
fn each_device_lies_in_the_network_its_place_is_inside_and_is_reached_there_alone() {
    let files = at_lan_host(
        5,
        &format!(
            "{RESOLVING}{}    fingerprint: \
             SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n",
            devices(&[
                ("colour", "hostname: colour.printers.office.example.com"),
                ("second-floor", "address: 10.231.0.20"),
            ])
        ),
    );
    let config =
        printing_office_machine(&[("files", &files)], "files").expect("the office assembles");
    let placed: Vec<(&str, Option<&Placed>)> = config
        .hardcopy_devices
        .iter()
        .map(|device| (device.name.value.as_str(), device.placed.as_ref()))
        .collect();
    assert_eq!(
        placed,
        [
            (
                "colour",
                Some(&Placed {
                    network: "printers".to_owned(),
                    reach: ("10.231.0.0".parse().expect("an address"), 24),
                })
            ),
            (
                "second-floor",
                Some(&Placed {
                    network: "printers".to_owned(),
                    reach: ("10.231.0.20".parse().expect("an address"), 32),
                })
            ),
        ]
    );
    let reach = printing::reach(&config);
    // The name's range holds the address: the range alone is reached.
    assert_eq!(
        reach.devices,
        [("10.231.0.0".parse().expect("an address"), 24)]
    );
    assert_eq!(
        reach.resolvers,
        [printing::RESOLVER],
        "a name is asked of the machine's own resolver"
    );
    assert_eq!(
        printing::prints(&config).map(|(field, _)| field),
        Some("hardcopy_devices"),
        "its devices bring the print service"
    );
    let said: Vec<String> = atomos_config::decisions::derive(&config)
        .into_iter()
        .filter(|decision| decision.about == "hardcopy device")
        .map(|decision| decision.decided)
        .collect();
    assert_eq!(
        said,
        [
            "the print service reaches colour at 10.231.0.0/24 on tcp/631 alone; nothing is sent \
             to it, as its key is not confirmed",
            "the print service reaches second-floor at 10.231.0.20/32 on tcp/631 alone",
        ]
    );
    // Every other machine provides none, and reaches no device.
    let gw = printing_office_machine(&[("files", &files)], "gw").expect("the office assembles");
    assert_eq!(gw.hardcopy_devices.len(), 0);
    assert_eq!(printing::reach(&gw), printing::Reach::default());
}

/// Verifies: decided.md "Projects" rule 1 (only a single machine provides,
/// never a class). Technique: the class's partition. Oracle: the rule.
#[test]
fn a_class_that_writes_devices_is_refused_at_them() {
    let desk = format!(
        "networks:\n  - network: lan\n    role: consumer\n{}",
        devices(&[("second-floor", "address: 10.231.0.20")])
    );
    let refusal = refused(printing_office_machine(&[("desk", &desk)], "desk"));
    assert_eq!(refusal.field, "hardcopy_devices");
    assert_eq!(refusal.problem, "a class that provides the print service");
    assert_eq!(line(&refusal.location), line_holding(&desk, "second-floor"));
}

/// Verifies: D-20261224-1329-3 (a site has one print service) and the
/// brief's item 2 (two at one site, a build error naming both).
/// Technique: the partition of two providers at one site. Oracle: the
/// decision.
#[test]
fn two_machines_of_one_site_that_both_provide_it_are_refused_naming_both() {
    let files = at_lan_host(5, &devices(&[("second-floor", "address: 10.231.0.20")]));
    let annex = at_lan_host(6, &devices(&[("basement", "address: 10.231.0.30")]));
    let refusal = contradiction(printing_office_machine(
        &[("files", &files), ("annex", &annex)],
        "files",
    ));
    assert_eq!(
        refusal.problem,
        "two machines provide the print service at one site: annex and files"
    );
    assert_eq!(refusal.primary.field, "hardcopy_devices");
    assert_eq!(
        line(&refusal.primary.location),
        line_holding(&annex, "basement")
    );
    assert_eq!(refusal.related.len(), 1);
    assert_eq!(
        line(&refusal.related[0].location),
        line_holding(&files, "second-floor")
    );
}

/// Verifies: the brief's item 1 (a device's name is unique in the
/// project), across two sites' print services. Technique: the partition
/// of one name at two sites. Oracle: the brief.
#[test]
fn one_name_for_devices_of_two_sites_is_refused_at_both() {
    let berlin = format!(
        "{}{}",
        router("lan-ber", "uplink-ber", "dhcp"),
        devices(&[("second-floor", "address: 192.168.20.21")])
    );
    let hamburg = format!(
        "{}{}",
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1"
        ),
        devices(&[("second-floor", "address: 192.168.10.21")])
    );
    let refusal = contradiction(two_sites_and("", LINKED, &berlin, &hamburg));
    assert_eq!(
        refusal.problem,
        "one name for two devices: \"second-floor\""
    );
    assert_eq!(refusal.primary.field, "hardcopy_devices.name");
    assert_eq!(refusal.related[0].field, "hardcopy_devices.name");
}

/// Verifies: D-20261224-1431 (a machine without a print service prints
/// by USB alone; the brief's item 2: in an image project, the block is
/// refused at its line saying so). Technique: the image project's
/// partition. Oracle: the decision's sentence.
#[test]
fn devices_in_a_project_without_a_plane_are_refused_saying_it_prints_by_usb() {
    let desk = devices(&[("second-floor", "address: 10.231.0.20")]);
    let project = "name: home\nsites:\n  - name: here\n    timezone: UTC\nmachines:\n  - name: \
                   desk\n    instances: one\n";
    let refusal = refused(office_of(project, &[("desk", &desk)]));
    assert_eq!(refusal.field, "hardcopy_devices");
    assert_eq!(
        refusal.problem,
        "a print service in a project without a plane"
    );
    assert!(
        refusal
            .remedy
            .starts_with("a machine without a print service prints by USB alone (D-20261224-1431)"),
        "{}",
        refusal.remedy
    );
    assert_eq!(line(&refusal.location), line_holding(&desk, "second-floor"));
}

/// Verifies: the brief's item 2 (the service's machine is never a member
/// of a device's network; refused at the device's line, naming both) and
/// D-20261224-1433 (the router's rules are the devices' single path).
/// Technique: the partition of a machine on its device's network. Oracle:
/// the brief.
#[test]
fn a_device_on_its_service_machine_s_network_is_refused_naming_both() {
    let gw = format!(
        "{GW}{}",
        devices(&[("second-floor", "address: 10.231.0.20")])
    );
    let refusal = contradiction(printing_office_machine(&[("gw", &gw)], "gw"));
    assert_eq!(
        refusal.problem,
        "the print service's machine on its device's network \"printers\""
    );
    assert_eq!(refusal.primary.field, "hardcopy_devices.address");
    assert_eq!(
        line(&refusal.primary.location),
        line_holding(&gw, "address: 10.231.0.20")
    );
    assert_eq!(refusal.related[0].field, "networks.network");
    assert_eq!(
        line(&refusal.related[0].location),
        line_holding(&gw, "network: printers")
    );
}

/// Verifies: the brief's item 1 (an address inside a served project
/// network, a name inside a served network's subdomain; any other is
/// refused at its line). Technique: equivalence partitioning of places
/// outside every network, with the boundary of the zone's own name.
/// Oracle: the networks' ranges and zones as written.
#[test]
fn a_device_outside_every_network_is_refused_at_its_place() {
    let cases = [
        (
            "address: 172.16.0.5",
            "hardcopy_devices.address",
            "an address inside none of the project's networks",
        ),
        (
            "address: 10.232.0.5",
            "hardcopy_devices.address",
            "an address inside none of the project's networks",
        ),
        (
            "hostname: colour.example.net",
            "hardcopy_devices.hostname",
            "a name inside no network's zone under \"office.example.com\"",
        ),
        (
            "hostname: printers.office.example.com",
            "hardcopy_devices.hostname",
            "a name inside no network's zone under \"office.example.com\"",
        ),
        (
            "hostname: colour.uplink.office.example.com",
            "hardcopy_devices.hostname",
            "a name inside no network's zone under \"office.example.com\"",
        ),
    ];
    for (place, field, problem) in cases {
        let files = at_lan_host(
            5,
            &format!("{RESOLVING}{}", devices(&[("second-floor", place)])),
        );
        let refusal = refused(printing_office_machine(&[("files", &files)], "files"));
        assert_eq!(refusal.field, field, "{place}");
        assert_eq!(refusal.problem, problem, "{place}");
        assert_eq!(
            line(&refusal.location),
            line_holding(&files, place),
            "{place}"
        );
    }
}

/// Verifies: the review of printdevices of 2026-12-31 (finding 7: the
/// devices' fields claimed by derivation, never excused): the providing
/// machine's claims are the file the service reads as the build renders
/// it, each confirmed key in it, and the unit's reach, each at the line
/// that writes it; a machine that provides no print service has none.
/// Technique: one case of each place, with a key and without. Oracle: the devices as written, and the unit's `IPAddressAllow=`
/// systemd reads.
#[test]
fn the_providing_machine_claims_its_devices_file_keys_and_reach() {
    let files = at_lan_host(
        5,
        &format!(
            "{RESOLVING}{}    fingerprint: \
             SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n",
            devices(&[
                ("colour", "hostname: colour.printers.office.example.com"),
                ("second-floor", "address: 10.231.0.20"),
            ])
        ),
    );
    let config =
        printing_office_machine(&[("files", &files)], "files").expect("the office assembles");
    let claims = atomos_config::expectations::print_service_claims(&config);
    let derived: Vec<String> = atomos_config::expectations::derive(&config)
        .into_iter()
        .filter(|claim| claim.id.starts_with("printing:"))
        .map(|claim| claim.id)
        .collect();
    assert_eq!(
        derived,
        claims
            .iter()
            .map(|claim| claim.id.clone())
            .collect::<Vec<_>>(),
        "every claim of the service derived for the machine"
    );
    // The wall, asked by a connection of the service's account elsewhere,
    // last; the rest each exactly as derived.
    let (walled, claims): (Vec<_>, Vec<_>) = claims
        .into_iter()
        .partition(|claim| claim.id == "printing:walled");
    assert_eq!(walled.len(), 1, "{walled:?}");
    assert_eq!(walled[0].origin.field(), "hardcopy_devices.name");
    assert!(
        format!("{:?}", walled[0].check).contains("printing.refused"),
        "{walled:?}"
    );
    let said: Vec<(&str, &str, Option<u64>, String)> = claims
        .iter()
        .map(|claim| {
            (
                claim.id.as_str(),
                claim.origin.field(),
                claim.origin.line(),
                format!("{:?}", claim.check),
            )
        })
        .collect();
    let key = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
    assert_eq!(
        said,
        [
            (
                "printing:devices",
                "hardcopy_devices.name",
                Some(line_holding(&files, "name: colour")),
                format!(
                    "{:?}",
                    atomos_config::expectations::Check::FileEquals {
                        path: printing::PRINTERS.to_owned(),
                        content: format!(
                            "colour ipps://colour.printers.office.example.com/ipp/print\n\
                             second-floor ipps://10.231.0.20/ipp/print {key}"
                        ),
                    }
                )
            ),
            (
                "printing:key/second-floor",
                "hardcopy_devices.fingerprint",
                Some(line_holding(&files, "fingerprint:")),
                format!(
                    "{:?}",
                    atomos_config::expectations::Check::FileContains {
                        path: printing::PRINTERS.to_owned(),
                        needle: format!(" {key}\n"),
                    }
                )
            ),
            (
                "printing:reach",
                "hardcopy_devices.hostname",
                Some(line_holding(&files, "colour.printers")),
                format!(
                    "{:?}",
                    atomos_config::expectations::Check::FileContains {
                        path: "/etc/systemd/system/atomos-printd.service".to_owned(),
                        needle: "\nIPAddressAllow=10.231.0.0/24 127.0.0.1/32\n".to_owned(),
                    }
                )
            ),
        ]
    );
    let gw = printing_office_machine(&[("files", &files)], "gw").expect("the office assembles");
    assert!(
        atomos_config::expectations::derive(&gw)
            .iter()
            .all(|claim| !claim.id.starts_with("printing:")),
    );
}

/// Verifies: the coordinator's note and ruling of 2026-12-31 on
/// printdevices (finding 5: until the router's rule is built, `validate`
/// says a configured device is not reached through the router; decision 2:
/// a desktop that prints nowhere says so, not silently, its one cause the
/// binding that waits -- the service carried, the coordinator's ruling 2
/// of that day). Technique: the partitions of a machine that provides the
/// print service, one with a desktop session and none, and one with
/// neither. Oracle: the coordinator's words, and the devices and networks
/// written.
#[test]
fn what_prints_nowhere_yet_is_said_at_every_build() {
    let said = |config: &Config| -> Vec<(String, String)> {
        printing::unreached(config)
            .into_iter()
            .map(|warning| (warning.id().to_owned(), warning.text))
            .collect()
    };
    let files = at_lan_host(
        5,
        &format!(
            "{RESOLVING}{}",
            devices(&[
                ("colour", "hostname: colour.printers.office.example.com"),
                ("second-floor", "address: 10.231.0.20"),
            ])
        ),
    );
    let annex = at_lan_host(
        6,
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n",
    );
    let machines = office_of(
        PRINTING,
        &[("gw", GW), ("files", &files), ("annex", &annex)],
    )
    .expect("the office assembles");
    let named = |name: &str| {
        machines
            .iter()
            .find(|config| config.name.value == name)
            .unwrap_or_else(|| panic!("no machine {name}"))
    };
    let provider = said(named("files"));
    assert_eq!(provider.len(), 1, "{provider:?}");
    assert_eq!(provider[0].0, "printers-not-routed");
    for told in [
        "\"colour\", \"second-floor\" on \"printers\"",
        "roadmap M12.103",
    ] {
        assert!(provider[0].1.contains(told), "{told}: {}", provider[0].1);
    }
    let desktop = said(named("annex"));
    assert_eq!(desktop.len(), 1, "{desktop:?}");
    assert_eq!(desktop[0].0, "desktop-prints-nowhere");
    assert!(desktop[0].1.contains("roadmap M12.72"), "{}", desktop[0].1);
    assert_eq!(said(named("gw")), []);
    // The desktop's one cause is the binding: the service is carried.
    for not_told in ["no image carries", "roadmap M12.103", "AppArmor"] {
        assert!(
            !desktop[0].1.contains(not_told),
            "{not_told}: {}",
            desktop[0].1
        );
    }
    // Every build says them.
    for name in ["files", "annex", "gw"] {
        let told: Vec<(String, String)> = atomos_config::caveats::derive(named(name))
            .into_iter()
            .filter(|warning| {
                ["printers-not-routed", "desktop-prints-nowhere"].contains(&warning.id())
            })
            .map(|warning| (warning.id().to_owned(), warning.text))
            .collect();
        assert_eq!(told, said(named(name)), "{name}");
    }
}

/// Verifies: decision 0249 as the coordinator ruled on 2026-12-31
/// (review of printdevices, decision 9: a device the print service's
/// admission refuses is refused at its line): a device by its name in a
/// network whose range lies outside the local network's ranges -- whose
/// every address the service would refuse as it reaches it -- is refused
/// at its name; by its address there, at its address. Technique: the
/// partition of a project range outside the local ranges, each place.
/// Oracle: RFC 5737's documentation range, none of RFC 1918's, RFC 6598's
/// or RFC 3927's.
#[test]
fn a_device_in_a_range_outside_the_local_network_s_is_refused_at_its_line() {
    let public = PRINTING
        .replace("range: 10.231.0.0/24", "range: 198.51.100.0/24")
        .replace(
            "dhcp: 10.231.0.100-10.231.0.200",
            "dhcp: 198.51.100.100-198.51.100.200",
        );
    for (place, field, problem) in [
        (
            "hostname: colour.printers.office.example.com",
            "hardcopy_devices.hostname",
            "a name in \"printers\", whose range is outside the local network's ranges",
        ),
        (
            "address: 198.51.100.20",
            "hardcopy_devices.address",
            "an address outside the local network's ranges",
        ),
    ] {
        let files = at_lan_host(5, &format!("{RESOLVING}{}", devices(&[("colour", place)])));
        let refusal = refused(office_of(&public, &[("gw", GW), ("files", &files)]));
        assert_eq!(refusal.field, field, "{place}");
        assert_eq!(refusal.problem, problem, "{place}");
        assert_eq!(
            line(&refusal.location),
            line_holding(&files, place),
            "{place}"
        );
    }
}

/// Verifies: decision 0249 as the coordinator ruled on 2026-12-31
/// (review of printdevices, decision 8: the loopback resolver only): the
/// print service asks a device's name of the machine's own resolver, on
/// the loopback, and reaches no other machine's port 53: a machine with a
/// `dns` block, and one the project's networks tell of the project's
/// resolvers -- by its provider beside a fixed address, or by DHCP --
/// which runs one of its own forwarding to them; a name on a machine that
/// runs none -- handed its resolver by a network of somebody else's -- is
/// refused at its line. Technique: the partitions of how a machine is
/// told its resolver. Oracle: decided.md "Name resolution" (a machine with
/// a `dns` block runs its own; one the project's networks tell runs one
/// that asks the project's; one somebody else's network tells asks it).
#[test]
fn a_device_by_its_name_is_asked_of_the_machine_s_own_resolver_alone() {
    let named = devices(&[("colour", "hostname: colour.printers.office.example.com")]);
    let own = at_lan_host(5, &format!("{RESOLVING}{named}"));
    let config =
        printing_office_machine(&[("files", &own)], "files").expect("the office assembles");
    assert_eq!(printing::reach(&config).resolvers, [printing::RESOLVER]);
    let told = at_lan_host(5, &named);
    let handed =
        format!("networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n{named}");
    for file in [told, handed] {
        let config =
            printing_office_machine(&[("files", &file)], "files").unwrap_or_else(|error| {
                panic!(
                    "the office assembles: {}\n{file}",
                    atomos_error::said(&error)
                )
            });
        assert_eq!(
            printing::reach(&config).resolvers,
            [printing::RESOLVER],
            "{file}"
        );
    }
    let elsewhere =
        format!("networks:\n  - network: uplink\n    role: consumer\n    address: dhcp\n{named}");
    let refusal = refused(printing_office_machine(&[("files", &elsewhere)], "files"));
    assert_eq!(refusal.field, "hardcopy_devices.hostname");
    assert_eq!(
        refusal.problem,
        "a device by its name on a machine that runs no resolver of its own"
    );
    assert_eq!(
        line(&refusal.location),
        line_holding(&elsewhere, "colour.printers")
    );
}

/// Verifies: decided.md "Projects" rule 1 (only a single machine provides,
/// never a class) for a router pair, whose entry is two machines.
/// Technique: the pair's partition. Oracle: the rule.
#[test]
fn a_router_pair_that_writes_devices_is_refused_at_them() {
    let pair = format!(
        "{PAIR}{}",
        devices(&[("second-floor", "address: 10.20.0.30")])
    );
    let refusal = refused(office_of(
        PAIRED,
        &[("gw-a", &pair), ("gw-b", &pair), ("files", FILES)],
    ));
    assert_eq!(refusal.field, "hardcopy_devices");
    assert_eq!(
        refusal.problem,
        "a router pair that provides the print service"
    );
    assert_eq!(line(&refusal.location), line_holding(&pair, "second-floor"));
}

/// Verifies: the brief's item 1 (a device outside every network is
/// refused at its line), where the project offers no place of the kind the
/// device writes: a name in a project without a domain, a name in one
/// whose networks have no zone, an address in one whose networks have no
/// range -- each refusal saying what the project has instead, or that it
/// has none. Technique: equivalence partitioning of the project's places,
/// the empty partition of each. Oracle: the project as written.
#[test]
fn a_device_in_a_project_without_its_kind_of_place_is_refused_saying_what_there_is() {
    let hostname = "hostname: colour.printers.office.example.com";
    // Networks that name no zone and hand no addresses out, which would
    // name one by their own names.
    let zoneless = PRINTING
        .replace("    subdomain: lan\n", "")
        .replace("    subdomain: printers\n", "")
        .replace("    dhcp: 192.168.10.100-192.168.10.200\n", "")
        .replace("    dhcp: 10.231.0.100-10.231.0.200\n", "");
    let files = at_lan_host(
        5,
        &format!("{RESOLVING}{}", devices(&[("colour", hostname)])),
    );
    let refusal = refused(office_of(&zoneless, &[("gw", GW), ("files", &files)]));
    assert_eq!(refusal.field, "hardcopy_devices.hostname");
    assert_eq!(
        refusal.problem,
        "a name inside no network's zone under \"office.example.com\""
    );
    assert_eq!(
        refusal.expected,
        "a name in a network's zone: none of the project's networks has one"
    );
    assert_eq!(line(&refusal.location), line_holding(&files, hostname));
    // A project with a plane whose one network is the uplink, with no range
    // of its own -- and no domain, which only a network's provider needs.
    let rangeless = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                     timezone: Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: \
                     exposed\nmachines:\n  - name: files\n    instances: one\nplane: files\n";
    let domainless = rangeless.replace("domain: office.example.com\n", "");
    for (project, place, field, problem) in [
        (
            rangeless,
            "address: 10.231.0.20",
            "hardcopy_devices.address",
            "an address inside none of the project's networks",
        ),
        (
            domainless.as_str(),
            hostname,
            "hardcopy_devices.hostname",
            "a name in a project without a domain, which no network's zone answers",
        ),
    ] {
        let files = format!(
            "networks:\n  - network: uplink\n    role: consumer\n{}",
            devices(&[("second-floor", place)])
        );
        let refusal = refused(office_of(project, &[("files", &files)]));
        assert_eq!(refusal.field, field, "{problem}");
        assert_eq!(refusal.problem, problem);
        assert_eq!(
            refusal.expected, "a network of the project with its range: none has one",
            "{problem}"
        );
        assert_eq!(line(&refusal.location), line_holding(&files, place));
    }
}

/// Verifies: the brief's items 1 and 3 (a device is where its entry says,
/// by its address or its name): its place read as the entry writes it,
/// none where it writes both or neither, and then named by its name; and
/// what is derived of a device its project did not place -- a
/// configuration not assembled as a project assembles it -- or whose entry
/// says nowhere: no reach to claim, a warning that names no network, a
/// reach anchored at the device's name. Technique: equivalence
/// partitioning of an entry's place and of its placing. Oracle: the
/// entries as written.
#[test]
fn a_device_s_place_is_read_as_its_entry_writes_it_and_none_where_it_writes_both_or_neither() {
    let files = at_lan_host(
        5,
        &format!(
            "{RESOLVING}{}",
            devices(&[
                ("second-floor", "address: 10.231.0.20"),
                ("colour", "hostname: colour.printers.office.example.com"),
            ])
        ),
    );
    let config =
        printing_office_machine(&[("files", &files)], "files").expect("the office assembles");
    let (address, named) = (&config.hardcopy_devices[0], &config.hardcopy_devices[1]);
    assert_eq!(
        address.place().and_then(Place::address),
        Some(Ipv4Addr::new(10, 231, 0, 20))
    );
    assert_eq!(
        named.place(),
        Some(Place::Hostname("colour.printers.office.example.com"))
    );
    assert_eq!(named.place().and_then(Place::address), None);
    let mut both = address.clone();
    both.hostname.clone_from(&named.hostname);
    assert_eq!(both.place(), None);
    let mut neither = address.clone();
    neither.address = None;
    assert_eq!(neither.place(), None);
    let (location, field) = neither.placed_at();
    assert_eq!(field, "hardcopy_devices.name");
    assert_eq!(line(&location), line_holding(&files, "second-floor"));
    // Placed, but saying nowhere: its reach anchored at its name.
    let mut nowhere = config.clone();
    nowhere.hardcopy_devices[0] = neither;
    let reach: Vec<(String, Option<u64>)> = print_service_claims(&nowhere)
        .into_iter()
        .filter(|claim| claim.id == "printing:reach")
        .map(|claim| (claim.origin.field().to_owned(), claim.origin.line()))
        .collect();
    assert_eq!(
        reach,
        [(
            "hardcopy_devices.name".to_owned(),
            Some(line_holding(&files, "second-floor"))
        )]
    );
    // Placed nowhere by a project: no reach to claim, and the warning
    // names the devices on no network.
    let mut unplaced = config;
    unplaced.hardcopy_devices.truncate(1);
    unplaced.hardcopy_devices[0].placed = None;
    let claimed: Vec<String> = print_service_claims(&unplaced)
        .into_iter()
        .map(|claim| claim.id)
        .collect();
    assert_eq!(claimed, ["printing:devices", "printing:walled"]);
    let said: Vec<String> = printing::unreached(&unplaced)
        .into_iter()
        .map(|warning| warning.text)
        .collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("\"second-floor\""), "{}", said[0]);
    assert!(!said[0].contains(" on \""), "{}", said[0]);
}

/// Verifies: the brief's item 3 (the derivation property: the print
/// service's reach is exactly its devices, each once, in their order, none
/// held by another).
/// Technique: property-based over devices at addresses of the devices'
/// network, some written twice by one network's names. Oracle: the
/// schema -- the address written, or the network's range for a name.
mod property {
    use proptest::prelude::*;

    use super::{RESOLVING, at_lan_host, devices, printing_office_machine};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_reach_is_the_devices_places_each_once(
            hosts in proptest::collection::btree_set(1_u8..=254, 1..6),
            named in 0_usize..3,
        ) {
            let mut entries: Vec<(String, String)> = hosts
                .iter()
                .map(|host| (format!("device-{host}"), format!("address: 10.231.0.{host}")))
                .collect();
            for index in 0..named {
                entries.push((
                    format!("named-{index}"),
                    format!("hostname: named-{index}.printers.office.example.com"),
                ));
            }
            let written: Vec<(&str, &str)> = entries
                .iter()
                .map(|(name, place)| (name.as_str(), place.as_str()))
                .collect();
            let files = at_lan_host(5, &format!("{RESOLVING}{}", devices(&written)));
            let config = printing_office_machine(&[("files", &files)], "files").expect("the office assembles");
            // A name opens its network's range, which holds every address.
            let expected: Vec<(std::net::Ipv4Addr, u8)> = if named > 0 {
                vec![(std::net::Ipv4Addr::new(10, 231, 0, 0), 24)]
            } else {
                hosts
                    .iter()
                    .map(|host| (std::net::Ipv4Addr::new(10, 231, 0, *host), 32))
                    .collect()
            };
            let reach = atomos_config::printing::reach(&config);
            prop_assert_eq!(reach.devices, expected);
            prop_assert_eq!(reach.resolvers.is_empty(), named == 0);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A machine assembled from its entry, its file and the project's blocks
//! it is on, and what the project and a machine's file may each say.

use atomos_config::error::Error;
use atomos_config::project::{self, Instances};
use atomos_config::schema::networks::{Internet, Role};

use super::{PROJECT, ROUTER, origin, project_file, read, refused};
use crate::common::projects::machine;

#[test]
fn what_the_internet_is_to_a_network_is_the_project_s_and_public_its_old_spelling() {
    // Q-330: `public: true` is read as `internet: exposed`.
    let old = project::read(
        "atomos.project.yaml",
        &PROJECT.replace("    internet: exposed\n", "    public: true\n"),
    )
    .expect("the old spelling reads");
    let uplink = old.network("uplink").expect("declared");
    assert_eq!(
        uplink.internet.as_ref().map(|said| said.value),
        Some(Internet::Exposed)
    );
    assert!(uplink.public.is_none());
    assert_eq!(
        old.translated
            .iter()
            .map(|translated| (translated.written.as_str(), translated.read_as.as_str()))
            .collect::<Vec<_>>(),
        [("public: true", "internet: exposed")],
        "kept, for each machine of the project to say"
    );
    let Err(Error::Contradiction(both)) = project::read(
        "atomos.project.yaml",
        &PROJECT.replace(
            "    internet: exposed\n",
            "    internet: exposed\n    public: true\n",
        ),
    ) else {
        panic!("both spellings refused");
    };
    assert_eq!(
        (both.primary.field.as_str(), both.related[0].field.as_str()),
        ("networks.public", "networks.internet")
    );
    // A machine handed an address out of the network's range has it as its
    // own, which an inward service is accepted from; one at a fixed address
    // says it with that address.
    let desk = machine(
        PROJECT,
        "desk",
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n",
    )
    .expect("a desk assembles");
    assert_eq!(
        desk.networks[0]
            .range
            .as_ref()
            .map(|range| range.value.as_str()),
        Some("192.168.10.0/24")
    );
    let server = machine(
        PROJECT,
        "files",
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n",
    )
    .expect("the server assembles");
    assert!(server.networks[0].range.is_none());
    assert_eq!(
        server.networks[0].inward_subnet().as_deref(),
        Some("192.168.10.0/24")
    );
}

#[test]
fn an_address_written_on_a_network_with_a_range_is_one_of_its_hosts() {
    // `lan` is 192.168.10.0/24: an address on it is written alone, and is
    // one of its hosts -- not another network's, which its prefix length
    // would quietly make it, and not the range's edges.
    let on_lan = |address: &str| {
        machine(
            PROJECT,
            "files",
            &format!("networks:\n  - network: lan\n    role: consumer\n    address: {address}\n"),
        )
    };
    on_lan("192.168.10.5").expect("a host of the range");
    for (address, problem) in [
        ("10.0.0.5", "an address outside the network's range"),
        ("192.168.11.5", "an address outside the network's range"),
        (
            "192.168.10.0",
            "the range's own address or its broadcast address",
        ),
        (
            "192.168.10.255",
            "the range's own address or its broadcast address",
        ),
    ] {
        let refused = refused(on_lan(address));
        assert_eq!(refused.field, "networks.address", "{address}: {refused}");
        assert!(refused.problem.starts_with(problem), "{address}: {refused}");
        assert!(
            refused.expected.contains("192.168.10.1 to 192.168.10.254"),
            "{address}: {refused}"
        );
    }
}

#[test]
fn a_subdomain_without_a_domain_is_refused_with_the_project_alone() {
    // Said of the project file as it is read: no machine has to provide the
    // network for the subdomain to be below nothing.
    let source = PROJECT.replace("domain: office.example.com\n", "");
    let Err(Error::Invalid(invalid)) = project::read("atomos.project.yaml", &source) else {
        panic!("a subdomain below nothing");
    };
    assert_eq!(invalid.field, "networks.subdomain", "{invalid}");
    assert_eq!(invalid.path, "atomos.project.yaml", "{invalid}");
}

#[test]
fn a_field_s_own_check_speaks_before_the_one_for_a_field_written_empty() {
    // An account let in with an empty list of keys is told what it lacks,
    // not that the list could be left out -- which the field requires.
    let source = format!(
        "{ROUTER}users:\n  - name: nick\nssh:\n  reachable_from: [lan]\n  users:\n    \
         - user: nick\n      keys: []\n"
    );
    let keys = refused(machine(PROJECT, "gw", &source));
    assert_eq!(keys.field, "ssh.users.keys", "{keys}");
    assert_eq!(
        keys.problem, "an account let in with nothing to get in with",
        "{keys}"
    );
    // And a field written empty that no check of its own refuses is still
    // refused, once the rest checks out.
    let packages = refused(machine(PROJECT, "gw", &format!("{ROUTER}packages: []\n")));
    assert_eq!(packages.field, "packages", "{packages}");
}

#[test]
fn what_the_project_gave_is_refused_as_the_project_file_writes_it() {
    // A zone the machine's checks refuse, on the site: said of the project
    // file's line, and of the field there -- `sites.timezone`, which is what
    // a reader finds in that file, not the assembled machine's own name. (A
    // value refused only once assembled is renamed so too: the tunnel's
    // peer, below.)
    let source = PROJECT.replace(
        "timezone: Europe/Berlin",
        "timezone: /usr/share/zoneinfo/UTC",
    );
    let Err(Error::Invalid(invalid)) = project::read("atomos.project.yaml", &source) else {
        panic!("a path for a zone");
    };
    assert_eq!(invalid.path, "atomos.project.yaml", "{invalid}");
    assert_eq!(invalid.field, "sites.timezone", "{invalid}");
    assert_eq!(invalid.location.line, 5, "{invalid}");
    // And a site's country.
    let source = PROJECT.replace(
        "timezone: Europe/Berlin",
        "timezone: Europe/Berlin\n    country: XX",
    );
    let Err(Error::Invalid(invalid)) = project::read("atomos.project.yaml", &source) else {
        panic!("a country that is none");
    };
    assert_eq!(invalid.field, "sites.country", "{invalid}");
}

#[test]
fn a_machine_is_assembled_from_its_entry_its_file_and_its_project() {
    let gw = machine(PROJECT, "gw", ROUTER).expect("the router assembles");
    assert_eq!(gw.name.value, "gw");
    assert_eq!(
        gw.domain.as_ref().map(|d| d.value.as_str()),
        Some("office.example.com")
    );
    // Its clock is its site's.
    assert_eq!(
        gw.system
            .as_ref()
            .and_then(|system| system.timezone.as_ref())
            .map(|t| t.value.as_str()),
        Some("Europe/Berlin")
    );
    let lan = &gw.networks[0];
    assert_eq!(lan.role.value, Role::Provider);
    // A provider's address is the range's first host, derived.
    assert_eq!(lan.address.value, "192.168.10.1/24");
    assert_eq!(lan.vlan.as_ref().map(|vlan| vlan.value), Some(10));
    assert_eq!(
        lan.dhcp.as_ref().map(|dhcp| dhcp.range.value.as_str()),
        Some("192.168.10.100-192.168.10.200")
    );
    assert!(gw.networks[1].marked_exposed().is_some());
}

#[test]
fn a_machine_s_address_on_a_network_with_a_range_takes_the_range_s_prefix() {
    let server = machine(
        PROJECT,
        "files",
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n",
    )
    .expect("the server assembles");
    assert_eq!(server.networks[0].address.value, "192.168.10.5/24");
    let written = refused(machine(
        PROJECT,
        "files",
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5/24\n",
    ));
    assert_eq!(written.field, "networks.address");
    assert!(
        written.problem.contains("prefix length"),
        "{}",
        written.problem
    );
}

#[test]
fn a_class_takes_its_address_from_dhcp_and_provides_nothing() {
    let desk = machine(
        PROJECT,
        "desk",
        "networks:\n  - network: lan\n    role: consumer\n",
    )
    .expect("a desk assembles");
    assert_eq!(desk.networks[0].address.value, "dhcp");
    let fixed = refused(machine(
        PROJECT,
        "desk",
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.9\n",
    ));
    assert!(
        fixed.problem.contains("fixed address on a class"),
        "{}",
        fixed.problem
    );
    let providing = refused(machine(PROJECT, "desk", ROUTER));
    assert_eq!(providing.field, "networks.role");
    assert!(providing.problem.contains("class"), "{}", providing.problem);
}

#[test]
fn what_is_the_project_s_is_refused_in_a_machine_s_file() {
    for (source, field) in [
        ("name: gw\n", "name"),
        ("domain: example.org\n", "domain"),
        ("system:\n  timezone: UTC\n", "system.timezone"),
        ("system:\n  hostname: other\n", "system.hostname"),
        (
            "wireguard:\n  - network: lan\n    peers:\n      - name: cam\n        address: \
             192.168.10.30\n        key: generate\n",
            "wireguard",
        ),
    ] {
        let refused = refused(machine(PROJECT, "files", source));
        assert_eq!(refused.field, field, "{source}");
    }
    let unknown = refused(machine(
        PROJECT,
        "files",
        "networks:\n  - network: dmz\n    role: consumer\n    address: dhcp\n",
    ));
    assert!(unknown.found.contains("uplink, lan"), "{}", unknown.found);
}

#[test]
fn two_machines_providing_one_network_are_refused_naming_both() {
    let project = read();
    let entry = |name: &str| {
        project
            .machines
            .iter()
            .find(|entry| entry.name.value == name)
            .expect("an entry")
    };
    let gw = project::machine("gw.atomos.yaml", ROUTER, entry("gw")).expect("read");
    let files = project::machine("server.atomos.yaml", ROUTER, entry("files")).expect("read");
    let Err(Error::Contradiction(two)) =
        project::one_provider_each(&[("gw.atomos.yaml", &gw), ("server.atomos.yaml", &files)])
    else {
        panic!("two providers of lan");
    };
    assert!(two.problem.contains("files and gw"), "{}", two.problem);
    project::one_provider_each(&[("gw.atomos.yaml", &gw)]).expect("one provider");
}

#[test]
fn a_project_is_held_to_its_own_rules() {
    let with = |from: &str, to: &str| {
        let source = PROJECT.replacen(from, to, 1);
        match project::read("atomos.project.yaml", &source) {
            Err(Error::Invalid(invalid)) => invalid.field,
            other => panic!("{to}: expected a refusal, got {other:?}"),
        }
    };
    assert_eq!(with("name: office\n", "name: Office\n"), "name");
    assert_eq!(
        with("range: 192.168.10.0/24", "range: 192.168.10.1/24"),
        "networks.range"
    );
    assert_eq!(with("    range: 192.168.10.0/24\n", ""), "networks.dhcp");
    assert_eq!(
        with("  - name: uplink\n", "  - name: lan\n"),
        "networks.name"
    );
    assert_eq!(
        with(
            "    file: server.atomos.yaml",
            "    file: ../server.atomos.yaml"
        ),
        "machines.file"
    );
    assert_eq!(
        with(
            "    instances: one\n  - name: files",
            "    site: hamburg\n    instances: one\n  - name: files"
        ),
        "machines.site"
    );
    assert_eq!(
        with(
            "sites:\n  - name: berlin\n    timezone: Europe/Berlin\n",
            "sites:\n  - name: berlin\n    timezone: Europe/Berlin\n  - name: hamburg\n    \
             timezone: Europe/Berlin\n"
        ),
        "machines.site"
    );
    assert_eq!(
        with(
            "name: gw\n    instances: one",
            "name: gw_1\n    instances: one"
        ),
        "machines.name"
    );
    // How many there are has no default.
    let Err(Error::Parse { message, .. }) = project::read(
        "atomos.project.yaml",
        &PROJECT.replacen("  - name: gw\n    instances: one\n", "  - name: gw\n", 1),
    ) else {
        panic!("an entry without instances");
    };
    assert!(message.contains("instances"), "{message}");
    assert_eq!(read().machines[2].instances.value, Instances::Many);
    assert_eq!(read().machines[1].file(), "server.atomos.yaml");
    assert_eq!(read().machines[0].file(), "gw.atomos.yaml");
}

#[test]
fn a_refusal_of_the_assembled_machine_names_the_file_each_line_is_in() {
    // The run handed out holds the address the router derives: both lines
    // are the project's, and the refusal says so.
    let source = PROJECT.replacen(
        "dhcp: 192.168.10.100-192.168.10.200",
        "dhcp: 192.168.10.1-192.168.10.200",
        1,
    );
    let project = project::read("atomos.project.yaml", &source).expect("reads");
    let entry = &project.machines[0];
    let gw = project::machine("gw.atomos.yaml", ROUTER, entry).expect("read");
    let Err(Error::Contradiction(contradiction)) =
        project::assemble(&project, "atomos.project.yaml", entry, gw, "gw.atomos.yaml")
    else {
        panic!("a run holding the router's address");
    };
    assert_eq!(contradiction.path, "atomos.project.yaml");
    assert!(
        contradiction
            .related
            .iter()
            .all(|anchor| !anchor.field.contains("gw.atomos.yaml")),
        "{contradiction}"
    );
    // A machine's written address is its file's, beside the project's run.
    let gw = project::machine(
        "gw.atomos.yaml",
        &ROUTER.replacen(
            "    role: provider\n",
            "    role: provider\n    address: 192.168.10.1\n",
            1,
        ),
        entry,
    )
    .expect("read");
    let Err(Error::Contradiction(contradiction)) =
        project::assemble(&project, "atomos.project.yaml", entry, gw, "gw.atomos.yaml")
    else {
        panic!("a run holding the router's address");
    };
    assert!(
        contradiction
            .related
            .iter()
            .any(|anchor| anchor.field.starts_with("gw.atomos.yaml: ")),
        "{contradiction}"
    );
}

#[test]
fn a_network_s_own_fields_are_checked_where_the_project_declares_them() {
    for (from, to, field) in [
        ("subdomain: lan", "subdomain: Lan", "networks.subdomain"),
        (
            "dhcp: 192.168.10.100-192.168.10.200",
            "dhcp: 192.168.10.100-192.168.11.200",
            "networks.dhcp",
        ),
        (
            "dhcp: 192.168.10.100-192.168.10.200",
            "dhcp: 192.168.10.200-192.168.10.100",
            "networks.dhcp.range",
        ),
    ] {
        let source = PROJECT.replacen(from, to, 1);
        let Err(Error::Invalid(invalid)) = project::read("atomos.project.yaml", &source) else {
            panic!("{to}: refused");
        };
        assert_eq!(invalid.field, field, "{to}");
        assert_eq!(invalid.path, "atomos.project.yaml", "{to}");
    }
}

#[test]
fn a_claim_from_the_project_names_the_project_file_and_the_field_written_there() {
    // Line 7 of both files: the range `lan` takes its router's address from,
    // and the address the router writes for itself on `dmz`.
    let source = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
  - name: dmz
    range: 10.0.0.0/24
machines:
  - name: gw
    instances: one
domain: office.example.com
";
    let machine = "\
packages: [vim]
networks:
  - network: lan
    role: provider
  - network: dmz
    role: consumer
    address: 10.0.0.5
vault:
  unlock: passphrase
";
    let project = project::read("atomos.project.yaml", source).expect("the project reads");
    let entry = &project.machines[0];
    let read = project::machine("gw.atomos.yaml", machine, entry).expect("read");
    let gw = project::assemble(
        &project,
        "atomos.project.yaml",
        entry,
        read,
        "gw.atomos.yaml",
    )
    .expect("assembles");
    let claims = atomos_config::expectations::derive(&gw);
    let origin = |id: &str| {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"));
        (
            claim.origin.file(),
            claim.origin.field.clone(),
            claim.origin.line,
        )
    };
    let project_file = format!("{}: ", project::FILE);
    assert_eq!(
        origin("networks:address/lan"),
        (project_file.clone(), "networks.range".to_owned(), Some(7))
    );
    assert_eq!(
        origin("networks:address/dmz"),
        (String::new(), "networks.address".to_owned(), Some(7))
    );
    // A network's own line in the machine's file names the project's network
    // it is on: `network`, not the `name` a file of a single machine writes.
    assert_eq!(
        origin("networks:configured/dmz"),
        (String::new(), "networks.network".to_owned(), Some(5))
    );
    assert_eq!(
        origin("networks:backend"),
        (String::new(), "networks.network".to_owned(), Some(3))
    );
    assert_eq!(
        origin("system:timezone/link"),
        (project_file.clone(), "sites.timezone".to_owned(), Some(4))
    );
    assert_eq!(
        origin("identity:image_id"),
        (project_file.clone(), "machines.name".to_owned(), Some(12))
    );
    // The host name is the entry's name, and said of its line.
    assert_eq!(
        origin("system:hostname/file"),
        (project_file, "machines.name".to_owned(), Some(12))
    );
    let wire = atomos_config::expectations::wire::write(&claims);
    assert!(
        wire.contains("\tatomos.project.yaml: sites.timezone:4\t"),
        "{wire}"
    );
}

#[test]
fn a_machine_s_clock_and_country_are_claimed_of_its_site_s_lines() {
    let source = "\
name: office
sites:
  - name: vaduz
    timezone: Europe/Vaduz
    country: LI
machines:
  - name: kiosk
    instances: one
";
    let claims_of = |source: &str| {
        let project = project::read("atomos.project.yaml", source).expect("the project reads");
        let entry = &project.machines[0];
        let read = project::machine("kiosk.atomos.yaml", "drivers: [wifi]\n", entry).expect("read");
        let kiosk = project::assemble(
            &project,
            "atomos.project.yaml",
            entry,
            read,
            "kiosk.atomos.yaml",
        )
        .expect("assembles");
        atomos_config::expectations::derive(&kiosk)
    };
    let claims = claims_of(source);
    for id in ["system:timezone/link", "system:timezone/live"] {
        assert_eq!(
            origin(&claims, id),
            project_file("sites.timezone", Some(4)),
            "{id}"
        );
    }
    // The regulatory domain the kernel reports is the site's country, said of
    // its line.
    assert_eq!(
        origin(&claims, "drivers:wifi/country"),
        project_file("sites.country", Some(5))
    );
    // A site that writes none: the country follows from its clock, and the
    // claim is the wireless card's, of the machine's own line.
    let claims = claims_of(&source.replace("    country: LI\n", ""));
    assert_eq!(
        origin(&claims, "drivers:wifi/country"),
        (String::new(), "drivers".to_owned(), Some(1))
    );
}

#[test]
fn what_only_a_single_machine_may_say_is_refused_in_a_class() {
    // The instance's domain kept pointing at a class.
    let keeping = "networks:\n  - network: lan\n    role: consumer\n  - network: uplink\n    role: \
                   consumer\nvault:\n  unlock: passphrase\ndyndns:\n  rfc2136: \
                   ns1.example.net\n  key_name: office-update.example.net\n  key: \
                   vault:tsig\n";
    let refused_keeping = refused(machine(PROJECT, "desk", keeping));
    assert_eq!(refused_keeping.field, "dyndns");
    assert!(
        refused_keeping.problem.contains("kept by a class"),
        "{}",
        refused_keeping.problem
    );
    // A database served by the internal CA: its key is on one machine.
    let serving = "networks:\n  - network: lan\n    role: consumer\n  - network: uplink\n    role: \
                   consumer\nvault:\n  unlock: passphrase\npostgres:\n  databases:\n    - \
                   name: notes\n  clients:\n    - name: reporting\n      reachable_from: [lan]\n      \
                   databases:\n        - database: notes\nacknowledge:\n  - warning: \
                   databases-in-memory\n    because: a test whose notes need not last\n";
    let refused_serving = refused(machine(PROJECT, "desk", serving));
    assert_eq!(refused_serving.field, "postgres.clients.name");
    assert!(
        refused_serving
            .problem
            .contains("database of the internal CA on a class"),
        "{}",
        refused_serving.problem
    );
    assert!(
        refused_serving.remedy.contains("the CA's key"),
        "{}",
        refused_serving.remedy
    );
}

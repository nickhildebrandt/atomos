// SPDX-License-Identifier: Apache-2.0

//! A project read, and each of its machines assembled from its entry, its
//! file and the project's blocks it is on (round 15, the project).

use atomos_config::ConfigError;
use atomos_config::project::{self, Instances};
use atomos_config::schema::{Internet, Role};

/// A project of two sites' worth: a router that runs `lan`, a server on it,
/// and a class of desks.
const PROJECT: &str = "\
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
machines:
  - name: gw
    instances: one
  - name: files
    file: server.atomos.yaml
    instances: one
  - name: desk
    instances: many
";

const ROUTER: &str = "\
networks:
  - network: lan
    role: provider
  - network: uplink
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

fn read() -> project::Project {
    project::read("atomos.project.yaml", PROJECT).expect("the project reads")
}

fn machine(name: &str, source: &str) -> Result<atomos_config::Config, ConfigError> {
    let project = read();
    let entry = project
        .machines
        .iter()
        .find(|entry| entry.name.value == name)
        .expect("an entry");
    let file = entry.file();
    let read = project::machine(&file, source, entry)?;
    project::assemble(&project, "atomos.project.yaml", entry, read, &file)
}

fn refused<T: std::fmt::Debug>(result: Result<T, ConfigError>) -> atomos_config::error::Invalid {
    match result {
        Err(ConfigError::Invalid(invalid)) => *invalid,
        other => panic!("expected a refusal of one field, got {other:?}"),
    }
}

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
    let Err(ConfigError::Contradiction(both)) = project::read(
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
    let Err(ConfigError::Invalid(invalid)) = project::read("atomos.project.yaml", &source) else {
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
    let keys = refused(machine("gw", &source));
    assert_eq!(keys.field, "ssh.users.keys", "{keys}");
    assert_eq!(
        keys.problem, "an account let in with nothing to get in with",
        "{keys}"
    );
    // And a field written empty that no check of its own refuses is still
    // refused, once the rest checks out.
    let packages = refused(machine("gw", &format!("{ROUTER}packages: []\n")));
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
    let Err(ConfigError::Invalid(invalid)) = project::read("atomos.project.yaml", &source) else {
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
    let Err(ConfigError::Invalid(invalid)) = project::read("atomos.project.yaml", &source) else {
        panic!("a country that is none");
    };
    assert_eq!(invalid.field, "sites.country", "{invalid}");
}

#[test]
fn a_machine_is_assembled_from_its_entry_its_file_and_its_project() {
    let gw = machine("gw", ROUTER).expect("the router assembles");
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
        "files",
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n",
    )
    .expect("the server assembles");
    assert_eq!(server.networks[0].address.value, "192.168.10.5/24");
    let written = refused(machine(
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
    let desk = machine("desk", "networks:\n  - network: lan\n    role: consumer\n")
        .expect("a desk assembles");
    assert_eq!(desk.networks[0].address.value, "dhcp");
    let fixed = refused(machine(
        "desk",
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.9\n",
    ));
    assert!(
        fixed.problem.contains("fixed address on a class"),
        "{}",
        fixed.problem
    );
    let providing = refused(machine("desk", ROUTER));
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
        let refused = refused(machine("files", source));
        assert_eq!(refused.field, field, "{source}");
    }
    let unknown = refused(machine(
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
    let Err(ConfigError::Contradiction(two)) =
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
            Err(ConfigError::Invalid(invalid)) => invalid.field,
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
    let Err(ConfigError::Parse { message, .. }) = project::read(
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
    let Err(ConfigError::Contradiction(contradiction)) =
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
    let Err(ConfigError::Contradiction(contradiction)) =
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
        let Err(ConfigError::Invalid(invalid)) = project::read("atomos.project.yaml", &source)
        else {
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
";
    let machine = "\
packages: [vim]
networks:
  - network: lan
    role: provider
  - network: dmz
    role: consumer
    address: 10.0.0.5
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

/// A claim's origin, by its id among `claims`: the file it is said of, the
/// field and the line.
fn origin(
    claims: &[atomos_config::expectations::Expectation],
    id: &str,
) -> (String, String, Option<u64>) {
    let claim = claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("no claim {id}"));
    (
        claim.origin.file(),
        claim.origin.field.clone(),
        claim.origin.line,
    )
}

/// An origin in the project file: `field`, at `line`.
fn project_file(field: &str, line: Option<u64>) -> (String, String, Option<u64>) {
    (format!("{}: ", project::FILE), field.to_owned(), line)
}

/// A project of a router, a file server with a wiki, a desk and a class of
/// kiosks, each machine's file by its name.
fn office(files: &[(&str, &str)]) -> Result<Vec<atomos_config::Config>, ConfigError> {
    office_testing("", files)
}

/// [`office`], its project file ending in `tests`.
fn office_testing(
    tests: &str,
    files: &[(&str, &str)],
) -> Result<Vec<atomos_config::Config>, ConfigError> {
    let source = "\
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
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
  - name: desk
    instances: one
  - name: kiosk
    instances: many
"
    .to_owned()
        + tests;
    let project = project::read("atomos.project.yaml", &source)?;
    let read = project
        .machines
        .iter()
        .map(|entry| {
            let file = entry.file();
            let (_, text) = files
                .iter()
                .find(|(name, _)| *name == entry.name.value)
                .expect("a file for every machine");
            let machine = project::machine(&file, text, entry).expect("the machine reads");
            (entry, file, machine)
        })
        .collect();
    project::assemble_every(&project, "atomos.project.yaml", read)
        .map(|machines| machines.into_iter().map(|(_, _, config)| config).collect())
}

const SERVER: &str = "\
networks:
  - network: lan
    role: consumer
    address: 192.168.10.5
";

const DESK: &str = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n";

const KIOSK: &str = "networks:\n  - network: lan\n    role: consumer\n";

#[test]
fn a_machine_asks_the_clock_of_the_machine_that_runs_its_network_first() {
    // Q-243, Q-263: the router serves NTS on lan, under its name there, and
    // every other machine on lan asks it first -- by that name, which the
    // certificate is for.
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    for machine in &machines[1..] {
        assert_eq!(
            atomos_config::schema::time::routers(machine),
            ["gw.lan.office.example.com"],
            "{}",
            machine.name.value
        );
        let claims = atomos_config::expectations::derive(machine);
        let asked = claims
            .iter()
            .find(|claim| claim.id == "time:router/lan")
            .expect("claimed");
        assert!(asked.origin.in_project, "{asked:?}");
        assert!(
            matches!(&asked.check, atomos_config::expectations::Check::FileContains { needle, .. }
                if needle == "\nserver gw.lan.office.example.com iburst nts prefer minpoll 4\n"),
            "{asked:?}"
        );
        // And the clock is followed through it, on a network it is on.
        assert!(
            claims.iter().any(|claim| claim.id == "time:synchronised"),
            "{}",
            machine.name.value
        );
    }
    // The router itself asks nobody of its own.
    assert_eq!(
        atomos_config::schema::time::routers(&machines[0]),
        Vec::<&str>::new()
    );
    // And a router with no way out keeps no clock to serve: one that
    // follows nothing is one no client selects.
    // (and, with no way out, asks no resolver either: Q-268).
    let inward = ROUTER
        .replace(
            "  - network: uplink\n    role: consumer\n    address: dhcp\n",
            "",
        )
        .replace("dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n", "");
    let inward = office(&[
        ("gw", &inward),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    assert_eq!(
        atomos_config::schema::time::routers(&inward[2]),
        Vec::<&str>::new()
    );
}

#[test]
fn the_machine_that_runs_a_network_is_told_of_the_others_on_it() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let lan = &machines[0].networks[0];
    let told: Vec<(&str, Option<&str>)> = lan
        .neighbours
        .iter()
        .map(|neighbour| (neighbour.name.as_str(), neighbour.address()))
        .collect();
    // The class is not among them: any number of machines is no name.
    assert_eq!(told, [("files", Some("192.168.10.5")), ("desk", None)]);
    // Derived from where each is entered in the project file.
    assert_eq!(lan.neighbours[0].entered.line, 17);
    // Only the provider is told; nobody else runs a resolver to answer.
    assert!(machines[1..].iter().all(|machine| {
        machine
            .networks
            .iter()
            .all(|network| network.neighbours.is_empty())
    }));

    // Each name of a machine with an address of its own is asked from the
    // network, and the decision says what was derived.
    let claims = atomos_config::expectations::derive(&machines[0]);
    let asked: Vec<&str> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("networks:answers/"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        asked,
        [
            "networks:answers/lan/files",
            "networks:answers/lan/files.office.example.com",
        ]
    );
    let files = claims
        .iter()
        .find(|claim| claim.id == "networks:answers/lan/files")
        .expect("the server's name");
    assert_eq!(
        (
            files.origin.file(),
            files.origin.field.as_str(),
            files.origin.line
        ),
        (
            "atomos.project.yaml: ".to_owned(),
            "machines.name",
            Some(17)
        )
    );
    let decided = atomos_config::decisions::derive(&machines[0]);
    let names = decided
        .iter()
        .find(|decision| decision.about == "names")
        .expect("the names decided");
    assert_eq!(
        names.decided,
        "on lan: files as 192.168.10.5; desk as its lease"
    );
    assert!(!names.because.contains("  "), "{}", names.because);
}

#[test]
fn what_only_a_single_machine_may_say_is_refused_in_a_class() {
    // The instance's domain kept pointing at a class.
    let keeping = "networks:\n  - network: lan\n    role: consumer\n  - network: uplink\n    role: \
                   consumer\nvault:\n  unlock: passphrase\ndyndns:\n  protocol: rfc2136\n  \
                   server: ns1.example.net\n  key_name: office-update.example.net\n  key: \
                   vault:tsig\n";
    let refused_keeping = refused(machine("desk", keeping));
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
    let refused_serving = refused(machine("desk", serving));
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

#[test]
fn every_machine_of_a_project_trusts_its_root_where_a_clock_is_of_the_internal_ca() {
    let mut machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // Every one, the class among them, and the router itself -- for the
    // router's clock, served over NTS from the CA (Q-263).
    for machine in &machines {
        let trust = machine.trust.as_ref().expect("trusted");
        assert_eq!(trust.for_clocks, ["gw"], "{}", machine.name.value);
        assert_eq!(trust.entered.line, 15);
    }

    // No root made: said, and nothing claimed of it.
    let desk = &mut machines[2];
    let warned: Vec<String> = atomos_config::caveats::derive(desk)
        .iter()
        .filter(|warning| warning.id() == "instance-root-not-made")
        .map(|warning| warning.text.clone())
        .collect();
    assert_eq!(warned.len(), 1);
    assert!(
        warned[0].contains("the clock of gw is served") && !warned[0].contains("  "),
        "{}",
        warned[0]
    );
    let claimed = |config: &atomos_config::Config| -> Vec<String> {
        atomos_config::expectations::derive(config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("trust:"))
            .map(|claim| claim.id)
            .collect()
    };
    assert_eq!(claimed(desk), Vec::<String>::new());
    let decided = |config: &atomos_config::Config| {
        atomos_config::decisions::derive(config)
            .into_iter()
            .find(|decision| decision.about == "trust")
            .expect("the trust decided")
    };
    assert!(decided(desk).decided.contains("not made"));

    // Made: put in, and asked.
    let root = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    desk.trust.as_mut().expect("trusted").root = Some(root.to_owned());
    assert_eq!(
        claimed(desk),
        [
            "trust:root_installed",
            "trust:root_trusted",
            "trust:root_lasts"
        ]
    );
    assert!(
        atomos_config::caveats::derive(desk)
            .iter()
            .all(|warning| warning.id() != "instance-root-not-made")
    );
    let trusted = decided(desk);
    assert!(
        trusted.decided.contains("the instance's root") && !trusted.because.contains("  "),
        "{trusted:?}"
    );

    // No machine that serves a network -- which, with a domain, serves it
    // NTS from the CA (Q-263): nothing to trust.
    let none = office(&[
        (
            "gw",
            "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n  - network: \
             uplink\n    role: consumer\n    address: dhcp\n",
        ),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ]);
    assert!(
        none.expect("assembles")
            .iter()
            .all(|machine| machine.trust.is_none())
    );
}

/// A project whose `vpn` devices reach through a tunnel to `gw`, a router
/// that provides it, with `files` a machine on it.
const TUNNELLED: &str = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: vpn
    range: 10.99.0.0/24
    wireguard:
      port: 51821
      peers:
        - name: sensor-hall
          address: 10.99.0.2
          key: generate
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
";

/// The router of [`TUNNELLED`], the tunnel's end.
const TUNNEL_END: &str = "\
networks:
  - network: vpn
    role: provider
  - network: uplink
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// Every machine of the project `source`, each read from its text in
/// `files` in the order the project lists them, and assembled together as
/// `atomos validate` assembles them.
fn assembled(source: &str, files: &[&str]) -> Result<Vec<atomos_config::Config>, ConfigError> {
    let project = project::read("atomos.project.yaml", source)?;
    let read = project
        .machines
        .iter()
        .zip(files)
        .map(|(entry, text)| {
            let machine = project::machine(&entry.file(), text, entry)?;
            Ok((entry, entry.file(), machine))
        })
        .collect::<Result<Vec<_>, ConfigError>>()?;
    Ok(
        project::assemble_every(&project, "atomos.project.yaml", read)?
            .into_iter()
            .map(|(_, _, config)| config)
            .collect(),
    )
}

#[test]
fn a_tunnel_on_a_project_s_network_ends_at_its_provider() {
    let source = TUNNELLED;
    let files = "networks:\n  - network: vpn\n    role: consumer\n    address: 10.99.0.5\n";
    let assembled = |source: &str| assembled(source, &[TUNNEL_END, files]);
    let machines = assembled(source).expect("the office assembles");
    // Its end is the network's provider, and nobody else's.
    let tunnel = &machines[0].wireguard;
    assert_eq!(tunnel.len(), 1);
    assert_eq!(tunnel[0].network.value, "vpn");
    assert_eq!(tunnel[0].port_or_default(), 51821);
    assert_eq!(tunnel[0].peers.value[0].name.value, "sensor-hall");
    assert!(machines[1].wireguard.is_empty());
    // Its server key is the provider's secret, which its vault holds.
    assert!(
        machines[0]
            .references()
            .iter()
            .any(|reference| reference.entry == "wireguard_vpn")
    );
    // A claim about a peer is of the project file's line.
    let claims = atomos_config::expectations::derive(&machines[0]);
    let peer = claims
        .iter()
        .find(|claim| claim.origin.field.contains("peers"))
        .expect("a claim about the peer");
    assert_eq!(peer.origin.file(), "atomos.project.yaml: ");
    assert!(
        peer.origin.field.starts_with("networks.wireguard.peers"),
        "{}",
        peer.origin.field
    );
    // Each claim of the tunnel, of the field the project file writes and
    // its line there: the port, each peer's key and address, the network the
    // tunnel is on by its name -- and what nobody writes, of the tunnel's
    // block.
    for (id, field, line) in [
        ("wireguard:listens/vpn", "networks.wireguard.port", Some(12)),
        ("wireguard:keyed/vpn", "networks.name", Some(9)),
        (
            "wireguard:peer/vpn/sensor-hall",
            "networks.wireguard.peers.key",
            Some(16),
        ),
        (
            "wireguard:routed/vpn/sensor-hall",
            "networks.wireguard.peers.address",
            Some(15),
        ),
        (
            "wireguard:joined/vpn/sensor-hall",
            "networks.wireguard.peers.key",
            Some(16),
        ),
        ("wireguard:loose/vpn", "networks.wireguard", None),
    ] {
        assert_eq!(origin(&claims, id), project_file(field, line), "{id}");
    }
    // A port nobody writes is WireGuard's own, said of the field it is not
    // written in; a peer that sends everything, of its `tunnel`.
    let whole = source.replace("      port: 51821\n", "").replace(
        "          key: generate\n",
        "          key: generate\n          tunnel: full\n",
    );
    let routed = format!("{TUNNEL_END}firewall:\n  routes:\n    - from: vpn\n      to: uplink\n");
    let machines = crate::assembled(&whole, &[&routed, files]).expect("the office assembles");
    let claims = atomos_config::expectations::derive(&machines[0]);
    assert_eq!(
        origin(&claims, "wireguard:listens/vpn"),
        project_file("networks.wireguard.port", None)
    );
    assert_eq!(
        origin(&claims, "wireguard:out/vpn/sensor-hall"),
        project_file("networks.wireguard.peers.tunnel", Some(16))
    );

    // A peer outside the network is refused where it is written: the
    // project file.
    let outside = source.replace("address: 10.99.0.2", "address: 10.98.0.2");
    let Err(ConfigError::Contradiction(refused)) = assembled(&outside) else {
        panic!("a peer outside its network");
    };
    // Said of the field as the project file writes it.
    assert_eq!(refused.path, "atomos.project.yaml", "{refused}");
    assert_eq!(
        refused.primary.field, "networks.wireguard.peers.address",
        "{refused}"
    );
    assert_eq!(refused.primary.location.line, 15, "{refused}");
}

#[test]
fn a_tunnel_no_machine_ends_is_refused() {
    // Both machines on `vpn`, neither its provider: its tunnel has no end.
    let unended = TUNNEL_END.replace(
        "network: vpn\n    role: provider",
        "network: vpn\n    role: consumer\n    address: 10.99.0.1",
    );
    let files = "networks:\n  - network: vpn\n    role: consumer\n    address: 10.99.0.5\n";
    let Err(ConfigError::Contradiction(refused)) = assembled(TUNNELLED, &[&unended, files]) else {
        panic!("a tunnel no machine ends");
    };
    assert_eq!(refused.path, "atomos.project.yaml", "{refused}");
    assert_eq!(
        refused.problem,
        "\"vpn\" has a tunnel that no machine ends: no machine of the project provides it"
    );
    // Said at the tunnel's first line, below `wireguard:`, and of the
    // network it is on.
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.wireguard", 12),
        "{refused}"
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.name", 9),
        "{refused}"
    );
    assert!(
        refused
            .remedy
            .starts_with("the network's end is the machine that provides it"),
        "{refused}"
    );
    // A peer nothing would check is refused with it, rather than read.
    let outside = TUNNELLED.replace("address: 10.99.0.2", "address: 10.98.0.2");
    let Err(ConfigError::Contradiction(refused)) = assembled(&outside, &[&unended, files]) else {
        panic!("a tunnel no machine ends, with a peer outside its network");
    };
    assert_eq!(refused.primary.field, "networks.wireguard", "{refused}");
}

#[test]
fn a_tunnel_its_network_s_provider_ends_is_accepted() {
    // The near miss: the same project with `gw` the provider of `vpn`.
    let files = "networks:\n  - network: vpn\n    role: consumer\n    address: 10.99.0.5\n";
    let machines = assembled(TUNNELLED, &[TUNNEL_END, files]).expect("the office assembles");
    assert_eq!(machines[0].wireguard.len(), 1);
    // And its peers are still held to the network, at their own lines.
    let outside = TUNNELLED.replace("address: 10.99.0.2", "address: 10.98.0.2");
    let Err(ConfigError::Contradiction(refused)) = assembled(&outside, &[TUNNEL_END, files]) else {
        panic!("a peer outside its network");
    };
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.wireguard.peers.address", 15),
        "{refused}"
    );
}

/// A router that routes `lan` and `guests` to `uplink`, and a desk on what
/// `desk` says (Q-272).
fn routed(desk: &str) -> Result<Vec<atomos_config::Config>, ConfigError> {
    let source = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: guests
    range: 192.168.20.0/24
    vlan: 20
    dhcp: 192.168.20.100-192.168.20.200
  - name: lab
    range: 10.0.0.0/24
    vlan: 30
  - name: home
    internet: outbound
machines:
  - name: gw
    instances: one
  - name: desk
    instances: one
";
    let gw = "\
networks:
  - network: uplink
    role: consumer
    address: dhcp
  - network: lan
    role: provider
  - network: guests
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
firewall:
  routes:
    - from: lan
      to: uplink
    - from: guests
      to: uplink
";
    let office = project::read("atomos.project.yaml", source).expect("the project");
    let read = office
        .machines
        .iter()
        .zip([gw, desk])
        .map(|(entry, text)| {
            let machine = project::machine(&entry.file(), text, entry)?;
            Ok((entry, entry.file(), machine))
        })
        .collect::<Result<Vec<_>, ConfigError>>()?;
    project::assemble_every(&office, "atomos.project.yaml", read)
        .map(|machines| machines.into_iter().map(|(_, _, config)| config).collect())
}

#[test]
fn a_machine_s_way_out_is_derived_where_there_is_one_and_said_where_there_are_several() {
    let way_out = |machine: &atomos_config::Config| {
        machine
            .networks
            .iter()
            .find(|network| network.reaches_internet().is_some())
            .map(|network| network.name.value.clone())
    };
    // On one network the router routes out: that is its way out, derived
    // from its entry in the project file -- a network the internet is
    // behind and does not reach into (Q-330), whose inward services are
    // accepted from its range.
    let one = routed("networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n")
        .expect("assembles");
    assert_eq!(way_out(&one[0]).as_deref(), Some("uplink"));
    assert_eq!(way_out(&one[1]).as_deref(), Some("lan"));
    assert_eq!(one[1].networks[0].internet(), Internet::Outbound);
    assert_eq!(
        one[1].exposed_network().map(|n| n.name.value.as_str()),
        None
    );
    assert_eq!(
        one[1].networks[0].inward_subnet().as_deref(),
        Some("192.168.10.0/24")
    );
    let claims = atomos_config::expectations::derive(&one[1]);
    let public = claims
        .iter()
        .find(|claim| claim.id == "networks:way_out/lan")
        .expect("its default route claimed");
    assert_eq!(
        (
            public.origin.file(),
            public.origin.field.as_str(),
            public.origin.line
        ),
        (
            "atomos.project.yaml: ".to_owned(),
            "machines.name",
            Some(24)
        )
    );

    // On both: it says which, and where it says nothing, it is refused.
    let both = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n  - network: \
                guests\n    role: consumer\n    address: dhcp\n";
    let Err(ConfigError::Invalid(several)) = routed(both) else {
        panic!("two ways out, none named");
    };
    assert_eq!(several.field, "networks.way_out");
    assert!(
        several.found.contains("lan and guests"),
        "{}",
        several.found
    );
    let named = routed(&both.replace(
        "    address: dhcp\n  - network: guests",
        "    address: dhcp\n    way_out: true\n  - network: guests",
    ))
    .expect("its way out named");
    assert_eq!(way_out(&named[1]).as_deref(), Some("lan"));
    let claims = atomos_config::expectations::derive(&named[1]);
    let public = claims
        .iter()
        .find(|claim| claim.id == "networks:way_out/lan")
        .expect("its default route claimed");
    assert_eq!(
        (
            public.origin.file(),
            public.origin.field.as_str(),
            public.origin.line
        ),
        (String::new(), "networks.way_out", Some(5)),
        "said at its own line, of the field written there"
    );

    // Where the project knows it, it is not said.
    let Err(ConfigError::Invalid(twice)) = routed(
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    way_out: true\n",
    ) else {
        panic!("a way out said twice");
    };
    assert!(twice.problem.contains("already knows"), "{}", twice.problem);
}

#[test]
fn a_way_out_is_never_said_beside_one_or_on_one_that_cannot_be_it() {
    // Nor beside the network the internet is behind that it is on: its
    // own way out.
    let Err(ConfigError::Invalid(beside)) = routed(
        "networks:\n  - network: uplink\n    role: consumer\n    address: dhcp\n  - network: lan\n    \
         role: consumer\n    address: dhcp\n    way_out: true\n  - network: guests\n    role: \
         consumer\n    address: dhcp\n",
    ) else {
        panic!("a way out beside a network the internet is behind");
    };
    assert!(
        beside.found.contains("where \"uplink\" is its one way out"),
        "{}",
        beside.found
    );
    // And never on a network it provides, or on one the internet is behind.
    for (desk, why) in [
        (
            "networks:\n  - network: lab\n    role: provider\n    way_out: true\n",
            "provides it",
        ),
        (
            "networks:\n  - network: uplink\n    role: consumer\n    address: dhcp\n    way_out: \
             true\n",
            "the internet reaches into the network already",
        ),
        (
            "networks:\n  - network: home\n    role: consumer\n    address: dhcp\n    way_out: \
             true\n",
            "the internet is behind the network already",
        ),
    ] {
        let refused = match routed(desk) {
            Err(ConfigError::Invalid(invalid)) => *invalid,
            other => panic!("{desk}: refused, not {other:?}"),
        };
        assert_eq!(refused.field, "networks.way_out", "{desk}");
        assert!(refused.remedy.contains(why), "{desk}: {}", refused.remedy);
    }
}

#[test]
fn a_class_s_devices_are_named_by_their_machine_ids() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let kiosk = &machines[3];
    // Written with a mark for each digit its devices fill at boot (Q-273),
    // from its entry's `instances`.
    assert_eq!(kiosk.hostname_or_default(), "kiosk-????????");
    assert_eq!(kiosk.device_of(), Some("kiosk"));
    assert_eq!(machines[2].device_of(), None);
    let named = kiosk
        .from_the_project
        .iter()
        .find(|owned| owned.field == "system.hostname")
        .expect("the project's");
    assert_eq!((named.written, named.at.line), ("machines.instances", 22));
    // Claimed as the device has it: the class's name and its ID's digits.
    let asked: Vec<(String, String)> = atomos_config::expectations::derive(kiosk)
        .into_iter()
        .filter(|claim| claim.id.starts_with("system:hostname/") || claim.id == "system:fqdn")
        .map(|claim| {
            let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
                panic!("a command: {:?}", claim.check);
            };
            (claim.id, argv.last().cloned().unwrap_or_default())
        })
        .collect();
    let device = "\"kiosk-$(cut -c1-8 /etc/machine-id)";
    assert_eq!(
        asked,
        [
            (
                "system:hostname/file".to_owned(),
                format!("test \"$(cat /etc/hostname)\" = {device}\"")
            ),
            (
                "system:hostname/live".to_owned(),
                format!("test \"$(hostname)\" = {device}\"")
            ),
            (
                "system:fqdn".to_owned(),
                format!("test \"$(hostname -f)\" = {device}.office.example.com\"")
            ),
        ]
    );
}

#[test]
fn a_class_s_file_is_refused_a_card_s_hardware_address() {
    let card = "networks:\n  - network: lan\n    role: consumer\n    port: \"52:54:00:00:36:01\"\n    \
                tagged: false\n";
    let refused = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", card),
    ])
    .expect_err("one device's card");
    assert!(
        refused
            .to_string()
            .contains("a card's hardware address on a class"),
        "{refused}"
    );
    // A slot every device of the class has.
    office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        (
            "kiosk",
            &card.replace("\"52:54:00:00:36:01\"", "pci-0000:00:10.0"),
        ),
    ])
    .expect("a slot");
}

#[test]
fn a_project_s_test_is_its_machine_s_said_of_the_project_file() {
    let machines = office_testing(
        "tests:\n  - name: no-telnet\n    on: gw\n    port: tcp/23\n    from: lan\n    not: \
         true\n",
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
            claim.origin.field.as_str(),
            claim.origin.line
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
    use atomos_config::expectations::{Breaker, Check};

    let machines = office_testing(
        "tests:\n  - name: gw-answers\n    on: gw\n    port: tcp/443\n    machine: desk\n  - \
         name: files-named\n    resolves: files.office.example.com\n    address: \
         192.168.10.5\n    machine: desk\n  - name: wiki-trusted\n    tls: \
         wiki.office.example.com\n    machine: desk\n  - name: wiki-answers\n    http: \
         https://wiki.office.example.com:8443/status?full#top\n    status: 204\n    machine: \
         desk\n",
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
        (
            port.origin.file(),
            port.origin.field.as_str(),
            port.origin.line
        ),
        ("atomos.project.yaml: ".to_owned(), "tests.port", Some(26))
    );
    assert_eq!(
        asked("tests:gw-answers"),
        ["gw.office.example.com", "443", "10", "0"]
    );
    let Breaker::Commands { breaks, .. } = &port.breaker else {
        panic!("broken by commands: {:?}", port.breaker);
    };
    assert!(breaks.contains("tcp dport 443 drop"), "{breaks}");
    assert_eq!(
        asked("tests:files-named"),
        ["files.office.example.com", "192.168.10.5", "10", "0"]
    );
    assert_eq!(
        asked("tests:wiki-trusted"),
        [
            "wiki.office.example.com",
            "443",
            "10",
            "0",
            "/etc/ssl/certs/ca-certificates.crt"
        ]
    );
    assert_eq!(
        asked("tests:wiki-answers"),
        [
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
    use atomos_config::expectations::{Breaker, Check};

    let machines = office_testing(
        "tests:\n  - name: no-telnet\n    on: gw\n    port: tcp/23\n    machine: desk\n    not: \
         true\n  - name: no-files\n    resolves: files.office.example.com\n    machine: desk\n    \
         not: true\n  - name: not-there\n    resolves: files.office.example.com\n    address: \
         192.168.10.9\n    machine: desk\n    not: true\n  - name: untrusted\n    tls: \
         wiki.office.example.com\n    machine: desk\n    not: true\n  - name: queried\n    http: \
         https://wiki.office.example.com?full\n    machine: desk\n",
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
        let Breaker::Commands { breaks, .. } = &claim(id).breaker else {
            panic!("{id}: {:?}", claim(id).breaker);
        };
        assert!(breaks.contains(at), "{id}: {breaks}");
    }
    // A certificate not to be trusted: none the test could make trusted.
    assert!(
        matches!(claim("tests:untrusted").breaker, Breaker::Unbreakable(..)),
        "{:?}",
        claim("tests:untrusted").breaker
    );
    // A page asked by its query alone is asked at the root.
    assert_eq!(asked("tests:queried")[2], "/?full");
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
            &format!("tests:\n  - name: t\n    machine: desk\n{test}"),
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
        "tests:\n  - name: t\n    machine: desk\n    on: gw\n    port: tcp/22\n",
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

/// A project of two sites, each a router running its site's network, with
/// `links` at its end; `berlin` and `hamburg` the routers' files.
fn two_sites(
    links: &str,
    berlin: &str,
    hamburg: &str,
) -> Result<Vec<atomos_config::Config>, ConfigError> {
    two_sites_and("", links, berlin, hamburg)
}

/// [`two_sites`], `on_lan_ber` written under the network `lan-ber`.
fn two_sites_and(
    on_lan_ber: &str,
    links: &str,
    berlin: &str,
    hamburg: &str,
) -> Result<Vec<atomos_config::Config>, ConfigError> {
    let source = format!(
        "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
  - name: hamburg
    timezone: Europe/Berlin
networks:
  - name: uplink-ber
    internet: exposed
  - name: uplink-ham
    internet: exposed
  - name: lan-ber
    range: 192.168.10.0/24
    vlan: 10
{on_lan_ber}  - name: lan-ham
    range: 192.168.20.0/24
    vlan: 20
machines:
  - name: gw-berlin
    site: berlin
    instances: one
  - name: gw-hamburg
    site: hamburg
    instances: one
  - name: desk
    site: berlin
    instances: many
{links}"
    );
    let project = project::read("atomos.project.yaml", &source)?;
    let files = [
        berlin,
        hamburg,
        "networks:\n  - network: lan-ber\n    role: consumer\n",
    ];
    let read = project
        .machines
        .iter()
        .zip(files)
        .map(|(entry, text)| {
            let file = entry.file();
            let machine = project::machine(&file, text, entry).expect("the machine reads");
            (entry, file, machine)
        })
        .collect();
    Ok(
        project::assemble_every(&project, "atomos.project.yaml", read)?
            .into_iter()
            .map(|(_, _, config)| config)
            .collect(),
    )
}

/// A site's router: its network, and the internet by `uplink`, at `address`.
fn router(lan: &str, uplink: &str, address: &str) -> String {
    format!(
        "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
         consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
         unlock: passphrase\n"
    )
}

const LINKED: &str = "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n";

#[test]
fn each_end_of_a_link_carries_its_half_and_the_other_end_is_its_peer() {
    use atomos_config::project::{LinkEnd, LinkPeer};

    let machines = two_sites(
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    )
    .expect("the sites assemble");
    // Berlin is reached nowhere: it dials Hamburg's fixed address and keeps
    // the way open; Hamburg answers what Berlin sends.
    assert_eq!(
        machines[0].links,
        [LinkEnd {
            name: "ber-ham".to_owned(),
            entered: atomos_config::error::Location {
                line: 30,
                column: 11
            },
            entry: "wireguard_ber-ham_gw-berlin".to_owned(),
            address: "192.168.10.1/32".to_owned(),
            port: 51_820,
            port_at: None,
            sends: vec!["lan-ber".to_owned()],
            keepalive: true,
            peer: LinkPeer {
                name: "gw-hamburg".to_owned(),
                // Where `between` names it: the project file's line 31.
                named: atomos_config::error::Location {
                    line: 31,
                    column: 26
                },
                address: "192.168.20.1".to_owned(),
                endpoint: Some("198.51.100.20:51820".to_owned()),
                carries: vec!["192.168.20.0/24".to_owned()],
                key: None,
            },
        }]
    );
    let hamburg = &machines[1].links[0];
    assert_eq!(
        (
            hamburg.entry.as_str(),
            hamburg.address.as_str(),
            hamburg.keepalive,
            hamburg.peer.endpoint.as_deref(),
            hamburg.peer.carries.as_slice()
        ),
        (
            "wireguard_ber-ham_gw-hamburg",
            "192.168.20.1/32",
            false,
            None,
            ["192.168.10.0/24".to_owned()].as_slice()
        )
    );
    assert!(machines[2].links.is_empty(), "the desk is no end");
}

#[test]
fn each_end_of_a_link_claims_its_tunnel_and_that_it_carries_the_other_site() {
    use atomos_config::expectations::Check;

    let mut machines = two_sites(
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    )
    .expect("the sites assemble");
    let claims = atomos_config::expectations::derive(&machines[0]);
    let ids: Vec<&str> = claims
        .iter()
        .filter(|claim| claim.id.starts_with("links:"))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "links:listens/ber-ham",
            "links:keyed/ber-ham",
            "links:peer/ber-ham",
            "links:routed/ber-ham",
            "links:loose/ber-ham",
            "links:carries/ber-ham",
        ]
    );
    let carries = claims
        .iter()
        .find(|claim| claim.id == "links:carries/ber-ham")
        .expect("the claim");
    // From this end's address there to the other end's, said of the link's
    // line in the project file.
    assert_eq!(
        carries.check,
        Check::CommandSucceeds {
            argv: [
                "ping",
                "-c",
                "1",
                "-W",
                "3",
                "-I",
                "192.168.10.1",
                "192.168.20.1"
            ]
            .map(str::to_owned)
            .to_vec()
        }
    );
    assert_eq!(
        (
            carries.origin.file(),
            carries.origin.field.as_str(),
            carries.origin.line
        ),
        ("atomos.project.yaml: ".to_owned(), "links.name", Some(30))
    );
    // And the key the end's vault is to hold, of the same line.
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "vault:holds/wireguard_ber-ham_gw-berlin"),
        "{:?}",
        claims.iter().map(|claim| &claim.id).collect::<Vec<_>>()
    );
    // The tunnel is moved for a moment to a port nothing else of the
    // machine's answers on: past an access's, the next free one.
    machines[0].wireguard =
        serde_saphyr::from_str("- network: lan-ber\n  port: 51821\n  peers: []\n").expect("one");
    let claims = atomos_config::expectations::derive(&machines[0]);
    let listens = claims
        .iter()
        .find(|claim| claim.id == "links:listens/ber-ham")
        .expect("the claim");
    let atomos_config::expectations::Breaker::Commands { breaks, .. } = &listens.breaker else {
        panic!("{listens:?}");
    };
    assert_eq!(breaks, "wg set 'ber-ham' listen-port 51822");
}

#[test]
fn a_link_s_port_and_its_other_end_are_claimed_of_their_own_lines() {
    let sites = |links: &str| {
        two_sites(
            links,
            &router("lan-ber", "uplink-ber", "dhcp"),
            &router(
                "lan-ham",
                "uplink-ham",
                "198.51.100.20/24\n    gateway: 198.51.100.1",
            ),
        )
        .expect("the sites assemble")
    };
    let claims = atomos_config::expectations::derive(&sites(LINKED)[0]);
    // The other end let in and routed to, of where `between` names it; the
    // port, of the link's `port` -- written nowhere, so WireGuard's own.
    for id in ["links:peer/ber-ham", "links:routed/ber-ham"] {
        assert_eq!(
            origin(&claims, id),
            project_file("links.between", Some(31)),
            "{id}"
        );
    }
    assert_eq!(
        origin(&claims, "links:listens/ber-ham"),
        project_file("links.port", None)
    );
    // Written, the port is said of its line, on both ends.
    let ported = sites(&format!("{LINKED}    port: 51900\n"));
    for machine in &ported[..2] {
        assert_eq!(
            origin(
                &atomos_config::expectations::derive(machine),
                "links:listens/ber-ham"
            ),
            project_file("links.port", Some(32)),
            "{}",
            machine.name.value
        );
    }
}

#[test]
fn a_link_is_refused_at_its_line_where_it_cannot_be_one() {
    let (berlin, hamburg) = (
        router("lan-ber", "uplink-ber", "dhcp"),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    );
    let refused = |links: &str, berlin: &str, hamburg: &str| {
        let said = two_sites(links, berlin, hamburg)
            .expect_err("refused")
            .to_string();
        assert!(said.contains("atomos.project.yaml"), "{said}");
        said
    };
    for (links, said) in [
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin]\n",
            "a link that is not between two",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-munich]\n",
            "a machine the project does not have",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, desk]\n",
            "a class at the end of a link",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-berlin]\n",
            "a machine linked to itself",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n  - name: \
             ham-ber\n    between: [gw-hamburg, gw-berlin]\n",
            "the same two machines linked twice",
        ),
        (
            "links:\n  - name: lan-ber\n    between: [gw-berlin, gw-hamburg]\n",
            "the same network or link name twice",
        ),
        (
            "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n    port: 0\n",
            "no port",
        ),
    ] {
        let refusal = refused(links, &berlin, &hamburg);
        assert!(refusal.contains(said), "{links}: {refusal}");
    }
    // Neither end reached; an end on no public network, or running none.
    let unreached = refused(LINKED, &berlin, &router("lan-ham", "uplink-ham", "dhcp"));
    assert!(
        unreached.contains("a link neither end of which is reached"),
        "{unreached}"
    );
    let inside = refused(
        LINKED,
        &berlin,
        "networks:\n  - network: lan-ham\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    assert!(
        inside.contains("an end of a link on no network the internet reaches into"),
        "{inside}"
    );
    let running_none = refused(
        LINKED,
        &berlin,
        "networks:\n  - network: uplink-ham\n    role: consumer\n    address: \
         198.51.100.20/24\n    gateway: 198.51.100.1\nvault:\n  unlock: passphrase\n",
    );
    assert!(
        running_none.contains("an end of a link that runs no network"),
        "{running_none}"
    );
    // Its key is a secret of its vault's, which a machine with none has
    // nowhere to keep.
    let unvaulted = refused(
        LINKED,
        &berlin,
        &router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        )
        .replace("vault:\n  unlock: passphrase\n", ""),
    );
    assert!(
        unvaulted.contains("wireguard_ber-ham_gw-hamburg") && unvaulted.contains("vault"),
        "{unvaulted}"
    );
}

#[test]
fn a_link_is_refused_on_a_port_an_access_of_its_end_answers_on() {
    let (berlin, hamburg) = (
        router("lan-ber", "uplink-ber", "dhcp"),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    );
    // One port answers one tunnel: not the link's and an access's of its
    // end at once.
    let shared = two_sites_and(
        "    wireguard:\n      peers:\n        - name: phone\n          address: \
         192.168.10.201\n          key: generate\n",
        LINKED,
        &berlin,
        &hamburg,
    )
    .expect_err("refused")
    .to_string();
    assert!(
        shared.contains("a link on a port an access of its end answers on")
            && shared.contains("51820, which gw-berlin answers the access to lan-ber on"),
        "{shared}"
    );
}

#[test]
fn a_class_s_device_claims_to_be_told_apart_from_another_of_its_class() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    let apart = |machine: &atomos_config::Config| -> Vec<atomos_config::expectations::Expectation> {
        atomos_config::expectations::derive(machine)
            .into_iter()
            .filter(|claim| claim.id.starts_with("networks:apart/"))
            .collect()
    };
    // On the network the router runs, asked from it, said of the line that
    // makes the kiosk a class.
    let kiosk = apart(&machines[3]);
    assert_eq!(kiosk.len(), 1);
    assert_eq!(kiosk[0].id, "networks:apart/lan");
    assert_eq!(
        (kiosk[0].origin.field.as_str(), kiosk[0].origin.line),
        ("machines.instances", Some(22))
    );
    assert_eq!(
        kiosk[0].check,
        atomos_config::expectations::Check::Apart {
            network: "lan".to_owned()
        }
    );
    // A single machine is one: there is no other to be told apart from.
    assert_eq!(apart(&machines[2]), Vec::new());
    // Nor a device on a network nobody of the project runs, which the test
    // stands for itself, handing its one address to whoever asks.
    let out = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        (
            "kiosk",
            "networks:\n  - network: lan\n    role: consumer\n  - network: uplink\n    role: consumer\n",
        ),
    ])
    .expect("the office assembles");
    assert_eq!(apart(&out[3]), Vec::new());
}

#[test]
fn a_class_s_name_leaves_room_for_its_devices_digits() {
    let name = "k".repeat(55);
    let source = format!(
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: {name}\n    instances: many\n"
    );
    let refused = project::read("atomos.project.yaml", &source).expect_err("too long");
    assert!(
        refused.to_string().contains("eight digits of its own"),
        "{refused}"
    );
    // As a single machine's, it is a name.
    project::read(
        "atomos.project.yaml",
        &source.replace("instances: many", "instances: one"),
    )
    .expect("a single machine's name of 55");
}

#[test]
fn a_machine_on_two_of_a_router_s_networks_asks_its_name_of_it_once() {
    // dnsmasq gives a name to one lease, the last asked for: the desk's name
    // is answered with its address on whichever of the two that is.
    let machines = routed(
        "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    way_out: true\n  \
         - network: guests\n    role: consumer\n    address: dhcp\n",
    )
    .expect("assembles");
    let named: Vec<(String, String)> = atomos_config::expectations::derive(&machines[1])
        .into_iter()
        .filter(|claim| claim.id.starts_with("networks:named/"))
        .map(|claim| {
            let atomos_config::expectations::Check::CommandSucceeds { argv } = claim.check else {
                panic!("a command: {:?}", claim.check);
            };
            (claim.id, argv.last().cloned().unwrap_or_default())
        })
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(named[0].0, "networks:named/lan");
    assert!(
        named[0].1.contains("echo 'nameserver 192.168.10.1' > ")
            && named[0].1.contains("for d in 'lan' 'guests';"),
        "{named:?}"
    );
}

#[test]
fn a_machine_asks_its_own_name_of_the_network_another_runs() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // Every machine on `lan` but the router, which answers it -- a class's
    // device by the lease its own name is on -- and `uplink` is nobody's in
    // the project.
    let named: Vec<(&str, Vec<String>)> = machines
        .iter()
        .map(|machine| {
            (
                machine.name.value.as_str(),
                atomos_config::expectations::derive(machine)
                    .into_iter()
                    .filter(|claim| claim.id.starts_with("networks:named/"))
                    .map(|claim| claim.id)
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            ("gw", vec![]),
            ("files", vec!["networks:named/lan".to_owned()]),
            ("desk", vec!["networks:named/lan".to_owned()]),
            ("kiosk", vec!["networks:named/lan".to_owned()]),
        ]
    );
    let claim = atomos_config::expectations::derive(&machines[2])
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("the desk's claim");
    // Said of the router's entry, which answers it.
    assert_eq!(
        (
            claim.origin.file(),
            claim.origin.field.as_str(),
            claim.origin.line
        ),
        (
            "atomos.project.yaml: ".to_owned(),
            "machines.name",
            Some(15)
        )
    );
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a command: {:?}", claim.check);
    };
    // Asked of the router's address on `lan`, the network's resolver.
    let asked = argv.last().expect("a script");
    assert!(
        asked.contains("echo 'nameserver 192.168.10.1' > ")
            && asked.contains("ahostsv4 'desk.office.example.com'")
            && asked.contains("for d in 'lan';"),
        "{argv:?}"
    );
    // A class's device asks by the name it made itself at boot.
    let kiosk = atomos_config::expectations::derive(&machines[3])
        .into_iter()
        .find(|claim| claim.id == "networks:named/lan")
        .expect("the kiosk's claim");
    let atomos_config::expectations::Check::CommandSucceeds { argv } = &kiosk.check else {
        panic!("a command: {:?}", kiosk.check);
    };
    assert!(
        argv.last()
            .is_some_and(|asked| asked.contains("ahostsv4 \"$(hostname)\" |")),
        "{argv:?}"
    );
}

/// What a project was refused for, where it was a contradiction.
fn contradicted<T: std::fmt::Debug>(
    result: Result<T, ConfigError>,
) -> atomos_config::error::Contradiction {
    match result {
        Err(ConfigError::Contradiction(contradiction)) => *contradiction,
        other => panic!("expected a contradiction, got {other:?}"),
    }
}

/// [`PROJECT`] with `network` declared after its others.
fn with_a_network(network: &str) -> Result<project::Project, ConfigError> {
    project::read(
        "atomos.project.yaml",
        &PROJECT.replacen("machines:\n", &format!("{network}machines:\n"), 1),
    )
}

/// A machine's file that puts it on `lan` at `address`.
fn on_lan(address: &str) -> String {
    format!("networks:\n  - network: lan\n    role: consumer\n    address: {address}\n")
}

#[test]
fn two_networks_whose_ranges_overlap_are_refused_across_the_project() {
    let refused = contradicted(with_a_network(
        "  - name: guests\n    range: 192.168.10.128/25\n    vlan: 20\n",
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.problem,
        "the networks \"lan\" and \"guests\" cover the same addresses"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.range", 15)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.range", 10)
    );
    assert!(refused.remedy.contains("a range of its own"), "{refused}");
    // The wider range written second holds the first as well.
    let wider = contradicted(with_a_network(
        "  - name: guests\n    range: 192.168.0.0/16\n    vlan: 20\n",
    ));
    assert_eq!(wider.primary.location.line, 15, "{wider}");
    // Two sites' networks, linked: the tunnel between them routes by address.
    let linked = contradicted(two_sites_and(
        "  - name: lab-ham\n    range: 192.168.10.0/24\n    vlan: 30\n",
        LINKED,
        &router("lan-ber", "uplink-ber", "dhcp"),
        &router("lan-ham", "uplink-ham", "dhcp"),
    ));
    assert_eq!(
        linked.problem,
        "the networks \"lan-ber\" and \"lab-ham\" cover the same addresses"
    );
    // Next to it, a range apart.
    with_a_network("  - name: guests\n    range: 192.168.11.0/24\n    vlan: 20\n")
        .expect("a range apart");
}

#[test]
fn one_subdomain_on_two_networks_is_refused_across_the_project() {
    let refused = contradicted(with_a_network(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    subdomain: lan\n",
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.problem,
        "two networks answer under \"lan\": \"lan\" and \"guests\""
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.subdomain", 17)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.subdomain", 12)
    );
    assert!(
        refused.remedy.contains("a subdomain of its own"),
        "{refused}"
    );
    // Next to it, a subdomain of its own.
    with_a_network(
        "  - name: guests\n    range: 192.168.20.0/24\n    vlan: 20\n    subdomain: guests\n",
    )
    .expect("a subdomain apart");
}

#[test]
fn two_machines_at_one_fixed_address_are_refused_naming_both_files() {
    let desk_at = |address: &str| {
        office(&[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", &on_lan(address)),
            ("kiosk", KIOSK),
        ])
    };
    let refused = contradicted(desk_at("192.168.10.5"));
    assert_eq!(refused.path, "desk.atomos.yaml");
    assert_eq!(
        refused.problem,
        "192.168.10.5 is the address of two hosts on \"lan\": the machine files and the \
         machine desk"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.address", 4)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("files.atomos.yaml: networks.address", 4)
    );
    assert!(
        refused.remedy.contains("an address of its own"),
        "{refused}"
    );
    // Next to it, the next host.
    desk_at("192.168.10.6").expect("an address of its own");
}

#[test]
fn a_machine_at_its_provider_s_address_is_refused_naming_both() {
    let files_at = |router: &str, address: &str| {
        office(&[
            ("gw", router),
            ("files", &on_lan(address)),
            ("desk", DESK),
            ("kiosk", KIOSK),
        ])
    };
    // The provider's address derived, the range's first host: said of the
    // project's line it is derived from.
    let refused = contradicted(files_at(ROUTER, "192.168.10.1"));
    assert_eq!(refused.path, "files.atomos.yaml");
    assert_eq!(
        refused.problem,
        "192.168.10.1 is the address of two hosts on \"lan\": the provider gw and the machine \
         files"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.address", 4)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("atomos.project.yaml: networks.range", 10)
    );
    assert!(
        refused.related[0].note.contains("gw provides \"lan\""),
        "{refused}"
    );
    assert!(
        refused.remedy.contains("the gateway, resolver and clock"),
        "{refused}"
    );
    // The provider's address written in its own file.
    let written = ROUTER.replacen(
        "    role: provider\n",
        "    role: provider\n    address: 192.168.10.254\n",
        1,
    );
    let refused = contradicted(files_at(&written, "192.168.10.254"));
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("gw.atomos.yaml: networks.address", 4)
    );
    assert!(
        refused.related[0]
            .note
            .contains("gw provides \"lan\" at it"),
        "{refused}"
    );
    // Next to it: the first host is free where the provider writes another.
    files_at(&written, "192.168.10.1").expect("the first host is nobody's");
}

#[test]
fn a_fixed_address_in_the_run_its_provider_hands_out_is_refused() {
    let desk_at = |address: &str| {
        office(&[
            ("gw", ROUTER),
            ("files", SERVER),
            ("desk", &on_lan(address)),
            ("kiosk", KIOSK),
        ])
    };
    for address in ["192.168.10.100", "192.168.10.150", "192.168.10.200"] {
        let refused = contradicted(desk_at(address));
        assert_eq!(refused.path, "desk.atomos.yaml");
        assert_eq!(
            refused.problem,
            format!(
                "the machine desk holds {address} on \"lan\", in the run of addresses its \
                 provider hands out"
            )
        );
        assert_eq!(
            (
                refused.primary.field.as_str(),
                refused.primary.location.line
            ),
            ("networks.address", 4)
        );
        assert_eq!(
            (
                refused.related[0].field.as_str(),
                refused.related[0].location.line
            ),
            ("atomos.project.yaml: networks.dhcp", 13)
        );
        assert!(
            refused
                .remedy
                .contains("write an address outside 192.168.10.100-192.168.10.200"),
            "{refused}"
        );
    }
    // Next to it, either side of the run.
    for address in ["192.168.10.99", "192.168.10.201"] {
        desk_at(address).expect("outside the run");
    }
}

#[test]
fn a_machine_at_a_tunnel_s_peer_s_address_is_refused_naming_both() {
    let files_at = |address: &str| {
        assembled(
            TUNNELLED,
            &[
                TUNNEL_END,
                &format!(
                    "networks:\n  - network: vpn\n    role: consumer\n    address: {address}\n"
                ),
            ],
        )
    };
    let refused = contradicted(files_at("10.99.0.2"));
    assert_eq!(refused.path, "files.atomos.yaml");
    assert_eq!(
        refused.problem,
        "10.99.0.2 is the address of two hosts on \"vpn\": the WireGuard peer sensor-hall and \
         the machine files"
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.address", 4)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("atomos.project.yaml: networks.wireguard.peers.address", 15)
    );
    assert!(
        refused.remedy.contains("a peer sends from its address"),
        "{refused}"
    );
    // Next to it, the next host.
    files_at("10.99.0.3").expect("an address of its own");
}

/// Two sites, each on a line of a provider that asks for VLAN 7 and with a
/// network on VLAN 10 that its router runs; and `lab`, a machine at Berlin
/// that runs `lab-ber` on `lab_vlan`.
fn two_sites_on_vlans(lab_vlan: u16) -> Result<Vec<atomos_config::Config>, ConfigError> {
    let source = format!(
        "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
  - name: hamburg
    timezone: Europe/Berlin
networks:
  - name: uplink-ber
    internet: exposed
    vlan: 7
  - name: uplink-ham
    internet: exposed
    vlan: 7
  - name: lan-ber
    range: 192.168.10.0/24
    vlan: 10
  - name: lan-ham
    range: 192.168.20.0/24
    vlan: 10
  - name: lab-ber
    range: 192.168.30.0/24
    vlan: {lab_vlan}
machines:
  - name: gw-berlin
    site: berlin
    instances: one
  - name: gw-hamburg
    site: hamburg
    instances: one
  - name: lab
    site: berlin
    instances: one
"
    );
    assembled(
        &source,
        &[
            &router("lan-ber", "uplink-ber", "dhcp"),
            &router("lan-ham", "uplink-ham", "dhcp"),
            &router("lab-ber", "uplink-ber", "dhcp"),
        ],
    )
}

#[test]
fn a_vlan_id_is_one_network_s_among_a_site_s_and_two_sites_may_share_one() {
    // Two sites, each on its own provider's VLAN 7 and with its own VLAN 10:
    // their wires are apart.
    two_sites_on_vlans(30).expect("two sites, each with the same ids");
    // Two networks on one id at one site, run by two of its machines.
    let refused = contradicted(two_sites_on_vlans(10));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        refused.problem,
        "VLAN 10 is two networks' at the site berlin: \"lan-ber\" and \"lab-ber\""
    );
    assert_eq!(
        (
            refused.primary.field.as_str(),
            refused.primary.location.line
        ),
        ("networks.vlan", 23)
    );
    assert_eq!(
        (
            refused.related[0].field.as_str(),
            refused.related[0].location.line
        ),
        ("networks.vlan", 17)
    );
    assert!(
        refused.primary.note.contains("which lab is on")
            && refused.related[0].note.contains("which gw-berlin is on"),
        "{refused}"
    );
    assert!(refused.remedy.contains("another id"), "{refused}");
    // A machine whose entry names no site is at the project's one.
    let lab = ROUTER.replacen("  - network: lan\n", "  - network: lab\n", 1);
    let one_site = |vlan: u16| {
        assembled(
            &PROJECT.replacen(
                "machines:\n",
                &format!(
                    "  - name: lab\n    range: 192.168.30.0/24\n    vlan: {vlan}\nmachines:\n"
                ),
                1,
            ),
            &[ROUTER, &lab, DESK],
        )
    };
    let refused = contradicted(one_site(10));
    assert_eq!(
        refused.problem,
        "VLAN 10 is two networks' at the site berlin: \"lan\" and \"lab\""
    );
    one_site(30).expect("an id of its own");
}

/// What a machine says of its former spellings, as the warnings say it.
fn former_spellings(config: &atomos_config::Config) -> Vec<String> {
    atomos_config::caveats::derive(config)
        .iter()
        .filter(|warning| warning.id() == "former-spelling")
        .map(|warning| warning.text.clone())
        .collect()
}

#[test]
fn a_machine_s_network_named_by_name_is_read_as_its_network() {
    // Q-331: a machine's file names the project's network it is on as
    // `network`; `name`, its former spelling, is read as it.
    let old = machine(
        "desk",
        "networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n",
    )
    .expect("the former spelling reads");
    assert_eq!(
        (
            old.networks[0].name.value.as_str(),
            old.networks[0].name.defined.line()
        ),
        ("lan", 2),
        "at the line it is written on"
    );
    assert_eq!(
        former_spellings(&old),
        [
            "networks.name, line 2: `name: lan` is a former spelling, read as `network: lan`; \
          write that instead"
        ]
    );
    let new = machine("desk", DESK).expect("the spelling it is read as");
    assert_eq!(new.translated, []);
    assert_eq!(former_spellings(&new), Vec::<String>::new());
    // Both, refused as the machine's file is read, naming both lines.
    let project = read();
    let entry = project
        .machines
        .iter()
        .find(|entry| entry.name.value == "desk")
        .expect("an entry");
    let Err(ConfigError::Contradiction(both)) = project::machine(
        "desk.atomos.yaml",
        "networks:\n  - name: lan\n    network: lan\n    role: consumer\n    address: dhcp\n",
        entry,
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
        (("networks.name", 2), ("networks.network", 3))
    );
    // Neither: said at what the entry does write.
    let Err(ConfigError::Invalid(neither)) = project::machine(
        "desk.atomos.yaml",
        "networks:\n  - role: consumer\n    address: dhcp\n",
        entry,
    ) else {
        panic!("a network of no name refused");
    };
    assert_eq!(
        (neither.field.as_str(), neither.location.line),
        ("networks.network", 2)
    );
    // The project's own former spellings and the machine's, each said.
    let project = project::read(
        "atomos.project.yaml",
        &PROJECT.replace("    internet: exposed\n", "    public: true\n"),
    )
    .expect("the former spelling reads");
    let entry = project
        .machines
        .iter()
        .find(|entry| entry.name.value == "desk")
        .expect("an entry");
    let file = entry.file();
    let read = project::machine(
        &file,
        "networks:\n  - name: lan\n    role: consumer\n    address: dhcp\n",
        entry,
    )
    .expect("the machine reads");
    let both = project::assemble(&project, "atomos.project.yaml", entry, read, &file)
        .expect("it assembles");
    assert_eq!(
        both.translated
            .iter()
            .map(|translated| translated.written.as_str())
            .collect::<Vec<_>>(),
        ["public: true", "name: lan"]
    );
}

#[test]
fn a_test_s_from_naming_a_machine_is_read_as_the_machine_that_asks_it() {
    let files = [
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ];
    let asked = |test: &str| office_testing(&format!("tests:\n  - name: t\n{test}"), &files);
    let desk_of = |machines: &[atomos_config::Config]| {
        machines
            .iter()
            .position(|machine| machine.name.value == "desk")
            .expect("the desk")
    };
    // Q-331: `from` named a network or a machine, and a machine is named by
    // `machine` now; `from` naming one of the project's is read as it.
    let old = asked("    from: desk\n    on: gw\n    port: tcp/22\n").expect("the former spelling");
    let desk = &old[desk_of(&old)];
    assert_eq!(
        desk.asks
            .iter()
            .map(|test| (
                test.name.value.as_str(),
                test.machine.as_ref().map(|machine| machine.value.as_str()),
                test.from.is_none()
            ))
            .collect::<Vec<_>>(),
        [("t", Some("desk"), true)],
        "asked by the desk"
    );
    assert_eq!(
        former_spellings(desk),
        [
            "tests.from, line 25: `from: desk` is a former spelling, read as `machine: desk`; \
          write that instead"
        ]
    );
    let new = asked("    machine: desk\n    on: gw\n    port: tcp/22\n").expect("the spelling");
    assert_eq!(new[desk_of(&new)].asks.len(), 1);
    assert_eq!(former_spellings(&new[desk_of(&new)]), Vec::<String>::new());
    // A network is what `from` names, and stays so.
    let prober = asked("    from: lan\n    on: gw\n    port: tcp/22\n").expect("from a network");
    assert!(prober.iter().all(|machine| machine.translated.is_empty()));
    assert_eq!(
        prober[0]
            .tests
            .iter()
            .map(|test| test.from.as_ref().map(|from| from.value.as_str()))
            .collect::<Vec<_>>(),
        [Some("lan")],
        "the router's own test, asked from the network"
    );
    // Both, refused naming both lines.
    let Err(ConfigError::Contradiction(both)) =
        asked("    from: desk\n    machine: desk\n    on: gw\n    port: tcp/22\n")
    else {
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
        (("tests.from", 25), ("tests.machine", 26))
    );
    // A machine the project does not have, and a network beside a machine.
    for (test, field, problem) in [
        (
            "    machine: lan\n    on: gw\n    port: tcp/22\n",
            "tests.machine",
            "a machine the project does not have",
        ),
        (
            "    machine: desk\n    from: lan\n    on: gw\n    port: tcp/22\n",
            "tests.from",
            "a field of a test the prober asks, in one a machine asks",
        ),
    ] {
        let Err(ConfigError::Invalid(refused)) = asked(test) else {
            panic!("{test}: refused");
        };
        assert_eq!(
            (refused.field.as_str(), refused.problem.as_str()),
            (field, problem),
            "{test}"
        );
    }
    // A machine's own test asks on it or from a network: `machine` is the
    // project's.
    let Err(ConfigError::Invalid(own)) = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        (
            "desk",
            &format!("{DESK}tests:\n  - name: t\n    machine: desk\n    file: /etc/hostname\n"),
        ),
        ("kiosk", KIOSK),
    ]) else {
        panic!("a machine that asks, in its own file");
    };
    assert_eq!(
        (own.field.as_str(), own.location.line),
        ("tests.machine", 7)
    );
}

#[test]
fn a_project_test_s_dhcp_by_a_network_s_range_is_read_as_the_run_it_spans() {
    // Q-331: a test's `dhcp` is `any` or a run of addresses; a network's
    // range, in a project's test as in a machine's, is read as its run and
    // said on the machine it is a test of.
    let files = [
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("kiosk", KIOSK),
    ];
    let asked = |dhcp: &str| {
        office_testing(
            &format!("tests:\n  - name: t\n    on: gw\n    dhcp: {dhcp}\n    from: lan\n"),
            &files,
        )
    };
    let old = asked("192.168.10.0/24").expect("the former spelling");
    let gw = old
        .iter()
        .find(|machine| machine.name.value == "gw")
        .expect("the router");
    assert_eq!(
        gw.tests
            .iter()
            .map(|test| test.dhcp.as_ref().map(|within| within.value.as_str()))
            .collect::<Vec<_>>(),
        [Some("192.168.10.0-192.168.10.255")]
    );
    assert_eq!(
        former_spellings(gw),
        [
            "tests.dhcp, line 26: `dhcp: 192.168.10.0/24` is a former spelling, read as `dhcp: \
             192.168.10.0-192.168.10.255`; write that instead"
        ]
    );
    let new = asked("192.168.10.100-192.168.10.200").expect("the spelling");
    assert!(new.iter().all(|machine| machine.translated.is_empty()));
}

#[test]
fn a_machine_and_a_network_of_one_name_are_refused_naming_both() {
    let Err(ConfigError::Contradiction(both)) = project::read(
        "atomos.project.yaml",
        &PROJECT.replace(
            "  - name: desk\n    instances: many\n",
            "  - name: lan\n    instances: many\n",
        ),
    ) else {
        panic!("one name for two things");
    };
    assert_eq!(both.problem, "\"lan\" names a machine and a network");
    assert_eq!(
        (
            (both.primary.field.as_str(), both.primary.location.line),
            (
                both.related[0].field.as_str(),
                both.related[0].location.line
            )
        ),
        (("machines.name", 20), ("networks.name", 9))
    );
}

/// A single machine on `lan` that writes no address there.
const NAMED: &str = "networks:\n  - network: lan\n    role: consumer\n";

/// The router that provides `lan`, in a project without a domain: no clock
/// served over NTS, and so no vault to open.
const LAN_ROUTER: &str = "\
networks:
  - network: lan
    role: provider
  - network: uplink
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
";

/// A project whose router `gw` provides `lan` -- 192.168.10.0/24, handing
/// out .100 to .200 -- beside `lab`, which nobody in it provides, and the
/// single machines `machines` after it, each with its file: entered from
/// line 18 on, two lines each.
fn on_a_provided_lan(machines: &[(&str, &str)]) -> Result<Vec<atomos_config::Config>, ConfigError> {
    let source = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: lab
    range: 10.0.0.0/24
    vlan: 30
machines:
  - name: gw
    instances: one
"
    .to_owned()
        + &single_machines(machines.iter().map(|(name, _)| *name));
    let files: Vec<&str> = std::iter::once(LAN_ROUTER)
        .chain(machines.iter().map(|(_, file)| *file))
        .collect();
    assembled(&source, &files)
}

/// A project's entries of the single machines `names`, two lines each.
fn single_machines<'a>(names: impl Iterator<Item = &'a str>) -> String {
    names
        .flat_map(|name| ["  - name: ", name, "\n    instances: one\n"])
        .collect()
}

/// The machine `name` of `machines`.
fn named<'a>(machines: &'a [atomos_config::Config], name: &str) -> &'a atomos_config::Config {
    machines
        .iter()
        .find(|machine| machine.name.value == name)
        .expect("a machine of that name")
}

/// Its address on `lan`, as assembled.
fn on_lan_at(machine: &atomos_config::Config) -> &str {
    machine
        .networks
        .iter()
        .find(|network| network.name.value == "lan")
        .map(|network| network.address.value.as_str())
        .expect("on lan")
}

/// The decision of `machine` about its address from its name.
fn address_decided(machine: &atomos_config::Config) -> atomos_config::decisions::Decision {
    atomos_config::decisions::derive(machine)
        .into_iter()
        .find(|decision| decision.about == "address")
        .expect("its address decided")
}

#[test]
fn a_single_machine_s_address_is_derived_from_its_name_in_the_range_outside_the_run() {
    let machines = on_a_provided_lan(&[
        ("files", &on_lan("192.168.10.5")),
        ("desk", NAMED),
        ("lamp", NAMED),
    ])
    .expect("the office assembles");
    // The first eight bytes of each name's SHA-256 among the range's 153
    // hosts outside the run: above it, and below it.
    assert_eq!(on_lan_at(named(&machines, "desk")), "192.168.10.252/24");
    assert_eq!(on_lan_at(named(&machines, "lamp")), "192.168.10.77/24");
    for name in ["desk", "lamp"] {
        let address = on_lan_at(named(&machines, name));
        let host: u8 = address
            .trim_start_matches("192.168.10.")
            .trim_end_matches("/24")
            .parse()
            .expect("a host of lan");
        assert!(!(100..=200).contains(&host), "{address} is handed out");
        assert!(![0, 1, 5, 255].contains(&host), "{address} is held");
    }
    // Said of the machine's entry in the project file, whose name it is.
    let desk = named(&machines, "desk");
    assert!(desk.from_the_project.iter().any(|owned| {
        owned.field == "networks.address" && owned.written == "machines.name" && owned.at.line == 20
    }));
    // A machine that writes its address derives none.
    assert!(
        named(&machines, "files")
            .networks
            .iter()
            .all(|network| network.from_the_name.is_none())
    );
    // The build says it.
    let decided = address_decided(desk);
    assert_eq!(decided.decided, "192.168.10.252 on lan, from its name");
    assert_eq!(
        decided.because,
        "desk writes no address on lan, which gw provides: one is derived from its name, among \
         the range's hosts outside the run handed out, and its provider's resolver answers the \
         name with it"
    );
}

#[test]
fn a_derived_address_stays_when_an_unrelated_machine_is_added_or_the_order_changes() {
    let alone =
        on_a_provided_lan(&[("desk", NAMED), ("printer", NAMED)]).expect("the office assembles");
    let again =
        on_a_provided_lan(&[("desk", NAMED), ("printer", NAMED)]).expect("the office assembles");
    // Another machine on lan at an address of its own, another whose name
    // leads elsewhere, one on another network, and the entries in another
    // order.
    let among_more = on_a_provided_lan(&[
        ("nas", NAMED),
        ("printer", NAMED),
        ("files", &on_lan("192.168.10.5")),
        (
            "probe",
            "networks:\n  - network: lab\n    role: consumer\n    address: 10.0.0.9\n",
        ),
        ("desk", NAMED),
    ])
    .expect("the office assembles");
    for name in ["desk", "printer"] {
        let address = on_lan_at(named(&alone, name));
        assert_eq!(on_lan_at(named(&again, name)), address, "{name}");
        assert_eq!(on_lan_at(named(&among_more, name)), address, "{name}");
    }
    assert_eq!(on_lan_at(named(&alone, "printer")), "192.168.10.238/24");
    assert_eq!(on_lan_at(named(&among_more, "nas")), "192.168.10.8/24");
}

#[test]
fn two_names_that_lead_to_one_host_take_the_next_and_the_build_says_which() {
    // `kiosk` and `log` both lead to 192.168.10.216: `kiosk` sorts first and
    // holds it, whichever file is entered first.
    for machines in [
        [("log", NAMED), ("kiosk", NAMED)],
        [("kiosk", NAMED), ("log", NAMED)],
    ] {
        let machines = on_a_provided_lan(&machines).expect("the office assembles");
        assert_eq!(on_lan_at(named(&machines, "kiosk")), "192.168.10.216/24");
        assert_eq!(on_lan_at(named(&machines, "log")), "192.168.10.217/24");
        assert!(
            !address_decided(named(&machines, "kiosk"))
                .because
                .contains("leads to")
        );
        let moved = address_decided(named(&machines, "log"));
        assert_eq!(moved.decided, "192.168.10.217 on lan, from its name");
        assert!(
            moved.because.ends_with(
                "; its name leads to 192.168.10.216, the address derived from the name kiosk, \
                 which sorts first, and it takes the next free host"
            ),
            "{}",
            moved.because
        );
    }
    // A host another machine writes is passed the same way, and said.
    let machines = on_a_provided_lan(&[
        ("files", &on_lan("192.168.10.216")),
        ("kiosk", NAMED),
        ("log", NAMED),
    ])
    .expect("the office assembles");
    assert_eq!(on_lan_at(named(&machines, "kiosk")), "192.168.10.217/24");
    assert_eq!(on_lan_at(named(&machines, "log")), "192.168.10.218/24");
    let moved = address_decided(named(&machines, "kiosk"));
    assert!(
        moved.because.contains(
            "its name leads to 192.168.10.216, the address the machine files writes, and it \
             takes the next free host"
        ),
        "{}",
        moved.because
    );
}

#[test]
fn a_range_with_no_host_left_for_a_name_is_refused() {
    let source = |names: &[&str]| {
        "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 10.0.0.0/30
    vlan: 10
machines:
  - name: gw
    instances: one
"
        .to_owned()
            + &single_machines(names.iter().copied())
    };
    // A /30 has two hosts: the provider's, the first, and one more.
    let one = assembled(&source(&["alpha"]), &[LAN_ROUTER, NAMED]).expect("one host is left");
    assert_eq!(on_lan_at(&one[1]), "10.0.0.2/30");
    let refused = refused(assembled(
        &source(&["beta", "alpha"]),
        &[LAN_ROUTER, NAMED, NAMED],
    ));
    assert_eq!(refused.path, "atomos.project.yaml");
    assert_eq!(
        (refused.field.as_str(), refused.location.line),
        ("networks.range", 9)
    );
    // The names in their order: `alpha` holds the host, `beta` finds none.
    assert_eq!(
        refused.problem,
        "no host of \"lan\" left for beta's address"
    );
    assert!(refused.remedy.contains("a wider range"), "{refused}");
}

#[test]
fn a_class_on_a_provided_network_is_still_handed_its_address_by_dhcp() {
    let machines = office(&[
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", KIOSK),
        ("kiosk", KIOSK),
    ])
    .expect("the office assembles");
    // The same file: the single machine's address derived, the class's
    // handed out.
    assert_eq!(on_lan_at(&machines[2]), "192.168.10.252/24");
    assert_eq!(on_lan_at(&machines[3]), "dhcp");
    assert!(
        machines[3]
            .networks
            .iter()
            .all(|network| network.from_the_name.is_none())
    );
    assert!(
        atomos_config::decisions::derive(&machines[3])
            .iter()
            .all(|decision| decision.about != "address")
    );
}

#[test]
fn an_absent_address_on_a_network_nobody_provides_is_still_refused() {
    let refused = refused(on_a_provided_lan(&[(
        "probe",
        "networks:\n  - network: lab\n    role: consumer\n",
    )]));
    assert_eq!(refused.path, "probe.atomos.yaml");
    assert_eq!(refused.field, "networks.address");
    assert_eq!(
        refused.problem,
        "a machine on a network with no address on it"
    );
    assert!(
        refused.expected.contains(
            "derived from its name only on a network with a range that a machine of \
                       the project provides"
        ),
        "{refused}"
    );
    assert_eq!(refused.found, "no address on \"lab\"");
}

#[test]
fn the_provider_answers_a_derived_address_by_the_machine_s_name() {
    let machines = on_a_provided_lan(&[("files", &on_lan("192.168.10.5")), ("desk", NAMED)])
        .expect("the office assembles");
    let gw = named(&machines, "gw");
    let lan = gw
        .networks
        .iter()
        .find(|network| network.name.value == "lan")
        .expect("gw runs lan");
    let told: Vec<(&str, Option<&str>)> = lan
        .neighbours
        .iter()
        .map(|neighbour| (neighbour.name.as_str(), neighbour.address()))
        .collect();
    assert_eq!(
        told,
        [
            ("files", Some("192.168.10.5")),
            ("desk", Some("192.168.10.252"))
        ]
    );
    // Its resolver answers the name, and the claim is that it does.
    let names = atomos_config::decisions::derive(gw)
        .into_iter()
        .find(|decision| decision.about == "names")
        .expect("the names decided");
    assert_eq!(
        names.decided,
        "on lan: files as 192.168.10.5; desk as 192.168.10.252"
    );
    assert!(
        atomos_config::expectations::derive(gw)
            .iter()
            .any(|claim| claim.id == "networks:answers/lan/desk")
    );
    // And the machine is told whose resolver that is.
    let desk = named(&machines, "desk");
    assert_eq!(
        desk.networks[0]
            .named_by
            .as_ref()
            .map(|by| by.resolver.as_str()),
        Some("192.168.10.1")
    );
}

#[test]
fn a_name_passes_a_tunnel_s_peer_s_address_and_leaves_an_unreadable_one_to_its_check() {
    // `files` leads to 10.99.0.14 on `vpn`, a /24 with no run handed out.
    let files = "networks:\n  - network: vpn\n    role: consumer\n";
    let at_the_peer = TUNNELLED.replace("address: 10.99.0.2", "address: 10.99.0.14");
    let machines = assembled(&at_the_peer, &[TUNNEL_END, files]).expect("the office assembles");
    assert_eq!(machines[1].networks[0].address.value, "10.99.0.15/24");
    let moved = address_decided(&machines[1]);
    assert!(
        moved.because.ends_with(
            "; its name leads to 10.99.0.14, the WireGuard peer sensor-hall's address, and it \
             takes the next free host"
        ),
        "{}",
        moved.because
    );
    // A peer's address that is none holds no host: the name is not moved
    // by it, and the peer's own check refuses it at its line.
    let unreadable = TUNNELLED.replace("address: 10.99.0.2", "address: 10.99.0.x");
    let Err(error) = assembled(&unreadable, &[TUNNEL_END, files]) else {
        panic!("a peer's address that is none");
    };
    let said = error.to_string();
    assert!(said.contains("atomos.project.yaml"), "{said}");
    assert!(said.contains("networks.wireguard.peers.address"), "{said}");
}

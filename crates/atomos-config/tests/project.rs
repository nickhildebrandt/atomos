// SPDX-License-Identifier: Apache-2.0

//! A project read, and each of its machines assembled from its entry, its
//! file and the project's blocks it is on (round 15, the project).

use atomos_config::ConfigError;
use atomos_config::project::{self, Instances};
use atomos_config::schema::Role;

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
    public: true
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
  - name: lan
    role: provider
  - name: uplink
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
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

fn refused(result: Result<atomos_config::Config, ConfigError>) -> atomos_config::error::Invalid {
    match result {
        Err(ConfigError::Invalid(invalid)) => *invalid,
        other => panic!("expected a refusal of one field, got {other:?}"),
    }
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
    assert!(
        gw.networks[1]
            .marked_public()
            .is_some_and(|public| public.value)
    );
}

#[test]
fn a_machine_s_address_on_a_network_with_a_range_takes_the_range_s_prefix() {
    let server = machine(
        "files",
        "networks:\n  - name: lan\n    role: consumer\n    address: 192.168.10.5\n",
    )
    .expect("the server assembles");
    assert_eq!(server.networks[0].address.value, "192.168.10.5/24");
    let written = refused(machine(
        "files",
        "networks:\n  - name: lan\n    role: consumer\n    address: 192.168.10.5/24\n",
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
    let desk = machine("desk", "networks:\n  - name: lan\n    role: consumer\n")
        .expect("a desk assembles");
    assert_eq!(desk.networks[0].address.value, "dhcp");
    let fixed = refused(machine(
        "desk",
        "networks:\n  - name: lan\n    role: consumer\n    address: 192.168.10.9\n",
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
        "networks:\n  - name: dmz\n    role: consumer\n    address: dhcp\n",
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
  - name: lan
    role: provider
  - name: dmz
    role: consumer
    address: 10.0.0.5
dns:
  upstream: [9.9.9.9, 149.112.112.112]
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
    assert_eq!(
        origin("system:timezone/link"),
        (project_file.clone(), "sites.timezone".to_owned(), Some(4))
    );
    assert_eq!(
        origin("identity:image_id"),
        (project_file, "machines.name".to_owned(), Some(12))
    );
    let wire = atomos_config::expectations::wire::write(&claims);
    assert!(
        wire.contains("\tatomos.project.yaml: sites.timezone:4\t"),
        "{wire}"
    );
}

// SPDX-License-Identifier: Apache-2.0

//! A project read, and each of its machines assembled from its entry, its
//! file and the project's blocks it is on (round 15, the project).

// The crate's shared helpers (section 5d rule 30), one directory up from
// this target's own.
#[path = "../common/mod.rs"]
mod common;

mod addresses;
mod classes;
mod dns;
mod links;
mod machines;
mod neighbours;
mod networks;
mod operator_tests;
mod pushed;
mod routes;
mod wireguard;

use atomos_config::error::Error;
use atomos_config::project;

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
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// The machine `name` of [`PROJECT`], read from `source`, beside its
/// router `gw`, [`ROUTER`] -- which provides `lan` -- and the rest of the
/// project's machines, each of whose files is empty.
fn of_the_office(name: &str, source: &str) -> Result<atomos_config::schema::Config, Error> {
    let project = read();
    let mut files = Vec::new();
    for entry in &project.machines {
        let text = match entry.name.value.as_str() {
            found if found == name => source,
            "gw" => ROUTER,
            _ => "",
        };
        files.push((entry, entry.file(), project::machine(&entry.file(), text)?));
    }
    Ok(project::assemble_every(&project, project::FILE, files)?
        .into_iter()
        .find_map(|(entry, _, config)| (entry.name.value == name).then_some(config))
        .unwrap_or_else(|| panic!("the office has no machine called {name:?}")))
}

fn read() -> project::Project {
    project::read("atomos.project.yaml", PROJECT).expect("the project reads")
}

fn refused<T: std::fmt::Debug>(result: Result<T, Error>) -> atomos_config::error::Invalid {
    match result {
        Err(Error::Invalid(invalid)) => *invalid,
        other => panic!("expected a refusal of one field, got {other:?}"),
    }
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
fn office(files: &[(&str, &str)]) -> Result<Vec<atomos_config::schema::Config>, Error> {
    office_testing("", files)
}

/// [`office`], its project file ending in `tests`.
fn office_testing(
    tests: &str,
    files: &[(&str, &str)],
) -> Result<Vec<atomos_config::schema::Config>, Error> {
    office_of(&(OFFICE.to_owned() + tests), files)
}

/// The project file of [`office`].
const OFFICE: &str = "\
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
";

/// Every machine of the project `source` -- [`OFFICE`], or one written
/// after it -- each machine's file by its name.
fn office_of(
    source: &str,
    files: &[(&str, &str)],
) -> Result<Vec<atomos_config::schema::Config>, Error> {
    let project = project::read("atomos.project.yaml", source)?;
    let read = project
        .machines
        .iter()
        .map(|entry| {
            let file = entry.file();
            let (_, text) = files
                .iter()
                .find(|(name, _)| *name == entry.name.value)
                .expect("a file for every machine");
            let machine = project::machine(&file, text).expect("the machine reads");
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

/// A single machine on `lan` handed its address by DHCP, which it writes:
/// absent, one is derived from its name.
const DESK: &str = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n";

/// [`DESK`], its socket named by its hardware address -- which the router
/// binds its name to (decision 0076).
const BOUND_DESK: &str = "networks:\n  - network: lan\n    role: consumer\n    address: dhcp\n    \
                          socket: \"52:54:00:00:32:01\"\n    tagged: false\n";

const KIOSK: &str = "networks:\n  - network: lan\n    role: consumer\n";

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
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// Every machine of the project `source`, each read from its text in
/// `files` in the order the project lists them, and assembled together as
/// `atomos validate` assembles them.
fn assembled(source: &str, files: &[&str]) -> Result<Vec<atomos_config::schema::Config>, Error> {
    let project = project::read("atomos.project.yaml", source)?;
    let read = project
        .machines
        .iter()
        .zip(files)
        .map(|(entry, text)| {
            let machine = project::machine(&entry.file(), text)?;
            Ok((entry, entry.file(), machine))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(
        project::assemble_every(&project, "atomos.project.yaml", read)?
            .into_iter()
            .map(|(_, _, config)| config)
            .collect(),
    )
}

/// A router that routes `lan` and `guests` to `uplink`, and a desk on what
/// `desk` says (Q-272).
fn routed(desk: &str) -> Result<Vec<atomos_config::schema::Config>, Error> {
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
    dhcp: 192.168.10.100-192.168.10.200
  - name: guests
    range: 192.168.20.0/24
    vlan: 20
    dhcp: 192.168.20.100-192.168.20.200
  - name: lab
    range: 10.0.0.0/24
    vlan: 30
    internet: none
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
  - network: lan
    role: provider
  - network: guests
    role: provider
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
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
            let machine = project::machine(&entry.file(), text)?;
            Ok((entry, entry.file(), machine))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    project::assemble_every(&office, "atomos.project.yaml", read)
        .map(|machines| machines.into_iter().map(|(_, _, config)| config).collect())
}

/// [`two_sites`], `on_lan_ber` written under the network `lan-ber`.
fn two_sites_and(
    on_lan_ber: &str,
    links: &str,
    berlin: &str,
    hamburg: &str,
) -> Result<Vec<atomos_config::schema::Config>, Error> {
    assembled(
        &two_sites_project(on_lan_ber, links),
        &[berlin, hamburg, BERLIN_DESK],
    )
}

/// The project file of [`two_sites_and`]: two sites, each with its way out
/// and its network, a router at each and a class of desks in Berlin, and
/// `links` after.
fn two_sites_project(on_lan_ber: &str, links: &str) -> String {
    format!(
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
    dhcp: 192.168.10.100-192.168.10.199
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
    )
}

/// The desks of [`two_sites_and`], on Berlin's network.
const BERLIN_DESK: &str = "networks:\n  - network: lan-ber\n    role: consumer\n";

/// A site's router: its network, and the internet by `uplink`, at `address`.
fn router(lan: &str, uplink: &str, address: &str) -> String {
    format!(
        "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
         consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
         unlock: passphrase\n"
    )
}

const LINKED: &str = "links:\n  - name: ber-ham\n    between: [gw-berlin, gw-hamburg]\n";

/// A machine's file that puts it on `lan` at `address`.
fn on_lan(address: &str) -> String {
    format!("networks:\n  - network: lan\n    role: consumer\n    address: {address}\n")
}

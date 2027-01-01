// SPDX-License-Identifier: Apache-2.0

//! A machine of a project, assembled as `atomos validate` assembles it --
//! the one way a machine is read: from its file and its project's, in the
//! language a person writes (Q-271) -- with every choice a test leaves out
//! written as atomos recommends it ([`atomos_config::recommended`]).

use std::path::Path;

use atomos_config::error::Error;
use atomos_config::schema::Config;

/// What the tests' machine is called.
pub(crate) const NAME: &str = "gw";
/// The tests' machine's file.
pub(crate) const FILE: &str = "gw.atomos.yaml";

/// The machine `name` of the project `project_source`, read from its file's
/// text `source` and assembled with every other machine of the project,
/// each of whose files is empty.
pub(crate) fn machine(project_source: &str, name: &str, source: &str) -> Result<Config, Error> {
    atomos_config::recommended::machine(project_source, name, source)
}

/// Every machine of the project `project_source`, each read from its text
/// in `sources`, in the order the project lists them, and assembled.
pub(crate) fn every(project_source: &str, sources: &[&str]) -> Result<Vec<Config>, Error> {
    atomos_config::recommended::every(project_source, sources)
}

/// The pairwise variant `variant` ([`atomos_testkit::variants`]): the one
/// machine of its project, read from the two files it is written as and
/// assembled, as the acceptance tests boot it.
pub(crate) fn variant(variant: &atomos_testkit::variants::Variant) -> Result<Config, Error> {
    machine(&variant.project, &variant.name, &variant.machine)
}

/// The machine `gw`'s file `source`, read as the one machine of a project
/// that declares nothing else.
pub(crate) fn alone(source: &str) -> Result<Config, Error> {
    atomos_config::recommended::alone(FILE, NAME, source)
}

/// The machine `gw`'s file `source`, in a project whose file is `blocks` --
/// its networks, sites, tests, what the machine is on -- and its name and
/// its one machine, `gw`, written after them, so that a line of `blocks`
/// is the project file's line.
pub(crate) fn on(blocks: &str, source: &str) -> Result<Config, Error> {
    atomos_config::recommended::on(blocks, source)
}

/// The project file whose blocks are `blocks`, with its name and its one
/// machine, `gw`, after them.
pub(crate) fn project_of(blocks: &str) -> String {
    atomos_config::recommended::project_of(blocks)
}

/// Every configuration there is to derive claims from, by where it is
/// from: the pairwise variants, each as the project of one machine it
/// splits into, a single machine's file the CLI's tests build, and every
/// machine of each example and fixture project.
pub(crate) fn every_configuration() -> Vec<(String, atomos_config::schema::Config)> {
    let mut found: Vec<(String, atomos_config::schema::Config)> = atomos_testkit::variants::rows()
        .into_iter()
        .map(|variant| {
            let config = self::variant(&variant).unwrap_or_else(|error| {
                panic!("{}: {}", variant.levels, atomos_error::said(&error))
            });
            (variant.levels, config)
        })
        .collect();
    assert_ne!(found.len(), 0, "no pairwise variant");
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    for parent in [
        here.join("../../examples"),
        here.join("../atomos-cli/data/machines"),
    ] {
        let mut entries: Vec<_> = std::fs::read_dir(&parent)
            .expect("a directory of configurations")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        let before = found.len();
        for path in entries {
            let shown = path.display().to_string();
            if path.join(atomos_config::project::FILE).is_file() {
                found.extend(machines_of(&path));
            } else if let Some(name) = shown
                .rsplit('/')
                .next()
                .and_then(|file| file.strip_suffix(".atomos.yaml"))
            {
                let source = std::fs::read_to_string(&path).expect("readable");
                let config = atomos_config::recommended::alone(&shown, name, &source)
                    .unwrap_or_else(|error| panic!("{shown}: {}", atomos_error::said(&error)));
                found.push((shown, config));
            }
        }
        assert_ne!(
            found.len(),
            before,
            "no configuration in {}",
            parent.display()
        );
    }
    found
}

/// Every machine of a project, assembled as `atomos validate` assembles it
/// -- a fixture of atomos-cli's as its tests build it, with an
/// administrator admitted where they admit one.
fn machines_of(directory: &Path) -> Vec<(String, atomos_config::schema::Config)> {
    use atomos_config::project;
    let read = |path: &Path| std::fs::read_to_string(path).expect("readable");
    let shown = format!("{}/{}", directory.display(), project::FILE);
    let file = directory.join(project::FILE);
    let source = if shown.contains("/atomos-cli/data/machines/")
        && super::administrators::admitted_in_its_tests(&file)
    {
        super::administrators::admitted(&read(&file))
    } else {
        read(&file)
    };
    let read_project = project::read(&shown, &source).expect("the project reads");
    let machines = read_project
        .machines
        .iter()
        .map(|entry| {
            let path = directory.join(entry.file());
            let machine = project::image(&path.display().to_string(), &read(&path))
                .expect("the machine reads");
            (entry, path.display().to_string(), machine)
        })
        .collect();
    project::assemble_every(&read_project, &shown, machines)
        .unwrap_or_else(|error| panic!("{shown} assembles: {}", atomos_error::said(&error)))
        .into_iter()
        .map(|(_, path, config)| (path, config))
        .collect()
}

/// An office whose router provides its people's network and two of their
/// own for the devices; `files`, on the people's, provides the print
/// service.
const PRINTING_OFFICE: &str = "\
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
  - name: scanners
    range: 10.232.0.0/24
    vlan: 32
    subdomain: scanners
    dhcp: 10.232.0.100-10.232.0.200
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
plane: files
";

/// The office's router, which provides its networks.
const PRINTING_ROUTER: &str = "\
networks:
  - network: lan
    role: provider
  - network: printers
    role: provider
  - network: scanners
    role: provider
  - network: uplink
    role: consumer
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

/// The office's `files` ([`PRINTING_OFFICE`]), providing the print
/// service to the devices written as `devices` -- the lines of
/// `hardcopy_devices` -- with a resolver of its own.
pub(crate) fn print_service(devices: &str) -> Config {
    let files = format!(
        "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\ndns:\n  \
         upstream: [192.168.10.1, 192.168.10.2]\n  tls_name: gw.lan.office.example.com\n\
         hardcopy_devices:\n{devices}"
    );
    atomos_config::recommended::by_name(
        PRINTING_OFFICE,
        &[("gw", PRINTING_ROUTER), ("files", &files)],
    )
    .unwrap_or_else(|error| panic!("the office assembles: {}", atomos_error::said(&error)))
    .into_iter()
    .find(|config| config.name.value == "files")
    .expect("the office's files")
}

// SPDX-License-Identifier: Apache-2.0

//! The declarations the firewall module builds, each the ruleset's value
//! and its sets' writers as `atomos-firewall` reads them at its start,
//! held to the files `data/firewall-declarations/<case>.json`: the
//! owner's test compiles every one of them into the kernel's
//! expressions (roadmap M21.57), so that a construct the module comes to
//! write and the owner cannot load is a red of the owner's, never of a
//! machine's start. The owner's library is no development dependency here
//! (CONTRIBUTING §5d rule 4): the fixtures are the handover, a change of
//! them a reviewed diff (`ATOMOS_BLESS=1` writes them).
//!
//! The cases: every example machine, and the machines the module's own
//! tests build -- a page behind somebody else's router and on a network the
//! internet reaches into (the SYN proxy), a page narrowed to countries, the
//! routers of the common cases, rates in bytes, two ways out, a desktop, a
//! pair and a cluster.

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use atomos_config::schema::Config;
use atomos_engine::plan::{self, Auxiliary, Plan};
use atomos_modulekit::effects::{Place, Places};

/// The project of a router that forwards for `private` and serves a page
/// on `uplink`, which the internet reaches into, from Germany alone; and
/// the machine.
const COUNTRIES: common::Case<'static> = (
    "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 20\n    range: \
     192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: uplink\n    internet: \
     exposed\n",
    "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  - \
     network: uplink\n    address: 5.1.0.20/24\n    gateway: 5.1.0.1\ndns:\n  upstream: \
     [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      to: \
     uplink\nservices:\n  - name: page\n    package: nginx\n    command: [/usr/sbin/nginx, -g, \
     \"daemon off;\"]\n    speaks: [http/8080]\n    reachable_from: [uplink]\n    countries: \
     [DE]\n",
);

/// A router of a private network with rates of its own, in bytes (roadmap
/// M5.64), and a route out with ports and a rate of packets.
const RATES: common::Case<'static> = (
    "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    vlan: \
     20\n    upload: 2MiB/s\n    download: 20MiB/s\n    dhcp: 192.168.10.100-192.168.10.200\n  - \
     name: external\n    internet: exposed\n",
    "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  - \
     network: external\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    \
     - from: private\n      to: external\n      ports: [tcp/443, udp/123]\n      rate: 1000/s\n",
);

/// A machine of two ways out, a WireGuard access and a private network
/// behind it (Q-272): each way out marked by what arrives on it.
const WAYS: common::Case<'static> = (
    "domain: home.arpa\nnetworks:\n  - name: external\n    internet: exposed\n  - name: dsl\n    \
     internet: exposed\n  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      port: \
     51821\n      peers:\n        - name: sensor-hall\n          address: 10.99.0.2\n          \
     key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - name: private\n    range: \
     192.168.10.0/24\n    vlan: 160\n",
    "networks:\n  - network: external\n    priority: 1\n  - network: dsl\n    priority: 2\n  - \
     network: vpn\n    role: provider\n  - network: private\n    role: provider\ndns:\n  \
     upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\nvault:\n  \
     unlock: passphrase\n",
);

/// A desktop machine of one person: the scan service's browse, where it
/// runs (decision 0224).
const DESKTOP: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// Where the declarations the owner's test reads are.
fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/firewall-declarations")
}

/// The declaration the firewall's ruleset step of `plan` carries.
fn declaration(case: &str, plan: &Plan) -> String {
    plan.steps
        .iter()
        .find(|planned| {
            planned.module == atomos_modules::firewall::ID
                && planned.step.inputs.get("part").map(String::as_str) == Some("ruleset")
        })
        .and_then(|planned| planned.step.inputs.get("declaration"))
        .unwrap_or_else(|| panic!("{case}: the ruleset's step and its declaration"))
        .clone()
}

/// The plan derived of `config`, with no sources gathered.
fn derived_plan(config: &Config) -> Plan {
    let registry = atomos_modules::registry().expect("it registers");
    plan::derive(config, &registry, &Auxiliary::new()).expect("a plan")
}

/// Every case, by its name: what its declaration's fixture is named.
fn cases() -> Vec<(String, Plan)> {
    let mut cases: Vec<(String, Plan)> = common::every_example_machine()
        .into_iter()
        .map(|example| {
            let name = example.trim_end_matches(".atomos.yaml").replace('/', "-");
            (name, common::plan_of(&example))
        })
        .collect();
    let (project, machine) = common::RELEASE_PAGE;
    let public = project.replace(
        "internet: outbound\n    range: 192.168.1.0/24",
        "internet: exposed",
    );
    let configs = vec![
        ("joined".to_owned(), common::on(project, machine)),
        ("public-server".to_owned(), common::on(&public, machine)),
        ("countries".to_owned(), common::on(COUNTRIES.0, COUNTRIES.1)),
        (
            "neighbouring-router".to_owned(),
            common::neighbouring_router(),
        ),
        ("linked-router".to_owned(), common::linked_router()),
        ("router-of-two".to_owned(), common::router_of_two(true)),
        ("rates".to_owned(), common::on(RATES.0, RATES.1)),
        ("ways-out".to_owned(), common::on(WAYS.0, WAYS.1)),
        ("desktop".to_owned(), common::alone(DESKTOP)),
        ("pair-first".to_owned(), common::pair().0),
        ("pair-second".to_owned(), common::pair().1),
    ];
    cases.extend(
        configs
            .into_iter()
            .map(|(name, config)| (name, derived_plan(&config))),
    );
    cases.extend(
        common::cluster()
            .iter()
            .enumerate()
            .map(|(index, config)| (format!("cluster-{}", index + 1), derived_plan(config))),
    );
    cases
}

/// Verifies: REQ-FIREWALL-206. Technique: scenario, every example machine
/// and the module's tests' machines. Oracle: approved.
/// The declaration each machine's build lays for the owner is held to the
/// owner's fixture of it, and no fixture is there of no case.
#[test]
fn every_declaration_the_owner_compiles_is_the_build_s() {
    let cases = cases();
    for (name, plan) in &cases {
        atomos_testkit::golden::held(
            fixtures().join(format!("{name}.json")),
            declaration(name, plan),
        );
    }
    let names: BTreeSet<String> = cases
        .iter()
        .map(|(name, _)| format!("{name}.json"))
        .collect();
    let there: BTreeSet<String> = std::fs::read_dir(fixtures())
        .expect("the fixtures")
        .map(|entry| {
            entry
                .expect("a fixture")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    assert_eq!(there, names, "a fixture of each case and no other");
}

/// Verifies: the ruleset's step a file step after every program step
/// (roadmap M21.57, simpler-r50). Technique: scenario, every example
/// machine, the module's tests' machines whose declarations are held
/// above, a machine of nothing and one with packages. Oracle:
/// specification (decision 0022: a step that runs a program writes
/// everything, and where steps run follows what they write).
#[test]
fn no_step_that_runs_a_program_stands_after_the_ruleset_s() {
    // The ruleset changes with every opening: a step of its own that
    // writes one file and runs nothing, so that no step after it -- which
    // its change would build again -- runs a program, and its change
    // rebuilds nothing but itself.
    let mut cases = cases();
    for (name, source) in [("nothing", ""), ("packages", "packages:\n  - vim\n")] {
        cases.push((name.to_owned(), derived_plan(&common::alone(source))));
    }
    assert!(cases.len() > 20, "{}", cases.len());
    let runs_a_program =
        |planned: &plan::Planned| !matches!(planned.step.writes, Some(Places::These(_)));
    for (name, plan) in &cases {
        let at = plan
            .steps
            .iter()
            .position(|planned| {
                planned.module == atomos_modules::firewall::ID
                    && planned.step.inputs.get("part").map(String::as_str) == Some("ruleset")
            })
            .unwrap_or_else(|| panic!("{name}: the ruleset's step"));
        assert_eq!(
            plan.steps[at].step.writes,
            Some(Places::nothing().and(Place::path(atomos_firewall_interface::file::PLACE))),
            "{name}: its declaration alone"
        );
        let after: Vec<&str> = plan.steps[at + 1..]
            .iter()
            .filter(|planned| runs_a_program(planned))
            .map(|planned| planned.step.summary.as_str())
            .collect();
        assert!(
            after.is_empty(),
            "{name}: after the ruleset's step: {after:?}"
        );
    }
}

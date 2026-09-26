// SPDX-License-Identifier: Apache-2.0

//! The backend that owns the interfaces.
//!
//! Two of the three things here are negatives, which is where the value is: a
//! `NetworkManager` that invents a connection, or that reads a second source of
//! interface configuration, is a machine whose addressing was not declared
//! after all.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that remembers what it was asked to install.
#[derive(Default)]
struct Installing {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Installing {
    fn run(
        &self,
        image: &Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<Rootfs, Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        Ok(Rootfs::seeded(image.entries().clone()))
    }
}

const MACHINE: &str = "schema: 2\nname: gw\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
     networks:\n  - name: private\n    role: provider\n    vlan: 10\n    \
     address: 192.168.10.1/24\n";

fn build(source: &str, sandbox: &Installing) -> Rootfs {
    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

fn settings(image: &Rootfs) -> String {
    String::from_utf8(
        image
            .read("/etc/NetworkManager/conf.d/90-atomos.conf")
            .expect("the backend's settings are in the image")
            .to_vec(),
    )
    .expect("a text file")
}

#[test]
fn a_machine_with_a_network_gets_the_backend_and_starts_it() {
    let sandbox = Installing::default();
    let image = build(MACHINE, &sandbox);

    assert!(
        sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .iter()
            .any(|word| word == "network-manager"),
        "the package is installed by the module that needs it, not by the operator"
    );
    assert!(
        image.exists("/etc/systemd/system/multi-user.target.wants/NetworkManager.service"),
        "and the service is on: a backend that is installed and not running owns nothing"
    );
}

#[test]
fn a_machine_with_a_resolver_gets_something_to_ask_it_with() {
    // The derived claims ask with `dig` -- whether a resolver answers is a
    // question only a query can settle -- and a machine where nobody can ask by
    // hand is a machine nobody can diagnose at three in the morning.
    let sandbox = Installing::default();
    let _ = build(MACHINE, &sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it");
    assert!(asked.iter().any(|word| word == "dnsmasq"), "{asked:?}");
    assert!(
        asked.iter().any(|word| word == "bind9-dnsutils"),
        "{asked:?}"
    );
}

#[test]
fn nothing_invents_a_connection_for_a_socket_nobody_assigned() {
    // The negative that matters. Out of the box NetworkManager makes a profile
    // for any unclaimed ethernet device and asks DHCP for an address on it --
    // on a machine whose whole premise is that addressing is declared.
    let image = build(MACHINE, &Installing::default());
    assert!(
        settings(&image).contains("no-auto-default=*"),
        "{}",
        settings(&image)
    );
}

#[test]
fn there_is_one_place_interfaces_come_from() {
    // Debian's own configuration also lists `ifupdown`, which reads
    // /etc/network/interfaces. A second source is a second place to look when
    // an interface is wrong.
    let image = build(MACHINE, &Installing::default());
    let written = settings(&image);
    let plugins: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("plugins="))
        .collect();
    assert_eq!(
        plugins,
        ["plugins=keyfile"],
        "one plugin, and not as one of several: {written}"
    );
}

#[test]
fn the_machine_does_not_ask_somebody_else_whether_it_is_online() {
    let image = build(MACHINE, &Installing::default());
    assert!(
        settings(&image).contains("enabled=false"),
        "{}",
        settings(&image)
    );
}

#[test]
fn a_machine_with_no_networks_at_all_does_not_get_a_backend() {
    // There is nothing for it to own, and an image carries what it needs.
    let image = build("schema: 2\nname: gw\n", &Installing::default());
    assert!(!image.exists("/etc/NetworkManager/conf.d/90-atomos.conf"));
    assert!(!image.exists("/etc/systemd/system/multi-user.target.wants/NetworkManager.service"));
}

#[test]
fn the_settings_win_over_what_the_distribution_shipped() {
    // NetworkManager reads conf.d in alphabetical order with later files
    // overriding earlier ones, so the number is part of the decision: a file
    // called 00- is one a distribution snippet outranks.
    let image = build(MACHINE, &Installing::default());
    let names: Vec<String> = image
        .entries()
        .keys()
        .filter(|path| path.starts_with("etc/NetworkManager/conf.d/"))
        .cloned()
        .collect();
    assert_eq!(names, ["etc/NetworkManager/conf.d/90-atomos.conf"]);
}

#[test]
fn a_step_that_is_not_ours_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::{Build, Module as _, Step};

    let mut image = base::image();
    let Err(error) = atomos_modules::networkmanager::NetworkManager.run(
        &Step::new("networkmanager", "bring up something"),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
        },
    ) else {
        panic!("this module contributes no steps, so a step arriving is a defect");
    };
    assert!(error.to_string().contains("own_the_interfaces"), "{error}");
}

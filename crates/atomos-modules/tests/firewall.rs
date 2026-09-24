// SPDX-License-Identifier: Apache-2.0

//! Closed, on every machine, whatever the configuration says.
//!
//! The firewall is the clearest case of §12's shape: the default is not
//! "sensible", it is *nothing gets in*, and everything else is a single named
//! opening. A test that only checked the openings would be checking the half
//! that cannot go wrong quietly.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that installs nothing and remembers what it was asked for.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Recording {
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

fn build(source: &str, sandbox: &Recording) -> Rootfs {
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

fn rules(image: &Rootfs) -> String {
    String::from_utf8(
        image
            .read("/etc/nftables.conf")
            .expect("every image has a firewall")
            .to_vec(),
    )
    .expect("a text file")
}

// --- always ------------------------------------------------------------

#[test]
fn a_configuration_that_never_mentions_a_firewall_still_gets_one() {
    // There is no field, no switch and no way to ask for none.
    let sandbox = Recording::default();
    let image = build("schema: 2\nname: gw\n", &sandbox);
    assert!(image.exists("/etc/nftables.conf"));
}

#[test]
fn nothing_comes_in_that_was_not_asked_for() {
    let sandbox = Recording::default();
    let baseline = rules(&build("schema: 2\nname: gw\n", &sandbox));

    assert!(
        baseline.contains("hook input priority filter; policy drop"),
        "{baseline}"
    );
    assert!(
        baseline.contains("hook forward priority filter; policy drop"),
        "between networks, nothing: {baseline}"
    );
    assert!(
        baseline.contains("hook output priority filter; policy accept"),
        "what this machine says is its own business: {baseline}"
    );
}

#[test]
fn a_reply_to_something_this_machine_asked_for_comes_back() {
    // nftables has to be told this. A system that does it invisibly is one
    // where nobody knows it is happening.
    let sandbox = Recording::default();
    let baseline = rules(&build("schema: 2\nname: gw\n", &sandbox));

    assert_eq!(
        baseline
            .matches("ct state established,related accept")
            .count(),
        2,
        "in both chains that drop by default:\n{baseline}"
    );
    assert!(baseline.contains("ct state invalid drop"), "{baseline}");
    assert!(baseline.contains("iif lo accept"), "{baseline}");
}

#[test]
fn no_rule_names_an_address() {
    // A rule that named a public address would be stale the moment the address
    // moved, and there would be a window in which it was wrong.
    let sandbox = Recording::default();
    let baseline = rules(&build(
        "schema: 2\nname: gw\nnetworks:\n  - name: private\n    role: provider\n    \
         address: 192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        &sandbox,
    ));
    assert!(!baseline.contains("192.168"), "{baseline}");
}

#[test]
fn icmp_from_outside_is_an_absence_rather_than_a_rule() {
    let sandbox = Recording::default();
    let baseline = rules(&build("schema: 2\nname: gw\n", &sandbox));
    assert!(
        !baseline.contains("icmp type"),
        "there is no accept for it, which is how it is refused:\n{baseline}"
    );
}

// --- what it needs -----------------------------------------------------

#[test]
fn it_installs_what_it_needs_rather_than_waiting_to_be_given_it() {
    // `nftables` is in nobody's packages list, and the firewall does not work
    // without it. A configuration that never mentions a firewall still gets
    // one, which is what "always on" means.
    let sandbox = Recording::default();
    build("schema: 2\nname: gw\n", &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"nftables".to_owned()), "{asked:?}");
}

#[test]
fn what_reads_the_rules_at_boot_is_enabled() {
    // The unit is the package's and nothing here writes it; whether it starts
    // is this project's business, and an image is built rather than installed
    // so nothing else would decide it.
    let sandbox = Recording::default();
    let image = build("schema: 2\nname: gw\n", &sandbox);

    assert_eq!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/nftables.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/nftables.service".to_owned()),
        "into what the package installed, which is not in the same directory to be relative about"
    );
}

#[test]
fn the_step_is_there_whatever_the_configuration_says() {
    for source in [
        "schema: 2\nname: gw\n",
        "schema: 2\nname: gw\npackages:\n  - vim\n",
    ] {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        assert_eq!(plan::steps_of(&plan, "firewall").len(), 1, "{source}");
    }
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_build_that_cannot_install_the_firewall_fails_rather_than_shipping_without_one() {
    use atomos_modulekit::sandbox::Refusing;

    let config = parse("gw.yaml", "schema: 2\nname: gw\n").expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Refusing,
        &Cache::none(),
    ) else {
        panic!("an image whose firewall could not be installed is not an image");
    };
    assert!(error.to_string().contains("nftables"), "{error}");
    assert!(
        !image.exists("/etc/nftables.conf"),
        "and it did not write rules nothing will read"
    );
}

#[test]
fn a_tree_that_refuses_the_rules_says_which_file() {
    use atomos_modulekit::{Build, Module as _, Step};

    // A directory where the rules go: a module that turned one into a file
    // would have misunderstood what is there, so it is refused -- and the
    // firewall says which file rather than that something went wrong.
    let mut image = base::image();
    image
        .write("/etc/nftables.conf/something", b"in the way", 0o644)
        .expect("a directory in the way");
    let sandbox = Recording::default();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
    };

    let Err(error) = atomos_modules::firewall::Firewall
        .run(&Step::new("firewall", "close everything"), &mut build)
    else {
        panic!("nothing can be written through a link");
    };
    assert!(error.to_string().contains("nftables.conf"), "{error}");
}

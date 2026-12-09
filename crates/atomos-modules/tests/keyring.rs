// SPDX-License-Identifier: Apache-2.0

//! `keyring`: the packages of the libraries `atomos-keyring` is linked
//! against, asked of apt with every vault, and with nothing else. Whether
//! the program then starts is the build's to check of the binary it puts
//! into the image, and the booted machine's to show by opening the vault.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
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
        _: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        for command in commands {
            asked.extend(command.iter().cloned());
        }
        Ok(())
    }
}

/// What apt was asked for in a build of `source`, and the plan's steps of
/// this module.
fn built(source: &str) -> (Vec<String>, usize) {
    let config = parse("keyring.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let steps = plan::steps_of(&plan, atomos_modules::keyring::ID).len();
    let sandbox = Recording::default();
    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    (asked, steps)
}

#[test]
fn every_library_the_keyring_links_comes_with_a_vault() {
    // A machine that dials its uplink with a password from the vault.
    let (asked, steps) = built(
        "name: gw\nnetworks:\n  - name: external\n    role: consumer\n    address: pppoe\n    \
         pppoe:\n      username: isp\n      password: vault:isp\n    internet: exposed\nvault:\n  \
         unlock: passphrase\n",
    );
    assert_eq!(steps, 1);
    for package in atomos_modules::keyring::LINKS {
        assert!(
            asked.contains(&(*package).to_owned()),
            "{package} in {asked:?}"
        );
    }
}

#[test]
fn a_machine_without_a_vault_has_no_keyring_and_none_of_its_libraries() {
    let (_, steps) = built("name: gw\n");
    assert_eq!(steps, 0);
}

/// Debian's own package database, asked which package carries each library
/// the keyring is linked against (§7): every one comes with a package the
/// module installs, or with the C library's, which every image has. The
/// build machine's database, which is Debian 13's as the image is; a library
/// the program comes to link that no package here brings is one the image
/// would lack.
#[test]
#[ignore = "an oracle: needs dpkg, and the mechanism stage runs it"]
fn debian_says_the_keyring_s_libraries_come_with_the_packages_its_module_installs() {
    /// The C library's own packages, in every image Debian's base is.
    const EVERY_IMAGE: [&str; 2] = ["libc6", "libgcc-s1"];
    for library in atomos_keyring::LINKED {
        let out = std::process::Command::new("dpkg")
            .args(["-S", &format!("/usr/lib/x86_64-linux-gnu/{library}")])
            .env("LANG", "C")
            .output()
            .expect("dpkg runs; the mechanism stage checks that it is installed");
        let said = String::from_utf8_lossy(&out.stdout);
        let package = said.split(':').next().unwrap_or_default().trim().to_owned();
        assert!(out.status.success(), "{library}: {said}");
        assert!(
            atomos_modules::keyring::LINKS.contains(&package.as_str())
                || EVERY_IMAGE.contains(&package.as_str()),
            "{library} comes with {package}, which nothing installs"
        );
    }
}

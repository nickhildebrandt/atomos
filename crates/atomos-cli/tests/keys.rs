// SPDX-License-Identifier: Apache-2.0

//! What the operator sees of a build's key material, through the binary.
//!
//! The library half is tested where it lives — the material itself in
//! `atomos-engine`, the directory in this crate's own unit tests. What is left
//! is the part with a person in front of it, and one property of it matters
//! more than the rest: **`atomos validate` must not leave a private key
//! anywhere.** A configuration is read on machines that are not allowed to hold
//! one, and a check that quietly made a key would be a check nobody could run
//! on a laptop.

mod common;

use common::Workspace;
use std::path::Path;
use std::process::Command;

/// A directory of this test's own, with a project of one machine that asks
/// for a key.
fn workspace(name: &str) -> Workspace {
    let at = Workspace::new(&format!("keys-{name}"));
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nnetworks:\n  \
         - name: private\n    range: 192.168.10.0/24\n    vlan: 30\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - name: private\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nusers:\n  - name: nick\nssh:\n  reachable_from: \
         [private]\n  users:\n    - name: nick\n      keys: [generate]\n",
    )
    .expect("a machine");
    at
}

fn run(at: &Path, arguments: &[&str]) -> (bool, String) {
    let produced = Command::new(env!("CARGO_BIN_EXE_atomos"))
        .args(arguments)
        .current_dir(at)
        .output()
        .expect("the binary this test was built beside");
    let mut said = String::from_utf8_lossy(&produced.stdout).into_owned();
    said.push_str(&String::from_utf8_lossy(&produced.stderr));
    (produced.status.success(), said)
}

#[test]
fn validating_a_configuration_leaves_no_key_behind() {
    let at = workspace("validate");

    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"]);
    assert!(ok, "{said}");
    assert!(
        !at.join("atomos.project.keys").exists(),
        "validate made a key directory: {said}"
    );
    // And it planned the account anyway, rather than refusing a configuration
    // it cannot make a key for.
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml", "--plan"]);
    assert!(ok, "{said}");
    assert!(said.contains("Create user account: nick"), "{said}");
}

#[test]
fn a_generated_key_is_named_among_the_claims_this_image_answers() {
    // The other end of the same feature: the machine is asked, once it is
    // running, whether the account really does have a generated key on it.
    let at = workspace("claims");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml", "--expectations"]);
    assert!(ok, "{said}");
    assert!(said.contains("ssh:generated_key/nick"), "{said}");
}

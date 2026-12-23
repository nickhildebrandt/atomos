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

#[expect(
    dead_code,
    reason = "the helpers of the targets that boot what they build"
)]
mod common;

use common::{Workspace, run};

/// `atomos validate` of `gw`, with the settings
/// [`project_with_a_generated_key`] writes beside it.
const VALIDATE: &[&str] = &[
    "validate",
    "gw.atomos.yaml",
    "--settings",
    "gw.settings.yaml",
];

/// A directory of this test's own, with a project of one machine that asks
/// for a key.
fn project_with_a_generated_key(name: &str) -> Workspace {
    let at = Workspace::new(&format!("keys-{name}"));
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    vlan: 30\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "networks:\n  - network: private\n    role: provider\nusers:\n  - name: nick\n    service: false\nssh:\n  reachable_from: \
         [private]\n  users:\n    - user: nick\n      keys: [generate]\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    // Its network is the settings', as its build is given them (Q-119):
    // what it is validated with.
    common::fixtures::settings_binding_slots(&at, "gw", &["private"]);
    at
}

#[test]
fn validating_a_configuration_leaves_no_key_behind() {
    let at = project_with_a_generated_key("validate");

    let (ok, said) = run(&at, VALIDATE, &[]);
    assert!(ok, "{said}");
    assert!(
        !at.join("atomos.project.keys").exists(),
        "validate made a key directory: {said}"
    );
    // And it planned the account anyway, rather than refusing a configuration
    // it cannot make a key for.
    let (ok, said) = run(&at, &[VALIDATE, &["--plan"][..]].concat(), &[]);
    assert!(ok, "{said}");
    assert!(said.contains("Create user account: nick"), "{said}");
}

#[test]
fn a_generated_key_is_named_among_the_claims_this_image_answers() {
    // The other end of the same feature: the machine is asked, once it is
    // running, whether the account really does have a generated key on it.
    let at = project_with_a_generated_key("claims");
    let (ok, said) = run(&at, &[VALIDATE, &["--expectations"][..]].concat(), &[]);
    assert!(ok, "{said}");
    assert!(said.contains("ssh:generated_key/nick"), "{said}");
}

#[test]
fn a_build_without_the_machine_s_pcr_policy_key_is_refused_and_makes_none() {
    // Decision 0065: a machine's PCR policy key is never made by a build
    // unasked -- one made where the machine's was lost would ship an update
    // no installed machine opens its sealed secrets under -- and asked, it
    // is never made over one that is there. Both refused before anything is
    // fetched.
    let at = Workspace::new("keys-policy");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n  - name: desk\n    instances: one\n",
    )
    .expect("a project");
    for machine in ["gw", "desk"] {
        std::fs::write(
            at.join(format!("{machine}.atomos.yaml")),
            "users:\n  - name: nick\n    service: false\n",
        )
        .expect("a machine");
    }
    atomos_config::recommended::write(&at).expect("its choices written");
    std::fs::write(at.join("program"), common::a_static_program()).expect("a program");
    let keys = at.join("atomos.project.keys/gw");
    common::signing_keys(&keys);
    let policy = keys.join("pcr-policy.key");
    std::fs::remove_file(&policy).expect("lost");
    let build = |more: &[&str]| {
        let mut arguments = vec!["build"];
        arguments.extend_from_slice(more);
        arguments.extend([
            "--program",
            "atomos-init=program",
            "--program",
            "atomos-time=program",
            "--program",
            "atomos-setup=program",
            "--cache",
            "cache",
        ]);
        run(&at, &arguments, &[])
    };
    let (ok, said) = build(&["gw.atomos.yaml"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("no PCR policy key in ./atomos.project.keys/gw: "),
        "{said}"
    );
    assert!(said.contains("--new-pcr-policy-key"), "{said}");
    assert!(!policy.exists(), "a build made one unasked: {said}");

    // Asked for where one is: refused, the key as it was.
    common::signing_keys(&keys);
    let kept = std::fs::read(&policy).expect("kept");
    let (ok, said) = build(&["gw.atomos.yaml", "--new-pcr-policy-key"]);
    assert!(!ok, "{said}");
    assert!(said.contains("is never replaced"), "{said}");
    assert_eq!(std::fs::read(&policy).expect("kept"), kept);

    // And it is one machine's: refused for several.
    let (ok, said) = build(&["--new-pcr-policy-key"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("--new-pcr-policy-key makes one machine's PCR policy key, and this builds 2"),
        "{said}"
    );
}

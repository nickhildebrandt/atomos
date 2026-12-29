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

use common::run;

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
fn project_with_a_generated_key() -> atomos_syscall_process::temporary::TemporaryDirectory {
    let at = atomos_testkit::directory!();
    std::fs::write(
        at.path().join("atomos.project.yaml"),
        "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
         Europe/Berlin\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    vlan: 30\nmachines:\n  - name: gw\n    \
         instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.path().join("gw.atomos.yaml"),
        "networks:\n  - network: private\n    role: provider\nusers:\n  - name: nick\n    service: false\nssh:\n  reachable_from: \
         [private]\n  users:\n    - user: nick\n      keys: [generate]\nvault:\n  unlock: \
         passphrase\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(at.path()).expect("its choices written");
    // Its network is the settings', as its build is given them (Q-119):
    // what it is validated with.
    common::fixtures::settings_binding_slots(at.path(), "gw", &["private"]);
    at
}

#[test]
fn validating_a_configuration_leaves_no_key_behind() {
    let at = project_with_a_generated_key();

    let (ok, said) = run(at.path(), VALIDATE, &[]);
    assert!(ok, "{said}");
    assert!(
        !at.path().join("atomos.project.keys").exists(),
        "validate made a key directory: {said}"
    );
    // And it planned the account anyway, rather than refusing a configuration
    // it cannot make a key for.
    let (ok, said) = run(at.path(), &[VALIDATE, &["--plan"][..]].concat(), &[]);
    assert!(ok, "{said}");
    assert!(said.contains("Create user account: nick"), "{said}");
}

#[test]
fn a_generated_key_is_named_among_the_claims_this_image_answers() {
    // The other end of the same feature: the machine is asked, once it is
    // running, whether the account really does have a generated key on it.
    let at = project_with_a_generated_key();
    let (ok, said) = run(
        at.path(),
        &[VALIDATE, &["--expectations"][..]].concat(),
        &[],
    );
    assert!(ok, "{said}");
    assert!(said.contains("ssh:generated_key/nick"), "{said}");
}

#[test]
fn a_build_without_the_machine_s_pcr_policy_key_is_refused_and_makes_none() {
    // Decision 0065: a machine's PCR policy key is never made by a build --
    // one made where the machine's was lost would ship an update no
    // installed machine opens its sealed secrets under -- which is refused
    // before anything is fetched, naming the command that makes one; and
    // that command never makes one over one that is there.
    let at = atomos_testkit::directory!();
    std::fs::write(
        at.path().join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.path().join("gw.atomos.yaml"),
        "users:\n  - name: nick\n    service: false\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(at.path()).expect("its choices written");
    std::fs::write(at.path().join("program"), common::a_static_program()).expect("a program");
    let keys = at.path().join("atomos.project.keys/gw");
    common::signing_keys(&keys);
    let policy = keys.join("pcr-policy.key");
    std::fs::remove_file(&policy).expect("lost");
    let build = |more: &[&str]| {
        let mut arguments = vec!["build".to_owned()];
        arguments.extend(more.iter().map(|more| (*more).to_owned()));
        arguments.extend(common::released::stood_in("build", "program", &[]));
        arguments.extend(["--cache".to_owned(), "cache".to_owned()]);
        run(at.path(), &arguments, &[])
    };
    let (ok, said) = build(&["gw.atomos.yaml"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("no PCR policy key in ./atomos.project.keys/gw: "),
        "{said}"
    );
    assert!(
        said.contains("`atomos key create pcr-policy --machine <name>` makes one"),
        "{said}"
    );
    assert!(!policy.exists(), "a build made one unasked: {said}");

    // Asked for where one is: refused, the key as it was.
    common::signing_keys(&keys);
    let kept = std::fs::read(&policy).expect("kept");
    let (ok, said) = run(
        at.path(),
        &["key", "create", "pcr-policy", "--machine", "gw"],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("is never replaced"), "{said}");
    assert_eq!(std::fs::read(&policy).expect("kept"), kept);
}

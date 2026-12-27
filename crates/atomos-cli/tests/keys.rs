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
    at
}

#[test]
fn validating_a_configuration_leaves_no_key_behind() {
    let at = project_with_a_generated_key("validate");

    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml"], &[]);
    assert!(ok, "{said}");
    assert!(
        !at.join("atomos.project.keys").exists(),
        "validate made a key directory: {said}"
    );
    // And it planned the account anyway, rather than refusing a configuration
    // it cannot make a key for.
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml", "--plan"], &[]);
    assert!(ok, "{said}");
    assert!(said.contains("Create user account: nick"), "{said}");
}

#[test]
fn a_generated_key_is_named_among_the_claims_this_image_answers() {
    // The other end of the same feature: the machine is asked, once it is
    // running, whether the account really does have a generated key on it.
    let at = project_with_a_generated_key("claims");
    let (ok, said) = run(&at, &["validate", "gw.atomos.yaml", "--expectations"], &[]);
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

#[test]
fn a_machine_without_a_db_key_is_given_one_as_init_makes_it_and_never_one_over_it() {
    // Roadmap M3.43 (built 2026-12-27): `atomos key create secure-boot-db`
    // makes a machine's Secure Boot db key where it has none -- what a
    // project copied from an example needs before its first build -- by
    // the one function `atomos init` makes it with. Technique: state
    // transition over the machine's keys: none (a rehearsal makes
    // nothing; create makes the pair, the builder's alone, and names the
    // keys directory in .gitignore), then both (refused, the pair as it
    // was). Oracle: CLI-013, Q-405, and init's own pair (`atomos init`'s
    // summary in docs/cli.md).
    let at = project_with_a_generated_key("create");
    let keys = at.join("atomos.project.keys/gw");
    let create = |more: &[&str]| {
        let mut arguments = vec!["key", "create", "secure-boot-db", "--machine", "gw"];
        arguments.extend_from_slice(more);
        run(&at, &arguments, &[])
    };

    let (ok, said) = create(&["--dry-run"]);
    assert!(ok, "{said}");
    assert!(said.contains("Key to be made, nothing changed"), "{said}");
    assert!(
        !at.join("atomos.project.keys").exists(),
        "a rehearsal made something: {said}"
    );

    let (ok, said) = create(&[]);
    assert!(ok, "{said}");
    assert!(said.contains("Key created"), "{said}");
    assert!(said.contains("atomos office db, RSA-2048"), "{said}");
    let key = std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("the key");
    let certificate =
        std::fs::read_to_string(keys.join("secure-boot-db.crt")).expect("its certificate");
    atomos_engine::secure_boot::Signer::new(&key, &certificate)
        .expect("a key and its own certificate, as every build signs with them");
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        assert_eq!(mode(&keys.join("secure-boot-db.key")), 0o600);
        assert_eq!(mode(&keys), 0o700);
        assert_eq!(mode(&at.join("atomos.project.keys")), 0o700);
    }
    let ignored = std::fs::read_to_string(at.join(".gitignore")).expect("a .gitignore");
    assert!(
        ignored.lines().any(|line| line == "/atomos.project.keys/"),
        "{ignored}"
    );

    let (ok, said) = create(&[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("gw has a Secure Boot db key already, in "),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("kept"),
        key
    );

    // Both halves taken away by the operator: none again, so a new pair
    // is made, and the .gitignore, which names the keys already, is kept.
    std::fs::remove_file(keys.join("secure-boot-db.key")).expect("taken away");
    std::fs::remove_file(keys.join("secure-boot-db.crt")).expect("taken away");
    let (ok, said) = create(&[]);
    assert!(ok, "{said}");
    assert!(said.contains("said it already"), "{said}");
    assert_ne!(
        std::fs::read_to_string(keys.join("secure-boot-db.key")).expect("a new key"),
        key
    );
    assert_eq!(
        std::fs::read_to_string(at.join(".gitignore")).expect("kept"),
        ignored
    );
}

#[test]
fn a_keys_directory_that_cannot_be_made_stops_create_before_any_key() {
    // Technique: fault injection: a file where the project's keys directory
    // belongs. Oracle: the step names the directory it could not make, and
    // no key is written anywhere (CLI-013: nothing half done).
    let at = project_with_a_generated_key("blocked");
    std::fs::write(at.join("atomos.project.keys"), "not a directory").expect("a file there");
    let (ok, said) = run(
        &at,
        &["key", "create", "secure-boot-db", "--machine", "gw"],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("making ./atomos.project.keys"), "{said}");
    assert_eq!(
        std::fs::read_to_string(at.join("atomos.project.keys")).expect("the file as it was"),
        "not a directory"
    );
    assert!(!at.join(".gitignore").exists(), "{said}");
}

#[test]
fn a_key_of_a_machine_the_project_lacks_is_refused_naming_its_machines() {
    // Technique: error guessing: a name that is no machine's. Oracle: the
    // refusal `atomos coverage show -m` gives a name it lacks (CLI-023).
    let at = project_with_a_generated_key("unknown");
    let (ok, said) = run(
        &at,
        &["key", "create", "secure-boot-db", "--machine", "nas"],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(
        said.contains("the project has no machine called \"nas\"; its machines are gw"),
        "{said}"
    );
    assert!(!at.join("atomos.project.keys").exists(), "{said}");
}

#[test]
fn a_build_without_a_db_key_names_the_command_that_makes_one() {
    // The refusal's remedy (Q-405, roadmap M3.43): `atomos key create`
    // for a project that has none. Oracle: the refusal's text.
    let at = Workspace::new("keys-unsigned");
    std::fs::write(
        at.join("atomos.project.yaml"),
        "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  - \
         name: gw\n    instances: one\n",
    )
    .expect("a project");
    std::fs::write(
        at.join("gw.atomos.yaml"),
        "users:\n  - name: nick\n    service: false\n",
    )
    .expect("a machine");
    atomos_config::recommended::write(&at).expect("its choices written");
    std::fs::write(at.join("program"), common::a_static_program()).expect("a program");
    let (ok, said) = run(
        &at,
        &[
            "build",
            "gw.atomos.yaml",
            "--program",
            "atomos-init=program",
            "--program",
            "atomos-time=program",
            "--cache",
            "cache",
        ],
        &[],
    );
    assert!(!ok, "{said}");
    assert!(said.contains("no Secure Boot db key in "), "{said}");
    assert!(
        said.contains("`atomos key create secure-boot-db --machine <machine>`"),
        "{said}"
    );
}

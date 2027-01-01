// SPDX-License-Identifier: Apache-2.0

//! The second thing a build delivers: the material the operator keeps.
//!
//! Two properties carry this file, and they pull in opposite directions. A key
//! nobody has seen before must be different every time, or it is not a secret;
//! a key the operator already has must come back unchanged, or an update
//! locks them out of their own machine. Everything else here is about saying so
//! when something goes wrong, because the one thing this must never do is
//! replace a private key.

mod common;

use std::collections::BTreeMap;

use atomos_engine::material::{Error, Given, Material, Want};
use atomos_secret::SecretString;

/// The project [`GENERATED`] and [`DECLARED`] are machines of: a private
/// network the machine serves, and the uplink.
const SERVED: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 30\n    \
     range: 192.168.10.0/24\n  - name: wan\n    internet: exposed\n";

/// A configuration whose one account gets its key from the build.
const GENERATED: (&str, &str) = (
    SERVED,
    "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  \
     - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\n\
     ssh:\n  reachable_from: [private]\n  users:\n    - user: nick\n      keys: [generate]\n",
);

/// The same machine, with the key written in the file instead.
const DECLARED: (&str, &str) = (
    SERVED,
    "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: provider\n  \
     - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\n\
     ssh:\n  reachable_from: [private]\n  users:\n    - user: nick\n      keys:\n        - \
     \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs \
     nick@somewhere\"\n",
);

/// What the machine of the project `blocks` whose file is `source` wants.
fn wanted((blocks, source): (&str, &str)) -> Vec<Want> {
    Material::wanted(&common::on(blocks, source))
}

/// The material a configuration wants, made from nothing given.
fn produced(machine: (&str, &str)) -> Material {
    Material::produced(&wanted(machine), &Given::new()).expect("a machine that can make a key")
}

// --- what a configuration asks for -------------------------------------

#[test]
fn only_an_account_that_asks_for_a_generated_key_gets_one() {
    assert_eq!(
        wanted(GENERATED)
            .iter()
            .map(|want| want.name.as_str())
            .collect::<Vec<_>>(),
        ["ssh-nick"],
        "named after the account, which is also what it is called on disk"
    );
    assert!(
        wanted(DECLARED).is_empty(),
        "a declared key is in the file; there is nothing for a build to make"
    );
    assert_eq!(
        wanted(("", "")),
        Vec::<atomos_engine::material::Want>::new()
    );
}

#[test]
fn the_public_half_says_who_it_belongs_to() {
    // A directory of keys with no comments in them is a directory nobody can
    // sort out a year later.
    let material = produced(GENERATED);
    let (_, pair) = material.pairs().next().expect("one pair");
    assert!(
        pair.public().ends_with(" nick@gw"),
        "the account and the machine: {}",
        pair.public()
    );
}

// --- what it is ---------------------------------------------------------

#[test]
fn a_made_pair_is_an_ed25519_key_in_the_format_openssh_reads() {
    let material = produced(GENERATED);
    let (name, pair) = material.pairs().next().expect("one pair");
    assert_eq!(name, "ssh-nick");
    assert!(
        pair.public()
            .starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"),
        "an `authorized_keys` line, with ed25519's own prefix: {}",
        pair.public()
    );
    assert!(
        pair.private()
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
        "OpenSSH's own private key format, not PKCS#8 and not DER"
    );
    assert!(
        pair.private()
            .ends_with("-----END OPENSSH PRIVATE KEY-----\n"),
        "and a file that ends in a newline, which is what a key file is"
    );
    assert!(
        !pair.private().contains('\r'),
        "written with unix line endings whatever machine made it (§13)"
    );
}

#[test]
fn the_two_halves_belong_to_each_other() {
    // Proven rather than asserted: the public half is read back out of the
    // private one, by the same route a later build reads it, and the two agree.
    // A pair whose halves did not match would be a key the operator holds and
    // cannot log in with.
    let material = produced(GENERATED);
    let (name, pair) = material.pairs().next().expect("one pair");

    let mut given = Given::new();
    given.insert(name.to_owned(), SecretString::from(pair.private()));
    let again = Material::produced(&wanted(GENERATED), &given).expect("the key it just made");
    let (_, read_back) = again.pairs().next().expect("one pair");

    assert_eq!(read_back.public(), pair.public());
}

// --- fresh, and not fresh ----------------------------------------------

#[test]
fn two_builds_of_one_configuration_make_two_different_keys() {
    // The second named exception to §13: a key two builds agree on was derived
    // from something both builds had, and that is not a secret.
    let one = produced(GENERATED);
    let other = produced(GENERATED);
    let public = |material: &Material| {
        material
            .pairs()
            .next()
            .expect("one pair")
            .1
            .public()
            .to_owned()
    };
    assert_ne!(public(&one), public(&other));
}

#[test]
fn a_key_that_was_handed_in_comes_back_exactly_as_it_was() {
    // An update is a second image of the same machine. A build that made a new
    // key here would rotate the identity of every client that trusted it, with
    // nothing in the configuration to explain why.
    let first = produced(GENERATED);
    let (name, pair) = first.pairs().next().expect("one pair");
    let private = pair.private().to_owned();

    let mut given = Given::new();
    given.insert(name.to_owned(), SecretString::from(private.as_str()));
    let second = Material::produced(&wanted(GENERATED), &given).expect("the key it was given");
    let (_, kept) = second.pairs().next().expect("one pair");

    assert_eq!(kept.private(), private, "byte for byte, not re-encoded");
    assert!(
        second.fresh().is_empty(),
        "and the build says it made nothing: {:?}",
        second.fresh()
    );
    assert_eq!(
        first.fresh(),
        ["ssh-nick"],
        "where the first one says it did"
    );
}

#[test]
fn a_second_account_gets_a_key_without_the_first_one_losing_its() {
    // The case that decides whether "reuse" is a property of the directory or
    // of each key in it. Adding an account to a machine is not a reason to
    // re-key the accounts that were already there.
    let two = GENERATED.1.replace(
        "users:\n  - name: nick\n    service: false\n",
        "users:\n  - name: nick\n    service: false\n  - name: ada\n    service: false\n",
    );
    let two = two.replace(
        "    - user: nick\n      keys: [generate]\n",
        "    - user: nick\n      keys: [generate]\n    - user: ada\n      keys: [generate]\n",
    );

    let first = produced(GENERATED);
    let (_, pair) = first.pairs().next().expect("one pair");
    let mut given = Given::new();
    given.insert("ssh-nick".to_owned(), SecretString::from(pair.private()));

    let second =
        Material::produced(&wanted((GENERATED.0, &two)), &given).expect("one made, one kept");
    let public: BTreeMap<&str, &str> = second
        .pairs()
        .map(|(name, pair)| (name, pair.public()))
        .collect();
    assert_eq!(second.fresh(), ["ssh-ada"]);
    assert_eq!(public["ssh-nick"], pair.public());
    assert!(public.contains_key("ssh-ada"));
}

// --- what is refused ---------------------------------------------------

#[test]
fn something_in_the_directory_that_is_not_a_key_stops_the_build() {
    // Never replaced: it is the operator's file, it is exactly where their key
    // would be, and a build that quietly made a second one would leave them
    // with a machine their key does not open.
    let mut given = Given::new();
    given.insert(
        "ssh-nick".to_owned(),
        SecretString::from("a note to myself\n"),
    );

    let Err(error) = Material::produced(&wanted(GENERATED), &given) else {
        panic!("a note is not a private key");
    };
    assert!(matches!(error, Error::NotAKey { .. }));
    assert!(
        error.to_string().contains("ssh-nick"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("Move it aside"),
        "and says what to do about it: {}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_key_that_was_truncated_is_not_taken_for_a_key() {
    // How a half-written file presents itself, which is what a build
    // interrupted at the wrong moment leaves behind.
    let whole = produced(GENERATED);
    let (_, pair) = whole.pairs().next().expect("one pair");
    let half = &pair.private()[..pair.private().len() / 2];

    let mut given = Given::new();
    given.insert("ssh-nick".to_owned(), SecretString::from(half));
    let Err(error) = Material::produced(&wanted(GENERATED), &given) else {
        panic!("half a key is not a key");
    };
    assert!(
        matches!(error, Error::NotAKey { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

// --- what a module is allowed to see ----------------------------------

#[test]
fn a_module_sees_the_public_half_and_there_is_nowhere_for_the_other_one() {
    let material = produced(GENERATED);
    let generated = material.generated();
    let (_, pair) = material.pairs().next().expect("one pair");

    assert_eq!(generated.public("ssh-nick"), Some(pair.public()));
    assert!(generated.produced(), "this came from a build");
    assert_eq!(
        generated.public("ssh-somebody-else"),
        None,
        "and nothing else"
    );
}

#[test]
fn nothing_generated_is_not_the_same_answer_as_a_build_that_generated_nothing() {
    // The difference a module acts on: `atomos validate` makes no key and is
    // not a defect; a build that produced no key for an account that needs one
    // is.
    let unknown = atomos_modulekit::material::Generated::unknown();
    assert!(!unknown.produced());
    assert!(
        Material::produced(&[], &Given::new())
            .expect("nothing to make")
            .generated()
            .produced()
    );
}

#[test]
fn what_a_build_is_handed_prints_its_programs_by_size_and_no_key() {
    // The material is made before the plan and kept by whoever built, so
    // the delivery carries no private half at all; the init and every
    // program are said by their sizes, not printed byte by byte.
    let signer = atomos_engine::secure_boot::Signer::of_a_test_run().expect("a key");
    let policy = atomos_engine::pcr_policy::PolicyKeys::generate().expect("two keys");
    let programs = atomos_engine::deliver::Programs::from([(
        atomos_programs::POOLS.name.to_owned(),
        vec![0u8; 3],
    )]);
    let delivery = atomos_engine::build::Delivery {
        init: &[0u8; 4096],
        programs: &programs,
        manual: None,
        desktop: None,
        crates: &atomos_engine::sbom::crates::Lists::new(),
        vault: Some("web-password: sealed"),
        variables: &[],
        file: "gw.atomos.yaml",
        builder: &atomos_engine::manifest::Builder::default(),
        version: None,
        progress: &atomos_engine::progress::Silent,
        signer: &signer,
        policy: &policy,
        ends: None,
        accounting: &atomos_engine::accounting::Accounting::of_the_clock_alone(
            "a test of the material, whose steps' cost it does not read",
        ),
        beside: None,
        service_base: None,
    };
    let printed = format!("{delivery:?}");
    assert!(printed.contains("init: 4096 bytes"), "{printed}");
    assert!(!printed.contains("0, 0, 0"), "{printed}");
    // Every program by its name and size, and the vault by its size alone:
    // its names are its own business.
    assert!(
        printed.contains("programs: [\"atomos-pools: 3 bytes\"]"),
        "{printed}"
    );
    assert!(printed.contains("vault: Some(\"20 bytes\")"), "{printed}");
    // And the PCR policy keys by their names alone.
    assert!(
        printed.contains(
            "policy: PolicyKeys { moment: PolicyKey { .. }, ready: PolicyKey { .. }, pools: false }"
        ),
        "{printed}"
    );
}

// --- a WireGuard peer's ------------------------------------------------

/// A machine reached at its domain, whose VPN lets two devices in, each by
/// the public half written in the project.
const PEERED: (&str, &str) = (
    "domain: office.example.com\nnetworks:\n  - name: external\n    internet: exposed\n  \
     - name: vpn\n    range: 10.99.0.0/24\n    vpn:\n      peers:\n        \
     - name: sensor-hall\n          address: 10.99.0.2\n          key: \
     xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n        \
     - name: camera\n          address: 10.99.0.3\n          key: \
     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
    "networks:\n  - network: external\n  - network: vpn\n    role: provider\ndns:\n  \
     upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
);

/// Verifies: D-20261229-2152-19, Q-487, Q-489 (a foreign device's private
/// half is never the build's). Technique: partition -- a machine whose
/// devices are let in, with an account that asks for a key and without.
/// Oracle: decision 0013 (the build's material is an account's alone).
#[test]
fn a_device_a_project_lets_in_is_no_material_of_the_build_s() {
    assert_eq!(wanted(PEERED), Vec::<Want>::new());
    assert!(produced(PEERED).is_empty());
    let with_an_account = (
        PEERED.0,
        &*format!(
            "{}users:\n  - name: nick\n    service: false\nssh:\n  reachable_from: [vpn]\n  \
             users:\n    - user: nick\n      keys: [generate]\n",
            PEERED.1
        ),
    );
    assert_eq!(
        wanted(with_an_account)
            .iter()
            .map(|want| want.name.as_str())
            .collect::<Vec<_>>(),
        ["ssh-nick"]
    );
}

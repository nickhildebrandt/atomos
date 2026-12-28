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

/// The material a configuration wants, made from nothing given, by a
/// signer of its own.
fn produced(machine: (&str, &str)) -> Material {
    Material::produced(
        &wanted(machine),
        &Given::new(),
        &common::a_signer_of_its_own(),
    )
    .expect("a machine that can make a key")
}

/// The public half of the one pair `material` holds.
fn public(material: &Material) -> String {
    material
        .pairs()
        .next()
        .expect("one pair")
        .1
        .public()
        .to_owned()
}

/// Verifies: REQ-UPDATE-194. Technique: partition (a configuration with
/// a generated pair). Oracle: the coordinator's ruling on the review of
/// 2026-12-24, finding 1 -- the keys an image is locked by include the
/// public half of each pair of material it carries, and never the private
/// half.
#[test]
fn a_prepared_build_names_each_pair_s_public_half_and_no_private_one() {
    let made = produced(GENERATED);
    let public: Vec<(String, String)> = made
        .pairs()
        .map(|(name, pair)| (name.to_owned(), pair.public().to_owned()))
        .collect();
    // The private halves the build holds: none where the signer beside it
    // keeps them.
    let private: Vec<String> = made
        .pairs()
        .filter_map(|(_, pair)| pair.private().map(str::to_owned))
        .collect();
    assert_eq!(
        public
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["ssh-nick"]
    );
    let registry = atomos_modulekit::registry::Registry::new(Vec::new(), |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("no module");
    let prepared = common::prepared(
        &common::on(GENERATED.0, GENERATED.1),
        &registry,
        &atomos_modulekit::sources::Sources::new("."),
        made,
    );
    let named: Vec<(String, String)> = prepared
        .public_halves()
        .map(|(name, half)| (name.to_owned(), half.to_owned()))
        .collect();
    assert_eq!(named, public);
    assert!(
        named.iter().all(|(_, half)| private
            .iter()
            .all(|private| !private.contains(half.as_str()))),
        "a public half, not the private file"
    );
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
    assert!(
        public(&material).ends_with(" nick@gw"),
        "the account and the machine: {}",
        public(&material)
    );
}

// --- what it is ---------------------------------------------------------

/// Verifies: REQ-BUILD-785. Technique: partition (an account's pair).
/// Oracle: specification (the brief's item 1: an answer is a public half;
/// nothing of a private key enters the engine's process).
#[test]
fn an_account_s_pair_reaches_the_build_as_its_public_half_alone() {
    let material = produced(GENERATED);
    let (name, pair) = material.pairs().next().expect("one pair");
    assert_eq!(name, "ssh-nick");
    assert!(
        pair.public()
            .starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"),
        "an `authorized_keys` line, with ed25519's own prefix: {}",
        pair.public()
    );
    assert_eq!(
        pair.private(),
        None,
        "its private half is the signer's, which keeps it"
    );
    assert!(!format!("{material:?}").contains("PRIVATE KEY"));
}

// --- fresh, and not fresh ----------------------------------------------

#[test]
fn two_builds_of_one_configuration_make_two_different_keys() {
    // The second named exception to §13: a key two builds agree on was derived
    // from something both builds had, and that is not a secret.
    assert_ne!(public(&produced(GENERATED)), public(&produced(GENERATED)));
}

#[test]
fn a_key_its_signer_kept_comes_back_exactly_as_it_was() {
    // An update is a second image of the same machine. A build that made a new
    // key here would rotate the identity of every client that trusted it, with
    // nothing in the configuration to explain why.
    let signing = common::a_signer_of_its_own();
    let first = Material::produced(&wanted(GENERATED), &Given::new(), &signing).expect("made");
    // A private half handed to the build is not even read: the signer
    // reads the one it kept.
    let mut given = Given::new();
    given.insert(
        "ssh-nick".to_owned(),
        SecretString::from("a note to myself\n"),
    );
    let second = Material::produced(&wanted(GENERATED), &given, &signing).expect("kept");
    assert_eq!(
        public(&second),
        public(&first),
        "the same key, answered again"
    );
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

    let signing = common::a_signer_of_its_own();
    let first = Material::produced(&wanted(GENERATED), &Given::new(), &signing).expect("made");
    let second = Material::produced(&wanted((GENERATED.0, &two)), &Given::new(), &signing)
        .expect("one made, one kept");
    let publics: BTreeMap<&str, &str> = second
        .pairs()
        .map(|(name, pair)| (name, pair.public()))
        .collect();
    assert_eq!(second.fresh(), ["ssh-ada"]);
    assert_eq!(publics["ssh-nick"], public(&first));
    assert!(publics.contains_key("ssh-ada"));
}

// --- what is refused ---------------------------------------------------

/// A keeper that keeps a note where an account's key would be.
#[derive(Debug)]
struct ANote;

impl atomos_build_signer::ssh::Keeper for ANote {
    fn kept(&self, _: &str) -> Result<Option<SecretString>, atomos_build_signer::ssh::Error> {
        Ok(Some(SecretString::from("a note to myself\n")))
    }

    fn keep(
        &self,
        _: &str,
        _: &atomos_build_signer::ssh::Pair,
    ) -> Result<(), atomos_build_signer::ssh::Error> {
        Err(atomos_build_signer::ssh::Error::Keeping {
            why: "nothing is kept over a note".to_owned(),
        })
    }
}

#[test]
fn something_kept_that_is_not_a_key_stops_the_build() {
    // Never replaced: it is the operator's file, it is exactly where their key
    // would be, and a signer that quietly made a second one would leave them
    // with a machine their key does not open.
    let keys = atomos_build_signer::Keys::of_a_test_run()
        .expect("keys of the run's own")
        .keeping(Ok(Box::new(ANote)));
    let Err(error) =
        Material::produced(&wanted(GENERATED), &Given::new(), &common::signing_by(keys))
    else {
        panic!("a note is not a private key");
    };
    assert!(
        matches!(&error, Error::Unpaired { name, .. } if name == "ssh-nick"),
        "{}",
        atomos_error::said(&error)
    );
    let said = atomos_error::said(&error);
    assert!(said.contains("\"ssh-nick\""), "{said}");
    assert!(
        said.contains("Move it aside"),
        "and says what to do about it: {said}"
    );
}

// --- what a module is allowed to see ----------------------------------

#[test]
fn a_module_sees_the_public_half_and_there_is_nowhere_for_the_other_one() {
    let material = produced(GENERATED);
    let generated = material.generated();

    assert_eq!(
        generated.public("ssh-nick"),
        Some(public(&material).as_str())
    );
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
        Material::produced(&[], &Given::new(), common::signing())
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
    let signing = common::signing_by(
        atomos_build_signer::Keys::of_a_test_run().expect("keys of the run's own"),
    );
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
        signing: &signing,
        ends: None,
        accounting: &atomos_engine::accounting::Accounting::of_the_clock_alone(
            "a test of the material, whose steps' cost it does not read",
        ),
        beside: None,
        service_base: None,
        line: &atomos_engine::taken::Line::default(),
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
    // And the keys by the way to their signer alone: the build holds none.
    assert!(
        printed.contains("signing: Signing { session: "),
        "{printed}"
    );
    assert!(!printed.contains("PRIVATE KEY"), "{printed}");
}

// --- a WireGuard peer's ------------------------------------------------

/// A machine reached at its domain, whose VPN has a device whose pair the
/// build makes, and one whose key is written.
const PEERED: (&str, &str) = (
    "domain: office.example.com\nnetworks:\n  - name: external\n    internet: exposed\n  \
     - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        \
     - name: sensor-hall\n          address: 10.99.0.2\n          key: generate\n        \
     - name: camera\n          address: 10.99.0.3\n          key: \
     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
    "networks:\n  - network: external\n  - network: vpn\n    role: provider\ndns:\n  \
     upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
);

#[test]
fn a_device_whose_key_is_generate_gets_a_wireguard_pair_and_one_written_none() {
    // Q-158: named by its network and its name, as the operator finds it.
    let wants = wanted(PEERED);
    assert_eq!(wants.len(), 1, "{wants:?}");
    assert_eq!(wants[0].name, "wireguard-vpn-sensor-hall");
    assert_eq!(
        wants[0].kind,
        atomos_cryptography::policy::keys::KeyKind::WireGuardPeer
    );
    let material = produced(PEERED);
    let (name, pair) = material.pairs().next().expect("one pair");
    assert_eq!(name, "wireguard-vpn-sensor-hall");
    // Each half as `wg` writes it: 32 bytes of base64, the private one on a
    // line of its own.
    assert_eq!(pair.public().len(), 44, "{}", pair.public());
    let private = pair.private().expect("a peer's, the build's");
    assert!(private.ends_with("=\n"), "a line of its own");
    assert_eq!(private.trim().len(), 44);
    assert_eq!(material.fresh(), ["wireguard-vpn-sensor-hall"]);
}

#[test]
fn a_device_s_key_handed_in_comes_back_and_its_public_half_is_derived_again() {
    let first = produced(PEERED);
    let (_, pair) = first.pairs().next().expect("one pair");
    let mut given: Given = BTreeMap::new();
    given.insert(
        "wireguard-vpn-sensor-hall".to_owned(),
        SecretString::from(pair.private().expect("a peer's")),
    );
    let again = Material::produced(&wanted(PEERED), &given, common::signing()).expect("kept");
    let (_, kept) = again.pairs().next().expect("one pair");
    assert_eq!(kept.private(), pair.private());
    assert_eq!(kept.public(), pair.public());
    assert_eq!(again.fresh(), [] as [String; 0]);
    // A file there that is no key stops the build, naming it.
    given.insert(
        "wireguard-vpn-sensor-hall".to_owned(),
        SecretString::from("not a key\n"),
    );
    let Err(Error::NotAKey { name, why }) =
        Material::produced(&wanted(PEERED), &given, common::signing())
    else {
        panic!("a file that is no key is not taken for one");
    };
    assert_eq!(name, "wireguard-vpn-sensor-hall");
    assert!(why.contains("base64"), "{why}");
    given.insert(
        "wireguard-vpn-sensor-hall".to_owned(),
        SecretString::from("AAEC\n"),
    );
    let Err(Error::NotAKey { why, .. }) =
        Material::produced(&wanted(PEERED), &given, common::signing())
    else {
        panic!("a key cut short is not taken for one");
    };
    assert!(why.contains("32 bytes"), "{why}");
}

/// An account's pair asked of the signer, under `name`.
fn an_account_s(name: &str) -> Want {
    Want {
        name: name.to_owned(),
        comment: "an account of gw".to_owned(),
        kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
    }
}

#[test]
fn a_pair_the_signer_made_is_told_before_a_later_request_fails() {
    // §6a, the enginesigning interdiff review 2's finding 1: the signer
    // writes a pair as it answers it, so a request after it that fails --
    // here a name that is no account's, which the signer refuses -- must not
    // leave the pair it already wrote untold. It is told as its answer
    // comes; the one refused is not.
    let signing = common::a_signer_of_its_own();
    let mut told = Vec::new();
    let refused = Material::produced_saying(
        &[an_account_s("ssh-alice"), an_account_s("ssh-.bob")],
        &Given::new(),
        &signing,
        |name| told.push(name.to_owned()),
    )
    .err();
    assert!(
        matches!(&refused, Some(Error::Unpaired { name, .. }) if name == "ssh-.bob"),
        "{refused:?}"
    );
    assert_eq!(told, ["ssh-alice"]);

    // Asked again, alice's pair is kept, and nothing is told of it.
    let mut told = Vec::new();
    let kept = Material::produced_saying(
        &[an_account_s("ssh-alice")],
        &Given::new(),
        &signing,
        |name| told.push(name.to_owned()),
    )
    .expect("kept");
    assert!(kept.fresh().is_empty() && told.is_empty(), "{told:?}");
}

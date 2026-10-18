// SPDX-License-Identifier: Apache-2.0

//! The second thing a build delivers: the material the operator keeps.
//!
//! Two properties carry this file, and they pull in opposite directions. A key
//! nobody has seen before must be different every time, or it is not a secret;
//! a key the operator already has must come back unchanged, or an update
//! locks them out of their own machine. Everything else here is about saying so
//! when something goes wrong, because the one thing this must never do is
//! replace a private key.

use std::collections::BTreeMap;

use atomos_config::parse;
use atomos_engine::material::{Error, Given, Material, Want};
use zeroize::Zeroizing;

/// A configuration whose one account gets its key from the build.
const GENERATED: &str = "name: gw\nnetworks:\n  - name: private\n    role: provider\n    \
     vlan: 30\n    address: 192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
     users:\n  - name: nick\nssh:\n  reachable_from: [private]\n  users:\n    \
     - name: nick\n      keys: generate\n";

/// The same machine, with the key written in the file instead.
const DECLARED: &str = "name: gw\nnetworks:\n  - name: private\n    role: provider\n    \
     vlan: 30\n    address: 192.168.10.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
     users:\n  - name: nick\n    ssh_keys: [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs nick@somewhere\"]\n\
     ssh:\n  reachable_from: [private]\n  users:\n    - name: nick\n      keys: declared\n";

fn wanted(source: &str) -> Vec<Want> {
    Material::wanted(&parse("gw.yaml", source).expect("the fixture parses"))
}

fn made(source: &str) -> Material {
    Material::produced(&wanted(source), &Given::new()).expect("a machine that can make a key")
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
        wanted("name: gw\n"),
        Vec::<atomos_engine::material::Want>::new()
    );
}

#[test]
fn the_public_half_says_who_it_belongs_to() {
    // A directory of keys with no comments in them is a directory nobody can
    // sort out a year later.
    let material = made(GENERATED);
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
    let material = made(GENERATED);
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
    let material = made(GENERATED);
    let (name, pair) = material.pairs().next().expect("one pair");

    let mut given = Given::new();
    given.insert(name.to_owned(), Zeroizing::new(pair.private().to_owned()));
    let again = Material::produced(&wanted(GENERATED), &given).expect("the key it just made");
    let (_, read_back) = again.pairs().next().expect("one pair");

    assert_eq!(read_back.public(), pair.public());
}

// --- fresh, and not fresh ----------------------------------------------

#[test]
fn two_builds_of_one_configuration_make_two_different_keys() {
    // The second named exception to §13: a key two builds agree on was derived
    // from something both builds had, and that is not a secret.
    let one = made(GENERATED);
    let other = made(GENERATED);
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
    let first = made(GENERATED);
    let (name, pair) = first.pairs().next().expect("one pair");
    let private = pair.private().to_owned();

    let mut given = Given::new();
    given.insert(name.to_owned(), Zeroizing::new(private.clone()));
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
    let two = GENERATED.replace(
        "users:\n  - name: nick\n",
        "users:\n  - name: nick\n  - name: ada\n",
    );
    let two = two.replace(
        "    - name: nick\n      keys: generate\n",
        "    - name: nick\n      keys: generate\n    - name: ada\n      keys: generate\n",
    );

    let first = made(GENERATED);
    let (_, pair) = first.pairs().next().expect("one pair");
    let mut given = Given::new();
    given.insert(
        "ssh-nick".to_owned(),
        Zeroizing::new(pair.private().to_owned()),
    );

    let second = Material::produced(&wanted(&two), &given).expect("one made, one kept");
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
        Zeroizing::new("a note to myself\n".to_owned()),
    );

    let Err(error) = Material::produced(&wanted(GENERATED), &given) else {
        panic!("a note is not a private key");
    };
    assert!(matches!(error, Error::NotAKey { .. }));
    assert!(error.to_string().contains("ssh-nick"), "{error}");
    assert!(
        error.to_string().contains("Move it aside"),
        "and says what to do about it: {error}"
    );
}

#[test]
fn a_key_that_was_truncated_is_not_taken_for_a_key() {
    // How a half-written file presents itself, which is what a build
    // interrupted at the wrong moment leaves behind.
    let whole = made(GENERATED);
    let (_, pair) = whole.pairs().next().expect("one pair");
    let half = &pair.private()[..pair.private().len() / 2];

    let mut given = Given::new();
    given.insert("ssh-nick".to_owned(), Zeroizing::new(half.to_owned()));
    let Err(error) = Material::produced(&wanted(GENERATED), &given) else {
        panic!("half a key is not a key");
    };
    assert!(matches!(error, Error::NotAKey { .. }), "{error}");
}

// --- what a module is allowed to see ----------------------------------

#[test]
fn a_module_sees_the_public_half_and_there_is_nowhere_for_the_other_one() {
    let material = made(GENERATED);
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
    let unknown = atomos_modulekit::Generated::unknown();
    assert!(!unknown.produced());
    assert!(
        Material::produced(&[], &Given::new())
            .expect("nothing to make")
            .generated()
            .produced()
    );
}

#[test]
fn what_a_build_is_handed_prints_without_the_keys_in_it() {
    // The private halves are wrapped to be wiped, and the wrapper prints what
    // it holds: a `dbg!` of the delivery would have put the operator's keys in
    // a log.
    let mut given = atomos_engine::material::Given::new();
    given.insert(
        "ssh-nick".to_owned(),
        zeroize::Zeroizing::new("-----BEGIN OPENSSH PRIVATE KEY----- secret".to_owned()),
    );
    let delivery = atomos_engine::build::Delivery {
        init: &[0u8; 4096],
        fitting: atomos_engine::deliver::Fitting::Shipped,
        vault: None,
        given: &given,
        variables: &[],
        progress: &atomos_engine::progress::Silent,
        signer: None,
    };
    let printed = format!("{delivery:?}");
    assert!(printed.contains("ssh-nick"), "{printed}");
    assert!(!printed.contains("secret"), "{printed}");
    assert!(printed.contains("4096 bytes"), "{printed}");
}

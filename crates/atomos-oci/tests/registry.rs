// SPDX-License-Identifier: Apache-2.0

//! Against a real registry.
//!
//! Everything else about the pull is pure and tested without a network. What
//! is left is the conversation, and the only thing that can answer it
//! faithfully is a registry: the challenge a real one sends, the token it
//! issues, and whether the blob it serves hashes to its own name.
//!
//! Behind the `network` feature, so an ordinary test run needs no network. The
//! `mechanism` stage turns it on when the registry is reachable and reports a
//! skip when it is not — which is what a machine behind a proxy or offline
//! gets, rather than a failure about something it cannot fix.

#![cfg(feature = "network")]

use atomos_oci::client::Client;
use atomos_oci::digest::Digest;
use atomos_oci::manifest::Document;
use atomos_oci::reference::{Reference, Version};

/// The base image atomos builds on. Not configurable (§11b): which
/// distribution the image is built from is a decision the project made, and a
/// field for it would be a field for a combination nobody has tested.
const BASE: &str = "debian:trixie-slim";

/// Walk from a tag to the manifest for this machine, once.
///
/// One walk rather than one per test: a registry rate-limits anonymous
/// callers -- every manifest it serves counts, a `HEAD` does not -- and a test
/// suite that asks the same questions separately spends that quota on
/// repetition. Two manifests are fetched here.
fn walk(client: &mut Client, reference: &Reference) -> atomos_oci::manifest::Manifest {
    let Version::Tag(tag) = &reference.version else {
        panic!("the base image is named by a tag");
    };
    // What a build asks first, and the only thing a warm one asks: the
    // digest, from the headers alone.
    let named = client
        .named(tag)
        .expect("the registry answers")
        .expect("Docker Hub says the digest of what a tag names");
    assert!(
        named.digest.starts_with("sha256:") && named.digest.len() == 71,
        "the digest a build's record names: {}",
        named.digest
    );

    // An index, because Debian is published for several machines -- and the
    // same one the headers named, fetched the way a registry that does not
    // say the digest is asked.
    let (document, digest, _) = client
        .document(&reference.version)
        .expect("the registry answers");
    assert_eq!(digest, named.digest, "the headers name what the tag serves");
    let Document::Index(index) = document else {
        panic!("debian is published as an index; a manifest here means the shape changed");
    };
    let entry = index.for_this_machine().expect("amd64 is published");

    // The manifest the index names, as the bytes a build keeps, checked
    // against the digest on the way in.
    let bytes = client.manifest(entry).expect("the manifest verifies");
    let Ok(Document::Manifest(image)) = atomos_oci::manifest::read(&entry.media_type, &bytes)
    else {
        panic!("the bytes read back as the manifest the entry announced");
    };
    image
}

#[test]
fn the_base_image_can_be_fetched_and_its_blobs_are_what_they_claim() {
    let reference = Reference::read(BASE).expect("a usable reference");
    let mut client = Client::new(&reference);
    let image = walk(&mut client, &reference);

    assert!(
        !image.layers.is_empty(),
        "an image with no layers is an image with no root filesystem"
    );
    assert!(
        image.layers.iter().all(|layer| layer.size > 0),
        "a layer of no bytes is nothing to apply"
    );

    // The property the whole verification rests on, against a registry rather
    // than against our own bytes. The configuration blob rather than a layer:
    // it is a few hundred bytes and answers the same question.
    let wanted = Digest::read(&image.config.digest).expect("a digest");
    let bytes = client
        .blob(&wanted, image.config.size)
        .expect("the blob verifies");
    assert_eq!(bytes.len() as u64, image.config.size);
    assert!(
        serde_json::from_slice::<serde_json::Value>(&bytes).is_ok(),
        "an image configuration is JSON"
    );
}

#[test]
fn asking_for_something_that_is_not_there_says_what_the_registry_answered() {
    let reference = Reference::read("debian:no-such-tag-exists-here").expect("a usable reference");
    let mut client = Client::new(&reference);

    let Err(error) = client.document(&reference.version) else {
        panic!("that tag does not exist");
    };
    let rendered = error.to_string();
    assert!(
        rendered.contains("fetching the manifest"),
        "the message must say what was being asked for: {rendered}"
    );
    assert!(
        rendered.contains("404") || rendered.contains("401"),
        "and what came back: {rendered}"
    );
}

#[test]
fn where_tokens_come_from_is_learned_once_and_asked_first_after_that() {
    // A tag that is not there: the conversation is the same, and an answer of
    // "no such manifest" is not one a registry counts against a quota.
    let reference = Reference::read("debian:no-such-tag-exists-here").expect("a usable reference");
    let mut first = Client::new(&reference);
    let _ = first.document(&reference.version);
    let source = first
        .token_source()
        .expect("the registry said where tokens come from")
        .to_owned();

    // Asked first, and taken: the registry answers the question rather than
    // refusing it, and the address stays what it was.
    let mut second = Client::new(&reference).tokens_from(source.clone());
    let Err(error) = second.document(&reference.version) else {
        panic!("that tag does not exist");
    };
    assert!(
        error.to_string().contains("404"),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(second.token_source(), Some(source.as_str()));

    // An address that gives no token is a request without one, and the
    // registry's refusal says where to ask instead.
    let mut third = Client::new(&reference).tokens_from("https://127.0.0.1:9/token".to_owned());
    let Err(error) = third.document(&reference.version) else {
        panic!("that tag does not exist");
    };
    assert!(
        error.to_string().contains("404"),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(third.token_source(), Some(source.as_str()));
}

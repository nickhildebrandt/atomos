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

use atomos_oci::digest::Digest;
use atomos_oci::manifest::Document;
use atomos_oci::{Client, Reference};

/// The base image atomos builds on. Not configurable (§11b): which
/// distribution the image is built from is a decision the project made, and a
/// field for it would be a field for a combination nobody has tested.
const BASE: &str = "debian:trixie-slim";

#[test]
fn the_base_image_can_be_fetched_and_says_what_it_is_made_of() {
    let reference = Reference::parse(BASE).expect("a usable reference");
    let mut client = Client::new(&reference);

    // An index, because Debian is published for several machines.
    let (document, digest) = client
        .document(&reference.version)
        .expect("the registry answers");
    assert!(
        digest.starts_with("sha256:") && digest.len() == 71,
        "the digest a lockfile would pin to: {digest}"
    );

    let Document::Index(index) = document else {
        panic!("debian is published as an index; a manifest here means the shape changed");
    };
    let entry = index.for_this_machine().expect("amd64 is published");

    // And the manifest that entry names.
    let pinned = reference.pinned(&entry.digest);
    let (document, _) = client
        .document(&pinned.version)
        .expect("the registry answers");
    let Document::Manifest(image) = document else {
        panic!("an index entry names a manifest");
    };

    assert!(
        !image.layers.is_empty(),
        "an image with no layers is an image with no root filesystem"
    );
    assert!(
        image.layers.iter().all(|layer| layer.size > 0),
        "a layer of no bytes is nothing to apply"
    );
}

#[test]
fn a_blob_that_is_served_hashes_to_its_own_name() {
    // The property the whole verification rests on, checked against a registry
    // rather than against our own bytes.
    let reference = Reference::parse(BASE).expect("a usable reference");
    let mut client = Client::new(&reference);

    let (document, _) = client
        .document(&reference.version)
        .expect("the registry answers");
    let Document::Index(index) = document else {
        panic!("an index");
    };
    let entry = index.for_this_machine().expect("amd64");
    let (document, _) = client
        .document(&reference.pinned(&entry.digest).version)
        .expect("the registry answers");
    let Document::Manifest(image) = document else {
        panic!("a manifest");
    };

    // The configuration blob rather than a layer: it is a few hundred bytes
    // and answers the same question.
    let wanted = Digest::parse(&image.config.digest).expect("a digest");
    let bytes = client.blob(&wanted).expect("the blob verifies");
    assert_eq!(bytes.len() as u64, image.config.size);
    assert!(
        serde_json::from_slice::<serde_json::Value>(&bytes).is_ok(),
        "an image configuration is JSON"
    );
}

#[test]
fn asking_for_something_that_is_not_there_says_what_the_registry_answered() {
    let reference = Reference::parse("debian:no-such-tag-exists-here").expect("a usable reference");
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

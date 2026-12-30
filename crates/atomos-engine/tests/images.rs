// SPDX-License-Identifier: Apache-2.0

//! An image from a registry, had from what a cache keeps (Q-142, Q-260) -- no
//! root starts from one (Q-400), a container image does: a reference by
//! digest names what it names for good, so a build that keeps every part of
//! it asks no registry -- through an index to the manifest for this machine,
//! and on to each layer.

mod common;

use std::io::Write as _;

use atomos_archive::tar;
use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::images;
use atomos_engine::store::Cache;
use atomos_oci::digest::Digest;

/// A digest, as a registry writes one.
fn digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
    )
}

/// A layer holding these files, compressed as a registry serves one.
fn layer(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = tar::Writer::new(Vec::new(), tar::Format::Pax);
    for (path, mut contents) in files.iter().copied() {
        let header = tar::Header::file(path.as_bytes(), contents.len() as u64);
        archive.put(&header, &mut contents).expect("added");
    }
    let mut gzip = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
    gzip.write_all(&archive.finish().expect("a tar"))
        .expect("compressed");
    gzip.finish().expect("compressed")
}

/// Keep these bytes in the cache under their digest, which is returned.
fn keep(cache: &Cache, bytes: &[u8]) -> String {
    let named = digest(bytes);
    cache
        .keep_blob(&Digest::read(&named).expect("a digest"), bytes)
        .expect("kept");
    named
}

/// An image's manifest naming these layers, each by its digest and size.
fn manifest(layers: &[Vec<u8>]) -> Vec<u8> {
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let descriptors: Vec<String> = layers
        .iter()
        .map(|bytes| {
            format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{}","size":{}}}"#,
                digest(bytes),
                bytes.len()
            )
        })
        .collect();
    format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{}]}}"#,
        digest(config),
        config.len(),
        descriptors.join(",")
    )
    .into_bytes()
}

/// An index naming this document for this machine, by this media type.
fn index(media_type: &str, named: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"{media_type}","digest":"{}","size":{},"platform":{{"architecture":"amd64","os":"linux"}}}}]}}"#,
        digest(named),
        named.len()
    )
    .into_bytes()
}

#[test]
fn a_kept_image_named_by_digest_is_had_without_asking_any_registry() {
    let workspace = common::directory("manifest");
    let cache = common::cache(workspace.path());
    let layers = [
        layer(&[("etc/os-release", b"ID=debian\n")]),
        layer(&[("etc/hostname", b"base\n")]),
    ];
    for bytes in &layers {
        keep(&cache, bytes);
    }
    let named = keep(&cache, &manifest(&layers));
    // A registry that is nowhere: asking it at all would fail the test.
    let mut unkept = Vec::new();
    let mut resolved = images::resolve(
        &format!("127.0.0.1:1/base@{named}"),
        &cache,
        &mut unkept,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("had from the cache");
    assert_eq!(resolved.digest(), named);
    assert_eq!(
        resolved.manifest_digest(),
        named,
        "the manifest is what it names"
    );
    let read = resolved.layers(&cache, &mut unkept).expect("kept layers");
    let paths: Vec<Vec<String>> = read
        .iter()
        .map(|entries| {
            entries
                .iter()
                .map(|entry| match entry {
                    atomos_oci::layer::Entry::Present(present) => present.path.clone(),
                    other => panic!("only files were written: {other:?}"),
                })
                .collect()
        })
        .collect();
    assert_eq!(
        paths,
        [["etc/os-release"], ["etc/hostname"]],
        "oldest first"
    );
    // Each as the tree holds it: the mode the layer gave, and the bytes.
    let atomos_oci::layer::Entry::Present(first) = read[0][0].clone() else {
        unreachable!("said above");
    };
    let entry = images::entry_of(first);
    assert_eq!(entry.mode, 0o644);
    assert_eq!(
        entry.content,
        atomos_modulekit::rootfs::Content::File(b"ID=debian\n".to_vec())
    );
    assert!(unkept.is_empty(), "nothing to keep: {unkept:?}");
}

#[test]
fn a_kept_index_leads_to_the_manifest_for_this_machine_and_both_are_said() {
    let workspace = common::directory("index");
    let cache = common::cache(workspace.path());
    let bytes = layer(&[("etc/os-release", b"ID=debian\n")]);
    keep(&cache, &bytes);
    let image = manifest(std::slice::from_ref(&bytes));
    let manifest_digest = keep(&cache, &image);
    let named = keep(
        &cache,
        &index("application/vnd.oci.image.manifest.v1+json", &image),
    );
    let mut unkept = Vec::new();
    let resolved = images::resolve(
        &format!("127.0.0.1:1/base@{named}"),
        &cache,
        &mut unkept,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("had from the cache");
    assert_eq!(
        resolved.digest(),
        named,
        "what the reference names: the index"
    );
    assert_eq!(resolved.manifest_digest(), manifest_digest);
    assert_eq!(resolved.documents.len(), 2);
    assert_eq!(resolved.manifest.layers.len(), 1);
}

#[test]
fn an_index_that_names_another_index_is_not_followed() {
    let workspace = common::directory("nested");
    let cache = common::cache(workspace.path());
    let image = manifest(&[]);
    let inner = index("application/vnd.oci.image.manifest.v1+json", &image);
    keep(&cache, &inner);
    let named = keep(
        &cache,
        &index("application/vnd.oci.image.index.v1+json", &inner),
    );
    let Err(error) = images::resolve(
        &format!("127.0.0.1:1/base@{named}"),
        &cache,
        &mut Vec::new(),
        Checked::Not(Unchecked::TestAuthority),
    ) else {
        panic!("an index of an index was followed");
    };
    assert!(
        matches!(error, images::Error::Unfollowed(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("names another index"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_layer_the_cache_does_not_keep_is_asked_of_the_registry_and_its_failure_said() {
    let workspace = common::directory("missing");
    let cache = common::cache(workspace.path());
    // The layer is named and never kept, and the registry refuses at once.
    let named = keep(&cache, &manifest(&[layer(&[("etc/x", b"x")])]));
    let mut unkept = Vec::new();
    let mut resolved = images::resolve(
        &format!("127.0.0.1:1/base@{named}"),
        &cache,
        &mut unkept,
        Checked::Not(Unchecked::TestAuthority),
    )
    .expect("the manifest is kept");
    let Err(error) = resolved.layers(&cache, &mut unkept) else {
        panic!("a layer came from nowhere");
    };
    assert!(
        matches!(error, images::Error::Registry(_)),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn what_a_tag_names_is_asked_of_the_registry_on_every_build() {
    // Q-260, §13 -- requirement: a tag names what its registry says now, so
    // it is asked before anything kept is looked at, with the HEAD a
    // registry does not count as a pull. Technique: equivalence partition of
    // the reference (by tag), against a registry that refuses at once.
    // Oracle: the client's own words for that question, which the failure
    // carries.
    let workspace = common::directory("tagged");
    let cache = common::cache(workspace.path());
    let Err(error) = images::resolve(
        "127.0.0.1:1/base:latest",
        &cache,
        &mut Vec::new(),
        Checked::Not(Unchecked::TestAuthority),
    ) else {
        panic!("a tag was answered without asking");
    };
    assert!(
        matches!(error, images::Error::Registry(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("asking what base:latest names"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_document_named_by_digest_the_cache_does_not_keep_is_fetched_by_that_digest() {
    // Q-260 -- requirement: a reference by digest names what it names for
    // good, so where the cache does not keep it, the document is fetched by
    // that digest -- no tag asked first. Technique: equivalence partition of
    // the digest reference (kept, not kept: the kept one above), against a
    // registry that refuses at once. Oracle: the client's words for fetching
    // a document, naming the digest.
    let workspace = common::directory("unkept");
    let cache = common::cache(workspace.path());
    let named = digest(&manifest(&[]));
    let Err(error) = images::resolve(
        &format!("127.0.0.1:1/base@{named}"),
        &cache,
        &mut Vec::new(),
        Checked::Not(Unchecked::TestAuthority),
    ) else {
        panic!("a document came from nowhere");
    };
    assert!(
        matches!(error, images::Error::Registry(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error
            .to_string()
            .contains(&format!("fetching the manifest for base:{named}")),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn every_kind_a_layer_holds_is_the_tree_s_kind_and_a_link_carries_no_attribute() {
    use atomos_modulekit::rootfs::Content;
    use atomos_oci::layer::{Kind, Present};

    let present = |kind: Kind| Present {
        path: "x".to_owned(),
        kind,
        mode: 0o755,
        uid: 1,
        gid: 2,
        xattrs: std::collections::BTreeMap::from([("user.atomos".to_owned(), b"mark".to_vec())]),
    };
    for (kind, content) in [
        (Kind::Directory, Content::Directory),
        (
            Kind::Symlink("y".to_owned()),
            Content::Symlink("y".to_owned()),
        ),
        (
            Kind::HardLink("y".to_owned()),
            Content::HardLink("y".to_owned()),
        ),
    ] {
        let link = matches!(kind, Kind::Symlink(_));
        let entry = images::entry_of(present(kind));
        assert_eq!(entry.content, content);
        assert_eq!(entry.mode, 0o755);
        assert_eq!(entry.xattrs.is_empty(), link, "{content:?}");
    }
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_layer_s_file_is_held_as_a_sandbox_step_hands_it_back_without_what_raises_a_privilege() {
    use atomos_oci::layer::{Kind, Present};
    let present = |kind: Kind, mode: u32| Present {
        path: "x".to_owned(),
        kind,
        mode,
        uid: 0,
        gid: 0,
        xattrs: std::collections::BTreeMap::from([
            ("security.capability".to_owned(), b"cap".to_vec()),
            ("user.atomos".to_owned(), b"mark".to_vec()),
        ]),
    };
    let file = images::entry_of(present(Kind::File(b"ELF".to_vec()), 0o4755));
    assert_eq!(file.mode, 0o755, "no set-user-ID bit (decision 0325)");
    assert_eq!(
        file.xattrs.keys().collect::<Vec<_>>(),
        ["user.atomos"],
        "and no capability"
    );
    let directory = images::entry_of(present(Kind::Directory, 0o2775));
    assert_eq!(directory.mode, 0o2775, "a directory hands down its group");
}

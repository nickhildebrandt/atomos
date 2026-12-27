// SPDX-License-Identifier: Apache-2.0

//! Reading what a registry answers with.
//!
//! The documents here are the real shapes, trimmed to the fields that matter.
//! Reading them is pure, so all of it runs without a network — which is the
//! point of keeping the parsing and the fetching apart.

use atomos_oci::manifest::{self, Document, Error};

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

fn index_body() -> &'static str {
    r#"{
      "schemaVersion": 2,
      "manifests": [
        { "mediaType": "application/vnd.oci.image.manifest.v1+json",
          "digest": "sha256:aaaa", "size": 1234,
          "platform": { "architecture": "arm64", "os": "linux" } },
        { "mediaType": "application/vnd.oci.image.manifest.v1+json",
          "digest": "sha256:bbbb", "size": 5678,
          "platform": { "architecture": "amd64", "os": "linux" } },
        { "mediaType": "application/vnd.oci.image.manifest.v1+json",
          "digest": "sha256:cccc", "size": 90,
          "platform": { "architecture": "unknown", "os": "unknown" } }
      ]
    }"#
}

fn manifest_body() -> &'static str {
    r#"{
      "schemaVersion": 2,
      "config": { "mediaType": "application/vnd.oci.image.config.v1+json",
                  "digest": "sha256:cfff", "size": 700 },
      "layers": [
        { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
          "digest": "sha256:1111", "size": 30000000 },
        { "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
          "digest": "sha256:2222", "size": 400 }
      ]
    }"#
}

#[test]
fn an_index_is_read_as_an_index() {
    let Ok(Document::Index(index)) = manifest::read(OCI_INDEX, index_body().as_bytes()) else {
        panic!("an index should read as one");
    };
    assert_eq!(index.manifests.len(), 3);
}

#[test]
fn the_entry_for_this_machine_is_the_one_picked() {
    let Ok(Document::Index(index)) = manifest::read(OCI_INDEX, index_body().as_bytes()) else {
        panic!("an index");
    };
    let picked = index.for_this_machine().expect("amd64 is there");
    assert_eq!(picked.digest, "sha256:bbbb");
    assert_eq!(picked.size, 5678);
}

#[test]
fn an_image_with_nothing_for_this_machine_lists_what_it_does_have() {
    // The question a person asks next is whether to look elsewhere, and that
    // needs the list rather than a refusal.
    let body = r#"{ "manifests": [
        { "mediaType": "x", "digest": "sha256:a", "size": 1,
          "platform": { "architecture": "arm64", "os": "linux" } },
        { "mediaType": "x", "digest": "sha256:b", "size": 1,
          "platform": { "architecture": "riscv64", "os": "linux" } }
    ] }"#;
    let Ok(Document::Index(index)) = manifest::read(OCI_INDEX, body.as_bytes()) else {
        panic!("an index");
    };
    let Err(error) = index.for_this_machine() else {
        panic!("there is no amd64 entry");
    };
    let rendered = error.to_string();
    assert!(rendered.contains("arm64/linux"), "{rendered}");
    assert!(rendered.contains("riscv64/linux"), "{rendered}");
}

#[test]
fn what_an_index_offers_is_shown_as_text_and_nothing_a_terminal_obeys() {
    // The list is the registry's words in an error the operator reads.
    let body = r#"{ "manifests": [
        { "mediaType": "x", "digest": "sha256:a", "size": 1,
          "platform": { "architecture": "\u001b]0;owned\u0007arm", "os": "linux" } }
    ] }"#;
    let Ok(Document::Index(index)) = manifest::read(OCI_INDEX, body.as_bytes()) else {
        panic!("an index");
    };
    let Err(error) = index.for_this_machine() else {
        panic!("there is no amd64 entry");
    };
    let rendered = error.to_string();
    assert!(!rendered.chars().any(char::is_control), "{rendered:?}");
    assert!(rendered.contains("arm/linux"), "{rendered}");
}

#[test]
fn an_index_whose_entries_say_nothing_about_machines_says_that_instead() {
    let body = r#"{ "manifests": [ { "mediaType": "x", "digest": "sha256:a", "size": 1 } ] }"#;
    let Ok(Document::Index(index)) = manifest::read(OCI_INDEX, body.as_bytes()) else {
        panic!("an index");
    };
    let Err(error) = index.for_this_machine() else {
        panic!("nothing says amd64");
    };
    assert!(
        error
            .to_string()
            .contains("nothing that says which machine"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_manifest_keeps_its_layers_in_order() {
    // Applying them in this order and no other is what makes a root
    // filesystem; a set would be a different image.
    let Ok(Document::Manifest(image)) = manifest::read(OCI_MANIFEST, manifest_body().as_bytes())
    else {
        panic!("a manifest should read as one");
    };
    assert_eq!(image.config.digest, "sha256:cfff");
    assert_eq!(
        image
            .layers
            .iter()
            .map(|layer| layer.digest.as_str())
            .collect::<Vec<_>>(),
        ["sha256:1111", "sha256:2222"]
    );
    assert_eq!(image.layers[0].size, 30_000_000);
}

#[test]
fn both_formats_in_circulation_are_read_and_neither_is_preferred() {
    for media_type in [OCI_INDEX, DOCKER_LIST] {
        assert!(matches!(
            manifest::read(media_type, index_body().as_bytes()),
            Ok(Document::Index(_))
        ));
    }
    for media_type in [OCI_MANIFEST, DOCKER_MANIFEST] {
        assert!(matches!(
            manifest::read(media_type, manifest_body().as_bytes()),
            Ok(Document::Manifest(_))
        ));
    }
}

#[test]
fn everything_that_is_read_is_offered_in_the_accept_header() {
    // A registry picks what to send from this list. Anything readable that is
    // left out is a round trip somebody makes and then cannot use.
    let accepted = manifest::accepted();
    for media_type in [OCI_INDEX, DOCKER_LIST, OCI_MANIFEST, DOCKER_MANIFEST] {
        assert!(accepted.contains(media_type), "{media_type} is not offered");
    }
}

#[test]
fn something_that_is_neither_says_what_it_was() {
    // The old v1 manifest, which registries still serve to old clients.
    let Err(error) = manifest::read(
        "application/vnd.docker.distribution.manifest.v1+prettyjws",
        b"{}",
    ) else {
        panic!("v1 is not read");
    };
    assert!(matches!(error, Error::UnknownType { .. }));
    assert!(
        error.to_string().contains("prettyjws"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_document_that_does_not_parse_says_which_type_it_claimed_to_be() {
    // Treating an index as a manifest is the confusing failure this avoids:
    // an index has no `layers`, and the message would otherwise be about a
    // missing field rather than about the wrong document.
    let Err(error) = manifest::read(OCI_MANIFEST, index_body().as_bytes()) else {
        panic!("an index is not a manifest");
    };
    assert!(matches!(error, Error::Malformed { .. }));
    assert!(
        error.to_string().contains("image.manifest"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_kept_document_is_read_by_what_it_says_it_is_or_by_what_it_lists() {
    // Neither fixture says its media type, which OCI allows: an index is
    // known by its manifests, anything else is read as a manifest.
    assert!(matches!(
        manifest::read_kept(index_body().as_bytes()),
        Ok(Document::Index(_))
    ));
    assert!(matches!(
        manifest::read_kept(manifest_body().as_bytes()),
        Ok(Document::Manifest(_))
    ));
    // One that says what it is is read as that: Docker's list, which lists
    // its manifests as an OCI index does.
    let said = index_body().replacen('{', &format!("{{\"mediaType\": \"{DOCKER_LIST}\","), 1);
    assert!(matches!(
        manifest::read_kept(said.as_bytes()),
        Ok(Document::Index(_))
    ));
    // And one that says it is something else is refused for that.
    let other = manifest_body().replacen('{', "{\"mediaType\": \"text/plain\",", 1);
    let Err(Error::UnknownType { media_type }) = manifest::read_kept(other.as_bytes()) else {
        panic!("a document of another type is not read");
    };
    assert_eq!(media_type, "text/plain");
}

#[test]
fn a_kept_document_that_is_not_json_is_malformed() {
    let Err(error) = manifest::read_kept(b"not a document") else {
        panic!("bytes that are not JSON are not a document");
    };
    assert!(
        matches!(error, Error::Malformed { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "the registry answered with \"a kept document\" that does not parse as one: it is no \
         JSON at line 1, column 2"
    );
}

#[test]
fn a_document_cut_short_is_said_to_end_early() {
    // Equivalence class "ends early" of the parser's three faults over
    // memory; the oracle is the message, with the place it stopped.
    let Err(error) = manifest::read(OCI_MANIFEST, b"{\"schemaVersion\": 2,") else {
        panic!("half a document is none");
    };
    assert_eq!(
        error.to_string(),
        format!(
            "the registry answered with \"{OCI_MANIFEST}\" that does not parse as one: it ends \
             before it is whole at line 1, column 20"
        )
    );
}

#[test]
fn a_document_that_does_not_parse_never_quotes_what_it_read() {
    // Requirement: errors of a crate a secret passes through say nothing a
    // server sent (CONTRIBUTING rule 39). atomos-json's own words quote a
    // value of the wrong type; this one is a string where a size belongs.
    let body = manifest_body().replacen("\"size\": 400", "\"size\": \"hunter2\"", 1);
    assert_ne!(body, manifest_body(), "the fixture says a layer's size");
    let Err(error) = manifest::read(OCI_MANIFEST, body.as_bytes()) else {
        panic!("a schema version that is text is refused");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains("a value is not what the document holds there"),
        "{said}"
    );
    assert!(!said.contains("hunter2"), "{said}");
}

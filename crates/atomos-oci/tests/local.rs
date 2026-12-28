// SPDX-License-Identifier: Apache-2.0

//! An image of the computer that builds: its name, and the archive its
//! container tool saves it as (Q-709).
//!
//! The archives are written here, member by member, in each form a tool
//! writes -- Podman's `oci-archive`, Docker 25's layout with its older
//! description beside it, Docker's image store saving an index -- so that what
//! a test reads is visible in it. The real tools' archives are the oracle of
//! `atomos-engine`'s test of taking an image, on a build VM where they are
//! installed.

use std::collections::BTreeMap;

use atomos_archive::tar;
use atomos_oci::digest::Digest;
use atomos_oci::local::{self, Error, Name, Saved};
use proptest::prelude::*;

const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const LAYER: &str = "application/vnd.oci.image.layer.v1.tar";
const CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const CREATED: &str = "2026-12-27T21:09:00Z";

/// The digest of `bytes`, as an image names it.
fn digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        hex::encode(atomos_cryptography::digest::content(bytes))
    )
}

/// A member's name under the layout's blobs.
fn blob_name(bytes: &[u8]) -> String {
    format!("blobs/sha256/{}", &digest(bytes)["sha256:".len()..])
}

/// A descriptor of `bytes` as `media_type`, with a platform where one is
/// given.
fn descriptor(media_type: &str, bytes: &[u8], platform: Option<&str>) -> atomos_json::Value {
    let mut described = atomos_json::json!({
        "mediaType": media_type,
        "digest": digest(bytes),
        "size": bytes.len(),
    });
    if let Some(platform) = platform {
        let (os, architecture) = platform.split_once('/').expect("os/architecture");
        described["platform"] = atomos_json::json!({ "os": os, "architecture": architecture });
    }
    described
}

/// One image: its configuration, its layers and its manifest, as bytes.
struct Image {
    config: Vec<u8>,
    layers: Vec<Vec<u8>>,
    manifest: Vec<u8>,
}

impl Image {
    /// An image for `platform` (`os/architecture`) of two layers.
    fn for_platform(platform: &str) -> Self {
        Self::of(
            platform,
            vec![
                layer(&[("etc/shop.conf", b"listen 8080\n")]),
                layer(&[("usr/bin/shop", platform.as_bytes())]),
            ],
        )
    }

    /// An image for `platform` of `layers`.
    fn of(platform: &str, layers: Vec<Vec<u8>>) -> Self {
        let (os, architecture) = platform.split_once('/').expect("os/architecture");
        let diff_ids: Vec<String> = layers.iter().map(|layer| digest(layer)).collect();
        let config = atomos_json::to_vec(&atomos_json::json!({
            "architecture": architecture,
            "os": os,
            "created": CREATED,
            "config": { "Entrypoint": ["/usr/bin/shop"] },
            "rootfs": { "type": "layers", "diff_ids": diff_ids },
        }))
        .expect("a configuration");
        let manifest = atomos_json::to_vec(&atomos_json::json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor(CONFIG, &config, None),
            "layers": layers.iter().map(|layer| descriptor(LAYER, layer, None)).collect::<Vec<_>>(),
        }))
        .expect("a manifest");
        Self {
            config,
            layers,
            manifest,
        }
    }

    /// The machine's image.
    fn amd64() -> Self {
        Self::for_platform("linux/amd64")
    }

    /// Its blobs as members: the configuration, the layers and the manifest.
    fn blobs(&self) -> Vec<(String, Vec<u8>)> {
        std::iter::once(&self.config)
            .chain(&self.layers)
            .chain(std::iter::once(&self.manifest))
            .map(|bytes| (blob_name(bytes), bytes.clone()))
            .collect()
    }
}

/// A layer: a tar of `files`.
fn layer(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = tar::Writer::new(&mut out, tar::Format::Pax);
    for (name, bytes) in files {
        writer
            .put(
                &tar::Header::file(name.as_bytes(), bytes.len() as u64),
                &mut &bytes[..],
            )
            .expect("a file");
    }
    writer.finish().expect("the end");
    out
}

/// An index naming `manifests`.
fn index(manifests: &[atomos_json::Value]) -> Vec<u8> {
    atomos_json::to_vec(&atomos_json::json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": manifests,
    }))
    .expect("an index")
}

/// The layout's version file.
fn layout(version: &str) -> Vec<u8> {
    format!(r#"{{"imageLayoutVersion":"{version}"}}"#).into_bytes()
}

/// A member of an archive: a file with its bytes, a directory, or a link.
enum Member {
    File(String, Vec<u8>),
    Directory(String),
    Symlink(String),
}

/// An archive of `members`, in order.
fn archive(members: &[Member]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = tar::Writer::new(&mut out, tar::Format::Pax);
    for member in members {
        match member {
            Member::File(name, bytes) => writer.put(
                &tar::Header::file(name.as_bytes(), bytes.len() as u64),
                &mut &bytes[..],
            ),
            Member::Directory(name) => {
                writer.put(&tar::Header::directory(name.as_bytes()), &mut &b""[..])
            }
            Member::Symlink(name) => writer.put(
                &tar::Header::symlink(name.as_bytes(), b"elsewhere"),
                &mut &b""[..],
            ),
        }
        .expect("a member");
    }
    writer.finish().expect("the end");
    out
}

/// Files as members.
fn files(files: Vec<(String, Vec<u8>)>) -> Vec<Member> {
    files
        .into_iter()
        .map(|(name, bytes)| Member::File(name, bytes))
        .collect()
}

/// What `podman save --format oci-archive` writes of `image`: the layout's
/// directories, every blob, `index.json` and `oci-layout`.
fn podman(image: &Image) -> Vec<u8> {
    let mut members = vec![
        Member::Directory("blobs/".to_owned()),
        Member::Directory("blobs/sha256/".to_owned()),
    ];
    members.extend(files(image.blobs()));
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &image.manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    archive(&members)
}

/// What `docker save` writes of `image` from Docker 25 on: the layout, and
/// beside it Docker's older description naming the same blobs.
fn docker(image: &Image) -> Vec<u8> {
    let older = atomos_json::to_vec(&atomos_json::json!([{
        "Config": blob_name(&image.config),
        "RepoTags": ["shop:1.4"],
        "Layers": image.layers.iter().map(|layer| blob_name(layer)).collect::<Vec<_>>(),
    }]))
    .expect("the older description");
    let mut members = files(image.blobs());
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &image.manifest, None)]),
        ),
        ("manifest.json".to_owned(), older),
        ("oci-layout".to_owned(), layout("1.0.0")),
        (
            "repositories".to_owned(),
            br#"{"shop":{"1.4":"0"}}"#.to_vec(),
        ),
    ]));
    archive(&members)
}

/// Read `bytes`, and every blob handed to be kept by its digest.
fn taken_from(bytes: &[u8]) -> (Result<Saved, Error>, BTreeMap<String, Vec<u8>>) {
    let mut kept = BTreeMap::new();
    let read = local::read(bytes, &mut |digest: &Digest, bytes: &[u8]| {
        kept.insert(digest.to_string(), bytes.to_vec());
    });
    (read, kept)
}

/// What the image `image` is, as the reader is to say it.
fn saved(image: &Image, index: Option<String>) -> Saved {
    Saved {
        manifest: Digest::read(&digest(&image.manifest)).expect("a digest"),
        index: index.map(|index| Digest::read(&index).expect("a digest")),
        configuration: Digest::read(&digest(&image.config)).expect("a digest"),
        created: Some(CREATED.to_owned()),
        layers: 2,
        size: image
            .blobs()
            .iter()
            .map(|(_, bytes)| bytes.len() as u64)
            .sum(),
    }
}

/// Requirement: Q-709, an image saved by Podman is taken -- named by its
/// manifest's digest, its ID its configuration's, the date it was made
/// said -- and every blob handed to be kept is the blob its digest names.
/// Technique: example-based, Podman's form of the partition of archives.
/// Oracle: the digests of the bytes the archive was written from.
#[test]
fn an_image_podman_saved_is_read_with_every_blob_held_to_its_digest() {
    let image = Image::amd64();
    let (read, kept) = taken_from(&podman(&image));
    assert_eq!(read.expect("read"), saved(&image, None));
    let wanted: BTreeMap<String, Vec<u8>> = image
        .blobs()
        .into_iter()
        .map(|(_, bytes)| (digest(&bytes), bytes))
        .collect();
    assert_eq!(kept, wanted);
}

/// Requirement: Q-709, an image saved by Docker 25 and newer is taken,
/// Docker's older description beside the layout read past. Technique:
/// example-based, Docker's form of the partition. Oracle: the same image
/// Podman's form gives.
#[test]
fn an_image_docker_saved_is_the_same_image_as_podman_s() {
    let image = Image::amd64();
    let (from_docker, _) = taken_from(&docker(&image));
    let (from_podman, _) = taken_from(&podman(&image));
    let from_podman = from_podman.expect("read");
    assert_eq!(from_docker.expect("read"), from_podman);

    // Docker's older description by ID beside the layout -- a layer's
    // directory, its files, its `layer.tar` a link to the blob -- is read
    // past as its two files are.
    let mut members = older_by_id(&image, false);
    members.extend(files(image.blobs()));
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &image.manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert_eq!(read.expect("read"), from_podman);
}

/// What Docker's older description holds by ID of `image`: a directory per
/// layer with its `VERSION`, `json` and `layer.tar` -- the layer itself
/// where `whole`, a link to its blob else -- and the configuration's
/// `.json`, then `manifest.json` and `repositories`.
fn older_by_id(image: &Image, whole: bool) -> Vec<Member> {
    let mut members = Vec::new();
    for layer in &image.layers {
        let id = &digest(layer)["sha256:".len()..];
        members.push(Member::Directory(format!("{id}/")));
        members.push(Member::File(format!("{id}/VERSION"), b"1.0".to_vec()));
        members.push(Member::File(format!("{id}/json"), b"{}".to_vec()));
        members.push(if whole {
            Member::File(format!("{id}/layer.tar"), layer.clone())
        } else {
            Member::Symlink(format!("{id}/layer.tar"))
        });
    }
    members.push(Member::File(
        format!("{}.json", &digest(&image.config)["sha256:".len()..]),
        image.config.clone(),
    ));
    members.extend(files(vec![
        ("manifest.json".to_owned(), b"[]".to_vec()),
        ("repositories".to_owned(), b"{}".to_vec()),
    ]));
    members
}

/// Requirement: names a member is written under with `./` before it are the
/// same names. Technique: example-based. Oracle: the image without them.
#[test]
fn names_that_begin_with_a_dot_and_a_slash_are_the_same_names() {
    let image = Image::amd64();
    let mut members: Vec<Member> = image
        .blobs()
        .into_iter()
        .map(|(name, bytes)| Member::File(format!("./{name}"), bytes))
        .collect();
    members.push(Member::File(
        "./index.json".to_owned(),
        index(&[descriptor(MANIFEST, &image.manifest, None)]),
    ));
    members.push(Member::File("./oci-layout".to_owned(), layout("1.0.0")));
    members.push(Member::Directory("./".to_owned()));
    let (read, _) = taken_from(&archive(&members));
    assert_eq!(read.expect("read"), saved(&image, None));
}

/// Requirement: an image saved for several machines -- Docker's image store
/// saves the index it pulled or built -- is taken as the one for the machine
/// atomos builds for, the index said beside it; the other machines' images
/// need not be there. Technique: example-based, the index form of the
/// partition. Oracle: the amd64 image's digests.
#[test]
fn an_index_is_taken_as_the_image_for_the_machine_atomos_builds_for() {
    let amd64 = Image::amd64();
    let arm64 = Image::for_platform("linux/arm64");
    let named = index(&[
        descriptor(MANIFEST, &arm64.manifest, Some("linux/arm64")),
        descriptor(MANIFEST, &amd64.manifest, Some("linux/amd64")),
    ]);
    let mut members = files(amd64.blobs());
    members.push(Member::File(blob_name(&named), named.clone()));
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(INDEX, &named, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    let mut wanted = saved(&amd64, Some(digest(&named)));
    wanted.size += named.len() as u64;
    assert_eq!(read.expect("read"), wanted);
}

/// Requirement: an index with nothing for the machine is refused naming
/// what it offers, and one whose entry names another index is refused.
/// Technique: example-based. Oracle: the error's kind and words.
#[test]
fn an_index_without_the_machine_s_image_or_naming_an_index_is_refused() {
    let arm64 = Image::for_platform("linux/arm64");
    let named = index(&[descriptor(MANIFEST, &arm64.manifest, Some("linux/arm64"))]);
    let mut members = files(arm64.blobs());
    members.push(Member::File(blob_name(&named), named.clone()));
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(INDEX, &named, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    let refused = read.expect_err("no amd64 image");
    assert!(
        atomos_error::said(&refused).contains("It offers: arm64/linux"),
        "{}",
        atomos_error::said(&refused)
    );

    let innermost = index(&[]);
    let inner = index(&[descriptor(INDEX, &innermost, Some("linux/amd64"))]);
    let members = files(vec![
        (blob_name(&inner), inner.clone()),
        (blob_name(&innermost), innermost.clone()),
        (
            "index.json".to_owned(),
            index(&[descriptor(INDEX, &inner, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]);
    let (read, _) = taken_from(&archive(&members));
    assert!(matches!(read, Err(Error::Nested)), "{read:?}");
}

/// Requirement: an image built for another machine than atomos builds for
/// is refused, naming what it is for and how the tool is asked for the
/// machine's. Technique: example-based, the partition's other platform.
/// Oracle: the error's words.
#[test]
fn an_image_for_another_machine_is_refused_naming_it() {
    let image = Image::for_platform("linux/arm64");
    let (read, _) = taken_from(&podman(&image));
    let refused = read.expect_err("arm64");
    assert!(matches!(&refused, Error::Platform { found } if found == "arm64/linux"));
    assert!(
        atomos_error::said(&refused).contains("--platform linux/amd64"),
        "{refused:?}"
    );
}

/// Verifies: REQ-CONTAINER-101. Technique: fault-injection. Oracle: specification.
///
/// An image whose configuration does not say which machine it is for is
/// refused, naming the configuration and the kind of fault, before its
/// layers are looked at: a configuration without its `architecture`, its
/// manifest naming a layer the archive does not hold.
#[test]
fn a_configuration_that_names_no_machine_is_refused_naming_it() {
    let config = atomos_json::to_vec(&atomos_json::json!({ "os": "linux", "created": CREATED }))
        .expect("a configuration");
    let absent = layer(&[("usr/bin/shop", b"never archived")]);
    let manifest = atomos_json::to_vec(&atomos_json::json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": descriptor(CONFIG, &config, None),
        "layers": [descriptor(LAYER, &absent, None)],
    }))
    .expect("a manifest");
    let members = files(vec![
        (blob_name(&config), config),
        (blob_name(&manifest), manifest.clone()),
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]);
    let (read, _) = taken_from(&archive(&members));
    let refused = read.expect_err("no architecture");
    assert!(
        matches!(
            &refused,
            Error::Malformed {
                what: "configuration",
                why: "a value is not what the document holds there",
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(
        atomos_error::said(&refused).starts_with("the saved image's configuration does not parse"),
        "{refused:?}"
    );
}

/// Requirement: Docker before 25 wrote only its older description; such an
/// archive is refused naming the version that writes the layout.
/// Technique: example-based, the partition's oldest form. Oracle: the
/// error's kind.
#[test]
fn an_archive_of_a_docker_before_25_is_refused_naming_the_version() {
    let image = Image::amd64();
    let (read, kept) = taken_from(&archive(&older_by_id(&image, true)));
    let refused = read.expect_err("older");
    assert!(matches!(refused, Error::Older), "{refused:?}");
    assert!(atomos_error::said(&refused).contains("Docker older than 25"));
    assert!(kept.is_empty());

    let mut members = files(image.blobs());
    members.push(Member::File(
        "index.json".to_owned(),
        index(&[descriptor(MANIFEST, &image.manifest, None)]),
    ));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(read, Err(Error::Missing("oci-layout"))),
        "{read:?}"
    );

    let (read, _) = taken_from(&archive(&files(image.blobs())));
    assert!(
        matches!(read, Err(Error::Missing("index.json"))),
        "{read:?}"
    );
}

/// Requirement: a blob that is not what its name says is refused, and is
/// never handed to be kept. Technique: fault injection, a layer's bytes
/// changed under its name. Oracle: digest.rs's contract.
#[test]
fn a_blob_that_is_not_what_its_name_says_is_refused_and_not_kept() {
    let image = Image::amd64();
    let mut blobs = image.blobs();
    blobs[1].1[0] ^= 1;
    let mut members = files(blobs);
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &image.manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, kept) = taken_from(&archive(&members));
    assert!(
        matches!(
            &read,
            Err(Error::Blob {
                source: atomos_oci::digest::Error::Mismatch { .. },
                ..
            })
        ),
        "{read:?}"
    );
    assert_eq!(kept.len(), 1, "the configuration before it, alone");
}

/// Requirement: every blob the image names is in the archive at the size
/// it names. Technique: fault injection, a layer left out and a size
/// changed. Oracle: the error's kind, naming the layer.
#[test]
fn a_layer_missing_or_of_another_size_is_refused_naming_it() {
    let image = Image::amd64();
    let mut blobs = image.blobs();
    let left_out = blobs.remove(2);
    let mut members = files(blobs);
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &image.manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(&read, Err(Error::Absent { what: "layer", digest: named }) if *named == digest(&left_out.1)),
        "{read:?}"
    );

    let mut wrong = descriptor(MANIFEST, &image.manifest, None);
    wrong["size"] = atomos_json::json!(image.manifest.len() + 1);
    let mut members = files(image.blobs());
    members.extend(files(vec![
        ("index.json".to_owned(), index(&[wrong])),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(&read, Err(Error::Size { what: "manifest", held, .. }) if *held == image.manifest.len() as u64),
        "{read:?}"
    );
}

/// Requirement: the tool was asked for one image; an index naming two is
/// refused, and two tags of one image are one. Technique: example-based,
/// boundary of one. Oracle: the count named.
#[test]
fn an_index_naming_two_images_is_refused_and_two_tags_of_one_are_one() {
    let image = Image::amd64();
    let two = index(&[
        descriptor(MANIFEST, &image.manifest, None),
        descriptor(MANIFEST, b"{\"other\":1}", None),
    ]);
    let mut members = files(image.blobs());
    members.extend(files(vec![
        ("index.json".to_owned(), two),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(matches!(read, Err(Error::Images(2))), "{read:?}");

    let none = index(&[]);
    let mut members = files(image.blobs());
    members.extend(files(vec![
        ("index.json".to_owned(), none),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(matches!(read, Err(Error::Images(0))), "{read:?}");

    let tagged_twice = index(&[
        descriptor(MANIFEST, &image.manifest, None),
        descriptor(MANIFEST, &image.manifest, None),
    ]);
    let mut members = files(image.blobs());
    members.extend(files(vec![
        ("index.json".to_owned(), tagged_twice),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert_eq!(read.expect("one image"), saved(&image, None));
}

/// Requirement: the archive holds the layout and nothing else -- no other
/// file, no other directory, no link, nothing twice -- and a layout of
/// another version or a document that does not parse is refused.
/// Technique: example-based, one member of each kind the layout does not
/// have. Oracle: the error's kind.
#[test]
fn what_the_layout_does_not_have_is_refused_naming_it() {
    let image = Image::amd64();
    let with = |extra: Member| {
        let mut members = files(image.blobs());
        members.extend(files(vec![
            (
                "index.json".to_owned(),
                index(&[descriptor(MANIFEST, &image.manifest, None)]),
            ),
            ("oci-layout".to_owned(), layout("1.0.0")),
        ]));
        members.push(extra);
        taken_from(&archive(&members)).0
    };
    for (extra, why) in [
        (
            Member::File("etc/passwd".to_owned(), b"root".to_vec()),
            "is a file the layout does not have",
        ),
        (
            Member::Directory("etc/".to_owned()),
            "is a directory the layout does not have",
        ),
        (
            Member::Symlink("index.json".to_owned()),
            "is neither a file nor a directory",
        ),
        (
            Member::File("blobs/sha256/beef".to_owned(), b"x".to_vec()),
            "is no blob's name, `sha256:` and its digest",
        ),
        // Near Docker's older description by ID, and not it: an ID that is
        // no hexadecimal, one too short, a file its directory does not hold.
        (
            Member::File(format!("{}.json", "g".repeat(64)), b"{}".to_vec()),
            "is a file the layout does not have",
        ),
        (
            Member::File(format!("{}.json", "a".repeat(63)), b"{}".to_vec()),
            "is a file the layout does not have",
        ),
        (
            Member::File(format!("{}/other", "a".repeat(64)), b"{}".to_vec()),
            "is a file the layout does not have",
        ),
    ] {
        let refused = with(extra).expect_err("refused");
        assert!(
            matches!(&refused, Error::Member { why: said, .. } if *said == why),
            "{refused:?}"
        );
    }
    let repeated = with(Member::File("oci-layout".to_owned(), layout("1.0.0")));
    assert!(
        matches!(repeated, Err(Error::Repeated { .. })),
        "{repeated:?}"
    );
    let repeated = with(Member::File(blob_name(&image.config), image.config.clone()));
    assert!(
        matches!(repeated, Err(Error::Repeated { .. })),
        "{repeated:?}"
    );

    let mut members = files(image.blobs());
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &image.manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("2.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(&read, Err(Error::Version(version)) if version == "2.0.0"),
        "{read:?}"
    );

    let mut members = files(image.blobs());
    members.extend(files(vec![
        ("index.json".to_owned(), b"{\"manifests\":".to_vec()),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(
            &read,
            Err(Error::Malformed {
                what: "index.json",
                ..
            })
        ),
        "{read:?}"
    );
}

/// Requirement: the image is held to the bound one image is held to, before
/// its bytes are read. Technique: boundary, a member whose header says three
/// gibibytes and whose data never comes. Oracle: the error's kind, given
/// before the stream's end is noticed.
#[test]
fn a_blob_past_what_one_image_may_be_is_refused_before_it_is_read() {
    let mut header = [0u8; 512];
    let name = format!("blobs/sha256/{}", "a".repeat(64));
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", 3u64 << 30).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\x0000");
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let (read, kept) = taken_from(&header);
    assert!(matches!(read, Err(Error::Large)), "{read:?}");
    assert!(kept.is_empty());
}

/// Requirement: layers are never held as documents, however small and
/// however many come before the manifest -- both tools write blobs in the
/// order of their digests. Technique: boundary, seventeen layers of four
/// mebibytes, past what the documents may be together, the manifest last.
/// Oracle: the image's digests.
#[test]
fn small_layers_before_the_manifest_are_no_documents() {
    let layers = (0..17u8)
        .map(|at| layer(&[("data", &vec![at; (4 << 20) - 4096])]))
        .collect::<Vec<_>>();
    assert!(
        layers
            .iter()
            .all(|layer| layer.len() as u64 <= local::DOCUMENT_BYTES)
    );
    let image = Image::of("linux/amd64", layers);
    let (read, _) = taken_from(&podman(&image));
    let saved = read.expect("read");
    assert_eq!(saved.manifest.to_string(), digest(&image.manifest));
    assert_eq!(saved.layers, 17);
}

/// Requirement: what is held as documents is bounded together. Technique:
/// boundary, sixteen JSON objects of four mebibytes -- the bound exactly --
/// and seventeen. Oracle: the error's kind, before the index is looked for.
#[test]
fn documents_past_what_they_may_be_together_are_refused() {
    let objects = |count: u8| {
        let mut members = Vec::new();
        for at in 0..count {
            let mut object = format!("{{\"n\":{at}}}").into_bytes();
            object.resize(usize::try_from(local::DOCUMENT_BYTES).expect("fits"), b' ');
            members.push(Member::File(blob_name(&object), object));
        }
        taken_from(&archive(&members)).0
    };
    let at_the_bound = objects(16);
    assert!(
        matches!(at_the_bound, Err(Error::Missing("index.json"))),
        "{at_the_bound:?}"
    );
    let past = objects(17);
    assert!(matches!(past, Err(Error::Documents)), "{past:?}");
    assert!(
        atomos_error::said(&past.expect_err("past")).contains(&local::DOCUMENTS_BYTES.to_string())
    );
}

/// Requirement: a document is read whole only up to its bound. Technique:
/// boundary, an `index.json` one byte past it. Oracle: the error's kind.
#[test]
fn a_document_past_its_bound_is_refused() {
    let past = vec![b' '; usize::try_from(local::DOCUMENT_BYTES + 1).expect("fits")];
    let (read, _) = taken_from(&archive(&files(vec![("index.json".to_owned(), past)])));
    assert!(
        matches!(&read, Err(Error::Document { size, .. }) if *size == local::DOCUMENT_BYTES + 1),
        "{read:?}"
    );
}

/// Requirement: a name is an image reference as the crate's one reader
/// reads it, restricted to a tag written and no digest; a name with no host,
/// or Docker Hub's, is taken as written, as the tool resolves it in its own
/// storage (the coordinator's ruling 5 (b), 2026-12-28: nothing here ever
/// pulls); what the grammar refuses is refused in its reader's words.
/// Technique: partition: names with a host, a port, separators, none, Docker
/// Hub's; each restriction; one refusal of the grammar's. Oracle: the
/// grammar of `distribution/reference`, and Q-709's name by its tag.
#[test]
fn a_name_is_read_with_its_tag_and_refused_without() {
    for written in [
        // What `docker build -t` and `podman build -t` are given most.
        "shop:1.4",
        "team/shop:1",
        "library/shop:1.4",
        "docker.io/library/shop:1.4",
        "localhost/shop:latest",
        "localhost:5000/team/shop:1.4-rc.1",
        "registry.example.org/team/shop_web__x:v2",
        "Registry.Example.org/a--b/c.d:_tag",
        // A capital letter alone makes the first part a host's name.
        "Myhost/shop:1",
    ] {
        assert_eq!(Name::read(written).expect(written).as_str(), written);
    }
    let digest = format!("sha256:{}", "0".repeat(64));
    for (written, why) in [
        ("localhost/shop", "no tag"),
        (&format!("localhost/shop@{digest}")[..], "names a digest"),
        ("-shop:1", "a part of its path"),
        ("localhost/shop:", "no tag after it"),
    ] {
        let refused = Name::read(written).expect_err(written);
        assert!(refused.why.contains(why), "{written}: {}", refused.why);
        assert!(atomos_error::said(&refused).contains(written));
    }
    assert_eq!(
        Name::read("localhost/shop:1").expect("a name").to_string(),
        "localhost/shop:1"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: no name the reader takes can be read by the tool as an
    /// option, whatever is written. Technique: property over any text.
    /// Oracle: a name taken begins with a letter or a digit and has a tag.
    #[test]
    fn no_name_taken_is_an_option_of_the_tool_s(written in "\\PC{0,40}") {
        if let Ok(name) = Name::read(&written) {
            prop_assert!(name.as_str().as_bytes()[0].is_ascii_alphanumeric());
            prop_assert!(name.as_str().contains(':'));
            prop_assert!(!name.as_str().contains('@'));
        }
    }

    /// Requirement: every name of the grammar's own shape with a tag is
    /// taken, with a host or without one, Docker Hub's among them, and
    /// asked for as written.
    /// Technique: property over names generated by the grammar. Oracle:
    /// the generator's grammar.
    #[test]
    fn every_name_of_the_grammar_is_taken(
        registry in proptest::option::of("[a-z][a-z0-9]{0,8}\\.[a-z]{2,4}(:[0-9]{1,5})?"),
        path in proptest::collection::vec("[a-z0-9]{1,5}([_-][a-z0-9]{1,5}){0,2}", 1..4),
        tag in "[A-Za-z0-9_][A-Za-z0-9_.-]{0,20}",
    ) {
        let host = registry.map_or_else(String::new, |registry| format!("{registry}/"));
        let written = format!("{host}{}:{tag}", path.join("/"));
        let name = Name::read(&written);
        prop_assert!(name.is_ok(), "{}", written);
        prop_assert_eq!(name.map(|name| name.as_str().to_owned()), Ok(written));
    }
}

/// Requirement: what is not an image is refused naming what is wrong: no
/// tar at all, a digest that is not one, a document of a type no image is,
/// and a configuration or a manifest past what a document is held to.
/// Technique: fault injection, one fault at a time. Oracle: the error's
/// kind, naming the part.
#[test]
fn what_is_no_image_is_refused_naming_the_part() {
    let (read, _) = taken_from(&[0x55; 1024]);
    assert!(matches!(read, Err(Error::Archive(_))), "{read:?}");

    let image = Image::amd64();
    let mut members = files(image.blobs());
    let mut wrong = descriptor(MANIFEST, &image.manifest, None);
    wrong["digest"] = atomos_json::json!("md5:0000");
    members.extend(files(vec![
        ("index.json".to_owned(), index(&[wrong])),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(
            &read,
            Err(Error::Digest {
                what: "manifest",
                ..
            })
        ),
        "{read:?}"
    );

    let mut members = files(image.blobs());
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor("text/html", &image.manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(
            &read,
            Err(Error::Unreadable {
                what: "manifest",
                ..
            })
        ),
        "{read:?}"
    );

    let past = usize::try_from(local::DOCUMENT_BYTES + 1).expect("fits");
    let mut config = image.config.clone();
    config.resize(past, b' ');
    let manifest = atomos_json::to_vec(&atomos_json::json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": descriptor(CONFIG, &config, None),
        "layers": [],
    }))
    .expect("a manifest");
    let members = files(vec![
        (blob_name(&config), config.clone()),
        (blob_name(&manifest), manifest.clone()),
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]);
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(&read, Err(Error::Document { what, size }) if what == "configuration" && *size == past as u64),
        "{read:?}"
    );

    let mut manifest = image.manifest.clone();
    manifest.resize(past, b' ');
    let mut members = files(vec![(blob_name(&manifest), manifest.clone())]);
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &manifest, None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(&read, Err(Error::Document { what, .. }) if what == "manifest"),
        "{read:?}"
    );
    // A blob of the archive that is no JSON object -- a layer -- named as the
    // manifest is no document, however small.
    let mut members = files(image.blobs());
    members.extend(files(vec![
        (
            "index.json".to_owned(),
            index(&[descriptor(MANIFEST, &image.layers[0], None)]),
        ),
        ("oci-layout".to_owned(), layout("1.0.0")),
    ]));
    let (read, _) = taken_from(&archive(&members));
    assert!(
        matches!(&read, Err(Error::Document { what, size }) if what == "manifest" && *size == image.layers[0].len() as u64),
        "{read:?}"
    );
}

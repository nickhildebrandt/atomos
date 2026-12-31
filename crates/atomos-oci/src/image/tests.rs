// SPDX-License-Identifier: Apache-2.0

//! The tests of the image writer and of its reading back.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use atomos_archive::tar::{Format, Header, Writer};
use proptest::prelude::*;

use super::{Configuration, Error, Image, Layer, Layout, read};
use crate::layer::{self, Allowance, Entry, Kind, Present};

/// A layout archive's members by name, as the reader lists them.
type Members = BTreeMap<String, Vec<u8>>;

/// An entry of `kind` at `path`, root's, of `mode`.
fn entry(path: &str, kind: Kind, mode: u32) -> Present {
    Present {
        path: path.to_owned(),
        kind,
        mode,
        uid: 0,
        gid: 0,
        xattrs: BTreeMap::new(),
    }
}

/// A program at `path`, of `contents`.
fn program(path: &str, contents: &[u8]) -> Present {
    entry(path, Kind::File(contents.to_vec()), 0o755)
}

/// What an image of `program` runs: the program, as user and group 1000.
fn runs(program: &str) -> Configuration {
    Configuration {
        entry_point: vec![format!("/{program}")],
        user: NonZeroU32::new(1000).expect("not nought"),
        group: 1000,
    }
}

/// The entries `layer` lays, as the reader reads them back.
fn read_back(layer: &Layer) -> Vec<Entry> {
    layer::read_tar(layer.bytes(), &mut Allowance::whole()).expect("a layer the writer wrote")
}

/// The entries given, as the reader reads them: each present.
fn presented(entries: &[Present]) -> Vec<Entry> {
    entries.iter().cloned().map(Entry::Present).collect()
}

/// A base layer as a fixture stands for servicebase's (roadmap M15.132):
/// the C library's loader and a CA bundle.
fn base() -> Layer {
    Layer::of(&[
        entry("etc", Kind::Directory, 0o755),
        entry("etc/ssl", Kind::Directory, 0o755),
        entry(
            "etc/ssl/certs.pem",
            Kind::File(b"-----BEGIN CERTIFICATE-----\n".to_vec()),
            0o644,
        ),
        entry("usr", Kind::Directory, 0o755),
        entry("usr/lib", Kind::Directory, 0o755),
        program("usr/lib/ld-linux-x86-64.so.2", b"\x7fELF loader"),
    ])
    .expect("a base layer")
}

/// Verifies: REQ-BUILD-396. Technique: specification-based, each kind of
/// member. Oracle: the OCI image specification's layer (a tar of the
/// entries, applied in order) read back by the layer reader.
#[test]
fn a_layer_lists_exactly_the_entries_given_in_their_order() {
    let entries = [
        entry("usr", Kind::Directory, 0o755),
        program("usr/a", b"first"),
        entry("usr/b", Kind::Symlink("a".to_owned()), 0o777),
        entry("usr/c", Kind::HardLink("usr/a".to_owned()), 0o755),
        entry("var", Kind::Directory, 0o2775),
    ];
    let layer = Layer::of(&entries).expect("a layer of every kind");
    assert_eq!(read_back(&layer), presented(&entries));
}

/// Verifies: REQ-BUILD-396. Technique: specification-based. Oracle: the
/// OCI image specification's descriptor -- a blob is named by the SHA-256
/// of its bytes -- with SHA-256 taken independently of the writer's.
#[test]
fn every_blob_is_named_by_the_sha_256_of_its_bytes() {
    let base = base();
    let own = Layer::of(&[program("usr/lib/atomos/a", b"a")]).expect("a layer");
    let image = Image {
        layers: vec![&base, &own],
        configuration: runs("usr/lib/atomos/a"),
    };
    let archive = Layout::new(vec![("a".to_owned(), image)])
        .archive()
        .expect("a layout");
    let members = super::members(&archive.bytes).expect("the archive reads");
    let blobs: Vec<(&String, &Vec<u8>)> = (members.iter())
        .filter(|(name, _)| name.starts_with("blobs/sha256/") && name.len() > 13)
        .collect();
    // Two layers, a configuration and a manifest.
    assert_eq!(blobs.len(), 4);
    for (name, bytes) in blobs {
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
        assert_eq!(name.as_str(), format!("blobs/sha256/{sha256}"));
    }
    let packed = &archive.images[0];
    for digest in [&packed.manifest, &packed.configuration]
        .into_iter()
        .chain(&packed.layers)
    {
        assert!(
            members.contains_key(&format!("blobs/sha256/{}", digest.encoded())),
            "{digest}"
        );
    }
    let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&archive.bytes));
    assert_eq!(archive.digest.to_string(), format!("sha256:{sha256}"));
}

/// Verifies: REQ-BUILD-396. Technique: specification-based, the documents
/// whole. Oracle: the OCI image specification's configuration (its
/// `architecture`, `os`, `config.Entrypoint`, `config.User` and
/// `rootfs.diff_ids`), manifest and index, written as RFC 8785's canonical
/// JSON.
#[test]
fn the_documents_are_the_specification_s_in_canonical_json() {
    let own = Layer::of(&[program("usr/lib/atomos/a", b"a")]).expect("a layer");
    let image = Image {
        layers: vec![&own],
        configuration: Configuration {
            entry_point: vec!["/usr/lib/atomos/a".to_owned(), "--serve".to_owned()],
            user: NonZeroU32::new(65532).expect("not nought"),
            group: 65533,
        },
    };
    let archive = Layout::new(vec![("atomos/a".to_owned(), image)])
        .archive()
        .expect("a layout");
    let members = super::members(&archive.bytes).expect("the archive reads");
    let blob = |digest: &crate::digest::Digest| {
        String::from_utf8(members[&format!("blobs/sha256/{}", digest.encoded())].clone())
            .expect("a document is text")
    };
    let packed = &archive.images[0];
    let layer = &packed.layers[0];
    assert_eq!(
        blob(&packed.configuration),
        format!(
            "{{\"architecture\":\"amd64\",\"config\":{{\"Entrypoint\":[\"/usr/lib/atomos/a\",\
             \"--serve\"],\"User\":\"65532:65533\"}},\"os\":\"linux\",\"rootfs\":{{\"diff_ids\":\
             [\"{layer}\"],\"type\":\"layers\"}}}}"
        )
    );
    let size = own.bytes().len();
    let configuration = &packed.configuration;
    let configuration_size = blob(configuration).len();
    assert_eq!(
        blob(&packed.manifest),
        format!(
            "{{\"config\":{{\"digest\":\"{configuration}\",\"mediaType\":\
             \"application/vnd.oci.image.config.v1+json\",\"size\":{configuration_size}}},\
             \"layers\":[{{\"digest\":\"{layer}\",\"mediaType\":\
             \"application/vnd.oci.image.layer.v1.tar\",\"size\":{size}}}],\"mediaType\":\
             \"application/vnd.oci.image.manifest.v1+json\",\"schemaVersion\":2}}"
        )
    );
    let manifest = &packed.manifest;
    let manifest_size = blob(manifest).len();
    assert_eq!(
        String::from_utf8(members["index.json"].clone()).expect("text"),
        format!(
            "{{\"manifests\":[{{\"annotations\":{{\"org.opencontainers.image.ref.name\":\
             \"atomos/a\"}},\"digest\":\"{manifest}\",\"mediaType\":\
             \"application/vnd.oci.image.manifest.v1+json\",\"size\":{manifest_size}}}],\
             \"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"schemaVersion\":2}}"
        )
    );
    assert_eq!(
        members["oci-layout"],
        b"{\"imageLayoutVersion\":\"1.0.0\"}".to_vec()
    );
}

/// Verifies: REQ-CONTAINER-100. Technique: specification-based, two images
/// on one base. Oracle: decision 0371 point 8 -- the base the same for
/// every service and stored once -- and the specification's
/// content-addressed blobs.
#[test]
fn a_base_shared_by_two_images_is_one_blob_of_one_digest_in_both() {
    let base = base();
    let (a, b) = (
        Layer::of(&[program("usr/lib/atomos/a", b"a")]).expect("a layer"),
        Layer::of(&[program("usr/lib/atomos/b", b"b")]).expect("a layer"),
    );
    let images = vec![
        (
            "a".to_owned(),
            Image {
                layers: vec![&base, &a],
                configuration: runs("usr/lib/atomos/a"),
            },
        ),
        (
            "b".to_owned(),
            Image {
                layers: vec![&base, &b],
                configuration: runs("usr/lib/atomos/b"),
            },
        ),
    ];
    let archive = Layout::new(images).archive().expect("a layout");
    let [first, second] = &archive.images[..] else {
        panic!("two images");
    };
    assert_eq!(first.layers[0], *base.digest());
    assert_eq!(second.layers[0], *base.digest());
    assert_ne!(first.layers[1], second.layers[1]);
    let members = super::members(&archive.bytes).expect("the archive reads");
    let blobs = (members.keys())
        .filter(|name| name.starts_with("blobs/sha256/") && name.len() > 13)
        .count();
    // The base once, each image's own layer, configuration and manifest.
    assert_eq!(blobs, 1 + 2 * 3);
}

/// Verifies: REQ-BUILD-396. Technique: state transition, written and read
/// back. Oracle: the round trip -- what the reader reads of a layout is the
/// images written, each layer its entries.
#[test]
fn a_layout_reads_back_as_the_images_written() {
    let base = base();
    let entries = [program("usr/lib/atomos/a", b"a")];
    let own = Layer::of(&entries).expect("a layer");
    let configuration = runs("usr/lib/atomos/a");
    let image = Image {
        layers: vec![&base, &own],
        configuration: configuration.clone(),
    };
    let archive = Layout::new(vec![("a".to_owned(), image)])
        .archive()
        .expect("a layout");
    // Read back as it is kept, by its documents and its layers' headers.
    let kept = super::Archive::read(archive.bytes.clone()).expect("a layout as written");
    assert_eq!(kept, archive);
    let read = read(&archive.bytes).expect("what the writer wrote reads");
    let [image] = &read[..] else {
        panic!("one image");
    };
    assert_eq!(image.name, "a");
    assert_eq!(image.manifest, archive.images[0].manifest);
    assert_eq!(image.configuration_digest, archive.images[0].configuration);
    assert_eq!(image.configuration, configuration);
    assert_eq!(
        image.layers,
        vec![
            (base.digest().clone(), read_back(&base)),
            (own.digest().clone(), presented(&entries)),
        ]
    );
}

/// Verifies: REQ-BUILD-396. Technique: partition, each entry a layer of
/// atomos's own cannot hold. Oracle: CONTRIBUTING §5d's checked member
/// name (decision 0135 §7), and decision 0325: no file of atomos's raises
/// a privilege.
#[test]
fn a_layer_refuses_what_atomos_s_own_layers_cannot_hold() {
    let refused = |entries: &[Present]| Layer::of(entries).err();
    for path in [
        "/usr", "usr/", "usr//a", "./usr", "usr/./a", "usr/../a", "", "a\0b",
    ] {
        assert!(
            matches!(refused(&[program(path, b"")]), Some(Error::Path { .. })),
            "{path:?}"
        );
    }
    assert!(matches!(
        refused(&[program("a", b""), program("a", b"")]),
        Some(Error::Twice { path }) if path == "a"
    ));
    assert!(matches!(
        refused(&[entry("b", Kind::HardLink("a".to_owned()), 0o644), program("a", b"")]),
        Some(Error::Unlinked { path, target }) if path == "b" && target == "a"
    ));
    assert!(matches!(
        refused(&[entry("d", Kind::Directory, 0o755), entry("b", Kind::HardLink("d".to_owned()), 0o644)]),
        Some(Error::Unlinked { path, target }) if path == "b" && target == "d"
    ));
    let mut capable = program("a", b"");
    capable
        .xattrs
        .insert("security.capability".to_owned(), vec![1]);
    assert!(matches!(
        refused(&[capable]),
        Some(Error::Attributes { path }) if path == "a"
    ));
    for mode in [0o4755, 0o2755] {
        assert!(matches!(
            refused(&[entry("a", Kind::File(Vec::new()), mode)]),
            Some(Error::Privileged { mode: given, .. }) if given == mode
        ));
    }
    // A directory set-group-ID raises nothing: it hands its group on.
    Layer::of(&[entry("a", Kind::Directory, 0o2775)]).expect("a shared directory");
}

/// Verifies: REQ-BUILD-396. Technique: partition. Oracle: the index's
/// reference names, each naming one image.
#[test]
fn a_layout_names_each_image_once() {
    let own = Layer::of(&[]).expect("an empty layer");
    let image = || Image {
        layers: vec![&own],
        configuration: runs("a"),
    };
    let named = Layout::new(vec![("a".to_owned(), image()), ("a".to_owned(), image())]).archive();
    assert!(matches!(named, Err(Error::Named { name }) if name == "a"));
}

/// Verifies: REQ-BUILD-396. Technique: partition, an entry point of none,
/// of a relative path and of an absolute one. Oracle: the OCI image
/// specification's `Entrypoint`, which a runtime starts: a program by its
/// absolute path, or no image a runtime can start.
#[test]
fn an_image_starts_a_program_by_its_absolute_path() {
    let own = Layer::of(&[program("a", b"a")]).expect("a layer");
    let laid = |entry_point: &[&str]| {
        let configuration = Configuration {
            entry_point: entry_point.iter().map(|word| (*word).to_owned()).collect(),
            ..runs("a")
        };
        Layout::new(vec![(
            "a".to_owned(),
            Image {
                layers: vec![&own],
                configuration,
            },
        )])
        .archive()
    };
    for refused in [&[][..], &["a"][..], &["usr/bin/a", "--serve"][..]] {
        assert!(
            matches!(laid(refused), Err(Error::Unstartable { name, entry_point }) if name == "a" && entry_point == refused),
            "{refused:?}"
        );
    }
    laid(&["/a", "--serve"]).expect("a program by its absolute path");
}

/// The archive of a layout of one image `a` of one layer, written as
/// `members` say: each a name and its contents, `None` a directory.
fn laid(members: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    for (name, contents) in members {
        let header = match contents {
            Some(bytes) => Header::file(name.as_bytes(), bytes.len() as u64),
            None => Header::directory(name.as_bytes()),
        };
        writer
            .put(&header, &mut contents.unwrap_or_default())
            .expect("in memory");
    }
    writer.finish().expect("in memory")
}

/// Verifies: REQ-CONTAINER-1. Technique: fault injection, each part of a
/// layout changed by one thing. Oracle: the specification's
/// content-addressed blobs -- a blob that does not hash to its name is not
/// the blob -- and the layout atomos writes, every member one it writes.
#[test]
fn a_layout_that_is_not_as_written_is_refused_naming_what() {
    let own = Layer::of(&[program("a", b"a")]).expect("a layer");
    let archive = Layout::new(vec![(
        "a".to_owned(),
        Image {
            layers: vec![&own],
            configuration: runs("a"),
        },
    )])
    .archive()
    .expect("a layout");
    let members = super::members(&archive.bytes).expect("the archive reads");
    let changed = |change: &dyn Fn(&mut Members)| {
        let mut members = members.clone();
        change(&mut members);
        let listed: Vec<(&str, Option<&[u8]>)> = (members.iter())
            .map(|(name, bytes)| {
                let directory = name.ends_with('/');
                (name.as_str(), (!directory).then_some(bytes.as_slice()))
            })
            .collect();
        match read(&laid(&listed)) {
            Err(Error::Unread { why }) => why,
            other => panic!("{other:?}"),
        }
    };
    let layer = format!("blobs/sha256/{}", own.digest().encoded());
    let why = changed(&|members| {
        members.insert(layer.clone(), b"another".to_vec());
    });
    assert!(
        why.contains("is not the blob its name and size say"),
        "{why}"
    );
    let why = changed(&|members| {
        members.remove(&layer);
    });
    assert!(why.contains("holds no blob"), "{why}");
    let why = changed(&|members| {
        members.insert("etc".to_owned(), Vec::new());
    });
    assert!(why.contains("\"etc\""), "{why}");
    let why = changed(&|members| {
        members.insert(
            "oci-layout".to_owned(),
            b"{\"imageLayoutVersion\":\"2.0.0\"}".to_vec(),
        );
    });
    assert!(why.contains("\"2.0.0\""), "{why}");
    let why = changed(&|members| {
        members.remove("index.json");
    });
    assert!(why.contains("index.json"), "{why}");
}

/// The descriptor of the blob `bytes`, of `media_type`.
fn described(media_type: &str, bytes: &[u8]) -> atomos_json::Value {
    atomos_json::json!({
        "mediaType": media_type,
        "digest": super::digest_of(bytes).to_string(),
        "size": bytes.len(),
    })
}

/// The archive of a layout of one image `a` of the one layer `layer`, as
/// the writer lays one out, but each document first handed to `change` by
/// its name -- `configuration`, `manifest`, `index`, `oci-layout` -- after
/// what it names is in it: every blob named by its digest, and each
/// descriptor of a blob that blob's, as written after the change.
fn sealed(layer: &[u8], change: &dyn Fn(&str, &mut atomos_json::Value)) -> Vec<u8> {
    use atomos_json::json;

    let written = |value: &atomos_json::Value| atomos_json::to_vec(value).expect("JSON");
    let layer_digest = super::digest_of(layer).to_string();
    let mut configuration = json!({
        "architecture": crate::manifest::ARCHITECTURE,
        "os": crate::manifest::OS,
        "config": {"Entrypoint": ["/a"], "User": "1000:1000"},
        "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
    });
    change("configuration", &mut configuration);
    let configuration = written(&configuration);
    let mut manifest = json!({
        "schemaVersion": super::SCHEMA_VERSION,
        "mediaType": super::MANIFEST,
        "config": described(super::CONFIGURATION, &configuration),
        "layers": [described(super::LAYER, layer)],
    });
    change("manifest", &mut manifest);
    let manifest = written(&manifest);
    let mut entry = described(super::MANIFEST, &manifest);
    entry["annotations"] = json!({});
    entry["annotations"][super::REFERENCE_NAME] = json!("a");
    let mut index = json!({
        "schemaVersion": super::SCHEMA_VERSION,
        "mediaType": super::INDEX,
        "manifests": [entry],
    });
    change("index", &mut index);
    let mut layout = json!({ "imageLayoutVersion": super::LAYOUT_VERSION });
    change("oci-layout", &mut layout);
    let blob = |bytes: &[u8]| format!("blobs/sha256/{}", super::digest_of(bytes).encoded());
    let (index, layout) = (written(&index), written(&layout));
    let names = [blob(layer), blob(&configuration), blob(&manifest)];
    laid(&[
        ("blobs/", None),
        ("blobs/sha256/", None),
        (&names[0], Some(layer)),
        (&names[1], Some(&configuration)),
        (&names[2], Some(&manifest)),
        ("index.json", Some(&index)),
        ("oci-layout", Some(&layout)),
    ])
}

/// Why the layout `archive` is refused, or the test fails.
fn refusal(archive: &[u8]) -> String {
    match read(archive) {
        Err(Error::Unread { why }) => why,
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-CONTAINER-1. Technique: fault injection, each document of
/// a layout whose blobs all hold to their digests changed by one thing.
/// Oracle: the OCI image specification's documents as atomos writes them
/// -- this machine's architecture and system, schema 2, the media types,
/// an image named, a user by number that is not root -- each refusal
/// naming what it found.
#[test]
fn a_layout_whose_documents_are_not_as_written_is_refused_naming_what() {
    use atomos_json::{Value, json};
    /// The document changed, how, and what its refusal says.
    type Case = (&'static str, fn(&mut Value), &'static str);

    let own = Layer::of(&[program("a", b"a")]).expect("a layer");
    let unchanged = sealed(own.bytes(), &|_, _| {});
    assert_eq!(read(&unchanged).expect("a layout as written")[0].name, "a");
    let changed = |what: &'static str, change: fn(&mut Value)| {
        refusal(&sealed(own.bytes(), &move |name, value| {
            if name == what {
                change(value);
            }
        }))
    };
    let cases: [Case; 11] = [
        (
            "index",
            |index| index["schemaVersion"] = json!(3),
            "its index is of another schema",
        ),
        (
            "index",
            |index| index["mediaType"] = json!("text/plain"),
            "its index is of another schema",
        ),
        (
            "index",
            |index| index["manifests"][0]["annotations"] = json!({}),
            "by no reference name",
        ),
        (
            "index",
            |index| {
                let entry = index["manifests"][0].clone();
                index["manifests"] = json!([entry.clone(), entry]);
            },
            "names two images \"a\"",
        ),
        (
            "index",
            |index| index["manifests"][0]["digest"] = json!("sha256:zz"),
            "sha256:zz",
        ),
        (
            "manifest",
            |manifest| manifest["schemaVersion"] = json!(1),
            "is of another schema or type",
        ),
        (
            "manifest",
            |manifest| manifest["config"]["mediaType"] = json!(super::LAYER),
            "where \"application/vnd.oci.image.config.v1+json\" is read",
        ),
        (
            "configuration",
            |configuration| configuration["architecture"] = json!("arm64"),
            "a configuration is of arm64/linux",
        ),
        (
            "configuration",
            |configuration| configuration["rootfs"]["diff_ids"] = json!([]),
            "names other layers than its manifest",
        ),
        (
            "configuration",
            |configuration| configuration["config"]["User"] = json!("0:0"),
            "\"0:0\" is no user and group by number",
        ),
        (
            "configuration",
            |configuration| configuration["config"]["User"] = json!("+1000:1000"),
            "\"+1000:1000\" is no user and group by number",
        ),
    ];
    for (what, change, said) in cases {
        let why = changed(what, change);
        assert!(why.contains(said), "{what}: {why}");
    }
    let why = changed("oci-layout", |layout| *layout = json!("1.0.0"));
    assert!(why.contains("its oci-layout does not parse"), "{why}");
    let large = changed("configuration", |configuration| {
        configuration["config"]["Entrypoint"] = json!(["a".repeat(4 << 20)]);
    });
    assert!(
        large.contains("its configuration is larger than a document may be"),
        "{large}"
    );
}

/// Verifies: REQ-CONTAINER-1. Technique: fault injection, the archive
/// itself changed: a member named twice, one not of text, one cut short, a
/// blob no image names, a layer that is no tar. Oracle: the layout atomos
/// writes -- each member once, a document or a blob an image names, each
/// layer a tar -- each refusal naming what it found.
#[test]
fn a_layout_whose_archive_is_not_as_written_is_refused_naming_what() {
    let own = Layer::of(&[program("a", b"a")]).expect("a layer");
    let archive = sealed(own.bytes(), &|_, _| {});
    let twice = laid(&[("oci-layout", Some(b"{}")), ("oci-layout", Some(b"{}"))]);
    assert!(refusal(&twice).contains("it holds \"oci-layout\" twice"));
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    (writer.put(&Header::file(b"blobs/\xff", 0), &mut [].as_slice())).expect("in memory");
    let unnamed = writer.finish().expect("in memory");
    assert!(refusal(&unnamed).contains("a member is named blobs/\\xff"));
    // Cut inside the layer's contents, past its header.
    let at = (archive.windows(own.bytes().len()))
        .position(|window| window == own.bytes())
        .expect("the layer in the archive");
    let cut = refusal(&archive[..at + 10]);
    assert!(
        cut.contains("the tar archive ends in the middle of"),
        "{cut}"
    );
    // Cut inside a member's header, and inside a document's contents.
    let document = laid(&[("index.json", Some(b"{\"manifests\": []}"))]);
    for at in [100, 512 + 3] {
        let cut = refusal(&document[..at]);
        assert!(
            cut.contains("the tar archive ends in the middle of"),
            "{at}: {cut}"
        );
    }
    let stray = b"another blob";
    let members = super::members(&archive).expect("the archive reads");
    let mut listed: Vec<(String, Option<Vec<u8>>)> = (members.into_iter())
        .map(|(name, bytes)| {
            let directory = name.ends_with('/');
            (name, (!directory).then_some(bytes))
        })
        .collect();
    let name = format!("blobs/sha256/{}", super::digest_of(stray).encoded());
    listed.push((name.clone(), Some(stray.to_vec())));
    let listed: Vec<(&str, Option<&[u8]>)> = (listed.iter())
        .map(|(name, bytes)| (name.as_str(), bytes.as_deref()))
        .collect();
    let why = refusal(&laid(&listed));
    assert!(
        why.contains(&format!("it holds {name:?}, which no image names")),
        "{why}"
    );
    let untarred = read(&sealed(b"no tar at all", &|_, _| {}));
    assert!(
        matches!(&untarred, Err(Error::Layer { digest, .. }) if *digest == super::digest_of(b"no tar at all").to_string()),
        "{untarred:?}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-396. Technique: property, entries of any
    /// canonical names, kinds, modes and owners. Oracle: the round trip --
    /// the reader reads back exactly the entries given, in order -- and
    /// determinism (Q-328): the same entries, the same digest.
    #[test]
    fn any_entries_read_back_as_given_and_write_the_same_digest_twice(
        names in proptest::collection::btree_set("[a-z]{1,8}(/[a-z]{1,8}){0,2}", 0..12),
        kinds in proptest::collection::vec((0u8..3, proptest::collection::vec(any::<u8>(), 0..64)), 12),
        modes in proptest::collection::vec(0u32..0o1777, 12),
        owners in proptest::collection::vec((any::<u32>(), any::<u32>()), 12),
    ) {
        let entries: Vec<Present> = (names.iter().enumerate())
            .map(|(at, name)| {
                let (kind, bytes) = &kinds[at];
                let kind = match kind {
                    0 => Kind::Directory,
                    1 => Kind::File(bytes.clone()),
                    _ => Kind::Symlink(format!("to-{}", atomos_hexadecimal::encode(bytes))),
                };
                let (uid, gid) = owners[at];
                Present { uid, gid, ..entry(name, kind, modes[at]) }
            })
            .collect();
        let layer = Layer::of(&entries).expect("canonical names, each once");
        prop_assert_eq!(read_back(&layer), presented(&entries));
        let again = Layer::of(&entries).expect("the same entries");
        prop_assert_eq!(again.digest(), layer.digest());
        prop_assert_eq!(again.bytes(), layer.bytes());
    }
}

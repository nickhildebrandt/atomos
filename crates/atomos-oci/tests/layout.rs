// SPDX-License-Identifier: Apache-2.0

//! The image layout atomos-oci writes atomos's own service images into
//! (roadmap M15.27), as others read it: skopeo, Debian's, pinned (decision
//! 0077), reading each image of a layout as written; and the fuzz target
//! `read_oci_layout`, whose seeds are layouts the writer packs.
//!
//! The seeds are held to what is written now; `ATOMOS_BLESS=1 cargo test
//! -p atomos-oci --test layout` writes them again. Each layout is a seed
//! twice, its first byte what the target reads it as: as the archive it is
//! (an even first byte), and as its members (an odd one), each blob after
//! the blobs it names and each digest and size of a blob it names standing
//! as `@` and `#` and the blob's number, which the target takes anew -- so
//! that a run starts deep in the reader, past the digests.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::Path;

use atomos_archive::tar::Kind as TarKind;
use atomos_archive_read::tar::Reader;
use atomos_oci::image::{
    CONFIGURATION, Configuration, Image, LAYER, Layer, Layout, MANIFEST, read,
};
use atomos_oci::layer::{Kind, Present};
use atomos_testkit::golden;

/// Where the layout's blobs are, by the hex of their SHA-256.
const BLOBS: &str = "blobs/sha256/";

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

/// A base layer as a fixture stands for servicebase's (roadmap M15.132):
/// the C library's loader and a CA bundle.
fn base() -> Layer {
    Layer::of(&[
        entry("etc", Kind::Directory, 0o755),
        entry(
            "etc/certs.pem",
            Kind::File(b"-----BEGIN CERTIFICATE-----\n".to_vec()),
            0o644,
        ),
        entry("usr", Kind::Directory, 0o755),
        entry("usr/lib", Kind::Directory, 0o755),
        entry(
            "usr/lib/ld-linux-x86-64.so.2",
            Kind::File(b"\x7fELF loader".to_vec()),
            0o755,
        ),
        entry(
            "usr/lib/loader",
            Kind::Symlink("ld-linux-x86-64.so.2".to_owned()),
            0o777,
        ),
    ])
    .expect("a base layer")
}

/// A service's own layer: its program at `/usr/bin/<name>`, and a hard
/// link to it.
fn own(name: &str) -> Layer {
    Layer::of(&[
        entry("usr/bin", Kind::Directory, 0o755),
        entry(
            &format!("usr/bin/{name}"),
            Kind::File(format!("\x7fELF {name}").into_bytes()),
            0o755,
        ),
        entry(
            &format!("usr/bin/{name}-again"),
            Kind::HardLink(format!("usr/bin/{name}")),
            0o755,
        ),
    ])
    .expect("a service's layer")
}

/// What an image of `name` runs, as user and group 65532.
fn runs(name: &str) -> Configuration {
    Configuration {
        entry_point: vec![format!("/usr/bin/{name}"), "--serve".to_owned()],
        user: NonZeroU32::new(65_532).expect("not nought"),
        group: 65_532,
    }
}

/// The files of the archive `bytes`, by name.
fn files(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut reader = Reader::new(bytes);
    let mut files = BTreeMap::new();
    while let Some(member) = reader.next_member().expect("an archive written") {
        if member.kind == TarKind::Regular {
            let contents = reader.contents(u64::MAX).expect("its contents");
            let name = String::from_utf8(member.name).expect("a name of text");
            files.insert(name, contents);
        }
    }
    files
}

/// `contents` with each digest and size of `placed`'s blobs standing as
/// `@` and `#` and the blob's number.
fn standing(contents: &[u8], placed: &[(String, usize)]) -> Vec<u8> {
    let mut text = String::from_utf8(contents.to_vec()).expect("a document of text");
    for (number, (digest, size)) in placed.iter().enumerate() {
        for media_type in [LAYER, CONFIGURATION, MANIFEST] {
            text = text.replace(
                &format!("{digest}\",\"mediaType\":\"{media_type}\",\"size\":{size}"),
                &format!("@{number}\",\"mediaType\":\"{media_type}\",\"size\":#{number}"),
            );
        }
        text = text.replace(digest.as_str(), &format!("@{number}"));
    }
    text.into_bytes()
}

/// The archive `bytes` as the target's members: each blob after every blob
/// it names, its digests and sizes standing for themselves, then the
/// documents by their names.
fn members(bytes: &[u8]) -> Vec<u8> {
    let mut files = files(bytes);
    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let named: Vec<String> = (files.keys())
        .filter(|name| name.starts_with(BLOBS))
        .cloned()
        .collect();
    for name in named {
        let contents = files.remove(&name).expect("listed");
        blobs.push((format!("sha256:{}", &name[BLOBS.len()..]), contents));
    }
    let mut placed: Vec<(String, usize)> = Vec::new();
    let mut written = Vec::new();
    while !blobs.is_empty() {
        let next = (blobs.iter())
            .position(|(_, contents)| {
                let text = String::from_utf8_lossy(contents);
                blobs
                    .iter()
                    .all(|(other, _)| !text.contains(other.as_str()))
            })
            .expect("a blob that names no blob left");
        let (digest, contents) = blobs.remove(next);
        let contents = standing(&contents, &placed);
        written.push(0);
        written.extend_from_slice(&u16::try_from(contents.len()).expect("short").to_le_bytes());
        written.extend_from_slice(&contents);
        placed.push((digest, contents.len()));
    }
    for (name, contents) in files {
        let contents = standing(&contents, &placed);
        written.push(1);
        written.push(u8::try_from(name.len()).expect("a short name"));
        written.extend_from_slice(name.as_bytes());
        written.extend_from_slice(&u16::try_from(contents.len()).expect("short").to_le_bytes());
        written.extend_from_slice(&contents);
    }
    written
}

/// `choice` and then `input`: a seed.
fn seed(choice: u8, input: &[u8]) -> Vec<u8> {
    let mut seed = vec![choice];
    seed.extend_from_slice(input);
    seed
}

/// The seeds of `read_oci_layout` are layouts the writer packs, each read
/// as the images written: one image, and two on one shared base, each as
/// the archive and as its members.
///
/// Verifies: REQ-BUILD-396. Technique: specification-based. Oracle:
/// approved.
#[test]
fn the_reader_s_seeds_are_layouts_the_writer_packs() {
    let (base, pools, keyring) = (base(), own("pools"), own("keyring"));
    let image = |layer, name| Image {
        layers: vec![&base, layer],
        configuration: runs(name),
    };
    let one = Layout::new(vec![("pools".to_owned(), image(&pools, "pools"))])
        .archive()
        .expect("a layout");
    let two = Layout::new(vec![
        ("pools".to_owned(), image(&pools, "pools")),
        ("keyring".to_owned(), image(&keyring, "keyring")),
    ])
    .archive()
    .expect("a layout");
    for (archive, images) in [(&one, 1), (&two, 2)] {
        let read = read(&archive.bytes).expect("a layout written reads");
        assert_eq!(read.len(), images);
    }
    let seeds = [
        ("one-image.tar", seed(0, &one.bytes)),
        ("one-image-members.bin", seed(1, &members(&one.bytes))),
        ("shared-base.tar", seed(0, &two.bytes)),
        ("shared-base-members.bin", seed(1, &members(&two.bytes))),
    ];
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_oci_layout");
    for (file, seed) in &seeds {
        golden::held(corpus.join(file), seed);
    }
}

/// What skopeo says of `reference` asked with `arguments`: its standard
/// output, or the test fails with what it said.
fn skopeo(arguments: &[&str], reference: &str) -> Vec<u8> {
    let out = atomos_testkit_oracles::oracle::pinned("skopeo")
        .arg("--insecure-policy")
        .args(arguments)
        .arg(reference)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("unshare runs");
    assert!(
        out.status.success(),
        "skopeo {arguments:?} {reference}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Each image of a layout the writer packs, two on one shared base, read by
/// skopeo as written: its manifest and its configuration the very bytes,
/// named by the digest the writer says; the architecture, the system and
/// the layers, the base's first, as the manifest names them; and copied
/// out of the archive, every blob held by skopeo to its digest, as the
/// blobs the writer wrote.
///
/// Verifies: REQ-BUILD-396, REQ-CONTAINER-100. Technique:
/// specification-based. Oracle: skopeo as Debian ships it, an independent
/// reader of the OCI image layout (decision 0077).
#[test]
#[ignore = "an oracle: needs the pinned skopeo, and the mechanism stage runs it"]
fn skopeo_reads_each_image_of_a_layout_as_the_writer_wrote_it() {
    let (base, pools, keyring) = (base(), own("pools"), own("keyring"));
    let image = |layer, name| Image {
        layers: vec![&base, layer],
        configuration: runs(name),
    };
    let archive = Layout::new(vec![
        ("pools".to_owned(), image(&pools, "pools")),
        ("keyring".to_owned(), image(&keyring, "keyring")),
    ])
    .archive()
    .expect("a layout");
    let directory = tempfile::tempdir().expect("a directory of the test's");
    let path = directory.path().join("images.tar");
    std::fs::write(&path, &archive.bytes).expect("the layout written");
    let blobs = files(&archive.bytes);
    let blob = |digest: &atomos_oci::digest::Digest| {
        blobs
            .get(&format!("{BLOBS}{}", digest.encoded()))
            .expect("a blob of the layout")
            .clone()
    };
    for (packed, own) in archive.images.iter().zip([&pools, &keyring]) {
        let reference = format!("oci-archive:{}:{}", path.display(), packed.name);
        let manifest = skopeo(&["inspect", "--raw"], &reference);
        assert_eq!(manifest, blob(&packed.manifest), "{}", packed.name);
        let configuration = skopeo(&["inspect", "--config", "--raw"], &reference);
        assert_eq!(
            configuration,
            blob(&packed.configuration),
            "{}",
            packed.name
        );
        let inspected: atomos_json::Value =
            atomos_json::from_slice(&skopeo(&["inspect"], &reference)).expect("skopeo's JSON");
        assert_eq!(inspected["Digest"], packed.manifest.to_string().as_str());
        assert_eq!(inspected["Architecture"], "amd64");
        assert_eq!(inspected["Os"], "linux");
        let layers = [base.digest().to_string(), own.digest().to_string()];
        assert_eq!(
            inspected["Layers"],
            atomos_json::json!(layers),
            "{}",
            packed.name
        );
        let copied = directory.path().join(&packed.name);
        let destination = format!("dir:{}", copied.display());
        skopeo(&["copy", "--quiet", &reference], &destination);
        let read = |name: &str| std::fs::read(copied.join(name)).expect("a file skopeo copied");
        assert_eq!(read("manifest.json"), blob(&packed.manifest));
        for digest in packed.layers.iter().chain([&packed.configuration]) {
            assert_eq!(read(digest.encoded()), blob(digest), "{digest}");
        }
    }
}

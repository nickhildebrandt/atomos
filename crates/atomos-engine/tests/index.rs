// SPDX-License-Identifier: Apache-2.0

//! The archive's package indexes, fetched by hash and read for each package's
//! checksum (Q-084).
//!
//! The fixture is a small index in the archive's own form, compressed with xz
//! as the archive serves it. What has to hold: an index is read only when it is
//! exactly what its verified release file names -- compressed and unpacked --
//! and a build reads it once, then from the store.

use std::path::Path;

use atomos_engine::index::{self, Index};
use atomos_engine::store::Cache;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/index")
            .join(name),
    )
    .expect("a fixture")
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    openssl::sha::sha256(bytes)
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// The index as a verified release file would name it.
fn named() -> Index {
    let (plain, xz) = (fixture("Packages"), fixture("Packages.xz"));
    Index {
        archive: "http://deb.debian.org/debian".to_owned(),
        dists: "http://deb.debian.org/debian/dists/trixie".to_owned(),
        path: "main/binary-amd64/Packages".to_owned(),
        sha256: hex(&plain),
        size: plain.len() as u64,
        xz_sha256: hex(&xz),
        xz_size: xz.len() as u64,
    }
}

/// The archive, serving the compressed index by its hash and nothing else.
fn served(url: &str) -> Result<Vec<u8>, String> {
    let wanted = format!(
        "http://deb.debian.org/debian/dists/trixie/main/binary-amd64/by-hash/SHA256/{}",
        named().xz_sha256
    );
    if url == wanted {
        Ok(fixture("Packages.xz"))
    } else {
        Err(format!("not served: {url}"))
    }
}

#[test]
fn an_index_fetched_by_its_hash_names_each_packages_checksum_and_file() {
    let catalogue = index::read(&[named()], &Cache::none(), &served)
        .expect("read")
        .0;
    let zlib = catalogue
        .entry("zlib1g", "1:1.3.dfsg+really1.3.1-1+b1", "amd64")
        .expect("named");
    assert_eq!(
        zlib.sha256,
        "015be740d6236ad114582dea500c1d907f29e16d6db00566378b3e0bb4b6ac3a"
    );
    assert_eq!(
        zlib.url,
        "http://deb.debian.org/debian/pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+b1_amd64.deb"
    );
    assert!(catalogue.names("base-files"));
}

#[test]
fn an_index_that_is_not_what_its_release_file_names_is_not_read() {
    // A byte changed in transit, or a mirror serving another file under the
    // hash: the compressed form does not match.
    let mut wrong = named();
    wrong.xz_sha256 = "0".repeat(64);
    let fetch = |_: &str| Ok(fixture("Packages.xz"));
    assert!(index::read(&[wrong], &Cache::none(), &fetch).is_err());

    // It unpacks, to something else than the release file names.
    let mut other = named();
    other.sha256 = "1".repeat(64);
    let said = index::read(&[other], &Cache::none(), &served).expect_err("refused");
    assert!(said.contains("unpacks to something other"), "{said}");

    // And a size that is not its size.
    let mut longer = named();
    longer.size += 1;
    assert!(index::read(&[longer], &Cache::none(), &served).is_err());
}

#[test]
fn an_index_read_once_is_read_from_the_store_after() {
    let directory = std::env::temp_dir().join(format!("atomos-index-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let cache = Cache::at(&directory).expect("a cache");
    let (_, unkept) = index::read(&[named()], &cache, &served).expect("fetched and kept");
    assert!(unkept.is_empty(), "{unkept:?}");
    let nothing = |url: &str| -> Result<Vec<u8>, String> { panic!("fetched again: {url}") };
    let (again, _) = index::read(&[named()], &cache, &nothing).expect("from the store");
    let _ = std::fs::remove_dir_all(&directory);
    assert!(again.names("zlib1g"));
}

#[test]
fn an_index_the_store_cannot_keep_is_read_all_the_same_and_said() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory =
        std::env::temp_dir().join(format!("atomos-index-unkept-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let cache = Cache::at(&directory).expect("a cache");
    // Nothing may be written under it any more: a full disk, a directory
    // somebody else owns.
    let shut = |mode: u32| {
        for entry in std::fs::read_dir(&directory).expect("the cache's directories") {
            let path = entry.expect("an entry").path();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        }
    };
    shut(0o555);
    let read = index::read(&[named()], &cache, &served);
    shut(0o755);
    let _ = std::fs::remove_dir_all(&directory);
    let (catalogue, unkept) = read.expect("read all the same");
    assert!(catalogue.names("zlib1g"));
    assert_eq!(unkept.len(), 1, "{unkept:?}");
    assert!(
        unkept[0].summary.ends_with("binary-amd64/Packages"),
        "{:?}",
        unkept[0]
    );
}

// --- the record and the bill of materials ------------------------------------

/// A build's record of an image holding these two packages, one the index
/// names and one it does not.
fn record() -> atomos_engine::manifest::Manifest {
    let mut image = atomos_modulekit::Rootfs::new();
    image
        .write(
            "/var/lib/dpkg/status",
            b"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\n\
              Version: 1:1.3.dfsg+really1.3.1-1+b1\n\n\
              Package: libstdc++6\nStatus: install ok installed\nArchitecture: amd64\n\
              Version: 14.2.0-19\n",
            0o644,
        )
        .expect("written");
    let catalogue = index::read(&[named()], &Cache::none(), &served)
        .expect("read")
        .0;
    let packages = atomos_engine::manifest::installed(&image, &catalogue);
    {
        atomos_engine::manifest::Manifest {
            atomos: "0.1.0",
            configuration: "office-gateway".to_owned(),
            built: "2026-10-07T12:00:00Z".to_owned(),
            image: atomos_engine::manifest::Image {
                bytes: 1,
                sha256: "ab".repeat(32),
            },
            outputs: vec![
                atomos_engine::manifest::Output {
                    format: "uki",
                    bytes: 1,
                    sha256: "ab".repeat(32),
                },
                atomos_engine::manifest::Output {
                    format: "qcow2",
                    bytes: 2,
                    sha256: "ef".repeat(32),
                },
            ],
            base: atomos_engine::manifest::Base {
                reference: "docker.io/library/debian:stable",
                digest: "sha256:base".to_owned(),
                release: "trixie".to_owned(),
            },
            archive: None,
            containers: vec![atomos_engine::manifest::ContainerImage {
                reference: "docker.io/traefik/whoami:v1.10".to_owned(),
                digest: format!("sha256:{}", "01".repeat(32)),
                manifest: format!("sha256:{}", "23".repeat(32)),
            }],
            variables: Vec::new(),
            steps: Vec::new(),
            packages,
            initramfs: vec![atomos_engine::manifest::Package {
                name: "busybox-static".to_owned(),
                version: "1:1.37.0-6+b9".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: Some("cd".repeat(32)),
                url: Some(
                    "http://deb.debian.org/debian/pool/main/b/busybox/busybox-static.deb"
                        .to_owned(),
                ),
            }],
            warnings: Vec::new(),
        }
    }
}

#[test]
fn the_record_names_a_packages_checksum_where_the_index_does() {
    let packages = record().packages;
    let zlib = packages
        .iter()
        .find(|package| package.name == "zlib1g")
        .expect("listed");
    assert_eq!(
        zlib.sha256.as_deref(),
        Some("015be740d6236ad114582dea500c1d907f29e16d6db00566378b3e0bb4b6ac3a")
    );
    let other = packages
        .iter()
        .find(|package| package.name == "libstdc++6")
        .expect("listed");
    assert_eq!((other.sha256.as_ref(), other.url.as_ref()), (None, None));
}

#[test]
fn the_sbom_is_cyclonedx_with_the_image_and_every_package_in_it() {
    let sbom: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record())).expect("JSON");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], atomos_engine::sbom::SPEC_VERSION);
    assert_eq!(sbom["metadata"]["timestamp"], "2026-10-07T12:00:00Z");
    assert_eq!(
        sbom["serialNumber"], "urn:uuid:abababab-abab-8bab-abab-abababababab",
        "made from the image's hash, so the same image is the same document"
    );
    let image = &sbom["metadata"]["component"];
    assert_eq!(image["type"], "operating-system");
    assert_eq!(image["name"], "office-gateway");
    assert_eq!(image["hashes"][0]["content"], "ab".repeat(32));
    assert_eq!(sbom["metadata"]["tools"]["components"][0]["name"], "atomos");
    let components = sbom["components"].as_array().expect("components");
    assert_eq!(
        components.len(),
        5,
        "the qcow2 that holds the image, two packages installed, the one the initramfs \
         carries and a container's image"
    );
    let qcow2 = components
        .iter()
        .find(|component| component["bom-ref"] == "output-qcow2")
        .expect("the disk is in it");
    assert_eq!(qcow2["type"], "file");
    assert_eq!(qcow2["hashes"][0]["content"], "ef".repeat(32));
    let busybox = components
        .iter()
        .find(|component| component["name"] == "busybox-static")
        .expect("the rescue shell's package is in the image too");
    assert_eq!(busybox["properties"][0]["value"], "initramfs");
    let zlib = components
        .iter()
        .find(|component| component["name"] == "zlib1g")
        .expect("listed");
    assert_eq!(zlib["supplier"]["name"], "Debian");
    assert_eq!(
        zlib["hashes"][0]["content"],
        "015be740d6236ad114582dea500c1d907f29e16d6db00566378b3e0bb4b6ac3a"
    );
    assert_eq!(
        zlib["purl"],
        "pkg:deb/debian/zlib1g@1%3A1.3.dfsg%2Breally1.3.1-1%2Bb1?arch=amd64&distro=trixie"
    );
    assert_eq!(zlib["externalReferences"][0]["type"], "distribution");
    assert!(zlib.get("properties").is_none(), "the root filesystem's");
    let other = components
        .iter()
        .find(|component| component["name"] == "libstdc++6")
        .expect("listed");
    assert!(
        other.get("hashes").is_none() && other.get("externalReferences").is_none(),
        "no checksum and no place said where none is known"
    );
    // A container's image, by the digest of its manifest, with OCI's
    // package URL (Q-142).
    let whoami = components
        .iter()
        .find(|component| component["type"] == "container")
        .expect("listed");
    assert_eq!(whoami["name"], "docker.io/traefik/whoami:v1.10");
    assert_eq!(whoami["version"], format!("sha256:{}", "23".repeat(32)));
    assert_eq!(whoami["hashes"][0]["content"], "23".repeat(32));
    assert_eq!(
        whoami["purl"],
        format!(
            "pkg:oci/whoami@sha256%3A{}?repository_url=docker.io%2Ftraefik%2Fwhoami",
            "23".repeat(32)
        )
    );
    // The image holds each package and the container's image; the disk
    // holds the image. Every reference named is one the document has.
    let dependencies = sbom["dependencies"].as_array().expect("dependencies");
    assert_eq!(dependencies.len(), 2);
    assert_eq!(dependencies[0]["ref"], "image");
    assert_eq!(
        dependencies[0]["dependsOn"]
            .as_array()
            .expect("a list")
            .len(),
        4
    );
    assert_eq!(dependencies[1]["ref"], "output-qcow2");
    assert_eq!(dependencies[1]["dependsOn"], serde_json::json!(["image"]));
    let known: Vec<&serde_json::Value> = components
        .iter()
        .map(|component| &component["bom-ref"])
        .chain([&image["bom-ref"]])
        .collect();
    for named in dependencies
        .iter()
        .flat_map(|dependency| dependency["dependsOn"].as_array().expect("a list"))
    {
        assert!(known.contains(&named), "{named} is named and not there");
    }
}

/// CycloneDX's own JSON schema, vendored (decision 0046): the four files, by
/// the name the main one refers to the others by.
const SCHEMAS: [(&str, &str); 4] = [
    (
        "bom-1.7.schema.json",
        include_str!("cyclonedx/bom-1.7.schema.json"),
    ),
    (
        "spdx.schema.json",
        include_str!("cyclonedx/spdx.schema.json"),
    ),
    (
        "jsf-0.82.schema.json",
        include_str!("cyclonedx/jsf-0.82.schema.json"),
    ),
    (
        "cryptography-defs.schema.json",
        include_str!("cyclonedx/cryptography-defs.schema.json"),
    ),
];

/// Hands the schema the files beside it, and nothing from anywhere else.
struct Vendored;

impl jsonschema::Retrieve for Vendored {
    fn retrieve(
        &self,
        uri: &jsonschema::Uri<String>,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
        let wanted = uri.path().as_str().rsplit('/').next().unwrap_or_default();
        let (_, text) = SCHEMAS
            .iter()
            .find(|(name, _)| *name == wanted)
            .ok_or_else(|| format!("{uri} is not one of the vendored schemas"))?;
        Ok(serde_json::from_str(text)?)
    }
}

/// The validator for a document of the version the writer says it writes.
fn cyclonedx_schema() -> jsonschema::Validator {
    let sums = include_str!("cyclonedx/SHA256SUMS");
    for (name, text) in SCHEMAS {
        let line = sums
            .lines()
            .find(|line| line.ends_with(&format!("  {name}")))
            .unwrap_or_else(|| panic!("SHA256SUMS has no line for {name}"));
        let digest = openssl::sha::sha256(text.as_bytes());
        let hex = digest.iter().fold(String::new(), |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        });
        assert!(
            line.starts_with(&hex),
            "{name} is not the file CycloneDX published"
        );
    }
    assert_eq!(
        SCHEMAS[0].0,
        format!("bom-{}.schema.json", atomos_engine::sbom::SPEC_VERSION),
        "the writer and the schema name one version"
    );
    let main: serde_json::Value = serde_json::from_str(SCHEMAS[0].1).expect("the schema is JSON");
    jsonschema::options()
        .with_retriever(Vendored)
        .should_validate_formats(true)
        .build(&main)
        .expect("CycloneDX's schema compiles")
}

#[test]
fn the_sbom_is_valid_cyclonedx() {
    let schema = cyclonedx_schema();
    let mut record = record();
    // As built, and with nothing known of a package or a disk but its name.
    let document: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let errors: Vec<String> = schema
        .iter_errors(&document)
        .map(|error| format!("{} at {}", error, error.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");
    record.containers.clear();
    record.outputs.clear();
    for package in &mut record.packages {
        package.sha256 = None;
        package.url = None;
    }
    let bare: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    assert!(schema.is_valid(&bare));
    // And the schema is not one that takes anything: a document that breaks
    // it is refused.
    let mut broken = document;
    broken["components"][0]["type"] = "software".into();
    broken["serialNumber"] = "urn:uuid:not-one".into();
    assert_eq!(schema.iter_errors(&broken).count(), 2);
}

#[test]
fn every_name_the_index_does_not_have_is_found_at_once_with_what_was_meant() {
    use atomos_config::Location;
    use atomos_modulekit::Step;

    let catalogue = index::read(&[named()], &Cache::none(), &served)
        .expect("read")
        .0;
    let listed = Step::new(
        "packages",
        "install base-file, nothing-like-it, zlib1, zlib1g",
        atomos_modulekit::Limit::minutes(1),
    )
    .installs(["zlib1g", "zlib1", "base-file", "nothing-like-it"])
    .declared("packages", Location { line: 7, column: 5 });
    let default = Step::new(
        "ssh",
        "install the ssh server",
        atomos_modulekit::Limit::minutes(1),
    )
    .installs(["zlib1", "openssh"]);

    let unknown = catalogue.unknown([&listed, &default]);
    let said: Vec<String> = unknown.iter().map(ToString::to_string).collect();
    assert_eq!(
        said,
        [
            "`zlib1`, which `packages` at line 7, column 5 asks for (`zlib1g` is a package)",
            "`base-file`, which `packages` at line 7, column 5 asks for (`base-files` is a package)",
            "`nothing-like-it`, which `packages` at line 7, column 5 asks for",
            // Each name once, where it was first asked for; a step nobody
            // wrote is named by what it does.
            "`openssh`, which the step `install the ssh server` asks for",
        ]
    );
    assert_eq!(
        catalogue.unknown([&Step::new(
            "packages",
            "install zlib1g",
            atomos_modulekit::Limit::minutes(1)
        )
        .installs(["zlib1g"])]),
        []
    );
}

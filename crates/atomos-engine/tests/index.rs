// SPDX-License-Identifier: Apache-2.0

//! The archive's package indexes, fetched by hash and read for each package's
//! checksum (Q-084).
//!
//! The fixture is a small index in the archive's own form, compressed with xz
//! as the archive serves it. What has to hold: an index is read only when it is
//! exactly what its verified release file names -- compressed and unpacked --
//! and a build reads it once, then from the store.

mod common;

use atomos_engine::index::{self, Index};
use atomos_engine::store::Cache;

use common::sha256;

/// The index as a verified release file would name it.
fn named() -> Index {
    let (plain, xz) = (
        common::fixture("index", "Packages"),
        common::fixture("index", "Packages.xz"),
    );
    Index {
        archive: "http://deb.debian.org/debian".to_owned(),
        dists: "http://deb.debian.org/debian/dists/trixie".to_owned(),
        path: "main/binary-amd64/Packages".to_owned(),
        sha256: sha256(&plain),
        size: plain.len() as u64,
        xz_sha256: sha256(&xz),
        xz_size: xz.len() as u64,
    }
}

/// The archive, serving the compressed index by its hash and nothing else.
fn served(url: &str) -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
    let wanted = format!(
        "http://deb.debian.org/debian/dists/trixie/main/binary-amd64/by-hash/SHA256/{}",
        named().xz_sha256
    );
    if url == wanted {
        Ok(common::fixture("index", "Packages.xz"))
    } else {
        Err(atomos_oci::fetch::Error::Refused {
            url: url.to_owned(),
            status: 404,
        }
        .into())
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
    let fetch = |_: &str| Ok(common::fixture("index", "Packages.xz"));
    assert!(index::read(&[wrong], &Cache::none(), &fetch).is_err());

    // It unpacks, to something else than the release file names.
    let mut other = named();
    other.sha256 = "1".repeat(64);
    let said = index::read(&[other], &Cache::none(), &served)
        .expect_err("refused")
        .to_string();
    assert!(said.contains("unpacks to something other"), "{said}");

    // And a size that is not its size.
    let mut longer = named();
    longer.size += 1;
    assert!(index::read(&[longer], &Cache::none(), &served).is_err());
}

#[test]
fn two_suites_indexes_of_the_same_bytes_are_fetched_once_and_each_read() {
    let asked = std::sync::Mutex::new(0);
    let counted = |url: &str| {
        *asked.lock().expect("held by nobody") += 1;
        served(url)
    };
    let twin = Index {
        archive: "http://deb.debian.org/twin".to_owned(),
        ..named()
    };
    let catalogue = index::read(&[named(), twin], &Cache::none(), &counted)
        .expect("read")
        .0;
    assert_eq!(*asked.lock().expect("held by nobody"), 1);
    assert!(catalogue.names("zlib1g"));
}

#[test]
fn a_fetch_that_panics_on_its_thread_is_the_reads_own_panic() {
    // Each index is read on a thread of its own; the thread's panic is
    // carried to the caller as it was, never lost as an index unread.
    let panicking = |_: &str| -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
        panic!("the fetch broke down")
    };
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        index::read(&[named()], &Cache::none(), &panicking)
    }))
    .expect_err("the read panics");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the fetch broke down"));
}

#[test]
fn an_index_read_once_is_read_from_the_store_after() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-index-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let cache = Cache::at(directory).expect("a cache");
    let (_, unkept) = index::read(&[named()], &cache, &served).expect("fetched and kept");
    assert!(unkept.is_empty(), "{unkept:?}");
    let nothing = |url: &str| -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
        panic!("fetched again: {url}")
    };
    let (again, _) = index::read(&[named()], &cache, &nothing).expect("from the store");
    assert!(again.names("zlib1g"));
}

#[test]
fn an_index_the_store_cannot_keep_is_read_all_the_same_and_said() {
    use std::os::unix::fs::PermissionsExt as _;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-index-unkept-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let cache = Cache::at(directory).expect("a cache");
    // Nothing may be written under it any more: a full disk, a directory
    // somebody else owns.
    let shut = |mode: u32| {
        for entry in std::fs::read_dir(directory).expect("the cache's directories") {
            let path = entry.expect("an entry").path();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
        }
    };
    shut(0o555);
    let read = index::read(&[named()], &cache, &served);
    shut(0o755);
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

/// The source of [`record`]'s package atomos built.
const BUILT_FROM: &str =
    "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz";

/// A build's record of an image holding these three packages: one the
/// index names, one it does not, and one atomos built, which the step that
/// installed it noted (Q-084).
fn record() -> atomos_engine::manifest::Manifest {
    let mut image = atomos_modulekit::rootfs::Rootfs::new();
    image
        .write(
            "/var/lib/dpkg/status",
            b"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\n\
              Version: 1:1.3.dfsg+really1.3.1-1+b1\n\n\
              Package: libstdc++6\nStatus: install ok installed\nArchitecture: amd64\n\
              Source: gcc-14\nVersion: 14.2.0-19\nBuilt-Using: glibc (= 2.41-12)\n\
              Static-Built-Using: rust-hashbrown (= 0.15.2-1)\n\n\
              Package: atomos-openzfs\nStatus: install ok installed\nArchitecture: amd64\n\
              Version: 2.4.5\n",
            0o644,
        )
        .expect("written");
    let noted = atomos_modulekit::packages::Built {
        name: "atomos-openzfs".to_owned(),
        version: "2.4.5".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: "be".repeat(32),
        source: BUILT_FROM.to_owned(),
    };
    let catalogue = index::read(&[named()], &Cache::none(), &served)
        .expect("read")
        .0;
    let packages = atomos_engine::manifest::installed(&image, &catalogue, &[noted]);
    {
        atomos_engine::manifest::Manifest {
            atomos: "0.1.0",
            commit: Some(format!("{}-dirty", "01".repeat(20))),
            configuration: "office-gateway".to_owned(),
            built: "2026-10-07T12:00:00Z".to_owned(),
            version: "20261007T1200Z".to_owned(),
            image: atomos_engine::manifest::Image {
                bytes: 1,
                sha256: "ab".repeat(32),
                root_hash: "cd".repeat(32),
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
            release: "trixie".to_owned(),
            archive: None,
            variables: Vec::new(),
            steps: Vec::new(),
            packages,
            tooling: atomos_engine::manifest::Tooling::default(),
            initramfs: vec![atomos_engine::manifest::Package {
                name: "busybox-static".to_owned(),
                version: "1:1.37.0-6+b9".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: Some("cd".repeat(32)),
                url: Some(
                    "http://deb.debian.org/debian/pool/main/b/busybox/busybox-static.deb"
                        .to_owned(),
                ),
                built_from: None,
                source: Some(atomos_engine::manifest::Source {
                    name: "busybox".to_owned(),
                    version: "1:1.37.0-6+b9".to_owned(),
                }),
                built_using: Vec::new(),
                static_built_using: Vec::new(),
            }],
            warnings: Vec::new(),
            requirements: atomos_hardware::requirements::Requirements::default(),
            hardware_warnings: atomos_config::requirements::Tiering {
                weighed: atomos_config::risk::Weighed {
                    weight: 0,
                    reasons: Vec::new(),
                },
                acknowledged: std::collections::BTreeMap::new(),
            },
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
fn the_record_says_what_of_the_tooling_went_and_what_stayed_and_why() {
    // Q-402, the owner's of 2026-12-13: what a package of the image needs
    // stays without a word said; the record keeps what kept it.
    let mut record = record();
    record.tooling = atomos_engine::manifest::Tooling {
        removed: vec!["apt".to_owned(), "dpkg".to_owned()],
        kept: vec![atomos_engine::manifest::Kept {
            package: "perl-base".to_owned(),
            because: "git depends on perl".to_owned(),
        }],
    };
    let written: serde_json::Value = serde_json::from_str(&record.json()).expect("JSON");
    assert_eq!(
        written["tooling"],
        serde_json::json!({
            "removed": ["apt", "dpkg"],
            "kept": [{"package": "perl-base", "because": "git depends on perl"}]
        })
    );
    // Nothing taken out and nothing kept is said as such, not left out.
    let written: serde_json::Value = serde_json::from_str(&self::record().json()).expect("JSON");
    assert_eq!(
        written["tooling"],
        serde_json::json!({"removed": [], "kept": []})
    );
}

#[test]
fn the_record_names_the_commit_of_the_atomos_that_built_it_or_none() {
    let written: serde_json::Value = serde_json::from_str(&record().json()).expect("JSON");
    assert_eq!(written["atomos"], "0.1.0");
    assert_eq!(written["commit"], format!("{}-dirty", "01".repeat(20)));
    let mut unknown = record();
    unknown.commit = None;
    let written: serde_json::Value = serde_json::from_str(&unknown.json()).expect("JSON");
    assert_eq!(
        written["commit"],
        serde_json::Value::Null,
        "said as unknown, not left out"
    );
    let sbom: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&unknown)).expect("JSON");
    assert!(
        sbom["metadata"]["tools"]["components"][0]
            .get("properties")
            .is_none(),
        "no commit property where none is known"
    );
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
    let tool = &sbom["metadata"]["tools"]["components"][0];
    assert_eq!(tool["name"], "atomos");
    assert_eq!(tool["version"], "0.1.0");
    assert_eq!(
        tool["properties"],
        serde_json::json!([{"name": "atomos:commit", "value": format!("{}-dirty", "01".repeat(20))}]),
        "the commit the atomos that built it was built from"
    );
    let components = sbom["components"].as_array().expect("components");
    assert_eq!(
        components.len(),
        5,
        "the qcow2 that holds the image, three packages installed and the one the \
         initramfs carries"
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
    // atomos's own package, which no archive supplies: by the file dpkg
    // installed and the source it was built from, under atomos's namespace.
    let zfs = components
        .iter()
        .find(|component| component["name"] == "atomos-openzfs")
        .expect("listed");
    assert!(zfs.get("supplier").is_none(), "Debian did not supply it");
    assert_eq!(zfs["hashes"][0]["content"], "be".repeat(32));
    assert_eq!(
        zfs["purl"],
        "pkg:deb/atomos/atomos-openzfs@2.4.5?arch=amd64&distro=trixie"
    );
    assert_eq!(
        zfs["externalReferences"],
        serde_json::json!([{"type": "source-distribution", "url": BUILT_FROM}])
    );
    // The image holds each package; the disk holds the image. Every reference named is one the document has.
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
        include_str!("fixtures/cyclonedx/bom-1.7.schema.json"),
    ),
    (
        "spdx.schema.json",
        include_str!("fixtures/cyclonedx/spdx.schema.json"),
    ),
    (
        "jsf-0.82.schema.json",
        include_str!("fixtures/cyclonedx/jsf-0.82.schema.json"),
    ),
    (
        "cryptography-defs.schema.json",
        include_str!("fixtures/cyclonedx/cryptography-defs.schema.json"),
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
    let sums = include_str!("fixtures/cyclonedx/SHA256SUMS");
    for (name, text) in SCHEMAS {
        let line = sums
            .lines()
            .find(|line| line.ends_with(&format!("  {name}")))
            .unwrap_or_else(|| panic!("SHA256SUMS has no line for {name}"));
        let hex = sha256(text.as_bytes());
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

/// The component of the bill of materials `sbom` named `name`.
fn component<'a>(sbom: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    sbom["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|component| component["name"] == name)
        .expect("listed")
}

#[test]
fn every_package_names_its_source_and_what_it_was_built_using_as_its_ancestors() {
    let sbom: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record())).expect("JSON");
    let (zlib, other, busybox) = (
        component(&sbom, "zlib1g"),
        component(&sbom, "libstdc++6"),
        component(&sbom, "busybox-static"),
    );
    // Each package's ancestors: the source it was built from, and what it
    // was built using and linked with statically -- what a vulnerability
    // scan matches (purl's `deb`
    // type names a source package by `arch=source`).
    assert_eq!(
        zlib["pedigree"]["ancestors"],
        serde_json::json!([{
            "type": "library",
            "supplier": {"name": "Debian"},
            "name": "zlib1g",
            "version": "1:1.3.dfsg+really1.3.1-1+b1",
            "purl": "pkg:deb/debian/zlib1g@1%3A1.3.dfsg%2Breally1.3.1-1%2Bb1?arch=source&distro=trixie",
            "properties": [{"name": "atomos:relation", "value": "source"}]
        }]),
        "a package that names no source is its own"
    );
    let ancestors = other["pedigree"]["ancestors"].as_array().expect("a list");
    assert_eq!(
        ancestors
            .iter()
            .map(|ancestor| (
                ancestor["purl"].as_str().expect("a purl"),
                ancestor["properties"][0]["value"]
                    .as_str()
                    .expect("a relation")
            ))
            .collect::<Vec<_>>(),
        [
            (
                "pkg:deb/debian/gcc-14@14.2.0-19?arch=source&distro=trixie",
                "source"
            ),
            (
                "pkg:deb/debian/glibc@2.41-12?arch=source&distro=trixie",
                "built-using"
            ),
            (
                "pkg:deb/debian/rust-hashbrown@0.15.2-1?arch=source&distro=trixie",
                "static-built-using"
            )
        ]
    );
    assert_eq!(
        busybox["pedigree"]["ancestors"][0]["name"], "busybox",
        "the rescue shell's source, which its index names"
    );
    // A package atomos built names no Debian source package: its pedigree,
    // the upstream source, is roadmap M15.25's.
    assert!(
        component(&sbom, "atomos-openzfs").get("pedigree").is_none(),
        "{sbom}"
    );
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
        .map(|error| {
            format!(
                "{} at {}",
                atomos_journal::said(&error),
                error.instance_path()
            )
        })
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");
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
    use atomos_config::error::Location;
    use atomos_modulekit::step::Step;

    let catalogue = index::read(&[named()], &Cache::none(), &served)
        .expect("read")
        .0;
    let listed = Step::new(
        "packages",
        "install base-file, nothing-like-it, zlib1, zlib1g",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .installs(["zlib1g", "zlib1", "base-file", "nothing-like-it"])
    .declared("packages", Location { line: 7, column: 5 });
    let default = Step::new(
        "ssh",
        "install the ssh server",
        atomos_modulekit::limit::Limit::minutes(1),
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
            atomos_modulekit::limit::Limit::minutes(1)
        )
        .installs(["zlib1g"])]),
        []
    );
}

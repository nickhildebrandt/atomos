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
    // Requirement: decision 0091, what a build is made of is its root's
    // and used when it is. Technique: state transition, a warm read by a
    // build of its own. Oracle: the index the table was read from is in
    // that build's usage, and marked used now.
    let xz = named().xz_sha256;
    let kept_xz = directory.join("blobs").join(&xz[..2]).join(&xz[2..]);
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_hours(48);
    std::fs::File::options()
        .write(true)
        .open(&kept_xz)
        .and_then(|file| file.set_modified(long_ago))
        .expect("made old");
    let warm = Cache::at(directory).expect("the same cache");
    let (again, _) = index::read(&[named()], &warm, &nothing).expect("from the store");
    assert!(again.names("zlib1g"));
    assert!(
        warm.used()
            .contains(&atomos_cache::usage::Reference::new("blobs", &xz)),
        "{:?}",
        warm.used()
    );
    let marked = std::fs::metadata(&kept_xz)
        .and_then(|found| found.modified())
        .expect("a time");
    assert!(marked > long_ago, "used now");
    // Requirement: Q-307. Technique: state transition, warm to fresh.
    // Oracle: a fresh build reads the index again, from the xz form the
    // cache keeps under the hash its release file names, fetching nothing.
    let (fresh, _) =
        index::read(&[named()], &cache.clone().fresh(), &nothing).expect("from the kept index");
    assert!(fresh.names("zlib1g"));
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
    // Neither the index as it was fetched (Q-307) nor the table read of
    // it, each said.
    let said: Vec<&str> = unkept
        .iter()
        .map(|unkept| unkept.summary.as_str())
        .collect();
    assert_eq!(said.len(), 2, "{unkept:?}");
    assert!(said[0].ends_with("binary-amd64/Packages.xz"), "{said:?}");
    assert!(said[1].ends_with("binary-amd64/Packages"), "{said:?}");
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
    let packages = atomos_engine::manifest::installed(&image, &catalogue, &[noted])
        .expect("a database that reads");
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
                    format: "root",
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
            laid: Vec::new(),
            warnings: Vec::new(),
            requirements: atomos_hardware::requirements::Requirements::default(),
            hardware_warnings: atomos_config::requirements::Acknowledged {
                reasons: std::collections::BTreeMap::new(),
            },
            hardware_configuration: atomos_hardware::fitness::Configuration::default(),
        }
    }
}

/// A package of the package tooling, as the record names one dpkg
/// installed from the archive.
fn tooling(name: &str) -> atomos_engine::manifest::Package {
    atomos_engine::manifest::Package {
        name: name.to_owned(),
        version: "1.0".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: Some("0f".repeat(32)),
        url: None,
        built_from: None,
        source: Some(atomos_engine::manifest::Source {
            name: name.to_owned(),
            version: "1.0".to_owned(),
        }),
        built_using: Vec::new(),
        static_built_using: Vec::new(),
    }
}

/// The crates the init of [`laid_by_atomos`] is built from, each as its
/// name, version, SHA-256 and scope: one it carries, one of a version with
/// a build's metadata, and a procedural macro.
const INIT_CRATES: [[&str; 4]; 3] = [
    ["libc", "0.2.177", "b1", "required"],
    ["semver-like", "1.0.0+build.7", "b2", "required"],
    ["thiserror-impl", "2.0.17", "b3", "excluded"],
];

/// What atomos laid into an image, as the record names it: its init in the
/// initramfs, with the crates of [`INIT_CRATES`]; two programs of
/// `/usr/lib/atomos` -- the keyring, handed with no list of its crates,
/// and the loader of the XDP object, whose name is the object's but for one
/// character, of the workspace's crates alone -- the object, and the
/// manual's tree of two files.
fn laid_by_atomos() -> Vec<atomos_engine::manifest::Laid> {
    use atomos_engine::manifest::{Crate, Kind, Laid, LaidFile, Scope};
    let file = |path: &str, sha256: &str| LaidFile {
        path: path.to_owned(),
        sha256: sha256.repeat(32),
    };
    let init_crates = INIT_CRATES
        .iter()
        .map(|[name, version, sha256, scope]| Crate {
            name: (*name).to_owned(),
            version: (*version).to_owned(),
            sha256: sha256.repeat(32),
            scope: if *scope == "required" {
                Scope::Required
            } else {
                Scope::Excluded
            },
        })
        .collect();
    vec![
        Laid {
            name: "atomos-init".to_owned(),
            kind: Kind::Program,
            part: Some("initramfs"),
            files: vec![file("/init", "a1")],
            crates: Some(init_crates),
        },
        Laid {
            name: "atomos-keyring".to_owned(),
            kind: Kind::Program,
            part: None,
            files: vec![file("/usr/lib/atomos/atomos-keyring", "a2")],
            crates: None,
        },
        Laid {
            name: "atomos-manual".to_owned(),
            kind: Kind::Tree,
            part: None,
            files: vec![
                file("/usr/share/atomos/manual/index.html", "a3"),
                file("/usr/share/atomos/manual/css/general.css", "a4"),
            ],
            crates: None,
        },
        Laid {
            name: "atomos-ingress".to_owned(),
            kind: Kind::Program,
            part: None,
            files: vec![file("/usr/lib/atomos/atomos-ingress", "a6")],
            crates: Some(Vec::new()),
        },
        Laid {
            name: "atomos_ingress".to_owned(),
            kind: Kind::Object,
            part: None,
            files: vec![file("/usr/lib/atomos/xdp/ingress.o", "a5")],
            crates: None,
        },
    ]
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
        "the system that goes with the image, three packages installed and the one the \
         initramfs carries"
    );
    let system = components
        .iter()
        .find(|component| component["bom-ref"] == "output-root")
        .expect("the system is in it");
    assert_eq!(system["type"], "file");
    assert_eq!(system["hashes"][0]["content"], "ef".repeat(32));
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
    // The image holds each package; the system goes with the image. Every
    // reference named is one the document has.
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
    assert_eq!(dependencies[1]["ref"], "output-root");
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

#[test]
fn the_tooling_taken_out_forms_the_image_and_is_no_component_of_it() {
    // Requirement: the bill names what the finished image holds (decision
    // 0162); the tooling taken out of it (decision 0064) is what formed
    // it, CycloneDX's `formulation`. Technique: exhaustive enumeration of
    // every choice of the tooling taken out, among them one named like the
    // initramfs's package, which the root's taking out leaves in the
    // initramfs. Oracle: the record -- the packages dpkg installed less
    // those taken out, and the initramfs's -- and CycloneDX's rule that a
    // dependency names a component of the document.
    let names = ["apt", "busybox-static", "dpkg", "perl-base"];
    for chosen in 0..1_u8 << names.len() {
        let mut record = record();
        record.packages.extend(names.map(tooling));
        record.tooling.removed = names
            .iter()
            .enumerate()
            .filter(|(at, _)| chosen >> at & 1 == 1)
            .map(|(_, name)| (*name).to_owned())
            .collect();
        let sbom: serde_json::Value =
            serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
        let packaged = |components: &serde_json::Value| -> Vec<String> {
            components
                .as_array()
                .expect("components")
                .iter()
                .filter(|component| component.get("purl").is_some())
                .map(|component| component["name"].as_str().expect("a name").to_owned())
                .collect()
        };
        let held: Vec<String> = record
            .packages
            .iter()
            .filter(|package| !record.tooling.removed.contains(&package.name))
            .chain(&record.initramfs)
            .map(|package| package.name.clone())
            .collect();
        assert_eq!(packaged(&sbom["components"]), held, "{chosen:04b}");
        assert!(
            held.contains(&"busybox-static".to_owned()),
            "the initramfs's, whatever the root's"
        );
        if record.tooling.removed.is_empty() {
            assert!(sbom.get("formulation").is_none(), "{chosen:04b}");
        } else {
            let formula = &sbom["formulation"][0];
            assert_eq!(formula["bom-ref"], "package-tooling");
            assert_eq!(
                formula["properties"],
                serde_json::json!([{"name": "atomos:formula", "value": "package-tooling"}])
            );
            assert_eq!(
                packaged(&formula["components"]),
                record.tooling.removed,
                "{chosen:04b}"
            );
        }
        let contained: Vec<&serde_json::Value> = sbom["components"]
            .as_array()
            .expect("components")
            .iter()
            .map(|component| &component["bom-ref"])
            .collect();
        for named in sbom["dependencies"][0]["dependsOn"]
            .as_array()
            .expect("a list")
        {
            assert!(contained.contains(&named), "{named} is named and not there");
        }
    }
}

#[test]
fn every_thing_atomos_laid_is_a_component_of_its_hash_supplied_by_atomos_with_its_crates() {
    // Requirement: every program and tree atomos places itself is a
    // component -- its name, the atomos version and commit (decision 0068),
    // the SHA-256 of the bytes laid, and the crates it is built from as
    // nested components of `pkg:cargo` package URLs, as the list handed
    // with it names them (roadmap M4.102). Technique: an example of each
    // way a program is handed -- with a list, with an empty one, with none.
    // Oracle: the record.
    let mut record = record();
    record.laid = laid_by_atomos();
    let sbom: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let commit =
        serde_json::json!({"name": "atomos:commit", "value": format!("{}-dirty", "01".repeat(20))});

    let init = component(&sbom, "atomos-init");
    assert_eq!(init["type"], "application");
    assert_eq!(init["bom-ref"], "laid-program-atomos-init");
    assert_eq!(init["supplier"]["name"], "atomos");
    assert_eq!(init["version"], "0.1.0");
    assert_eq!(
        init["hashes"],
        serde_json::json!([{"alg": "SHA-256", "content": "a1".repeat(32)}])
    );
    assert!(
        init.get("purl").is_none(),
        "published in no ecosystem a feed knows"
    );
    assert_eq!(
        init["properties"],
        serde_json::json!([
            commit,
            {"name": "atomos:path", "value": "/init"},
            {"name": "atomos:part", "value": "initramfs"}
        ])
    );
    let crates: Vec<[String; 4]> = init["components"]
        .as_array()
        .expect("its crates")
        .iter()
        .map(|linked| {
            assert_eq!(linked["type"], "library");
            assert_eq!(
                linked["purl"],
                format!(
                    "pkg:cargo/{}@{}",
                    linked["name"].as_str().expect("a name"),
                    linked["version"]
                        .as_str()
                        .expect("a version")
                        .replace('+', "%2B")
                )
            );
            assert_eq!(linked["hashes"][0]["alg"], "SHA-256");
            ["name", "version"]
                .map(|field| linked[field].as_str().expect("a string").to_owned())
                .into_iter()
                .chain([
                    linked["hashes"][0]["content"]
                        .as_str()
                        .expect("a hash")
                        .to_owned(),
                    linked["scope"].as_str().expect("a scope").to_owned(),
                ])
                .collect::<Vec<_>>()
                .try_into()
                .expect("four")
        })
        .collect();
    assert_eq!(
        crates,
        INIT_CRATES.map(|[name, version, sha256, scope]| [
            name.to_owned(),
            version.to_owned(),
            sha256.repeat(32),
            scope.to_owned()
        ])
    );
    assert_eq!(
        init["components"][1]["purl"],
        "pkg:cargo/semver-like@1.0.0%2Bbuild.7"
    );

    let keyring = component(&sbom, "atomos-keyring");
    assert_eq!(
        keyring["properties"][1]["value"],
        "/usr/lib/atomos/atomos-keyring"
    );
    // Handed with no list: no crate is made up, and the bill says its
    // crates are not known -- in the system, where no part is named.
    assert_eq!(
        keyring["properties"],
        serde_json::json!([
            commit,
            {"name": "atomos:path", "value": "/usr/lib/atomos/atomos-keyring"},
            {"name": "atomos:crates", "value": "unknown"}
        ])
    );
    assert!(keyring.get("components").is_none());
    // An empty list: the workspace's crates alone, which are atomos.
    let loader = component(&sbom, "atomos-ingress");
    assert!(loader.get("components").is_none());
    assert_eq!(
        loader["properties"].as_array().expect("a list").len(),
        2,
        "its commit and path, its crates known"
    );
}

#[test]
fn the_object_and_the_trees_atomos_laid_are_components_of_the_image_too() {
    // Requirement: the XDP object and every tree atomos places are
    // components of the image, by their hashes (roadmap M4.102).
    // Technique: an example of each kind. Oracle: the record.
    let mut record = record();
    record.laid = laid_by_atomos();
    let sbom: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let commit =
        serde_json::json!({"name": "atomos:commit", "value": format!("{}-dirty", "01".repeat(20))});

    let object = component(&sbom, "atomos_ingress");
    assert_eq!(object["type"], "application");
    assert_eq!(object["hashes"][0]["content"], "a5".repeat(32));
    assert!(
        object.get("components").is_none(),
        "compiled from C, of no crate"
    );

    let manual = component(&sbom, "atomos-manual");
    assert_eq!(manual["type"], "data");
    assert!(manual.get("hashes").is_none(), "a tree has none of its own");
    assert_eq!(manual["properties"], serde_json::json!([commit]));
    assert_eq!(
        manual["components"],
        serde_json::json!([
            {"type": "file", "name": "/usr/share/atomos/manual/index.html",
             "hashes": [{"alg": "SHA-256", "content": "a3".repeat(32)}]},
            {"type": "file", "name": "/usr/share/atomos/manual/css/general.css",
             "hashes": [{"alg": "SHA-256", "content": "a4".repeat(32)}]}
        ])
    );

    // Each is in the image, by a reference of its own -- the object and
    // the program that loads it too -- and of the kind the record says.
    let held = sbom["dependencies"][0]["dependsOn"]
        .as_array()
        .expect("a list");
    let written: serde_json::Value = serde_json::from_str(&record.json()).expect("JSON");
    for laid in written["laid"].as_array().expect("what atomos laid") {
        let (kind, name) = (
            laid["kind"].as_str().expect("a kind"),
            laid["name"].as_str().expect("a name"),
        );
        let reference = format!("laid-{kind}-{}", name.replace('_', "-"));
        assert_eq!(
            held.iter().filter(|named| **named == reference).count(),
            1,
            "{reference}"
        );
    }
    assert_eq!(
        written["laid"][0],
        serde_json::json!({
            "name": "atomos-init", "kind": "program", "part": "initramfs",
            "files": [{"path": "/init", "sha256": "a1".repeat(32)}],
            "crates": INIT_CRATES.map(|[name, version, sha256, scope]| serde_json::json!({
                "name": name, "version": version, "sha256": sha256.repeat(32), "scope": scope
            }))
        })
    );
    // A program whose crates are not known names none in the record.
    assert!(written["laid"][1].get("crates").is_none());
    assert_eq!(written["laid"][3]["crates"], serde_json::json!([]));
    // Without a commit, none is said.
    record.commit = None;
    let sbom: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    assert!(
        component(&sbom, "atomos-manual")
            .get("properties")
            .is_none()
    );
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
    // CycloneDX's own schema, as published and pinned, read by the checker
    // whose one job that is (decisions 0046 and 0119).
    let schema = atomos_cyclonedx::published()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        atomos_cyclonedx::VERSION,
        atomos_engine::sbom::SPEC_VERSION,
        "the writer and the schema name one version"
    );
    let violations = |document: &serde_json::Value| -> Vec<String> {
        schema
            .violations(document)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let mut record = record();
    // As built, and with nothing known of a package or a disk but its name.
    let document: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let found = violations(&document);
    assert!(found.is_empty(), "{found:#?}");
    record.outputs.clear();
    for package in &mut record.packages {
        package.sha256 = None;
        package.url = None;
    }
    let bare: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let found = violations(&bare);
    assert!(found.is_empty(), "{found:#?}");
    // With what atomos laid, each program's crates within it, and the
    // tooling taken out as what formed the image.
    record.laid = laid_by_atomos();
    record.packages.push(tooling("dpkg"));
    record.tooling.removed = vec!["dpkg".to_owned()];
    let whole: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let found = violations(&whole);
    assert!(found.is_empty(), "{found:#?}");
    let at = whole["components"]
        .as_array()
        .expect("components")
        .iter()
        .position(|component| component["name"] == "atomos-init")
        .expect("listed");
    let mut unscoped = whole;
    unscoped["components"][at]["components"][0]["scope"] = "sometimes".into();
    unscoped["formulation"][0]["components"][0]["type"] = "tool".into();
    let found = violations(&unscoped);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found
            .iter()
            .any(|said| said.starts_with(&format!("/components/{at}/components/0/scope: "))),
        "{found:#?}"
    );
    assert!(
        found
            .iter()
            .any(|said| said.starts_with("/formulation/0/components/0/type: ")),
        "{found:#?}"
    );
    // And the schema is not one that takes anything: a document that breaks
    // it is refused, at each place it breaks it.
    let mut broken = document;
    broken["components"][0]["type"] = "software".into();
    broken["serialNumber"] = "urn:uuid:not-one".into();
    let found = violations(&broken);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found
            .iter()
            .any(|said| said.starts_with("/components/0/type: ")),
        "{found:#?}"
    );
    assert!(
        found.iter().any(|said| said.starts_with("/serialNumber: ")),
        "{found:#?}"
    );
}

/// A release's package, described: two programs of the release, one with
/// the crates of [`INIT_CRATES`], one of the workspace's crates alone.
fn released_package() -> atomos_engine::sbom::Package {
    let programs = laid_by_atomos()
        .into_iter()
        .filter(|laid| laid.name == "atomos-init" || laid.name == "atomos-ingress")
        .map(|mut laid| {
            laid.part = None;
            laid.files[0].path = format!("/usr/lib/atomos/{}", laid.name);
            laid
        })
        .collect();
    atomos_engine::sbom::Package {
        name: "atomos".to_owned(),
        debian_version: "0.1.0~nightly.20261213-1".to_owned(),
        architecture: "amd64".to_owned(),
        distribution: "trixie".to_owned(),
        sha256: "d1".repeat(32),
        version: "0.1.0-nightly.20261213".to_owned(),
        commit: "c".repeat(40),
        built: "2026-12-13T10:00:00Z".to_owned(),
        programs,
    }
}

/// Requirement: a release's package is described in CycloneDX 1.7 by the
/// writer an image's bill is written by, the package by its SHA-256, its
/// package URL and its commit, the same package always alike (roadmap
/// M0.345, M2.6; decisions 0046, 0068). Technique: one package of two
/// programs, read back field by field, held to the schema, and broken at
/// one place. Oracles: CycloneDX 1.7's own
/// schema (decision 0119), the package URL specification's `deb` type
/// (`pkg:deb/<namespace>/<name>@<version>?arch=..&distro=..`, `~` left as it
/// is and `:` and `+` percent-encoded), and RFC 9562's version 8 UUID.
#[test]
fn a_release_s_package_is_described_by_the_image_s_writer_as_valid_cyclonedx() {
    let described = released_package();
    let document: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::package(&described)).expect("JSON");
    let schema = atomos_cyclonedx::published()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let violations = |document: &serde_json::Value| -> Vec<String> {
        schema
            .violations(document)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let found = violations(&document);
    assert!(found.is_empty(), "{found:#?}");
    assert_eq!(document["specVersion"], "1.7");
    assert_eq!(
        document["serialNumber"], "urn:uuid:d1d1d1d1-d1d1-81d1-91d1-d1d1d1d1d1d1",
        "made from the package's SHA-256, version 8, variant 10"
    );
    let package = &document["metadata"]["component"];
    assert_eq!(package["type"], "application");
    assert_eq!(package["name"], "atomos");
    assert_eq!(package["version"], "0.1.0-nightly.20261213");
    assert_eq!(package["supplier"]["name"], "atomos");
    assert_eq!(
        package["purl"],
        "pkg:deb/atomos/atomos@0.1.0~nightly.20261213-1?arch=amd64&distro=trixie"
    );
    assert_eq!(package["hashes"][0]["alg"], "SHA-256");
    assert_eq!(package["hashes"][0]["content"], "d1".repeat(32));
    assert_eq!(package["properties"][0]["name"], "atomos:commit");
    assert_eq!(package["properties"][0]["value"], "c".repeat(40));
    assert_eq!(document["metadata"]["timestamp"], "2026-12-13T10:00:00Z");
    assert_eq!(
        document["metadata"]["tools"]["components"][0]["version"],
        "0.1.0-nightly.20261213"
    );
    // A Debian version's epoch and `+` percent-encoded, its `~` as it is.
    let mut epoched = released_package();
    epoched.debian_version = "1:0.1.0+x~y-1".to_owned();
    let encoded: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::package(&epoched)).expect("JSON");
    assert_eq!(
        encoded["metadata"]["component"]["purl"],
        "pkg:deb/atomos/atomos@1%3A0.1.0%2Bx~y-1?arch=amd64&distro=trixie"
    );
    // The same package, the same document.
    assert_eq!(
        atomos_engine::sbom::package(&described),
        atomos_engine::sbom::package(&released_package())
    );
    // And a document broken where the writer writes it is refused there.
    let mut broken = document;
    broken["metadata"]["component"]["hashes"][0]["content"] = "not a digest".into();
    let found = violations(&broken);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(
        found[0].starts_with("/metadata/component/hashes/0/content: "),
        "{found:#?}"
    );
}

/// Requirement: in a release's bill, each program of the release is named
/// as an image's bill names it -- supplied by atomos at the release's
/// version and commit, its file's SHA-256 and place, the crates it is built
/// from within it -- and the package depends on each (roadmap M0.345,
/// M4.102). Technique: the package of two programs above, one with crates
/// and one of the workspace's alone. Oracles: the package URL
/// specification's `cargo` type, and CycloneDX's rule that every `ref` of
/// `dependencies` names a `bom-ref`.
#[test]
fn a_release_s_bill_names_each_program_with_its_file_and_its_crates() {
    let document: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::package(&released_package())).expect("JSON");
    let package = &document["metadata"]["component"];
    // Each program as an image's bill names it: supplied by atomos at the
    // release's version and commit, its file's SHA-256 and place, and the
    // crates it is built from within it, each by its package URL.
    let components = document["components"].as_array().expect("components");
    let named: Vec<&str> = components
        .iter()
        .map(|component| component["name"].as_str().expect("name"))
        .collect();
    assert_eq!(named, ["atomos-init", "atomos-ingress"]);
    let init = &components[0];
    assert_eq!(init["type"], "application");
    assert_eq!(init["version"], "0.1.0-nightly.20261213");
    assert_eq!(init["hashes"][0]["content"], "a1".repeat(32));
    let properties: Vec<(&str, &str)> = init["properties"]
        .as_array()
        .expect("properties")
        .iter()
        .map(|property| {
            (
                property["name"].as_str().expect("name"),
                property["value"].as_str().expect("value"),
            )
        })
        .collect();
    assert_eq!(
        properties,
        [
            ("atomos:commit", "c".repeat(40).as_str()),
            ("atomos:path", "/usr/lib/atomos/atomos-init"),
        ]
    );
    let crates = init["components"].as_array().expect("crates");
    assert_eq!(crates.len(), INIT_CRATES.len());
    for (component, [name, version, sha256, scope]) in crates.iter().zip(INIT_CRATES) {
        assert_eq!(component["type"], "library");
        // purl's rule: a version's `+` percent-encoded.
        assert_eq!(
            component["purl"],
            format!("pkg:cargo/{name}@{}", version.replace('+', "%2B"))
        );
        assert_eq!(component["hashes"][0]["content"], sha256.repeat(32));
        assert_eq!(component["scope"], *scope);
    }
    // A program of the workspace's crates alone names none, and is not
    // said to be of unknown crates.
    assert!(components[1].get("components").is_none(), "{document}");
    assert_eq!(
        components[1]["properties"].as_array().map(Vec::len),
        Some(2)
    );
    // The package depends on each program, by the references the document
    // gives them.
    let references: Vec<&serde_json::Value> = components
        .iter()
        .map(|component| &component["bom-ref"])
        .collect();
    assert_eq!(document["dependencies"][0]["ref"], package["bom-ref"]);
    assert_eq!(
        document["dependencies"][0]["dependsOn"]
            .as_array()
            .expect("dependsOn")
            .iter()
            .collect::<Vec<_>>(),
        references
    );
}

#[test]
fn every_name_the_index_does_not_have_is_found_at_once_with_what_was_meant() {
    use atomos_config::error::Location;
    use atomos_modulekit::step::Step;

    let catalogue = index::read(&[named()], &Cache::none(), &served)
        .expect("read")
        .0;
    let listed = Step::new(
        atomos_modulekit::module::ModuleId::new("packages"),
        "install base-file, nothing-like-it, zlib1, zlib1g",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .installs(["zlib1g", "zlib1", "base-file", "nothing-like-it"])
    .declared("packages", Location { line: 7, column: 5 });
    let default = Step::new(
        atomos_modulekit::module::ModuleId::new("ssh"),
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
            atomos_modulekit::module::ModuleId::new("packages"),
            "install zlib1g",
            atomos_modulekit::limit::Limit::minutes(1)
        )
        .installs(["zlib1g"])]),
        []
    );
}

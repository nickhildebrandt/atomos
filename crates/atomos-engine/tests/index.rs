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
fn the_sbom_is_spdx_with_the_image_and_every_package_in_it() {
    let sbom: serde_json::Value =
        serde_json::from_str(&atomos_engine::sbom::spdx(&record())).expect("JSON");
    assert_eq!(sbom["spdxVersion"], "SPDX-2.3");
    assert_eq!(sbom["dataLicense"], "CC0-1.0");
    assert_eq!(sbom["creationInfo"]["created"], "2026-10-07T12:00:00Z");
    assert_eq!(
        sbom["documentNamespace"],
        format!(
            "https://atomos.invalid/spdx/office-gateway/{}",
            "ab".repeat(32)
        )
    );
    let packages = sbom["packages"].as_array().expect("packages");
    assert_eq!(
        packages.len(),
        6,
        "the image, the qcow2 that holds it, two packages installed, the one the initramfs \
         carries and a container's image"
    );
    let qcow2 = packages
        .iter()
        .find(|package| package["SPDXID"] == "SPDXRef-Output-qcow2")
        .expect("the disk is in it");
    assert_eq!(qcow2["checksums"][0]["checksumValue"], "ef".repeat(32));
    assert!(
        packages
            .iter()
            .any(|package| package["name"] == "busybox-static"),
        "the rescue shell's package is in the image too"
    );
    assert_eq!(packages[0]["primaryPackagePurpose"], "OPERATING-SYSTEM");
    let zlib = packages
        .iter()
        .find(|package| package["name"] == "zlib1g")
        .expect("listed");
    assert_eq!(
        zlib["checksums"][0]["checksumValue"],
        "015be740d6236ad114582dea500c1d907f29e16d6db00566378b3e0bb4b6ac3a"
    );
    assert_eq!(
        zlib["externalRefs"][0]["referenceLocator"],
        "pkg:deb/debian/zlib1g@1%3A1.3.dfsg%2Breally1.3.1-1%2Bb1?arch=amd64&distro=trixie"
    );
    let other = packages
        .iter()
        .find(|package| package["name"] == "libstdc++6")
        .expect("listed");
    assert_eq!(other["downloadLocation"], "NOASSERTION");
    assert!(
        other.get("checksums").is_none(),
        "no checksum said where none is known"
    );
    // A container's image, by the digest of its manifest, with OCI's
    // package URL (Q-142).
    let whoami = packages
        .iter()
        .find(|package| package["primaryPackagePurpose"] == "CONTAINER")
        .expect("listed");
    assert_eq!(whoami["name"], "docker.io/traefik/whoami:v1.10");
    assert_eq!(whoami["versionInfo"], format!("sha256:{}", "23".repeat(32)));
    assert_eq!(whoami["checksums"][0]["checksumValue"], "23".repeat(32));
    assert_eq!(
        whoami["externalRefs"][0]["referenceLocator"],
        format!(
            "pkg:oci/whoami@sha256%3A{}?repository_url=docker.io%2Ftraefik%2Fwhoami",
            "23".repeat(32)
        )
    );
    assert_eq!(
        sbom["relationships"]
            .as_array()
            .expect("relationships")
            .len(),
        7,
        "the document describes the image and the disk, the disk contains the image, and the \
         image contains each package and the container's image"
    );
}

#[test]
#[ignore = "an oracle: needs pyspdxtools, and the mechanism stage runs it"]
fn pyspdxtools_reads_the_sbom_as_valid_spdx() {
    let file = std::env::temp_dir().join(format!("atomos-sbom-{}.spdx.json", std::process::id()));
    std::fs::write(&file, atomos_engine::sbom::spdx(&record())).expect("written");
    let out = std::process::Command::new("pyspdxtools")
        .arg("--infile")
        .arg(&file)
        .output()
        .expect("pyspdxtools runs");
    let _ = std::fs::remove_file(&file);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(!said.to_lowercase().contains("invalid"), "{said}");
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
    )
    .installs(["zlib1g", "zlib1", "base-file", "nothing-like-it"])
    .declared("packages", Location { line: 7, column: 5 });
    let default = Step::new("ssh", "install the ssh server").installs(["zlib1", "openssh"]);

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
        catalogue.unknown([&Step::new("packages", "install zlib1g").installs(["zlib1g"])]),
        []
    );
}

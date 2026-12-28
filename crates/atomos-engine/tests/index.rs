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
use atomos_testkit::read_only::ReadOnly;

use common::sha256;

/// The index as a verified release file would name it.
fn named() -> Index {
    let (plain, xz) = (
        common::fixture("index", "Packages"),
        common::fixture("index", "Packages.xz"),
    );
    Index {
        archive: "debian".to_owned(),
        dists: "debian/dists/trixie".to_owned(),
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
        "debian/dists/trixie/main/binary-amd64/by-hash/SHA256/{}",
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
        zlib.path,
        "debian/pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+b1_amd64.deb"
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
        archive: "debian-security".to_owned(),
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
    let temporary = tempfile::Builder::new()
        .prefix("atomos-index-unkept-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let cache = Cache::at(directory).expect("a cache");
    // Nothing may be written under it any more: a full disk, a directory
    // somebody else owns. Each store's own folder read-only, the folders
    // in it as they were: where a download arrives, which it must write
    // to be fetched at all; a fresh cache holds no folder of a key's.
    let stores: Vec<std::path::PathBuf> = std::fs::read_dir(directory)
        .expect("the cache's directories")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    let read_only = ReadOnly::of(stores).expect("read-only");
    let read = index::read(&[named()], &cache, &served);
    drop(read_only);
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
            toolchain: None,
            configuration: "office-gateway".to_owned(),
            built: "2026-10-07T12:00:00Z".to_owned(),
            version: "20261007t1200z".to_owned(),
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
            containers: None,
            release: "trixie".to_owned(),
            archive: None,
            variables: Vec::new(),
            steps: Vec::new(),
            tree_bytes: None,
            epochs: Vec::new(),
            durations: Vec::new(),
            packages,
            systemd_and_udev: Vec::new(),
            tooling: atomos_engine::manifest::Tooling::default(),
            laid: Vec::new(),
            fonts: Vec::new(),
            accounts: atomos_engine::manifest::Accounts::default(),
            taken: Vec::new(),
            copied: Vec::new(),
            downloaded: Vec::new(),
            documents: Vec::new(),
            warnings: Vec::new(),
            requirements: atomos_hardware::requirements::Requirements::default(),
            declaration: String::new(),
            hardware_warnings: atomos_config::requirements::Acknowledged {
                reasons: std::collections::BTreeMap::new(),
            },
            services: answered_on(),
            hardware_configuration: atomos_hardware::fitness::Configuration::default(),
            vault_entries: Vec::new(),
            conflicts: atomos_config::conflicts::Recorded::default(),
        }
    }
}

/// What the image answers on, as a record keeps it, port by port: SSH on
/// the project's own network at a written address and on a second one, and
/// an operator's service named so too on the first; the resolver there
/// over UDP and TCP; an operator's service on a way out whose address is
/// handed out; the backup's endpoint for its hub; and a cluster's ports
/// for two other members, over TCP and the tunnel's UDP.
fn answered_on() -> Vec<atomos_engine::manifest::Service> {
    use atomos_cyclonedx_form::Flow;
    use atomos_engine::manifest::{Peer, Service};
    let lan = Service {
        name: "ssh".to_owned(),
        runs_from_atomos: true,
        network: "lan".to_owned(),
        protocol: "tcp",
        port: 22,
        address: Some("192.168.10.1".to_owned()),
        authenticated: Some(true),
        trust_boundary: true,
        peer: None,
    };
    let peered = |name: &str, protocol, port, (address, flow, data)| Service {
        name: name.to_owned(),
        protocol,
        port,
        // A cluster's API port answers some paths to anyone.
        authenticated: Some(name != "cluster"),
        trust_boundary: false,
        peer: Some(Peer {
            address: (address as &str).to_owned(),
            flow,
            data,
        }),
        ..lan.clone()
    };
    let both = Flow::BiDirectional;
    let (third, fourth) = ("192.168.10.3", "192.168.10.4");
    vec![
        lan.clone(),
        Service {
            network: "lab".to_owned(),
            address: Some("192.168.20.1".to_owned()),
            ..lan.clone()
        },
        Service {
            runs_from_atomos: false,
            port: 2222,
            authenticated: None,
            ..lan.clone()
        },
        Service {
            name: "resolver".to_owned(),
            protocol: "udp",
            port: 53,
            authenticated: Some(false),
            ..lan.clone()
        },
        Service {
            name: "resolver".to_owned(),
            port: 53,
            authenticated: Some(false),
            ..lan.clone()
        },
        Service {
            name: "releases".to_owned(),
            runs_from_atomos: false,
            network: "uplink".to_owned(),
            port: 443,
            address: None,
            authenticated: None,
            ..lan.clone()
        },
        peered(
            "backup",
            "tcp",
            2022,
            ("192.168.10.2", Flow::Outbound, "backups"),
        ),
        peered("cluster", "tcp", 6443, (third, both, "control-plane")),
        peered("cluster", "tcp", 2379, (third, both, "control-plane")),
        peered("cluster", "udp", 51820, (third, both, "pod-network")),
        peered("cluster", "tcp", 6443, (fourth, both, "control-plane")),
    ]
}

/// A package of the package tooling, as the record names one dpkg
/// installed from the archive.
fn tooling(name: &str) -> atomos_engine::manifest::Package {
    atomos_engine::manifest::Package {
        name: name.to_owned(),
        version: "1.0".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: Some("0f".repeat(32)),
        path: None,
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
/// character, of the workspace's crates alone -- the object, the manual's
/// tree of two files, and linux-firmware's firmware of one.
fn laid_by_atomos() -> Vec<atomos_engine::manifest::Laid> {
    use atomos_concordance::Kind;
    use atomos_engine::manifest::{Crate, Laid, LaidFile, Scope};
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
            version: None,
        },
        Laid {
            name: "atomos-keyring".to_owned(),
            kind: Kind::Program,
            part: None,
            files: vec![file("/usr/lib/atomos/atomos-keyring", "a2")],
            crates: None,
            version: None,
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
            version: None,
        },
        Laid {
            name: "atomos-ingress".to_owned(),
            kind: Kind::Program,
            part: None,
            files: vec![file("/usr/lib/atomos/atomos-ingress", "a6")],
            crates: Some(Vec::new()),
            version: None,
        },
        Laid {
            name: "atomos_ingress".to_owned(),
            kind: Kind::Object,
            part: None,
            files: vec![file("/usr/lib/atomos/xdp/ingress.o", "a5")],
            crates: None,
            version: None,
        },
        Laid {
            name: "linux-firmware".to_owned(),
            kind: Kind::Firmware,
            part: None,
            files: vec![file("/usr/lib/firmware/e1000e/a.bin", "a7")],
            crates: None,
            version: Some("20261124".to_owned()),
        },
    ]
}

/// What the build downloaded and laid, as the record names it: k3s's
/// release, a Go program whose build information names its Go, a main
/// module of no version, containerd's fork in containerd's place, a module
/// replaced by a directory and one taken as required; DB-IP's list of a
/// month, data of no package URL of its publisher's; and a face, a file of
/// its project's release archive.
fn downloaded_by_the_build() -> Vec<atomos_engine::manifest::Downloaded> {
    use atomos_engine::manifest::{Downloaded, GoModule, GoProgram, GoReplacement};
    let module = |path: &str, version: &str, replaced_by: Option<(&str, Option<&str>)>| GoModule {
        path: path.to_owned(),
        version: version.to_owned(),
        replaced_by: replaced_by.map(|(path, version)| GoReplacement {
            path: path.to_owned(),
            version: version.map(str::to_owned),
        }),
    };
    vec![
        Downloaded {
            name: "k3s".to_owned(),
            path: "/usr/bin/k3s".to_owned(),
            entry: None,
            sha256: "b1".repeat(32),
            url: "https://github.com/k3s-io/k3s/releases/download/v1.37.4+k3s1/k3s".to_owned(),
            template: "https://github.com/k3s-io/k3s/releases/download/v1.37.4+k3s1/k3s".to_owned(),
            version: Some("v1.37.4+k3s1".to_owned()),
            purl: "pkg:github/k3s-io/k3s@v1.37.4%2Bk3s1".to_owned(),
            program: true,
            carried: Some(
                "runc, the containerd shim and the CNI plugins: carried, not inventoried (M24.74)"
                    .to_owned(),
            ),
            go: Some(GoProgram {
                go: "go1.26.12".to_owned(),
                main: Some(module("github.com/k3s-io/k3s", "(devel)", None)),
                modules: vec![
                    module(
                        "github.com/containerd/containerd/v2",
                        "v2.4.2",
                        Some(("github.com/k3s-io/containerd/v2", Some("v2.3.8-k3s1"))),
                    ),
                    module("github.com/containerd/go-runc", "v1.1.0", None),
                    module(
                        "github.com/Microsoft/hcsshim",
                        "v0.15.0",
                        Some(("github.com/Microsoft/hcsshim", Some("v0.15.0-rc.1"))),
                    ),
                    module("example.org/local", "v0.0.0", Some(("../local", None))),
                ],
            }),
        },
        Downloaded {
            name: "dbip-country-lite".to_owned(),
            path: "/usr/share/atomos-feeds/countries.gz".to_owned(),
            entry: None,
            sha256: "b2".repeat(32),
            url: "https://download.db-ip.com/free/dbip-country-lite-2026-11.csv.gz".to_owned(),
            template: "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz".to_owned(),
            version: Some("2026-11".to_owned()),
            purl: format!(
                "pkg:generic/dbip-country-lite@2026-11?checksum=sha256%3A{}&download_url=\
                 https%3A%2F%2Fdownload.db-ip.com%2Ffree%2Fdbip-country-lite-2026-11.csv.gz",
                "b2".repeat(32)
            ),
            program: false,
            carried: None,
            go: None,
        },
        Downloaded {
            name: "noto-sans-cjk".to_owned(),
            path: "/usr/share/fonts/noto/NotoSansCJK-VF.otf.ttc".to_owned(),
            entry: Some("Variable/OTC/NotoSansCJK-VF.otf.ttc".to_owned()),
            sha256: "b3".repeat(32),
            url: CJK_ARCHIVE.to_owned(),
            template: CJK_ARCHIVE.to_owned(),
            version: Some("Sans2.004".to_owned()),
            purl: format!(
                "pkg:generic/noto-sans-cjk@Sans2.004?checksum=sha256%3A{}&download_url=\
                 https%3A%2F%2Fgithub.com%2Fnotofonts%2Fnoto-cjk%2Freleases%2Fdownload%2F\
                 Sans2.004%2F01_NotoSansCJK-OTF-VF.zip#Variable/OTC/NotoSansCJK-VF.otf.ttc",
                "b4".repeat(32)
            ),
            program: false,
            carried: None,
            go: None,
        },
    ]
}

/// The archive Noto Sans CJK's project releases its collection in.
const CJK_ARCHIVE: &str =
    "https://github.com/notofonts/noto-cjk/releases/download/Sans2.004/01_NotoSansCJK-OTF-VF.zip";

/// The value of the property `name` of `component`.
fn property(
    component: &atomos_security_documents::cyclonedx::Component,
    name: &str,
) -> Option<String> {
    component
        .properties
        .iter()
        .find(|property| property.name == name)
        .and_then(|property| property.value.clone())
}

/// Each of `components` within the component `program`: its name, its
/// version, and its package URL's type and path.
fn within<'a>(
    components: &'a [atomos_security_documents::cyclonedx::Component],
    program: &str,
) -> Vec<(&'a str, Option<&'a str>, String)> {
    components
        .iter()
        .filter(|component| component.within.as_deref() == Some(program))
        .map(|component| {
            let purl = component.purl.as_ref().expect("a package URL");
            let mut path = purl.namespace.clone();
            path.push(purl.name.clone());
            (
                component.name.as_str(),
                component.version.as_deref(),
                format!("{} {}", purl.kind, path.join("/")),
            )
        })
        .collect()
}

#[test]
fn a_downloaded_program_and_its_go_modules_are_components_of_the_bill() {
    // Requirement: what the build downloaded and laid is a component of the
    // image's bill, by its release, package URL, place and SHA-256, and a
    // Go program's Go and modules are components within it, a replacement
    // named by the module it replaces (REQ-SEC-281). Technique: example of
    // each kind of module line, read back by the product's one reader of
    // CycloneDX. Oracle: purl-spec's `golang` and `generic` types, and the
    // record given.
    let mut record = record();
    record.downloaded = downloaded_by_the_build();
    let written = atomos_engine::sbom::cyclonedx(&record);
    let read = atomos_security_documents::cyclonedx::read(written.as_bytes())
        .and_then(|unattributed| {
            unattributed.attributed(atomos_security_documents::evidence::Writer::Atomos)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let named = |name: &str| {
        read.components
            .iter()
            .find(|component| component.name == name)
            .unwrap_or_else(|| panic!("{name} is no component"))
    };
    let k3s = named("k3s");
    assert_eq!(k3s.version.as_deref(), Some("v1.37.4+k3s1"));
    assert_eq!(k3s.sha256(), Some("b1".repeat(32).as_str()));
    let purl = k3s.purl.as_ref().expect("a package URL");
    assert_eq!((purl.kind.as_str(), purl.name.as_str()), ("github", "k3s"));
    assert_eq!(
        property(k3s, "atomos:path").as_deref(),
        Some("/usr/bin/k3s")
    );
    assert!(property(k3s, "atomos:carried").is_some_and(|carried| carried.contains("M24.74")));
    // Within it: its Go, its main module, and each module it links.
    assert_eq!(
        within(&read.components, "k3s"),
        [
            ("stdlib", Some("go1.26.12"), "golang stdlib".to_owned()),
            (
                "github.com/k3s-io/k3s",
                None,
                "golang github.com/k3s-io/k3s".to_owned()
            ),
            (
                "github.com/containerd/containerd/v2",
                Some("v2.3.8-k3s1"),
                "golang github.com/k3s-io/containerd/v2".to_owned()
            ),
            (
                "github.com/containerd/go-runc",
                Some("v1.1.0"),
                "golang github.com/containerd/go-runc".to_owned()
            ),
            (
                "github.com/Microsoft/hcsshim",
                Some("v0.15.0-rc.1"),
                "golang github.com/Microsoft/hcsshim".to_owned()
            ),
            (
                "example.org/local",
                None,
                "golang example.org/local".to_owned()
            ),
        ]
    );
    let fork = named("github.com/containerd/containerd/v2");
    assert_eq!(
        property(fork, atomos_security_documents::cyclonedx::REPLACES).as_deref(),
        Some("github.com/containerd/containerd/v2")
    );
    // Replaced at another version by the same module: no replacement said.
    assert_eq!(
        property(
            named("github.com/Microsoft/hcsshim"),
            atomos_security_documents::cyclonedx::REPLACES
        ),
        None
    );
    assert_eq!(
        property(
            named("example.org/local"),
            atomos_security_documents::cyclonedx::DIRECTORY
        )
        .as_deref(),
        Some("../local")
    );
    // The list is data, a generic package of its month.
    let list = named("dbip-country-lite");
    assert_eq!(list.kind, atomos_cyclonedx_form::Kind::Data);
    assert_eq!(list.version.as_deref(), Some("2026-11"));
    assert_eq!(
        list.purl.as_ref().map(|purl| purl.kind.as_str()),
        Some("generic")
    );
}

#[test]
fn a_file_of_a_downloaded_archive_is_a_component_of_the_bill_as_the_file_laid() {
    // Requirement: a file a step laid of a downloaded archive is a
    // component of the image's bill as the file it is -- its own SHA-256
    // and place -- a file of the archive its package URL names by the
    // archive's checksum and address, the file its subpath (REQ-SEC-281).
    // Technique: example, a face as the fonts library lays it, read back by
    // the product's one reader of CycloneDX. Oracle: purl-spec's `generic`
    // type, its qualifiers and its subpath, and the record given.
    let mut record = record();
    record.downloaded = downloaded_by_the_build();
    let written = atomos_engine::sbom::cyclonedx(&record);
    let read = atomos_security_documents::cyclonedx::read(written.as_bytes())
        .and_then(|unattributed| {
            unattributed.attributed(atomos_security_documents::evidence::Writer::Atomos)
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let face = read
        .components
        .iter()
        .find(|component| component.name == "noto-sans-cjk")
        .expect("the face is a component");
    assert_eq!(face.kind, atomos_cyclonedx_form::Kind::Data);
    assert_eq!(face.sha256(), Some("b3".repeat(32).as_str()));
    assert_eq!(
        property(face, "atomos:path").as_deref(),
        Some("/usr/share/fonts/noto/NotoSansCJK-VF.otf.ttc")
    );
    let purl = face.purl.as_ref().expect("a package URL");
    assert_eq!(
        purl.subpath.as_deref(),
        Some("Variable/OTC/NotoSansCJK-VF.otf.ttc")
    );
    assert_eq!(
        (
            purl.qualifiers.get("checksum").map(String::as_str),
            purl.qualifiers.get("download_url").map(String::as_str)
        ),
        (
            Some(format!("sha256:{}", "b4".repeat(32)).as_str()),
            Some(CJK_ARCHIVE)
        )
    );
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
    assert_eq!((other.sha256.as_ref(), other.path.as_ref()), (None, None));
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
    let written: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
    assert_eq!(
        written["tooling"],
        atomos_json::json!({
            "removed": ["apt", "dpkg"],
            "kept": [{"package": "perl-base", "because": "git depends on perl"}]
        })
    );
    // Nothing taken out and nothing kept is said as such, not left out.
    let written: atomos_json::Value = atomos_json::from_str(&self::record().json()).expect("JSON");
    assert_eq!(
        written["tooling"],
        atomos_json::json!({"removed": [], "kept": []})
    );
}

#[test]
fn the_record_names_the_commit_of_the_atomos_that_built_it_or_none() {
    let written: atomos_json::Value = atomos_json::from_str(&record().json()).expect("JSON");
    assert_eq!(written["atomos"], "0.1.0");
    assert_eq!(written["commit"], format!("{}-dirty", "01".repeat(20)));
    let mut unknown = record();
    unknown.commit = None;
    let written: atomos_json::Value = atomos_json::from_str(&unknown.json()).expect("JSON");
    assert_eq!(
        written["commit"],
        atomos_json::Value::Null,
        "said as unknown, not left out"
    );
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&unknown)).expect("JSON");
    assert!(
        sbom["metadata"]["tools"]["components"][0]
            .get("properties")
            .is_none(),
        "no commit property where none is known"
    );
}

#[test]
fn the_sbom_is_cyclonedx_with_the_image_and_every_package_in_it() {
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record())).expect("JSON");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], atomos_cyclonedx_form::VERSION);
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
        atomos_json::json!([{"name": "atomos:commit", "value": format!("{}-dirty", "01".repeat(20))}]),
        "the commit the atomos that built it was built from"
    );
    let components = sbom["components"].as_array().expect("components");
    assert_eq!(
        components.len(),
        4,
        "the system that goes with the image and three packages installed"
    );
    let system = components
        .iter()
        .find(|component| component["bom-ref"] == "output-root")
        .expect("the system is in it");
    assert_eq!(system["type"], "file");
    assert_eq!(system["hashes"][0]["content"], "ef".repeat(32));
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
        atomos_json::json!([{"type": "source-distribution", "url": BUILT_FROM}])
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
        3
    );
    assert_eq!(dependencies[1]["ref"], "output-root");
    assert_eq!(dependencies[1]["dependsOn"], atomos_json::json!(["image"]));
    let known: Vec<&atomos_json::Value> = components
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
    // every choice of the tooling taken out. Oracle: the record -- the
    // packages dpkg installed less those taken out -- and CycloneDX's rule
    // that a dependency names a component of the document.
    let names = ["apt", "dpkg", "perl-base"];
    for chosen in 0..1_u8 << names.len() {
        let mut record = record();
        record.packages.extend(names.map(tooling));
        record.tooling.removed = names
            .iter()
            .enumerate()
            .filter(|(at, _)| chosen >> at & 1 == 1)
            .map(|(_, name)| (*name).to_owned())
            .collect();
        let sbom: atomos_json::Value =
            atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
        let packaged = |components: &atomos_json::Value| -> Vec<String> {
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
            .map(|package| package.name.clone())
            .collect();
        assert_eq!(packaged(&sbom["components"]), held, "{chosen:03b}");
        if record.tooling.removed.is_empty() {
            assert!(sbom.get("formulation").is_none(), "{chosen:03b}");
        } else {
            let formula = &sbom["formulation"][0];
            assert_eq!(formula["bom-ref"], "package-tooling");
            assert_eq!(
                formula["properties"],
                atomos_json::json!([{"name": "atomos:formula", "value": "package-tooling"}])
            );
            assert_eq!(
                packaged(&formula["components"]),
                record.tooling.removed,
                "{chosen:03b}"
            );
        }
        let contained: Vec<&atomos_json::Value> = sbom["components"]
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
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let commit = atomos_json::json!({"name": "atomos:commit", "value": format!("{}-dirty", "01".repeat(20))});

    let init = component(&sbom, "atomos-init");
    assert_eq!(init["type"], "application");
    assert_eq!(init["bom-ref"], "laid-program-atomos-init");
    assert_eq!(init["supplier"]["name"], "atomos");
    assert_eq!(init["version"], "0.1.0");
    assert_eq!(
        init["hashes"],
        atomos_json::json!([{"alg": "SHA-256", "content": "a1".repeat(32)}])
    );
    assert!(
        init.get("purl").is_none(),
        "published in no ecosystem a feed knows"
    );
    assert_eq!(
        init["properties"],
        atomos_json::json!([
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
        atomos_json::json!([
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
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let commit = atomos_json::json!({"name": "atomos:commit", "value": format!("{}-dirty", "01".repeat(20))});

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
    assert_eq!(manual["properties"], atomos_json::json!([commit]));
    assert_eq!(
        manual["components"],
        atomos_json::json!([
            {"type": "file", "name": "/usr/share/atomos/manual/index.html",
             "hashes": [{"alg": "SHA-256", "content": "a3".repeat(32)}]},
            {"type": "file", "name": "/usr/share/atomos/manual/css/general.css",
             "hashes": [{"alg": "SHA-256", "content": "a4".repeat(32)}]}
        ])
    );

    // The firmware of a release: firmware at the release's version,
    // supplied by its project, not atomos, each file the image holds of it
    // within it (the coordinator's ruling of 2026-12-27, point 5).
    let firmware = component(&sbom, "linux-firmware");
    assert_eq!(firmware["type"], "firmware");
    assert_eq!(firmware["bom-ref"], "laid-firmware-linux-firmware");
    assert_eq!(firmware["version"], "20261124");
    assert!(
        firmware.get("supplier").is_none(),
        "its project's, not atomos's"
    );
    assert_eq!(
        firmware["components"],
        atomos_json::json!([
            {"type": "file", "name": "/usr/lib/firmware/e1000e/a.bin",
             "hashes": [{"alg": "SHA-256", "content": "a7".repeat(32)}]}
        ])
    );

    // Each is in the image, by a reference of its own -- the object and
    // the program that loads it too -- and of the kind the record says.
    let held = sbom["dependencies"][0]["dependsOn"]
        .as_array()
        .expect("a list");
    let written: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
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
        atomos_json::json!({
            "name": "atomos-init", "kind": "program", "part": "initramfs",
            "files": [{"path": "/init", "sha256": "a1".repeat(32)}],
            "crates": INIT_CRATES.map(|[name, version, sha256, scope]| atomos_json::json!({
                "name": name, "version": version, "sha256": sha256.repeat(32), "scope": scope
            }))
        })
    );
    // A program whose crates are not known names none in the record.
    assert!(written["laid"][1].get("crates").is_none());
    assert_eq!(written["laid"][3]["crates"], atomos_json::json!([]));
    // Without a commit, none is said.
    record.commit = None;
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    assert!(
        component(&sbom, "atomos-manual")
            .get("properties")
            .is_none()
    );
}

/// Two fonts of the project's: one of two faces, the second of which may be
/// embedded whole alone and of the first only its bitmaps, and one of a face
/// that sets neither.
fn project_fonts() -> Vec<atomos_engine::manifest::Font> {
    let face =
        |family: &str, style: &str, whole_only, bitmaps_only| atomos_engine::manifest::FontFace {
            family: family.to_owned(),
            style: style.to_owned(),
            whole_only,
            bitmaps_only,
        };
    vec![
        atomos_engine::manifest::Font {
            path: "/usr/share/fonts/project/House.ttc".to_owned(),
            file: "fonts/House.ttc".to_owned(),
            sha256: "b1".repeat(32),
            licence: "LicenseRef-House-Fonts".to_owned(),
            embedding: "preview_and_print",
            faces: vec![
                face("House Sans", "Regular", false, true),
                face("House Sans", "Bold", true, false),
            ],
        },
        atomos_engine::manifest::Font {
            path: "/usr/share/fonts/project/Mono.ttf".to_owned(),
            file: "fonts/Mono.ttf".to_owned(),
            sha256: "b2".repeat(32),
            licence: "OFL-1.1 OR MIT".to_owned(),
            embedding: "installable",
            faces: vec![face("Liberation Mono", "", false, false)],
        },
    ]
}

/// Verifies: REQ-IMAGE-361. Technique: partition. Oracle: specification.
///
/// A project's font is a component of the image -- its place, the SHA-256
/// of its bytes, the SPDX licence expression the project names, its
/// embedding right and each face, and the faces that set conditions on
/// embedding them (D-20261227-1526-29): two fonts, between them each
/// condition and none.
#[test]
fn each_font_of_the_project_s_is_a_file_of_its_hash_under_the_licence_the_project_names() {
    let mut record = record();
    record.fonts = project_fonts();
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    assert_eq!(
        *component(&sbom, "/usr/share/fonts/project/House.ttc"),
        atomos_json::json!({
            "type": "file",
            "bom-ref": "font-0-usr-share-fonts-project-House.ttc",
            "name": "/usr/share/fonts/project/House.ttc",
            "hashes": [{"alg": "SHA-256", "content": "b1".repeat(32)}],
            "licenses": [{"expression": "LicenseRef-House-Fonts"}],
            "properties": [
                {"name": "atomos:path", "value": "/usr/share/fonts/project/House.ttc"},
                {"name": "atomos:embedding", "value": "preview_and_print"},
                {"name": "atomos:face", "value": "House Sans Regular"},
                {"name": "atomos:face", "value": "House Sans Bold"},
                {"name": "atomos:embedding-whole-only", "value": "House Sans Bold"},
                {"name": "atomos:embedding-bitmaps-only", "value": "House Sans Regular"}
            ]
        })
    );
    let mono = component(&sbom, "/usr/share/fonts/project/Mono.ttf");
    assert_eq!(mono["bom-ref"], "font-1-usr-share-fonts-project-Mono.ttf");
    assert_eq!(
        mono["licenses"],
        atomos_json::json!([{"expression": "OFL-1.1 OR MIT"}])
    );
    // A face without a style is named by its family alone.
    assert_eq!(
        mono["properties"],
        atomos_json::json!([
            {"name": "atomos:path", "value": "/usr/share/fonts/project/Mono.ttf"},
            {"name": "atomos:embedding", "value": "installable"},
            {"name": "atomos:face", "value": "Liberation Mono"}
        ])
    );
    // Each is in the image.
    let held = sbom["dependencies"][0]["dependsOn"]
        .as_array()
        .expect("a list");
    for reference in [
        "font-0-usr-share-fonts-project-House.ttc",
        "font-1-usr-share-fonts-project-Mono.ttf",
    ] {
        assert_eq!(
            held.iter().filter(|named| **named == reference).count(),
            1,
            "{reference}"
        );
    }
    // And in the record, as the build read them.
    let written: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
    assert_eq!(
        written["fonts"][1],
        atomos_json::json!({
            "path": "/usr/share/fonts/project/Mono.ttf", "file": "fonts/Mono.ttf",
            "sha256": "b2".repeat(32), "licence": "OFL-1.1 OR MIT", "embedding": "installable",
            "faces": [{"family": "Liberation Mono", "style": "", "whole_only": false,
                       "bitmaps_only": false}]
        })
    );
    // A record without one says so, as every key of the record is written.
    record.fonts.clear();
    let without: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
    assert_eq!(without["fonts"], atomos_json::json!([]));
}

/// The component of the bill of materials `sbom` named `name`.
fn component<'a>(sbom: &'a atomos_json::Value, name: &str) -> &'a atomos_json::Value {
    sbom["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|component| component["name"] == name)
        .expect("listed")
}

#[test]
fn every_package_names_its_source_and_what_it_was_built_using_as_its_ancestors() {
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record())).expect("JSON");
    let (zlib, other) = (component(&sbom, "zlib1g"), component(&sbom, "libstdc++6"));
    // Each package's ancestors: the source it was built from, and what it
    // was built using and linked with statically -- what a vulnerability
    // scan matches (purl's `deb`
    // type names a source package by `arch=source`).
    assert_eq!(
        zlib["pedigree"]["ancestors"],
        atomos_json::json!([{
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
    // A package atomos built names no Debian source package: its pedigree,
    // the upstream source, is roadmap M15.25's.
    assert!(
        component(&sbom, "atomos-openzfs").get("pedigree").is_none(),
        "{sbom}"
    );
}

/// Verifies: REQ-SEC-236. Technique: partition of the services -- atomos's
/// and the operator's, at a written address and at one handed out, for
/// anyone and for other machines of the project, out of it and both ways,
/// on one port and on several, one other machine and two. Oracle: CycloneDX
/// 1.7's `service` and `serviceData`, the document written down by hand;
/// and the product's one reader of CycloneDX (decision 0281, R1), which
/// reads it back as written.
#[test]
fn the_bill_describes_every_service_the_image_answers_on_network_by_network() {
    let written = atomos_engine::sbom::cyclonedx(&record());
    let sbom: atomos_json::Value = atomos_json::from_str(&written).expect("JSON");
    let ports = |ports: &[&str]| -> atomos_json::Value {
        ports
            .iter()
            .map(|port| atomos_json::json!({"name": "atomos:port", "value": port}))
            .collect()
    };
    let atomos = atomos_json::json!({"name": "atomos"});
    let both = |classification: &str, other: &str| {
        atomos_json::json!({"flow": "bi-directional", "classification": classification,
                           "source": [other], "destination": [other]})
    };
    assert_eq!(
        sbom["services"],
        atomos_json::json!([
            {"bom-ref": "service-0-ssh-lan", "provider": atomos, "name": "ssh",
             "endpoints": ["tcp://192.168.10.1:22"], "authenticated": true,
             "x-trust-boundary": true, "trustZone": "lan",
             "properties": ports(&["tcp/22"])},
            {"bom-ref": "service-1-ssh-lab", "provider": atomos, "name": "ssh",
             "endpoints": ["tcp://192.168.20.1:22"], "authenticated": true,
             "x-trust-boundary": true, "trustZone": "lab",
             "properties": ports(&["tcp/22"])},
            {"bom-ref": "service-2-ssh-lan", "name": "ssh",
             "endpoints": ["tcp://192.168.10.1:2222"],
             "x-trust-boundary": true, "trustZone": "lan",
             "properties": ports(&["tcp/2222"])},
            {"bom-ref": "service-3-resolver-lan", "provider": atomos, "name": "resolver",
             "endpoints": ["udp://192.168.10.1:53", "tcp://192.168.10.1:53"],
             "authenticated": false, "x-trust-boundary": true, "trustZone": "lan",
             "properties": ports(&["udp/53", "tcp/53"])},
            {"bom-ref": "service-4-releases-uplink", "name": "releases",
             "x-trust-boundary": true, "trustZone": "uplink",
             "properties": ports(&["tcp/443"])},
            {"bom-ref": "service-5-backup-lan", "provider": atomos, "name": "backup",
             "endpoints": ["tcp://192.168.10.1:2022"], "authenticated": true,
             "x-trust-boundary": false, "trustZone": "lan",
             "data": [{"flow": "outbound", "classification": "backups",
                       "destination": ["tcp://192.168.10.2"]}],
             "properties": ports(&["tcp/2022"])},
            {"bom-ref": "service-6-cluster-lan", "provider": atomos, "name": "cluster",
             "endpoints": ["tcp://192.168.10.1:6443", "tcp://192.168.10.1:2379",
                           "udp://192.168.10.1:51820"],
             "authenticated": false, "x-trust-boundary": false, "trustZone": "lan",
             "data": [both("control-plane", "tcp://192.168.10.3"),
                      both("pod-network", "udp://192.168.10.3"),
                      both("control-plane", "tcp://192.168.10.4")],
             "properties": ports(&["tcp/6443", "tcp/2379", "udp/51820"])}
        ])
    );
}

/// Verifies: REQ-SEC-236. Technique: partition, as in
/// [`the_bill_describes_every_service_the_image_answers_on_network_by_network`].
/// Oracle: the product's one reader of CycloneDX (decision 0281, R1), which
/// reads each service back as the document was written down by hand
/// there.
#[test]
fn the_one_reader_reads_the_bill_s_services_back_as_written() {
    use atomos_security_documents::evidence::{Reference, Writer};
    let written = atomos_engine::sbom::cyclonedx(&record());
    // Read back by the one reader, as atomos's: what the document says of
    // each service, atomos's properties among it.
    let read = atomos_security_documents::cyclonedx::read(written.as_bytes())
        .and_then(|unattributed| unattributed.attributed(Writer::Atomos))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said: Vec<_> = read
        .services
        .iter()
        .map(|one| {
            (
                one.reference.clone(),
                one.name.as_str(),
                one.endpoints.join(" "),
                one.authenticated,
                one.trust_boundary,
                one.trust_zone.as_deref(),
                one.properties
                    .iter()
                    .filter_map(|property| property.value.as_deref())
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        })
        .collect();
    let own = |reference: &str| Some(Reference::Own(reference.to_owned()));
    let text = str::to_owned;
    assert_eq!(
        said,
        [
            (
                own("service-0-ssh-lan"),
                "ssh",
                text("tcp://192.168.10.1:22"),
                Some(true),
                Some(true),
                Some("lan"),
                text("tcp/22")
            ),
            (
                own("service-1-ssh-lab"),
                "ssh",
                text("tcp://192.168.20.1:22"),
                Some(true),
                Some(true),
                Some("lab"),
                text("tcp/22")
            ),
            (
                own("service-2-ssh-lan"),
                "ssh",
                text("tcp://192.168.10.1:2222"),
                None,
                Some(true),
                Some("lan"),
                text("tcp/2222")
            ),
            (
                own("service-3-resolver-lan"),
                "resolver",
                text("udp://192.168.10.1:53 tcp://192.168.10.1:53"),
                Some(false),
                Some(true),
                Some("lan"),
                text("udp/53 tcp/53")
            ),
            (
                own("service-4-releases-uplink"),
                "releases",
                String::new(),
                None,
                Some(true),
                Some("uplink"),
                text("tcp/443")
            ),
            (
                own("service-5-backup-lan"),
                "backup",
                text("tcp://192.168.10.1:2022"),
                Some(true),
                Some(false),
                Some("lan"),
                text("tcp/2022")
            ),
            (
                own("service-6-cluster-lan"),
                "cluster",
                text("tcp://192.168.10.1:6443 tcp://192.168.10.1:2379 udp://192.168.10.1:51820"),
                Some(false),
                Some(false),
                Some("lan"),
                text("tcp/6443 tcp/2379 udp/51820")
            ),
        ]
    );
}

/// Verifies: REQ-SEC-236. Technique: boundary values -- a service's ports
/// all proven, one unknown, one taken from anyone; one port open to anyone
/// beside one for a peer; and an image that answers on nothing. Oracle:
/// CycloneDX 1.7's `authenticated`, "requires authentication prior to
/// use", which a service has only where every port of it does; and its
/// `services`, whose absence says nothing.
#[test]
fn a_service_is_as_proven_as_its_weakest_port_and_nothing_answered_on_is_said() {
    let record = record();
    // A service whose callers are proven on one port and unknown on
    // another is said as unknown, and one proven on one and taken from
    // anyone on another as not authenticated: the weakest its ports say.
    for (other, said) in [
        (None, atomos_json::Value::Null),
        (Some(false), atomos_json::json!(false)),
    ] {
        let mut mixed = record.clone();
        mixed.services.truncate(1);
        mixed.services.push(atomos_engine::manifest::Service {
            port: 2222,
            authenticated: other,
            ..mixed.services[0].clone()
        });
        let sbom: atomos_json::Value =
            atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&mixed)).expect("JSON");
        assert_eq!(sbom["services"][0]["authenticated"], said, "{other:?}");
        assert_eq!(sbom["services"].as_array().map(Vec::len), Some(1));
    }
    // A service one of whose ports is open to anyone crosses the boundary,
    // though the others are opened for other machines of the project alone.
    let mut opened = record.clone();
    opened.services.retain(|served| served.name == "backup");
    opened.services.push(atomos_engine::manifest::Service {
        port: 2023,
        trust_boundary: true,
        peer: None,
        ..opened.services[0].clone()
    });
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&opened)).expect("JSON");
    assert_eq!(
        (
            &sbom["services"][0]["x-trust-boundary"],
            sbom["services"].as_array().map(Vec::len)
        ),
        (&atomos_json::json!(true), Some(1))
    );
    // An image that answers on nothing says so.
    let quiet = atomos_engine::manifest::Manifest {
        services: Vec::new(),
        ..record
    };
    let sbom: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&quiet)).expect("JSON");
    assert_eq!(sbom["services"], atomos_json::json!([]), "{sbom}");
}

/// What a configuration copied (`files`): a supplier's program with its
/// bill of materials and its statements on vulnerabilities -- the second
/// by a name a reference spells percent-encoded --, a tree of two files and
/// a link with none, and a link.
fn copies() -> Vec<atomos_engine::manifest::Copied> {
    use atomos_engine::manifest::{Attached, Copied, LaidFile, LaidLink};
    let file = |path: &str, sha256: &str| LaidFile {
        path: path.to_owned(),
        sha256: sha256.repeat(32),
    };
    let link = |path: &str, target: &str| LaidLink {
        path: path.to_owned(),
        target: target.to_owned(),
    };
    vec![
        Copied {
            to: "/usr/local/bin/shop".to_owned(),
            tree: false,
            files: vec![file("/usr/local/bin/shop", "05")],
            links: Vec::new(),
            documents: vec![
                Attached {
                    from: "vendor/shop.cdx.json".to_owned(),
                    sha256: "06".repeat(32),
                    kind: "bom",
                },
                Attached {
                    from: "vendor/shop vex.json".to_owned(),
                    sha256: "07".repeat(32),
                    kind: "exploitability-statement",
                },
            ],
        },
        Copied {
            to: "/srv/site".to_owned(),
            tree: true,
            files: vec![
                file("/srv/site/index.html", "08"),
                file("/srv/site/style.css", "09"),
            ],
            links: vec![link("/srv/site/latest.css", "style.css")],
            documents: Vec::new(),
        },
        Copied {
            to: "/etc/shop/current.conf".to_owned(),
            tree: false,
            files: Vec::new(),
            links: vec![link("/etc/shop/current.conf", "v2.conf")],
            documents: Vec::new(),
        },
    ]
}

/// A copy of a bill as the one reader reads it: its reference, its type,
/// its name, its SHA-256, what it is within, and each external reference
/// by its type, its URL and its hashes.
type ReadCopy<'a> = (
    Option<atomos_security_documents::evidence::Reference>,
    atomos_cyclonedx_form::Kind,
    &'a str,
    Option<&'a str>,
    Option<&'a str>,
    Vec<(&'a str, &'a str, Vec<(&'static str, &'a str)>)>,
);

/// Every copy of `read`, a bill [`copies`] were written into, and each file
/// of the tree, as [`ReadCopy`] says them.
fn copied_as_read(read: &atomos_security_documents::cyclonedx::Document) -> Vec<ReadCopy<'_>> {
    read.components
        .iter()
        .filter(|component| {
            component
                .reference
                .as_ref()
                .is_some_and(|reference| reference.to_string().starts_with("copied-"))
                || component.within.as_deref() == Some("/srv/site")
        })
        .map(|component| {
            (
                component.reference.clone(),
                component.kind,
                component.name.as_str(),
                component.sha256(),
                component.within.as_deref(),
                component
                    .external_references
                    .iter()
                    .map(|reference| {
                        (
                            reference.kind.as_str(),
                            reference.url.as_str(),
                            reference
                                .hashes
                                .iter()
                                .map(|hash| (hash.algorithm.word(), hash.content.as_str()))
                                .collect::<Vec<_>>(),
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect()
}

/// Each component of `read` a link's target is said of, by its name and
/// the target ([`copies`]' links).
fn link_targets(read: &atomos_security_documents::cyclonedx::Document) -> Vec<(&str, &str)> {
    read.components
        .iter()
        .flat_map(|component| {
            component
                .properties
                .iter()
                .filter(|property| property.name == "atomos:target")
                .filter_map(|property| Some((component.name.as_str(), property.value.as_deref()?)))
        })
        .collect()
}

#[test]
fn a_copy_is_a_component_that_refers_to_its_supplier_s_documents() {
    // Requirement: what the configuration copied is in the bill by the
    // SHA-256 the image holds, and each document its supplier attached is
    // referred to by its type and SHA-256, never nested; the serial covers
    // the digests referred to (decision 0281, R7 and R9; roadmap M4.105).
    // Technique: a round trip, the bill read back by the one reader as
    // atomos's. Oracle: the copies as recorded; the serial computed outside
    // atomos by Python's hashlib (2026-12-26).
    use atomos_cyclonedx_form::Kind;
    use atomos_security_documents::evidence::{Reference, Writer};
    let record = atomos_engine::manifest::Manifest {
        copied: copies(),
        ..record()
    };
    let written = atomos_engine::sbom::cyclonedx(&record);
    let read = atomos_security_documents::cyclonedx::read(written.as_bytes())
        .and_then(|unattributed| unattributed.attributed(Writer::Atomos))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let copied = copied_as_read(&read);
    let own = |reference: &str| Some(Reference::Own(reference.to_owned()));
    let (six, seven, five) = ("06".repeat(32), "07".repeat(32), "05".repeat(32));
    let (eight, nine) = ("08".repeat(32), "09".repeat(32));
    assert_eq!(
        copied,
        [
            (
                own("copied-0-usr-local-bin-shop"),
                Kind::File,
                "/usr/local/bin/shop",
                Some(five.as_str()),
                None,
                vec![
                    (
                        "bom",
                        "vendor/shop.cdx.json",
                        vec![("SHA-256", six.as_str())]
                    ),
                    (
                        "exploitability-statement",
                        "vendor/shop%20vex.json",
                        vec![("SHA-256", seven.as_str())]
                    ),
                ]
            ),
            (
                own("copied-1-srv-site"),
                Kind::Data,
                "/srv/site",
                None,
                None,
                Vec::new()
            ),
            (
                None,
                Kind::File,
                "/srv/site/index.html",
                Some(eight.as_str()),
                Some("/srv/site"),
                Vec::new()
            ),
            (
                None,
                Kind::File,
                "/srv/site/style.css",
                Some(nine.as_str()),
                Some("/srv/site"),
                Vec::new()
            ),
            (
                None,
                Kind::File,
                "/srv/site/latest.css",
                None,
                Some("/srv/site"),
                Vec::new()
            ),
            (
                own("copied-2-etc-shop-current.conf"),
                Kind::File,
                "/etc/shop/current.conf",
                None,
                None,
                Vec::new()
            ),
        ]
    );
    // A link is a file of no hash, by its target: no bytes to name.
    let targets = link_targets(&read);
    assert_eq!(
        targets,
        [
            ("/srv/site/latest.css", "style.css"),
            ("/etc/shop/current.conf", "v2.conf")
        ]
    );
    assert_eq!(
        read.serial.as_deref(),
        Some("urn:uuid:c49ee707-0745-804d-8390-eaac229bb1fc"),
        "the image's hash and both documents' digests, a line each"
    );
    // The record names the bill its build writes by the bill's own digest.
    let named = atomos_engine::manifest::bills_written(record.writing().json().as_bytes())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        named,
        [atomos_engine::manifest::digest_of(&mut written.as_bytes()).expect("hashed")],
        "the bill's SHA-256, as written"
    );
}

#[test]
fn the_sbom_of_a_whole_record_is_its_golden() {
    // Requirement: M4.242 -- the image's bill is written by the one writer
    // of CycloneDX, byte for byte as the engine's own writer wrote it before
    // it moved there; the same record is the same bytes. Technique: worked
    // example of every member the engine writes -- an indexed package, an
    // unindexed one, one atomos built, what atomos laid with its crates, the
    // tooling taken out and the services the image answers on, with their
    // flows of data. Oracle: approved (blessed from the engine's writer
    // before M4.242, read in review).
    let mut record = record();
    record.laid = laid_by_atomos();
    record.downloaded = downloaded_by_the_build();
    record.packages.push(tooling("dpkg"));
    record.tooling.removed = vec!["dpkg".to_owned()];
    let path: std::path::PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "golden",
        "sbom",
        "whole.cdx.json",
    ]
    .iter()
    .collect();
    atomos_testkit::golden::held(&path, atomos_engine::sbom::cyclonedx(&record));
}

#[test]
fn the_sbom_is_valid_cyclonedx() {
    // CycloneDX's own schema, as published and pinned, read by the checker
    // whose one job that is (decisions 0046 and 0119).
    let schema = atomos_cyclonedx::published()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        atomos_cyclonedx::VERSION,
        atomos_cyclonedx_form::VERSION,
        "the writer and the schema name one version"
    );
    let violations = |document: &atomos_json::Value| -> Vec<String> {
        schema
            .violations(document)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let mut record = record();
    // As built, and with nothing known of a package or a disk but its name.
    let document: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let found = violations(&document);
    assert!(found.is_empty(), "{found:#?}");
    record.outputs.clear();
    for package in &mut record.packages {
        package.sha256 = None;
        package.path = None;
    }
    let bare: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
    let found = violations(&bare);
    assert!(found.is_empty(), "{found:#?}");
    // With what atomos laid, each program's crates within it, what the
    // configuration copied with its supplier's documents, and the tooling
    // taken out as what formed the image.
    record.laid = laid_by_atomos();
    record.copied = copies();
    record.downloaded = downloaded_by_the_build();
    record.packages.push(tooling("dpkg"));
    record.tooling.removed = vec!["dpkg".to_owned()];
    // And the project's own fonts, each under its licence (REQ-IMAGE-361).
    record.fonts = project_fonts();
    let whole: atomos_json::Value =
        atomos_json::from_str(&atomos_engine::sbom::cyclonedx(&record)).expect("JSON");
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
    // A service's flow of data that says not what it is, and a zone of
    // trust that is no name.
    broken["services"][5]["data"][0]
        .as_object_mut()
        .expect("a flow")
        .remove("classification");
    broken["services"][0]["trustZone"] = 7.into();
    let found = violations(&broken);
    assert_eq!(found.len(), 4, "{found:#?}");
    assert!(
        found
            .iter()
            .any(|said| said.starts_with("/services/5/data/0")),
        "{found:#?}"
    );
    assert!(
        found
            .iter()
            .any(|said| said.starts_with("/services/0/trustZone: ")),
        "{found:#?}"
    );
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

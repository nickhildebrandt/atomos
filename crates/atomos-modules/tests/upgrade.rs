// SPDX-License-Identifier: Apache-2.0

//! The base image brought up to the archive before anything is installed
//! (Q-284).
//!
//! Against a test archive: an index in the archive's own form, compressed
//! with xz as the archive serves it, naming a newer `zlib1g` than the
//! stand-in base image holds -- `fixtures/upgrade/Packages-now` -- and the same
//! archive after a security update, a newer one again (`Packages-updated`).
//! Each package's file is a line of text the test serves, and the index names
//! its size and SHA-256. In the sandbox a stand-in for apt reads the same
//! index, as apt reads the lists the build verified: asked what an upgrade
//! would download, it names each package the image holds an older version of;
//! told to upgrade, it installs what the build fetched for it, and refuses
//! what it was not given -- what the real one does with no network (§15.5).

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_engine::index::{self, Catalogue, Index};
use atomos_engine::manifest::{self, Upgraded};
use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::material::Generated;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::sources::Sources;

/// The archive's root, which every package's file is under.
const ARCHIVE: &str = "http://deb.debian.org/debian";

/// Where the release file names the index from.
const DISTS: &str = "http://deb.debian.org/debian/dists/trixie";

/// What `dpkg` keeps of what is installed.
const STATUS: &str = "/var/lib/dpkg/status";

/// The stand-in base image's packages: `base-files` as the archive has it,
/// and a `zlib1g` the archive has moved on from.
const BASE_STATUS: &str = "Package: base-files\nStatus: install ok installed\n\
                           Architecture: amd64\nVersion: 13.8+deb13u1\n\n\
                           Package: zlib1g\nStatus: install ok installed\n\
                           Architecture: amd64\nVersion: 1:1.3.dfsg+really1.3.1-1+b1\n";

/// One state of the test archive: its index, plain and as it is served.
struct State {
    /// The index, as apt reads it.
    plain: Vec<u8>,
    /// And compressed, as the archive serves it.
    xz: Vec<u8>,
}

impl State {
    /// The state `name` of the fixtures: `now` or `updated`.
    fn of(name: &str) -> Self {
        let read = |file: String| {
            std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/upgrade")
                    .join(file),
            )
            .expect("the fixture")
        };
        Self {
            plain: read(format!("Packages-{name}")),
            xz: read(format!("Packages-{name}.xz")),
        }
    }

    /// The index as a verified release file names it.
    fn named(&self) -> Index {
        Index {
            archive: ARCHIVE.to_owned(),
            dists: DISTS.to_owned(),
            path: "main/binary-amd64/Packages".to_owned(),
            sha256: hex::encode(openssl::sha::sha256(&self.plain)),
            size: self.plain.len() as u64,
            xz_sha256: hex::encode(openssl::sha::sha256(&self.xz)),
            xz_size: self.xz.len() as u64,
        }
    }

    /// What the build reads of the index: fetched by its hash, held to it.
    fn catalogue(&self) -> Catalogue {
        let named = self.named();
        let served = |url: &str| {
            if url
                == format!(
                    "{DISTS}/main/binary-amd64/by-hash/SHA256/{}",
                    named.xz_sha256
                )
            {
                Ok(self.xz.clone())
            } else {
                Err(unfetched(url))
            }
        };
        index::read(std::slice::from_ref(&named), &Cache::none(), &served)
            .expect("the test archive's index reads")
            .0
    }

    /// The archive's state, for the cache: what its index is.
    fn digest(&self) -> [u8; 32] {
        openssl::sha::sha256(&self.plain)
    }

    /// Every package the index names: name, version, file, size, SHA-256.
    fn packages(&self) -> Vec<Listed> {
        String::from_utf8_lossy(&self.plain)
            .split("\n\n")
            .map(|stanza| {
                let field = |name: &str| {
                    stanza
                        .lines()
                        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
                        .unwrap_or_else(|| panic!("{name} in {stanza}"))
                        .to_owned()
                };
                Listed {
                    name: field("Package"),
                    version: field("Version"),
                    file: field("Filename"),
                    size: field("Size").parse().expect("a size"),
                    sha256: field("SHA256"),
                }
            })
            .collect()
    }
}

/// A package as the test archive's index names it.
#[derive(Debug, Clone)]
struct Listed {
    name: String,
    version: String,
    file: String,
    size: u64,
    sha256: String,
}

impl Listed {
    /// Its file's name, as apt names a download.
    fn basename(&self) -> &str {
        self.file.rsplit('/').next().unwrap_or_default()
    }
}

/// What the test archive serves at a package's address: the line the fixture
/// was written from.
fn deb(name: &str, version: &str) -> Vec<u8> {
    format!("{name} {version}, as the test archive has it\n").into_bytes()
}

/// A file the archive does not have.
fn unfetched(url: &str) -> atomos_engine::upstream::Unfetched {
    atomos_oci::archive::Error::Refused {
        url: url.to_owned(),
        status: 404,
    }
    .into()
}

/// A stand-in for apt: it reads the archive's index, and upgrades from what
/// the build fetched for it into the sandbox's package cache.
struct TestApt {
    /// What it reads, as apt reads the lists the build verified.
    archive: Vec<Listed>,
    /// The sandbox's package cache: what the build fetched for it.
    packages: PathBuf,
    /// How often it was asked what an upgrade would download.
    upgrades: AtomicUsize,
}

impl TestApt {
    fn reading(state: &State, packages: &Path) -> Self {
        Self {
            archive: state.packages(),
            packages: packages.to_owned(),
            upgrades: AtomicUsize::new(0),
        }
    }

    /// The packages the image holds an older version of than the index.
    fn behind(&self, image: &Rootfs) -> Vec<Listed> {
        let held = manifest::versions(image);
        self.archive
            .iter()
            .filter(|listed| {
                held.get(&(listed.name.clone(), "amd64".to_owned()))
                    .is_some_and(|version| {
                        atomos_engine::version::compare(&listed.version, version)
                            == std::cmp::Ordering::Greater
                    })
            })
            .cloned()
            .collect()
    }
}

/// Whether a command is `apt-get upgrade`.
fn upgrading(command: &[String]) -> bool {
    command
        .first()
        .is_some_and(|program| program == "/usr/bin/apt-get")
        && command.get(1).is_some_and(|verb| verb == "upgrade")
}

impl Sandbox for TestApt {
    fn kept_packages(&self) -> Option<PathBuf> {
        Some(self.packages.clone())
    }

    fn archives(&self) -> Option<PathBuf> {
        Some(self.packages.join("archives"))
    }

    fn ask(
        &self,
        image: &mut Rootfs,
        command: &[String],
        _: &BTreeMap<String, String>,
    ) -> Result<Vec<u8>, Refusal> {
        if !upgrading(command) {
            return Ok(Vec::new());
        }
        self.upgrades.fetch_add(1, Ordering::Relaxed);
        assert!(
            command.iter().any(|argument| argument == "--print-uris"),
            "{command:?}"
        );
        let mut said = String::new();
        for listed in self.behind(image) {
            let _ = writeln!(
                said,
                "'{ARCHIVE}/{}' {} {} SHA256:{}",
                listed.file,
                listed.basename(),
                listed.size,
                listed.sha256
            );
        }
        Ok(said.into_bytes())
    }

    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        if !commands.iter().any(|command| upgrading(command)) {
            return Ok(());
        }
        let mut status =
            String::from_utf8_lossy(image.read(STATUS).unwrap_or_default()).into_owned();
        for listed in self.behind(image) {
            // No network: what the build did not put there, apt cannot have.
            let given = std::fs::read(self.packages.join("archives").join(listed.basename()));
            if given.ok() != Some(deb(&listed.name, &listed.version)) {
                return Err(Refusal(format!("{} was not given", listed.file)));
            }
            status = status
                .split("\n\n")
                .map(|paragraph| {
                    if paragraph.starts_with(&format!("Package: {}\n", listed.name)) {
                        paragraph
                            .lines()
                            .map(|line| {
                                if line.starts_with("Version: ") {
                                    format!("Version: {}", listed.version)
                                } else {
                                    line.to_owned()
                                }
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    } else {
                        paragraph.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n\n");
        }
        image
            .write(STATUS, status.as_bytes(), 0o644)
            .map_err(|error| Refusal(error.to_string()))
    }
}

/// The stand-in base image, with the packages `dpkg` says it holds.
fn base() -> Rootfs {
    let mut image = common::image();
    image
        .write(STATUS, BASE_STATUS.as_bytes(), 0o644)
        .expect("written");
    image
}

/// One build of a machine with nothing of its own, against the test archive
/// in `state`, kept in the cache at `cache` under that state: the image, what
/// ran and what came from the cache, and the plan.
fn build_at(state: &State, apt: &TestApt, cache: &Path) -> (Rootfs, run::Report, plan::Plan) {
    let config = atomos_config::read("gw.yaml", "name: gw\n").expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new("/nonexistent");
    let auxiliary =
        plan::gather(&config, &registry, &sources, &Generated::default()).expect("nothing to read");
    let plan = plan::derive(&config, &registry, &auxiliary).expect("a plan");
    let catalogue = state.catalogue();
    let served = state.packages();
    let fetch = |url: &str, size: u64| {
        served
            .iter()
            .find(|listed| format!("{ARCHIVE}/{}", listed.file) == url && listed.size <= size)
            .map(|listed| deb(&listed.name, &listed.version))
            .ok_or_else(|| unfetched(url))
    };
    let supplies = run::Supplies {
        catalogue: &catalogue,
        fetch: &fetch,
        epoch: None,
        admitted: None,
        recipes: None,
    };
    let cache = Cache::at(cache)
        .expect("a cache")
        .on("sha256:the-stand-in-base")
        .beyond(Some(state.digest()));
    let mut image = base();
    let report = run::watched(
        &plan,
        &registry,
        &mut image,
        &sources,
        (apt, Some(&supplies)),
        &cache,
        &atomos_engine::progress::Silent,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    (image, report, plan)
}

/// What `zlib1g` is in an image, as `dpkg` says.
fn zlib(image: &Rootfs) -> String {
    manifest::versions(image)
        .remove(&("zlib1g".to_owned(), "amd64".to_owned()))
        .expect("zlib1g is installed")
}

#[test]
fn a_package_older_than_the_index_s_is_upgraded_before_anything_is_installed() {
    let workspace = common::directory("upgrade-older");
    let packages = workspace.path().join("packages");
    let now = State::of("now");
    let apt = TestApt::reading(&now, &packages);

    let (image, report, plan) = build_at(&now, &apt, &workspace.path().join("cache"));

    // The first step that installs anything is the upgrade, and it ran.
    let first = plan
        .steps
        .iter()
        .position(|planned| planned.installs)
        .expect("a step that installs");
    assert_eq!(plan.steps[first].step.summary, atomos_modules::apt::UPGRADE);
    assert!(!report.from_cache[first], "{report:?}");
    assert_eq!(apt.upgrades.load(Ordering::Relaxed), 1);

    // The package the archive has moved on from is the archive's now, held
    // to the hash its index names; the one it has not, as it came.
    assert_eq!(zlib(&image), "1:1.3.dfsg+really1.3.1-1+b2");
    assert!(
        packages
            .join("archives/zlib1g_1.3.dfsg+really1.3.1-1+b2_amd64.deb")
            .exists(),
        "fetched where apt reads it"
    );
    // And what the record names, from the base image's version to the one
    // the image holds.
    assert_eq!(
        manifest::upgraded(&manifest::versions(&base()), &image),
        [Upgraded {
            name: "zlib1g".to_owned(),
            architecture: "amd64".to_owned(),
            from: "1:1.3.dfsg+really1.3.1-1+b1".to_owned(),
            to: "1:1.3.dfsg+really1.3.1-1+b2".to_owned(),
        }]
    );
    // Whose checksum the record has: the index names what is installed.
    assert!(
        manifest::installed(&image, &now.catalogue())
            .iter()
            .all(|package| package.sha256.is_some()),
        "every package the index names"
    );
}

#[test]
fn the_upgrade_is_kept_per_archive_state_the_same_state_reused_a_new_one_run_again() {
    let workspace = common::directory("upgrade-states");
    let cache = workspace.path().join("cache");
    let packages = workspace.path().join("packages");
    let (now, updated) = (State::of("now"), State::of("updated"));

    let apt = TestApt::reading(&now, &packages);
    let (_, first, plan) = build_at(&now, &apt, &cache);
    assert!(!first.ran.is_empty(), "{first:?}");

    // The same state: every step from the cache, the upgrade among them,
    // and apt never asked.
    let (again, reused, _) = build_at(&now, &apt, &cache);
    assert!(reused.ran.is_empty(), "{reused:?}");
    assert!(reused.from_cache.iter().all(|cached| *cached), "{reused:?}");
    assert_eq!(apt.upgrades.load(Ordering::Relaxed), 1, "asked once");
    assert_eq!(
        zlib(&again),
        "1:1.3.dfsg+really1.3.1-1+b2",
        "as the cache kept it"
    );

    // A security update: a new state, and the upgrade runs again, to it.
    let apt = TestApt::reading(&updated, &packages);
    let (image, moved, _) = build_at(&updated, &apt, &cache);
    let upgrade = plan
        .steps
        .iter()
        .position(|planned| planned.step.summary == atomos_modules::apt::UPGRADE)
        .expect("the upgrade is planned");
    assert!(!moved.from_cache[upgrade], "{moved:?}");
    assert_eq!(
        moved.ran.first().map(String::as_str),
        Some(atomos_modules::apt::UPGRADE)
    );
    assert_eq!(apt.upgrades.load(Ordering::Relaxed), 1);
    assert_eq!(zlib(&image), "1:1.3.dfsg+really1.3.1-1+b3");
}

#[test]
fn what_apt_wants_and_the_index_does_not_name_is_not_fetched_and_the_step_fails() {
    // apt reading an index the build did not verify -- the updated archive --
    // while the build fetches from the one it did: what apt asks for is
    // refused before it is fetched, and the upgrade with it.
    let workspace = common::directory("upgrade-unnamed");
    let apt = TestApt::reading(&State::of("updated"), &workspace.path().join("packages"));
    let now = State::of("now");
    let config = atomos_config::read("gw.yaml", "name: gw\n").expect("it parses");
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new("/nonexistent");
    let auxiliary =
        plan::gather(&config, &registry, &sources, &Generated::default()).expect("nothing to read");
    let plan = plan::derive(&config, &registry, &auxiliary).expect("a plan");
    let catalogue = now.catalogue();
    let fetch = |url: &str, _: u64| Err(unfetched(url));
    let supplies = run::Supplies {
        catalogue: &catalogue,
        fetch: &fetch,
        epoch: None,
        admitted: None,
        recipes: None,
    };
    let said = run::watched(
        &plan,
        &registry,
        &mut base(),
        &sources,
        (&apt, Some(&supplies)),
        &Cache::none(),
        &atomos_engine::progress::Silent,
    )
    .map(|_| ())
    .map_err(|error| atomos_journal::said(&error))
    .expect_err("refused");
    assert!(
        said.contains("upgrading the base image's packages")
            && said.contains("which no index this build verified names"),
        "{said}"
    );
}

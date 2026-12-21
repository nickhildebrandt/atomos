// SPDX-License-Identifier: Apache-2.0

//! Every package a driver category names is one Debian has, and none of them
//! binds the machine to the X server: asked of Debian's own index.
//!
//! Behind the `network` feature: it fetches the index from Debian's archive.

#![cfg(feature = "network")]

use atomos_config::proprietary::{Parts, patent_pool};

/// The one thing this file cannot answer on its own: a name in a list is a name
/// somebody typed, and a typo in one is a build that fails after it has already
/// laid a root and installed half of a system. So the names are
/// asked of a real package index — §7's rule, and the same reason `nft --check`
/// is asked about a ruleset.
///
/// The index is fetched for this test alone, of the release every image is
/// built from (§12c), and checked against Debian's archive keyring, which
/// the engine keeps in its `data/` (§5d rule 7): never the build machine's own, which is whatever release it
/// runs and whatever it last fetched -- the test laptop had fetched nothing,
/// and every name read as missing.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn every_package_a_category_names_is_a_package_debian_has() {
    use atomos_config::schema::hardware::Hardware;

    let suite = atomos_config::debian::RELEASE;
    let index = Index::fetched(ARCHIVE, suite);

    let every = [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
        Hardware::Audio,
        Hardware::Wifi,
        Hardware::Bluetooth,
    ];
    let names = atomos_modules::drivers::packages(&every, TAKEN);
    assert!(names.len() > 20, "the categories name more than {names:?}");

    let mut missing = Vec::new();
    for name in &names {
        let found = index.ask(&["show", name]);
        // A record with a version in it, rather than only a successful exit:
        // `apt-cache show` is content to print a virtual package's record, and
        // a virtual package is not something apt can install.
        let record = String::from_utf8_lossy(&found.stdout);
        if !found.status.success() || !record.contains("\nVersion: ") {
            missing.push(name.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "on {suite}, these are not packages: {missing:?}"
    );

    // And none of them pulls in the X server, which is §12c's rule asked of
    // Debian's own dependency graph rather than of our list: a Mesa package
    // that started depending on it would be found here rather than shipped.
    let mut binding = Vec::new();
    for name in &names {
        let graph = index.ask(&[
            "depends",
            "--recurse",
            "--no-recommends",
            "--no-suggests",
            "--no-conflicts",
            "--no-breaks",
            "--no-replaces",
            "--no-enhances",
            name,
        ]);
        let graph = String::from_utf8_lossy(&graph.stdout);
        if graph
            .lines()
            .any(|line| line.trim().trim_start_matches("Depends: ") == "xserver-xorg-core")
        {
            binding.push(name.clone());
        }
    }
    assert!(
        binding.is_empty(),
        "on {suite}, these bind the machine to the X server: {binding:?}"
    );
}

/// Every part of what is proprietary taken.
const TAKEN: Parts = Parts {
    microcode_and_firmware: true,
    firmware: true,
    codecs: true,
};

/// The line between what a category takes in a project that takes nothing
/// proprietary and what it takes in one that consents (Q-521) is Debian's
/// own: asked of Debian's index, nothing of the first is of a non-free
/// component -- whose packages main never depends on -- what the firmware
/// adds is all of `non-free-firmware`, and what the codecs add is each a
/// package the build refuses without consent, by its source or its own
/// name -- but for the two programs that say whether decoding works.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn what_a_project_without_consent_takes_is_free_by_debian_s_own_sections() {
    use atomos_config::schema::hardware::Hardware;

    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let every = [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
        Hardware::Audio,
        Hardware::Wifi,
        Hardware::Bluetooth,
    ];
    let section = |name: &str| {
        let record = index.ask(&["show", "--no-all-versions", name]);
        String::from_utf8_lossy(&record.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("Section: ").map(str::to_owned))
            .unwrap_or_else(|| panic!("{name} has a section"))
    };
    let source = |name: &str| {
        let record = index.ask(&["show", "--no-all-versions", name]);
        String::from_utf8_lossy(&record.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("Source: "))
            .and_then(|source| source.split(' ').next())
            .map_or_else(|| name.to_owned(), str::to_owned)
    };
    let with = |firmware: bool, codecs: bool| {
        atomos_modules::drivers::packages(
            &every,
            Parts {
                microcode_and_firmware: false,
                firmware,
                codecs,
            },
        )
    };
    let free = with(false, false);
    let non_free: Vec<String> = free
        .iter()
        .filter(|name| section(name).starts_with("non-free"))
        .cloned()
        .collect();
    assert!(
        non_free.is_empty(),
        "non-free without consent: {non_free:?}"
    );

    let firmware: Vec<String> = with(true, false)
        .into_iter()
        .filter(|name| !free.contains(name))
        .filter(|name| !section(name).starts_with("non-free-firmware/"))
        .collect();
    assert!(
        firmware.is_empty(),
        "taken as firmware, and not of non-free-firmware: {firmware:?}"
    );
    let unrefused: Vec<String> = with(false, true)
        .into_iter()
        .filter(|name| !free.contains(name))
        .filter(|name| !["vainfo", "vdpauinfo"].contains(&name.as_str()))
        .filter(|name| patent_pool(name, &source(name)).is_none())
        .collect();
    assert!(
        unrefused.is_empty(),
        "taken as codecs, and refused by neither list without consent: {unrefused:?}"
    );
}

/// What `validate` says of a graphical kiosk in a project that takes
/// nothing proprietary (Q-521) is Debian's own: Weston, which draws every
/// graphical kiosk, needs a package built from `ffmpeg` -- through
/// `libneatvnc0`, its VNC backend's -- and Chromium is its own source; both
/// sources are ones the build refuses without consent.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn a_graphical_kiosk_carries_codecs_under_patent_pools_by_debian_s_own_records() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let needed = index.ask(&[
        "depends",
        "--recurse",
        "--no-recommends",
        "--no-suggests",
        "--no-conflicts",
        "--no-breaks",
        "--no-replaces",
        "--no-enhances",
        "weston",
    ]);
    let needed = String::from_utf8_lossy(&needed.stdout);
    let linked: Vec<&str> = needed
        .lines()
        .filter(|line| !line.starts_with(' '))
        .filter(|name| name.starts_with("libavcodec"))
        .collect();
    assert!(
        !linked.is_empty(),
        "weston no longer needs FFmpeg: coherence/kiosk.rs refuses it for nothing"
    );
    for (name, source) in linked
        .iter()
        .map(|name| (*name, "ffmpeg"))
        .chain([("chromium", "chromium")])
    {
        let record = index.ask(&["show", "--no-all-versions", name]);
        let record = String::from_utf8_lossy(&record.stdout);
        let built_from = record
            .lines()
            .find_map(|line| line.strip_prefix("Source: "))
            .and_then(|source| source.split(' ').next())
            .unwrap_or(name);
        assert_eq!(built_from, source, "{name}");
        assert!(patent_pool(name, built_from).is_some(), "{name}");
    }
}

/// An index apt could not fetch whole fails as one it could not fetch, with
/// apt's own reason -- never as names missing from it, which is what an
/// index apt ignored part of reads as: a mirror that refuses every
/// connection is the index cut short with no network asked at all.
#[test]
#[ignore = "an oracle: needs apt, and the mechanism stage runs it"]
#[should_panic(expected = "apt could not fetch trixie's index: ")]
fn an_index_apt_could_not_fetch_whole_fails_as_unfetched() {
    // Port 9, discard, which nothing on a test machine listens on.
    let _ = Index::fetched("http://127.0.0.1:9/debian", atomos_config::debian::RELEASE);
}

/// Where the index is fetched from: Debian's own redirector.
const ARCHIVE: &str = "http://deb.debian.org/debian";

/// Debian's package index of one release, fetched by apt into a directory of
/// the test's own and asked there: apt's answer, with none of the build
/// machine's state in it.
struct Index {
    root: tempfile::TempDir,
}

impl Index {
    /// The index of `suite` -- every component the driver categories draw
    /// on -- fetched from `archive`, a mirror of Debian's, and verified
    /// against Debian's keyring.
    fn fetched(archive: &str, suite: &str) -> Self {
        let root = tempfile::Builder::new()
            .prefix("atomos-drivers-index-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let keyring = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../atomos-engine/data/debian-archive-keyring.pgp");
        for directory in ["state/lists/partial", "cache/archives/partial", "parts"] {
            std::fs::create_dir_all(root.path().join(directory)).expect("apt's directories");
        }
        std::fs::write(
            root.path().join("sources.list"),
            format!(
                "deb [signed-by={}] {archive} {suite} main contrib non-free non-free-firmware\n",
                keyring.display()
            ),
        )
        .expect("the source");
        let index = Self { root };
        // apt ends 0 where an index file could not be fetched, or was
        // fetched and refused -- a hash that does not match the release's
        // while a mirror syncs -- and goes on without it: the names it holds
        // would then read as no packages. `--error-on=any` (apt 2.1.16, and
        // trixie's 3.0) makes every such warning an error, so an index cut
        // short fails here, with apt's reason, and never as names missing.
        let fetched = index.run("apt-get", &["update", "--error-on=any"]);
        assert!(
            fetched.status.success(),
            "apt could not fetch {suite}'s index: {}{}",
            String::from_utf8_lossy(&fetched.stdout),
            String::from_utf8_lossy(&fetched.stderr)
        );
        index
    }

    /// `apt-cache`, asked of this index alone.
    fn ask(&self, arguments: &[&str]) -> std::process::Output {
        self.run("apt-cache", arguments)
    }

    fn run(&self, program: &str, arguments: &[&str]) -> std::process::Output {
        let at = |directory: &str| self.root.path().join(directory).display().to_string();
        let user = std::env::var("USER").unwrap_or_else(|_| "root".to_owned());
        let options = [
            format!("Dir::State={}", at("state")),
            format!("Dir::Cache={}", at("cache")),
            format!("Dir::Etc::SourceList={}", at("sources.list")),
            format!("Dir::Etc::SourceParts={}", at("parts")),
            format!("Dir::Etc::Preferences={}", at("preferences")),
            format!("Dir::Etc::PreferencesParts={}", at("parts")),
            "Debug::NoLocking=1".to_owned(),
            format!("APT::Sandbox::User={user}"),
            "Acquire::Languages=none".to_owned(),
        ];
        let mut command = std::process::Command::new(program);
        // apt's reason in the words a log reader searches for.
        command.env("LC_ALL", "C");
        for option in &options {
            command.args(["-o", option]);
        }
        command
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_journal::said(&error)))
    }
}

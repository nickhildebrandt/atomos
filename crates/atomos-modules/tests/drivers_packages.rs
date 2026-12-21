// SPDX-License-Identifier: Apache-2.0

//! Every package a driver category names is one Debian has, and none of them
//! binds the machine to the X server: asked of Debian's own index.
//!
//! Behind the `network` feature: it fetches the index from Debian's archive.

#![cfg(feature = "network")]

mod common;

use atomos_config::proprietary::{Parts, patent_pool};

use common::index::{ARCHIVE, Index};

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

/// What `validate` says of a kiosk in a project that takes nothing
/// proprietary (Q-521) is Debian's own: a page is Chromium's, a source the
/// build refuses without consent; and what the atomos Desktop's compositor
/// runs on -- all a graphical kiosk installs of the desktop -- carries
/// nothing under a patent pool, by the records of every package it needs,
/// so that an application on a graphical display is allowed without it
/// (Weston, which needed `libavcodec` through its VNC backend, left every
/// image with M22.15).
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn a_kiosk_carries_codecs_under_patent_pools_only_for_its_page_by_debian_s_own_records() {
    let index = Index::fetched(ARCHIVE, atomos_config::debian::RELEASE);
    let mut asked = vec![
        "depends",
        "--recurse",
        "--no-recommends",
        "--no-suggests",
        "--no-conflicts",
        "--no-breaks",
        "--no-replaces",
        "--no-enhances",
    ];
    asked.extend(atomos_modules::desktop::COMPOSITOR_PACKAGES);
    let needed = index.ask(&asked);
    let needed = String::from_utf8_lossy(&needed.stdout);
    let names: Vec<&str> = needed
        .lines()
        .filter(|line| !line.starts_with(' ') && !line.starts_with('<'))
        .collect();
    assert!(
        names.contains(&"libgl1-mesa-dri"),
        "the compositor's closure, as apt answers it: {names:?}"
    );
    let built_from = |name: &str| {
        let record = index.ask(&["show", "--no-all-versions", name]);
        let record = String::from_utf8_lossy(&record.stdout).into_owned();
        record
            .lines()
            .find_map(|line| line.strip_prefix("Source: "))
            .and_then(|source| source.split(' ').next())
            .unwrap_or(name)
            .to_owned()
    };
    let pooled: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| patent_pool(name, &built_from(name)).is_some())
        .collect();
    assert!(
        pooled.is_empty(),
        "the compositor needs what carries a codec under a patent pool, and \
         coherence/kiosk.rs lets an application's kiosk take it without consent: {pooled:?}"
    );
    assert_eq!(built_from("chromium"), "chromium");
    assert!(patent_pool("chromium", "chromium").is_some());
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

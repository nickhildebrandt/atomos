// SPDX-License-Identifier: Apache-2.0

//! What the apt module says to ask about Debian's archive (Q-079, Q-083).
//!
//! The engine fetches and checks; this holds what it is told to fetch and
//! check against: the image's own release and its updates and security
//! suites, every component's index for this architecture, and the keyring the
//! base image ships -- the one the sources file names, never one that arrived
//! with what it checks.

mod common;

use atomos_modulekit::module::Module as _;
use atomos_modulekit::rootfs::Entry;
use atomos_modules::apt::Apt;

#[test]
fn the_archive_is_the_images_release_its_updates_and_its_security_suite() {
    let mut image = common::image();
    image
        .put(
            "/usr/share/keyrings/debian-archive-keyring.pgp",
            Entry::file(b"the base image's keys".to_vec(), 0o644),
        )
        .expect("a keyring");
    let upstream = Apt.upstream(&image).expect("it installs from one");
    assert_eq!(
        upstream.source,
        "Debian's archive: trixie, trixie-updates and trixie-security, for amd64"
    );
    let archive = upstream.asking.expect("something to ask");
    assert_eq!(archive.keyring, b"the base image's keys");
    let urls: Vec<&str> = archive
        .releases
        .iter()
        .map(|release| release.url.as_str())
        .collect();
    assert_eq!(
        urls,
        [
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            "http://deb.debian.org/debian/dists/trixie-updates/InRelease",
            "http://deb.debian.org/debian-security/dists/trixie-security/InRelease",
        ]
    );
    for release in &archive.releases {
        assert_eq!(
            release.indexes,
            [
                "main/binary-amd64/Packages",
                "contrib/binary-amd64/Packages",
                "non-free/binary-amd64/Packages",
                "non-free-firmware/binary-amd64/Packages",
            ]
        );
    }
}

#[test]
fn an_image_that_cannot_say_what_to_trust_or_which_release_it_is_asks_nothing() {
    // No keyring: nothing to check the answer against, so nothing is asked.
    let upstream = Apt.upstream(&common::image()).expect("described");
    let why = upstream.asking.expect_err("no keyring");
    assert!(why.contains("debian-archive-keyring.pgp"), "{why}");

    // No release: the archive, unnamed, and why.
    let upstream = Apt
        .upstream(&atomos_modulekit::rootfs::Rootfs::new())
        .expect("described");
    assert_eq!(upstream.source, "Debian's archive");
    let why = upstream.asking.expect_err("no release");
    assert!(why.contains("VERSION_CODENAME"), "{why}");

    // Nor one whose release is no name a suite has: empty, or not as Debian
    // writes its codenames.
    for said in ["VERSION_CODENAME=\n", "VERSION_CODENAME=\"Trixie\"\n"] {
        let mut image = atomos_modulekit::rootfs::Rootfs::new();
        image
            .write("/usr/lib/os-release", said.as_bytes(), 0o644)
            .expect("written");
        let upstream = Apt.upstream(&image).expect("described");
        let why = upstream.asking.expect_err(said);
        assert!(why.contains("VERSION_CODENAME"), "{said}: {why}");
    }
}

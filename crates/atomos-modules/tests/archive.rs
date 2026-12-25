// SPDX-License-Identifier: Apache-2.0

//! What the apt module says to ask about Debian's archive (Q-079, Q-083).
//!
//! The engine fetches and checks; this holds what it is told to fetch and
//! check against: the one Debian release atomos builds, its updates and
//! security suites, every component's index for this architecture, and the
//! keyring atomos carries -- never one that arrived with what it checks, as
//! there is no base image to have brought one (Q-375).

use atomos_modulekit::module::Module as _;
use atomos_modules::apt::Apt;

/// Debian's archive keyring, as atomos carries it.
const KEYRING: &[u8] = include_bytes!("../data/debian-archive-keyring.pgp");

/// Verifies: REQ-SIGN-2. Technique: partition.
/// Oracle: specification (the keyring carried beside the package module, `data/`).
#[test]
fn the_archive_is_the_release_atomos_builds_its_updates_and_its_security_suite() {
    let upstream = Apt.upstream().expect("it installs from one");
    assert_eq!(
        upstream.source,
        "Debian's archive: trixie, trixie-updates and trixie-security, for amd64"
    );
    let archive = upstream.asking.expect("something to ask");
    assert_eq!(archive.keyring, KEYRING, "the keyring atomos carries");
    // Below the root of Debian's archives: the build machine's mirror, or
    // Debian's network, says where (roadmap M15.58).
    let paths: Vec<&str> = archive
        .releases
        .iter()
        .map(|release| release.path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "debian/dists/trixie/InRelease",
            "debian/dists/trixie-updates/InRelease",
            "debian-security/dists/trixie-security/InRelease",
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

// SPDX-License-Identifier: Apache-2.0

//! The record of a build (§13): what it says has to be what happened.
//!
//! The whole record is checked against a real build in the acceptance test,
//! where the image it names is the file that was written. These are the parts
//! that can be checked without one: which packages count as installed, and
//! what is said about the archive in each of the four cases.

use std::time::{Duration, UNIX_EPOCH};

use atomos_engine::index::Catalogue;
use atomos_engine::manifest::{self, Archive, Package};
use atomos_engine::upstream::{Asked, Named, ReleaseFile};
use atomos_modulekit::rootfs::Rootfs;

/// A `dpkg` database the way dpkg writes one: one paragraph per package,
/// continuation lines indented, and packages that are not installed any more
/// still listed.
const STATUS: &str = "\
Package: zlib1g
Status: install ok installed
Priority: required
Architecture: amd64
Multi-Arch: same
Version: 1:1.3.dfsg+really1.3.1-1+b1
Description: compression library - runtime
 zlib is a library implementing the deflate compression method found
 in gzip and PKZIP.

Package: tcpdump
Status: deinstall ok config-files
Architecture: amd64
Version: 4.99.5-2

Package: base-files
Status: install ok installed
Essential: yes
Architecture: amd64
Version: 13.8+deb13u1

Package: half-written
Status: install ok installed
Architecture: all
";

fn image_with(status: &str) -> Rootfs {
    let mut image = Rootfs::new();
    image
        .write("/var/lib/dpkg/status", status.as_bytes(), 0o644)
        .expect("written");
    image
}

#[test]
fn what_dpkg_says_is_installed_is_what_the_record_lists() {
    let packages = manifest::installed(&image_with(STATUS), &Catalogue::default());
    assert_eq!(
        packages,
        [
            Package {
                name: "base-files".to_owned(),
                version: "13.8+deb13u1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                url: None,
            },
            Package {
                name: "zlib1g".to_owned(),
                version: "1:1.3.dfsg+really1.3.1-1+b1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                url: None,
            },
        ],
        "installed ones only, by name: not what was removed and left its configuration, and \
         not a paragraph without a version"
    );
}

#[test]
fn an_image_without_dpkg_has_no_packages_to_record() {
    assert_eq!(
        manifest::installed(&Rootfs::new(), &Catalogue::default()),
        Vec::<Package>::new()
    );
}

#[test]
fn what_the_base_image_brought_at_another_version_is_recorded_as_upgraded() {
    // The base image's: zlib1g and base-files, and what is no package --
    // removed, with its configuration left -- or none whole.
    let base = manifest::versions(&image_with(STATUS));
    assert_eq!(base.len(), 2, "{base:?}");
    // The image the steps left: zlib1g at the archive's version, base-files
    // as it was, tcpdump newly installed, and a package of the base image's
    // gone.
    let image = image_with(
        "Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\n\
         Version: 1:1.3.dfsg+really1.3.1-1+b2\n\n\
         Package: tcpdump\nStatus: install ok installed\nArchitecture: amd64\n\
         Version: 4.99.5-2\n",
    );
    assert_eq!(
        manifest::upgraded(&base, &image),
        [manifest::Upgraded {
            name: "zlib1g".to_owned(),
            architecture: "amd64".to_owned(),
            from: "1:1.3.dfsg+really1.3.1-1+b1".to_owned(),
            to: "1:1.3.dfsg+really1.3.1-1+b2".to_owned(),
        }],
        "the base's at another version alone: not what is new, nor what was as it came, nor \
         what is gone"
    );
    // An image whose steps upgraded nothing, and one with no dpkg at all.
    let none = Vec::<manifest::Upgraded>::new();
    assert_eq!(manifest::upgraded(&base, &image_with(STATUS)), none);
    assert_eq!(
        manifest::upgraded(&manifest::versions(&Rootfs::new()), &image),
        none
    );
}

#[test]
fn the_archive_is_recorded_as_the_build_knew_it() {
    assert_eq!(
        Archive::of(&Asked::Nothing),
        None,
        "nothing installed, nothing to say"
    );

    let answered = Archive::of(&Asked::Answered {
        source: "the archive".to_owned(),
        state: [0xab; 32],
        releases: releases(None),
    })
    .expect("recorded");
    assert!(answered.answered);
    // The moment the build stamped (Q-277), as the archive's answer said it:
    // trixie's own, not the security suite's later one.
    assert_eq!(answered.epoch, Some(1_791_360_562));
    assert_eq!(answered.state.as_deref(), Some("ab".repeat(32).as_str()));
    assert_eq!(answered.as_of, None);
    assert_eq!(
        answered.releases,
        releases(None),
        "every input of the state"
    );

    // A build from a record: an answer, from where it was taken.
    let taken = Some("https://snapshot.debian.org/archive/debian/20261007T090000Z".to_owned());
    let recorded = Archive::of(&Asked::Recorded {
        source: "the archive".to_owned(),
        state: [0xab; 32],
        releases: releases(taken.as_deref()),
    })
    .expect("recorded");
    assert!(recorded.answered);
    assert_eq!(recorded.epoch, Some(1_791_360_562));
    assert_eq!(recorded.releases[0].snapshot, taken);
    let written = serde_json::to_string(&recorded).expect("JSON");
    assert!(
        written.contains("\"snapshot\":\"https://snapshot.debian.org/"),
        "{written}"
    );
    assert!(
        !serde_json::to_string(&answered)
            .expect("JSON")
            .contains("snapshot"),
        "said only where there is one"
    );

    let remembered = Archive::of(&Asked::Remembered {
        source: "the archive".to_owned(),
        state: [0xab; 32],
        releases: Vec::new(),
        // 2024-02-29 12:00 UTC.
        since: UNIX_EPOCH + Duration::from_hours(474_780),
        why: "offline".to_owned(),
    })
    .expect("recorded");
    assert!(
        !remembered.answered,
        "an answer from before is not this build's"
    );
    assert_eq!(remembered.as_of.as_deref(), Some("2024-02-29T12:00:00Z"));

    let unknown = Archive::of(&Asked::Unknown {
        source: "the archive".to_owned(),
        why: "offline".to_owned(),
    })
    .expect("recorded");
    assert!(!unknown.answered);
    assert_eq!(unknown.state, None);
    assert_eq!(unknown.releases, Vec::new());
}

/// trixie's release file and trixie-security's, as a build verified them.
fn releases(snapshot: Option<&str>) -> Vec<ReleaseFile> {
    let release = |url: &str, date| ReleaseFile {
        url: url.to_owned(),
        date,
        indexes: vec![Named {
            path: "main/binary-amd64/Packages".to_owned(),
            sha256: None,
            size: None,
        }],
        snapshot: snapshot.map(str::to_owned),
    };
    vec![
        release(
            "http://deb.debian.org/debian/dists/trixie/InRelease",
            1_791_360_562,
        ),
        release(
            "http://deb.debian.org/debian-security/dists/trixie-security/InRelease",
            1_791_400_000,
        ),
    ]
}

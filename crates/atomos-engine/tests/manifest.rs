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
use atomos_engine::upstream::Asked;
use atomos_modulekit::Rootfs;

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
fn the_archive_is_recorded_as_the_build_knew_it() {
    assert_eq!(
        Archive::of(&Asked::Nothing),
        None,
        "nothing installed, nothing to say"
    );

    let answered = Archive::of(&Asked::Answered {
        source: "the archive".to_owned(),
        state: [0xab; 32],
        epoch: Some(1_791_360_562),
    })
    .expect("recorded");
    assert!(answered.answered);
    // The moment the build stamped (Q-277), as the archive's answer said it.
    assert_eq!(answered.epoch, Some(1_791_360_562));
    assert_eq!(answered.state.as_deref(), Some("ab".repeat(32).as_str()));
    assert_eq!(answered.as_of, None);

    let remembered = Archive::of(&Asked::Remembered {
        source: "the archive".to_owned(),
        state: [0xab; 32],
        epoch: None,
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
}

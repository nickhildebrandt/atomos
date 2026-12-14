// SPDX-License-Identifier: Apache-2.0

//! The record of a build (§13): what it says has to be what happened.
//!
//! The whole record is checked against a real build in the acceptance test,
//! where the image it names is the file that was written. These are the parts
//! that can be checked without one: which packages count as installed, and
//! what is said about the archive in each of the four cases.

use std::time::{Duration, UNIX_EPOCH};

use atomos_engine::index::Catalogue;
use atomos_engine::manifest::{self, Archive, Package, Source};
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
Source: zlib (1:1.3.dfsg+really1.3.1-1)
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

Package: linux-image-6.12.57+deb13-amd64
Status: install ok installed
Architecture: amd64
Source: linux-signed-amd64 (6.12.57+deb13u1)
Version: 6.12.57-1
Built-Using: linux (= 6.12.57-1), dkms, broken (>= 1), (= 2)

Package: caddy
Status: install ok installed
Architecture: amd64
Version: 2.6.2-12
Static-Built-Using: golang-1.24 (= 1.24.4-1),
 golang-github-quic-go-quic-go (= 0.48.2-1)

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
    let packages = manifest::installed(&image_with(STATUS), &Catalogue::default(), &[]);
    assert_eq!(
        packages,
        [
            Package {
                name: "base-files".to_owned(),
                version: "13.8+deb13u1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                url: None,
                built_from: None,
                source: Some(source("base-files", "13.8+deb13u1")),
                built_using: Vec::new(),
                static_built_using: Vec::new(),
            },
            Package {
                name: "caddy".to_owned(),
                version: "2.6.2-12".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                url: None,
                built_from: None,
                source: Some(source("caddy", "2.6.2-12")),
                built_using: Vec::new(),
                static_built_using: vec![
                    source("golang-1.24", "1.24.4-1"),
                    source("golang-github-quic-go-quic-go", "0.48.2-1"),
                ],
            },
            Package {
                name: "linux-image-6.12.57+deb13-amd64".to_owned(),
                version: "6.12.57-1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                url: None,
                built_from: None,
                source: Some(source("linux-signed-amd64", "6.12.57+deb13u1")),
                built_using: vec![source("linux", "6.12.57-1")],
                static_built_using: Vec::new(),
            },
            Package {
                name: "zlib1g".to_owned(),
                version: "1:1.3.dfsg+really1.3.1-1+b1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                url: None,
                built_from: None,
                source: Some(source("zlib", "1:1.3.dfsg+really1.3.1-1")),
                built_using: Vec::new(),
                static_built_using: Vec::new(),
            },
        ],
        "installed ones only, by name: not what was removed and left its configuration, and \
         not a paragraph without a version; each with its source -- the package itself \
         where none is named, and a binNMU's at its own version -- and what it was built \
         using -- and linked statically, over the lines its field is folded on -- at the \
         one version a part names"
    );
}

/// A source package, as the record names one.
fn source(name: &str, version: &str) -> Source {
    Source {
        name: name.to_owned(),
        version: version.to_owned(),
    }
}

#[test]
fn a_package_atomos_built_is_recorded_by_its_file_and_the_source_it_was_built_from() {
    // Q-084: no index names atomos-openzfs, so the step that installed it
    // noted the SHA-256 of the file dpkg installed and the release it was
    // built from -- which the record names it by, with no address in an
    // archive; a package nothing names stays without a checksum, and a
    // note of a package dpkg does not hold, or of another version, names
    // nothing.
    use atomos_modulekit::packages::Built;
    let status = format!(
        "{STATUS}\nPackage: atomos-openzfs\nStatus: install ok installed\nArchitecture: \
         amd64\nVersion: 2.4.5\n"
    );
    let image = image_with(&status);
    let source = "https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz";
    let noted = |name: &str, version: &str| Built {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: "amd64".to_owned(),
        sha256: "ab".repeat(32),
        source: source.to_owned(),
    };
    let built = [
        noted("atomos-openzfs", "2.4.4"),
        noted("atomos-openzfs", "2.4.5"),
        noted("absent", "1"),
    ];
    let packages = manifest::installed(&image, &Catalogue::default(), &built);
    assert_eq!(
        packages.first(),
        Some(&Package {
            name: "atomos-openzfs".to_owned(),
            version: "2.4.5".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: Some("ab".repeat(32)),
            url: None,
            built_from: Some(source.to_owned()),
            source: Some(manifest::Source {
                name: "atomos-openzfs".to_owned(),
                version: "2.4.5".to_owned(),
            }),
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        })
    );
    assert!(
        packages[1..]
            .iter()
            .all(|package| package.sha256.is_none() && package.built_from.is_none()),
        "{packages:?}"
    );
    // Said in the record as `built_from`, and only where there is one.
    let json = |package: &Package| serde_json::to_value(package).expect("serialised");
    assert_eq!(json(&packages[0])["built_from"], source);
    assert!(json(&packages[1]).get("built_from").is_none());
    let read: Package =
        serde_json::from_value(json(&packages[1])).expect("a record without one reads");
    assert_eq!(read, packages[1]);
}

#[test]
fn an_image_without_dpkg_has_no_packages_to_record() {
    assert_eq!(
        manifest::installed(&Rootfs::new(), &Catalogue::default(), &[]),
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

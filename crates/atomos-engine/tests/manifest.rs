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
Built-Using: linux (= 6.12.57-1), dkms, broken (>= 1)

Package: containerd
Status: install ok installed
Architecture: amd64
Version: 1.7.24-1
Static-Built-Using: golang-1.24 (= 1.24.4-1),
 golang-google-grpc (= 1.64.0-1)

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
    let packages = manifest::installed(&image_with(STATUS), &Catalogue::default(), &[])
        .expect("a database that reads");
    assert_eq!(
        packages,
        [
            Package {
                name: "base-files".to_owned(),
                version: "13.8+deb13u1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                path: None,
                built_from: None,
                source: Some(source("base-files", "13.8+deb13u1")),
                built_using: Vec::new(),
                static_built_using: Vec::new(),
            },
            Package {
                name: "containerd".to_owned(),
                version: "1.7.24-1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                path: None,
                built_from: None,
                source: Some(source("containerd", "1.7.24-1")),
                built_using: Vec::new(),
                static_built_using: vec![
                    source("golang-1.24", "1.24.4-1"),
                    source("golang-google-grpc", "1.64.0-1"),
                ],
            },
            Package {
                name: "linux-image-6.12.57+deb13-amd64".to_owned(),
                version: "6.12.57-1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                path: None,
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
                path: None,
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
    let packages =
        manifest::installed(&image, &Catalogue::default(), &built).expect("a database that reads");
    assert_eq!(
        packages.first(),
        Some(&Package {
            name: "atomos-openzfs".to_owned(),
            version: "2.4.5".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: Some("ab".repeat(32)),
            path: None,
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
    let json = |package: &Package| atomos_json::to_value(package).expect("serialised");
    assert_eq!(json(&packages[0])["built_from"], source);
    assert!(json(&packages[1]).get("built_from").is_none());
    let read: Package =
        atomos_json::from_value(json(&packages[1])).expect("a record without one reads");
    assert_eq!(read, packages[1]);
}

/// Technique: each state dpkg(1) names as an equivalence class; oracle:
/// dpkg(1), by which a package half-configured or with its triggers pending
/// has its files in the image. The reader before decision 0273 recorded
/// only a status ending in `installed`, and an image carried what its
/// record did not list.
#[test]
fn every_package_whose_files_the_image_carries_is_recorded() {
    for (state, recorded) in [
        ("installed", true),
        ("triggers-pending", true),
        ("triggers-awaited", true),
        ("half-configured", true),
        ("unpacked", true),
        ("half-installed", true),
        ("config-files", false),
        ("not-installed", false),
    ] {
        let status =
            format!("Package: tool\nStatus: install ok {state}\nArchitecture: amd64\nVersion: 1\n");
        let packages = manifest::installed(&image_with(&status), &Catalogue::default(), &[])
            .expect("a database that reads");
        assert_eq!(!packages.is_empty(), recorded, "{state}");
        assert_eq!(
            manifest::versions(&image_with(&status)).map(|versions| versions.len()),
            Ok(usize::from(recorded)),
            "{state}"
        );
    }
    assert!(manifest::installed(&image_with("nothing\n"), &Catalogue::default(), &[]).is_err());
}

/// Technique: invalid inputs at the reader's boundary; oracle: Debian
/// Policy 5.6.1, which writes `Source` as a source package's name and, in
/// parentheses, its version. The reader before decision 0273 split the
/// field at its parenthesis, and wrote a name Policy forbids into the
/// record.
#[test]
fn a_source_that_names_no_source_package_is_refused() {
    for field in ["Busybox", "busybox (1:1.37.0-6"] {
        let status = format!(
            "Package: tool\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\
             Source: {field}\n"
        );
        let refused = manifest::installed(&image_with(&status), &Catalogue::default(), &[])
            .expect_err("a source that does not read");
        let said = atomos_error::said(&refused);
        assert!(said.contains("tool: its Source does not read"), "{said}");
    }
}

/// Technique: an invalid input at the reader's boundary; oracle: Debian
/// Policy 7.8, which writes `Built-Using` as relationships are written. The
/// reader before decision 0273 passed over a part it could not read, and
/// the record named less than the package was built with.
#[test]
fn a_built_using_that_is_no_list_of_relationships_is_refused() {
    for field in ["Built-Using", "Static-Built-Using"] {
        let status = format!(
            "Package: tool\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\
             {field}: linux (= 1), (= 2)\n"
        );
        let refused = manifest::installed(&image_with(&status), &Catalogue::default(), &[])
            .expect_err("a field that does not read");
        let said = atomos_error::said(&refused);
        assert!(said.contains(field), "{said}");
    }
}

#[test]
fn an_image_without_dpkg_has_no_packages_to_record() {
    assert_eq!(
        manifest::installed(&Rootfs::new(), &Catalogue::default(), &[]),
        Ok(Vec::<Package>::new())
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
    let written = atomos_json::to_string(&recorded).expect("JSON");
    assert!(
        written.contains("\"snapshot\":\"https://snapshot.debian.org/"),
        "{written}"
    );
    assert!(
        !atomos_json::to_string(&answered)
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
    let release = |path: &str, date| ReleaseFile {
        path: path.to_owned(),
        date,
        indexes: vec![Named {
            path: "main/binary-amd64/Packages".to_owned(),
            sha256: None,
            size: None,
        }],
        snapshot: snapshot.map(str::to_owned),
    };
    vec![
        release("debian/dists/trixie/InRelease", 1_791_360_562),
        release(
            "debian-security/dists/trixie-security/InRelease",
            1_791_400_000,
        ),
    ]
}

/// The reference project's font (`docs/schema/reference/fonts/`), byte for
/// byte: Liberation Mono, under the SIL Open Font License 1.1.
fn reference_font() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/schema/reference/fonts/LiberationMono-Regular.ttf"
    ))
    .expect("the reference's font")
}

/// A desktop session for Ada with one font of the project's, under `licence`
/// and named `embedding`.
fn with_a_font(licence: &str, embedding: &str) -> atomos_config::schema::Config {
    atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        &format!(
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n  fonts:\n    - file: fonts/Mono.ttf\n      licence: {licence}\n      \
             embedding: {embedding}\n"
        ),
    )
    .unwrap_or_else(|error| panic!("it reads: {}", atomos_error::said(&error)))
}

/// Verifies: REQ-IMAGE-361. Technique: partition. Oracle: reference (the
/// reference font's SHA-256, `sha256sum`'s, and its own `name` table).
#[test]
fn the_record_names_each_font_of_the_project_s_as_the_finished_image_holds_it() {
    let program = reference_font();
    let mut image = Rootfs::new();
    image
        .write("/usr/share/fonts/project/Mono.ttf", &program, 0o644)
        .expect("written");
    let fonts = manifest::fonts(&with_a_font("OFL-1.1 OR MIT", "installable"), &image)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        fonts,
        [manifest::Font {
            path: "/usr/share/fonts/project/Mono.ttf".to_owned(),
            file: "fonts/Mono.ttf".to_owned(),
            sha256: "f2b83c763e8afd21709333370bed4774337fae82267937e2b5aea7e2fbd922c1".to_owned(),
            licence: "OFL-1.1 OR MIT".to_owned(),
            embedding: "installable",
            faces: vec![manifest::FontFace {
                family: "Liberation Mono".to_owned(),
                style: "Regular".to_owned(),
                whole_only: false,
                bitmaps_only: false,
            }],
        }]
    );
    // A machine without one has none to record.
    let plain = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    assert_eq!(
        manifest::fonts(&plain, &image).expect("none"),
        Vec::<manifest::Font>::new()
    );
}

/// Verifies: REQ-IMAGE-361. Technique: partition. Oracle: specification.
#[test]
fn a_font_the_finished_image_does_not_hold_as_laid_is_refused() {
    let config = with_a_font("OFL-1.1", "installable");
    let said =
        |image: &Rootfs| atomos_error::said(&manifest::fonts(&config, image).expect_err("refused"));
    let missing = said(&Rootfs::new());
    assert!(
        missing.starts_with(
            "the project's font /usr/share/fonts/project/Mono.ttf is not in the finished image"
        ),
        "{missing}"
    );
    let mut directory = Rootfs::new();
    directory
        .directory(
            "/usr/share/fonts/project/Mono.ttf",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("made");
    assert!(said(&directory).contains("is not in the finished image"));
    let mut other = Rootfs::new();
    other
        .write("/usr/share/fonts/project/Mono.ttf", b"no font", 0o644)
        .expect("written");
    let unread = said(&other);
    assert!(
        unread.starts_with(
            "the project's font /usr/share/fonts/project/Mono.ttf, as the finished image holds \
             it: the file is no TrueType or OpenType font"
        ),
        "{unread}"
    );
    // Read, but stating another right than its entry names.
    let mut font = Rootfs::new();
    font.write(
        "/usr/share/fonts/project/Mono.ttf",
        &reference_font(),
        0o644,
    )
    .expect("written");
    let stated = atomos_error::said(
        &manifest::fonts(&with_a_font("OFL-1.1", "editable"), &font).expect_err("refused"),
    );
    assert!(
        stated.contains("states the embedding right installable in its OS/2 table"),
        "{stated}"
    );
}

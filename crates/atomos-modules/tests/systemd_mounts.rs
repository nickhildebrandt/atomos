// SPDX-License-Identifier: Apache-2.0

//! A mount the unit module writes (Q-061): named as systemd names its path,
//! its filesystem's type left to the kernel where none is named, refused
//! whole where it cannot be said or written, and verified by systemd under
//! the name it insists on.

mod common;

use atomos_config::schema::mounts::escaped_path;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Mount};

use common::units::{BUILDER, mount_at};

/// Paths whose unit names are not their paths with the slashes changed.
const AWKWARD_PATHS: &[&str] = &[
    "/srv",
    "/var/lib/private/metrics",
    "/srv/my-data",
    "/srv/.hidden/x",
    "/srv/a b",
    "/srv/caf\u{e9}",
    "/srv/x:y_z.1",
];

#[test]
fn a_mount_is_named_as_systemd_names_its_path_and_where_matches_it() {
    for (path, name, normal) in [
        ("/srv", "srv", "/srv"),
        ("/srv/my-data", "srv-my\\x2ddata", "/srv/my-data"),
        ("/.hidden", "\\x2ehidden", "/.hidden"),
        ("/srv/.hidden/x", "srv-.hidden-x", "/srv/.hidden/x"),
        ("/srv//data/./", "srv-data", "/srv/data"),
        ("/srv/caf\u{e9}", "srv-caf\\xc3\\xa9", "/srv/caf\u{e9}"),
    ] {
        assert_eq!(escaped_path(path), name, "{path}");
        let mut rootfs = Rootfs::new();
        systemd::mount(&mut rootfs, BUILDER, &mount_at(path))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unit = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{name}.mount"))
                .unwrap_or_else(|| panic!("{path} is written as {name}.mount"))
                .to_vec(),
        )
        .expect("text");
        assert!(unit.contains(&format!("\nWhere={normal}\n")), "{unit}");
    }
    assert_eq!(escaped_path("/"), "-");
}

#[test]
fn a_filesystem_of_no_named_type_is_left_to_the_kernel_to_find_out() {
    let mut rootfs = Rootfs::new();
    systemd::mount(
        &mut rootfs,
        BUILDER,
        &Mount {
            what: "/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b".to_owned(),
            path: "/srv/cache".to_owned(),
            kind: String::new(),
            options: Vec::new(),
            because: "The filesystem by its UUID".to_owned(),
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unit = String::from_utf8(
        rootfs
            .read("/etc/systemd/system/srv-cache.mount")
            .expect("written")
            .to_vec(),
    )
    .expect("text");
    assert!(!unit.contains("Type="), "{unit}");
    assert!(
        unit.contains("Where=/srv/cache\nOptions=nodev,nosuid\n"),
        "{unit}"
    );
}

#[test]
fn a_mount_that_cannot_be_said_is_refused_and_nothing_is_written() {
    let with_options = |options: &[&str]| Mount {
        options: options.iter().map(|&option| option.to_owned()).collect(),
        ..mount_at("/srv")
    };
    for (mount, why) in [
        (mount_at("srv"), "not an absolute path"),
        (
            Mount {
                what: "tmpfs".to_owned(),
                ..mount_at("/srv")
            },
            "is not a device",
        ),
        (mount_at("/srv/../etc"), "not an absolute path"),
        (mount_at("/srv/100%"), "cannot be one line of a unit"),
        (mount_at("/srv/a\nb"), "cannot be one line of a unit"),
        // Trimmed, the first would name another path than its unit's; the
        // second would take the next line into `Where=`.
        (mount_at("/srv/data "), "cannot be one line of a unit"),
        (mount_at("/srv/data\\"), "cannot be one line of a unit"),
        (with_options(&["subvol=/a,ro"]), "is not one mount option"),
        (with_options(&["subvol=/a b"]), "is not one mount option"),
        (with_options(&[""]), "is not one mount option"),
    ] {
        let mut rootfs = Rootfs::new();
        let said = systemd::mount(&mut rootfs, BUILDER, &mount)
            .expect_err(why)
            .to_string();
        assert!(said.contains(why), "{said}");
        assert!(rootfs.is_empty(), "nothing written for {:?}", mount.path);
    }
}

#[test]
fn a_mount_that_cannot_be_written_says_which() {
    // A tree where the unit, or the device's drop-in, would go is taken by
    // something else: the refusal names it rather than a mount half written.
    for taken in [
        "/etc/systemd/system/srv.mount/",
        "/etc/systemd/system/dev-disk-by\\x2dlabel-system.device.d",
    ] {
        let mut rootfs = Rootfs::new();
        if let Some(directory) = taken.strip_suffix('/') {
            rootfs
                .directory(directory, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
                .expect("a directory in the way");
        } else {
            rootfs
                .write(taken, b"in the way", 0o644)
                .expect("a file in the way");
        }
        let said = systemd::mount(&mut rootfs, BUILDER, &mount_at("/srv"))
            .expect_err(taken)
            .to_string();
        assert!(said.contains("writing"), "{taken}: {said}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd-escape and systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_mount_under_the_name_it_insists_on() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-mounts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let at = temporary.path();
    for path in AWKWARD_PATHS {
        let escaped = atomos_testkit::run::pinned("systemd-escape")
            .args(["--path", "--suffix=mount", "--", path])
            .output()
            .expect("unshare runs");
        let name = String::from_utf8(escaped.stdout)
            .expect("text")
            .trim()
            .to_owned();
        assert_eq!(format!("{}.mount", escaped_path(path)), name, "{path}");

        // `systemd-analyze verify` cannot process a file whose name holds a
        // colon at all, which a unit's name may; the name is held to
        // systemd-escape's above either way.
        if name.contains(':') {
            continue;
        }
        let mut rootfs = Rootfs::new();
        systemd::mount(&mut rootfs, BUILDER, &mount_at(path))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = at.join(&name);
        std::fs::write(
            &file,
            rootfs
                .read(&format!("/etc/systemd/system/{name}"))
                .expect("the unit"),
        )
        .expect("written");
        let argv = atomos_testkit::systemd::verify(&[&file]);
        let verified = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("unshare runs");
        assert!(
            verified.status.success(),
            "{path}: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
    }
    // And one found by its UUID, of no named type.
    let mut rootfs = Rootfs::new();
    let mut found = mount_at("/srv/cache");
    found.what = "/dev/disk/by-uuid/0e5c1d2b-9a7f-4e63-8a1b-2c3d4e5f6a7b".to_owned();
    found.kind = String::new();
    found.options = Vec::new();
    systemd::mount(&mut rootfs, BUILDER, &found)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = at.join("srv-cache.mount");
    std::fs::write(
        &file,
        rootfs
            .read("/etc/systemd/system/srv-cache.mount")
            .expect("the unit"),
    )
    .expect("written");
    let argv = atomos_testkit::systemd::verify(&[&file]);
    let verified = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("unshare runs");
    assert!(
        verified.status.success(),
        "by UUID: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

// SPDX-License-Identifier: Apache-2.0

//! What a finished image's firmware must be: each file under
//! `/usr/lib/firmware` the kernel step's record's or a package's, never
//! both, held to the record by what it reaches (roadmap M24.15) -- the
//! audit's check of the firmware, beside `audit.rs`'s checks of what an
//! image must not contain.

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};

/// A finished tree of firmware: `files` and `links` under
/// `/usr/lib/firmware`, the kernel step's record naming `recorded` with the
/// SHA-256 of `recorded_bytes`, dpkg's list of a package naming `listed`,
/// and `update-alternatives`' record of `regulatory.db`.
fn firmware(
    files: &[(&str, &[u8])],
    links: &[(&str, &str)],
    recorded: &[(&str, &[u8])],
    listed: &[&str],
) -> Rootfs {
    use std::fmt::Write as _;

    let mut image = Rootfs::new();
    // `/lib` is `/usr/lib`, as on every merged Debian.
    image.link("/lib", "usr/lib").expect("/lib");
    for (path, bytes) in files {
        image
            .write(&format!("/usr/lib/firmware/{path}"), bytes, 0o644)
            .expect("a file");
    }
    for (path, target) in links {
        image
            .link(&format!("/usr/lib/firmware/{path}"), target)
            .expect("a link");
    }
    let mut record = String::new();
    for (path, bytes) in recorded {
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
        let _ = writeln!(record, "{sha256}  /usr/lib/firmware/{path}");
    }
    image
        .write(
            atomos_config::expectations::FIRMWARE_RECORD,
            record.as_bytes(),
            0o644,
        )
        .expect("the record");
    let list = listed.join("\n");
    image
        .write(
            "/var/lib/dpkg/info/wireless-regdb.list",
            list.as_bytes(),
            0o644,
        )
        .expect("a list");
    image
        .write(
            "/var/lib/dpkg/alternatives/regulatory.db",
            b"auto\n/lib/firmware/regulatory.db\nregulatory.db.p7s\n\
              /lib/firmware/regulatory.db.p7s\n\n/lib/firmware/regulatory.db-debian\n100\n\
              /lib/firmware/regulatory.db.p7s-debian\n",
            0o644,
        )
        .expect("the alternatives");
    image
}

/// Requirement: every firmware file of the finished image has one owner --
/// the kernel step's record, with the bytes it laid, or a package, by
/// dpkg's list or its alternatives -- so that every one is claimed on the
/// running machine (roadmap M24.15; the addendum of archreview-r33: one
/// closure, laid and claimed from the same list). Technique: equivalence
/// partitioning -- the record's file and its link, a link to a directory
/// of the firmware's, a package's file by its `/lib` and its `/usr/lib`
/// path and through a link to a directory, the alternatives' two links --
/// and fault injection: a file of nobody's, a link to a directory outside
/// the firmware's, a dangling link, a file of both, named with the list
/// that owns it, and one of the record's with other bytes. Oracle: the
/// rule's words;
/// the alternatives as `wireless-regdb` 2026.09.03-1~deb13u1's postinst
/// makes them (`update-alternatives --install /lib/firmware/regulatory.db
/// ... --slave /lib/firmware/regulatory.db.p7s ...`), read on a build VM.
#[test]
fn every_firmware_file_is_the_record_s_or_a_package_s_and_never_both() {
    let files: &[(&str, &[u8])] = &[
        ("e1000e/a.bin", b"a"),
        ("intel/sof/intel-signed/x.ri", b"sof"),
        ("regulatory.db-debian", b"db"),
        ("regulatory.db.p7s-debian", b"p7s"),
        ("nvidia/ad102/gsp/x.bin", b"gsp"),
    ];
    let links: &[(&str, &str)] = &[
        ("e1000e/b.bin", "a.bin"),
        ("intel/sof-ace", "sof"),
        ("nvidia/ad103", "ad102"),
        ("regulatory.db", "/etc/alternatives/regulatory.db"),
        ("regulatory.db.p7s", "/etc/alternatives/regulatory.db.p7s"),
    ];
    let recorded: &[(&str, &[u8])] = &[
        ("e1000e/a.bin", b"a"),
        ("e1000e/b.bin", b"a"),
        ("intel/sof/intel-signed/x.ri", b"sof"),
    ];
    let listed = [
        "/.",
        "/usr/lib/firmware",
        "/usr/lib/firmware/regulatory.db-debian",
        "/lib/firmware/regulatory.db.p7s-debian",
        // A package's file named through a link to a directory: the image
        // keys it below the link's target.
        "/usr/lib/firmware/nvidia/ad103/gsp/x.bin",
    ];
    let image = firmware(files, links, recorded, &listed);
    audit::every_firmware_file_has_one_owner(&image).expect("every file has one owner");
    audit::fit_to_ship(&image).expect("fit to ship");

    let refused = |image: &Rootfs| match audit::every_firmware_file_has_one_owner(image) {
        Err(audit::Carries::Firmware { path, why }) => (path, why),
        other => panic!("not refused: {other:?}"),
    };
    // A file nobody laid.
    let mut more = files.to_vec();
    more.push(("stray.bin", b"stray"));
    let (path, why) = refused(&firmware(&more, links, recorded, &listed));
    assert_eq!(path, "/usr/lib/firmware/stray.bin");
    assert!(why.contains("neither"), "{why}");
    // A link nobody laid to a directory outside the firmware's, whose
    // files the kernel would load with no claim on them.
    let mut outside = firmware(files, links, recorded, &listed);
    outside
        .write("/var/lib/fw/x.bin", b"x", 0o644)
        .expect("a file");
    outside
        .link("/usr/lib/firmware/updates", "/var/lib/fw")
        .expect("a link");
    let (path, why) = refused(&outside);
    assert_eq!(path, "/usr/lib/firmware/updates");
    assert!(why.contains("neither"), "{why}");
    // A dangling link nobody laid.
    let mut dangling = links.to_vec();
    dangling.push(("gone.bin", "nowhere.bin"));
    let (path, _) = refused(&firmware(files, &dangling, recorded, &listed));
    assert_eq!(path, "/usr/lib/firmware/gone.bin");
    // A file of the record's that a package installed too.
    let mut both = listed.to_vec();
    both.push("/lib/firmware/e1000e/a.bin");
    let (path, why) = refused(&firmware(files, links, recorded, &both));
    assert_eq!(path, "/usr/lib/firmware/e1000e/a.bin");
    assert!(
        why.contains("(/var/lib/dpkg/info/wireless-regdb.list): two owners"),
        "{why}"
    );
    // The record's file with other bytes, and its link with them.
    let changed: &[(&str, &[u8])] = &[
        ("e1000e/a.bin", b"a"),
        ("e1000e/b.bin", b"other"),
        ("intel/sof/intel-signed/x.ri", b"sof"),
    ];
    let (path, why) = refused(&firmware(files, links, changed, &listed));
    assert_eq!(path, "/usr/lib/firmware/e1000e/b.bin");
    assert!(
        why.contains("not what the firmware's record names"),
        "{why}"
    );
    // And through the audit of the finished image, said whole.
    let why = audit::fit_to_ship(&firmware(&more, links, recorded, &listed))
        .map_err(|error| atomos_error::said(&error))
        .expect_err("refused");
    assert!(
        why.contains(
            "\"/usr/lib/firmware/stray.bin\" in the finished image is under the firmware's \
             directory"
        ),
        "{why}"
    );
}

/// Requirement: a firmware path is held to the record by what it reaches as
/// the kernel's loader reaches it -- another name of a file, a link through
/// `..` -- and a path that reaches no file, by a link to a directory, out
/// of the root or round a loop, has no bytes the record could name
/// (roadmap M24.15). Technique: boundary values of the path walk, and
/// fault injection: a record that is no file, and a link among dpkg's
/// lists. Oracle: the rule's words; `path_resolution(7)`.
#[test]
fn a_firmware_path_is_held_to_its_record_by_what_it_reaches() {
    let files: &[(&str, &[u8])] = &[("e1000e/a.bin", b"a"), ("d/f.bin", b"f")];
    let recorded: &[(&str, &[u8])] = &[
        ("e1000e/a.bin", b"a"),
        ("d/f.bin", b"f"),
        ("e1000e/hard.bin", b"a"),
        ("e1000e/up.bin", b"a"),
    ];
    let mut image = firmware(
        files,
        &[("e1000e/up.bin", "../e1000e/a.bin")],
        recorded,
        &[],
    );
    image
        .put(
            "/usr/lib/firmware/e1000e/hard.bin",
            Entry {
                content: Content::HardLink("usr/lib/firmware/e1000e/a.bin".to_owned()),
                mode: 0o644,
                owner: Owner::ROOT,
                xattrs: std::collections::BTreeMap::new(),
            },
        )
        .expect("another name");
    // A link among dpkg's lists is no list.
    image
        .link("/var/lib/dpkg/info/linked.list", "wireless-regdb.list")
        .expect("a link");
    audit::every_firmware_file_has_one_owner(&image).expect("each reaches its recorded bytes");

    let refused = |image: &Rootfs| match audit::every_firmware_file_has_one_owner(image) {
        Err(audit::Carries::Firmware { path, why }) => (path, why),
        other => panic!("not refused: {other:?}"),
    };
    // A recorded path that reaches a directory, one that leaves the root,
    // and one round a loop: no bytes to hold to the record.
    for (link, target) in [
        ("e1000e/dir.bin", "../d"),
        ("e1000e/out.bin", "../../../../../../x"),
        ("e1000e/loop.bin", "loop.bin"),
    ] {
        let mut record = recorded.to_vec();
        record.push((link, b"a".as_slice()));
        let image = firmware(files, &[(link, target)], &record, &[]);
        let (path, why) = refused(&image);
        assert_eq!(path, format!("/usr/lib/firmware/{link}"));
        assert!(why.contains("reaches no file"), "{why}");
    }
    // A record that is no file names nothing: every file is then nobody's.
    let mut unrecorded = firmware(files, &[], &[], &[]);
    unrecorded
        .remove(atomos_config::expectations::FIRMWARE_RECORD)
        .expect("removed");
    unrecorded
        .link(atomos_config::expectations::FIRMWARE_RECORD, "elsewhere")
        .expect("a link");
    let (path, why) = refused(&unrecorded);
    assert_eq!(path, "/usr/lib/firmware/d/f.bin");
    assert!(why.contains("neither"), "{why}");
}

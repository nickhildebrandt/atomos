// SPDX-License-Identifier: Apache-2.0

//! The pins: read as written, written as read, every value held to what
//! its field takes, the XML held to its SHA-256, and a directory of
//! generated code held to the code generated, byte for byte.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_wayland_scanner::pins::{self, Difference, Error, Invalid, Pinned, Pins, Release};
use atomos_wayland_scanner::{Side, Tree};
use proptest::prelude::*;

const SHA: &str = "64176eaa46e4969903e286f8e5ef8331affc17fdf03ac9b58381d2b23162b7a3";

/// The file the pins of these tests are read as.
const FILE: &str = "protocols/pins.yaml";

/// Pins of one release and two protocols, one of them atomos's own.
fn pinned() -> Pins {
    Pins {
        releases: vec![Release {
            project: "wayland-protocols".to_owned(),
            version: "1.50".to_owned(),
            sha256: SHA.to_owned(),
            signers: vec![SHA.replace('6', "7"), SHA.to_owned()],
        }],
        protocols: vec![
            Pinned {
                module: "xdg_shell".to_owned(),
                sides: vec![Side::Server, Side::Client],
                upstream: Some("wayland-protocols".to_owned()),
                path: "stable/xdg-shell/xdg-shell.xml".to_owned(),
                sha256: SHA.to_owned(),
                version: Some(6),
                interfaces: [(
                    Side::Server,
                    vec!["xdg_wm_base".to_owned(), "xdg_surface".to_owned()],
                )]
                .into(),
            },
            Pinned {
                module: "atomos_desktop_shell_v1".to_owned(),
                sides: vec![Side::Client],
                upstream: None,
                path: "atomos-desktop-shell-v1.xml".to_owned(),
                sha256: SHA.to_owned(),
                version: None,
                interfaces: BTreeMap::new(),
            },
        ],
    }
}

#[test]
fn pins_are_read_as_they_are_written() {
    let pins = pinned();
    let text = pins::written(&pins);
    assert!(
        text.contains("    version: \"1.50\"\n"),
        "a version a reader takes for a number, quoted:\n{text}"
    );
    assert!(text.contains("    sides: [server, client]\n"));
    assert!(
        text.contains("    version: 6\n"),
        "the cap written:\n{text}"
    );
    assert_eq!(
        text.matches("    version: ").count(),
        2,
        "a release's version and the one cap, no other:\n{text}"
    );
    assert!(
        text.contains("    interfaces:\n      server: [xdg_wm_base, xdg_surface]\n"),
        "the server's interfaces written:\n{text}"
    );
    assert_eq!(pins::read(&text, FILE).expect("read"), pins);
    assert_eq!(pins.protocols[0].file(), "xdg-shell.xml");
    assert_eq!(pins.protocols[1].file(), "atomos-desktop-shell-v1.xml");
    assert_eq!(
        pins.releases[0].keys(),
        Path::new("protocols/keys/wayland-protocols.pgp")
    );
}

/// What reading `pins`, as written, was refused for.
fn refusal_after(change: impl FnOnce(&mut Pins)) -> Error {
    let mut pins = pinned();
    change(&mut pins);
    pins::read(&pins::written(&pins), FILE).expect_err("refused")
}

/// Whether `error` refuses `field`'s value.
fn value_of(error: &Error, field: &str) -> bool {
    matches!(error, Error::Pin { why: Invalid::Value { field: refused, .. }, .. } if *refused == field)
}

#[test]
fn a_value_its_field_does_not_take_is_refused() {
    let release =
        |change: fn(&mut Release)| refusal_after(move |pins| change(&mut pins.releases[0]));
    let protocol = |at: usize, change: fn(&mut Pinned)| {
        refusal_after(move |pins| change(&mut pins.protocols[at]))
    };
    assert!(value_of(
        &release(|release| release.project = "Wayland".to_owned()),
        "project"
    ));
    assert!(value_of(
        &release(|release| release.project = "way_land".to_owned()),
        "project"
    ));
    assert!(value_of(
        &release(|release| release.version = "1..2".to_owned()),
        "version"
    ));
    assert!(value_of(
        &release(|release| release.version = "1.x".to_owned()),
        "version"
    ));
    assert!(value_of(
        &release(|release| release.version = "1234567890".to_owned()),
        "version"
    ));
    assert!(value_of(
        &release(|release| release.sha256 = SHA.to_uppercase()),
        "sha256"
    ));
    assert!(value_of(
        &release(|release| release.sha256 = SHA[1..].to_owned()),
        "sha256"
    ));
    assert!(value_of(
        &release(|release| release.signers.clear()),
        "signers"
    ));
    assert!(value_of(
        &release(|release| release.signers[0] = "a".to_owned()),
        "signers"
    ));
    assert!(value_of(
        &protocol(0, |pinned| pinned.module = "xdg-shell".to_owned()),
        "module"
    ));
    assert!(value_of(
        &protocol(0, |pinned| pinned.module = "type".to_owned()),
        "module"
    ));
    assert!(value_of(
        &protocol(0, |pinned| pinned.module = "_x".to_owned()),
        "module"
    ));
    assert!(value_of(
        &protocol(0, |pinned| pinned.sha256 = "g".repeat(64)),
        "sha256"
    ));
    assert!(value_of(
        &protocol(0, |pinned| pinned.path = "stable/../x.xml".to_owned()),
        "path"
    ));
    assert!(value_of(
        &protocol(0, |pinned| pinned.path = "stable//x.xml".to_owned()),
        "path"
    ));
    assert!(value_of(
        &protocol(0, |pinned| pinned.path = "stable/x.txt".to_owned()),
        "path"
    ));
    assert!(value_of(
        &protocol(1, |pinned| pinned.path = "own/x.xml".to_owned()),
        "path"
    ));
    assert!(value_of(
        &protocol(1, |pinned| pinned.path = ".x.xml".to_owned()),
        "path"
    ));
    assert!(value_of(
        &protocol(1, |pinned| pinned.path = "x".to_owned()),
        "path"
    ));
    assert!(value_of(
        &protocol(1, |pinned| pinned.sides.clear()),
        "sides"
    ));
    assert!(value_of(
        &protocol(1, |pinned| pinned.version = Some(0)),
        "version"
    ));
}

#[test]
fn a_name_given_twice_a_release_not_pinned_and_the_core_s_client_are_refused() {
    let twice = |error: Error, field: &str| {
        assert!(
            matches!(&error, Error::Pin { why: Invalid::Twice { field: refused, .. }, .. } if *refused == field),
            "{}",
            atomos_error::said(&error)
        );
    };
    twice(
        refusal_after(|pins| pins.releases.push(pins.releases[0].clone())),
        "project",
    );
    twice(
        refusal_after(|pins| pins.releases[0].signers.push(SHA.to_owned())),
        "signers",
    );
    twice(
        refusal_after(|pins| pins.protocols[0].sides.push(Side::Server)),
        "sides",
    );
    twice(
        refusal_after(|pins| pins.protocols[1].module = "xdg_shell".to_owned()),
        "module",
    );
    twice(
        refusal_after(|pins| pins.protocols[1].path = "xdg-shell.xml".to_owned()),
        "path",
    );
    twice(
        refusal_after(|pins| {
            pins.protocols[0]
                .interfaces
                .insert(Side::Server, vec!["a".to_owned(), "a".to_owned()]);
        }),
        "interfaces",
    );
    assert!(matches!(
        refusal_after(|pins| pins.protocols[0].upstream = Some("wayland".to_owned())),
        Error::Pin { why: Invalid::Unreleased { module, release }, .. }
            if module == "xdg_shell" && release == "wayland"
    ));
    assert!(matches!(
        refusal_after(|pins| {
            pins.protocols[1].module = "wayland".to_owned();
        }),
        Error::Pin {
            why: Invalid::CoreClient,
            ..
        }
    ));
    assert!(matches!(
        refusal_after(|pins| {
            pins.protocols[1]
                .interfaces
                .insert(Side::Server, vec!["a".to_owned()]);
        }),
        Error::Pin {
            why: Invalid::Unchosen { side: Side::Server },
            ..
        }
    ));
    assert!(value_of(
        &refusal_after(|pins| {
            pins.protocols[0]
                .interfaces
                .insert(Side::Server, Vec::new());
        }),
        "interfaces"
    ));
    assert!(value_of(
        &refusal_after(|pins| {
            pins.protocols[0]
                .interfaces
                .insert(Side::Client, vec!["Xdg".to_owned()]);
        }),
        "interfaces"
    ));
    for text in ["releases: [\n", "releases: []\nprotocols: []\nmore: 1\n"] {
        assert!(matches!(
            pins::read(text, FILE),
            Err(Error::Malformed { file, .. }) if file == FILE
        ));
    }
}

#[test]
fn a_refusal_of_a_pin_names_the_file_line_and_column_of_its_value() {
    // Technique: specification (CONTRIBUTING: a refusal of a text input
    // names its file, line and column). Oracle: where the value is
    // written in the text.
    let text = "releases: []\nprotocols:\n  - module: one\n    sides: [server, client]\n    path: one.xml\n    sha256: nope\n";
    let error = pins::read(text, FILE).expect_err("refused");
    assert_eq!(
        atomos_error::said(&error),
        "protocols/pins.yaml:6:13: sha256 \"nope\" is no SHA-256"
    );
    let core = "releases: []\nprotocols:\n  - module: wayland\n    sides: [server, client]\n    path: wayland.xml\n    sha256: a\n";
    let Error::Pin { at, .. } =
        pins::read(&core.replace("sha256: a", &format!("sha256: {SHA}")), FILE)
            .expect_err("refused")
    else {
        panic!("a pin refused");
    };
    assert_eq!((at.line(), at.column()), (4, 21));
}

/// A directory of the test's own.
fn directory() -> tempfile::TempDir {
    tempfile::tempdir().expect("a directory of the test's own")
}

/// A protocols' crate at `root` pinning the one-interface protocol `xml`.
fn protocols_crate(root: &Path, xml: &str, pinned_as: &str) {
    std::fs::create_dir_all(root.join(pins::PROTOCOLS)).expect("made");
    std::fs::write(root.join("protocols/one.xml"), xml).expect("written");
    std::fs::write(
        root.join(pins::PINS),
        format!(
            "releases: []\nprotocols:\n  - module: one\n    sides: [server, client]\n    path: one.xml\n    sha256: {pinned_as}\n"
        ),
    )
    .expect("written");
}

const ONE: &str = "<protocol name=\"one\"><interface name=\"one\" version=\"1\"><request name=\"r\"/></interface></protocol>";

#[test]
fn the_xml_is_held_to_its_pin_and_its_code_generated() {
    let root = directory();
    let root = root.path();
    protocols_crate(root, ONE, &pins::sha256(ONE.as_bytes()));
    let tree = pins::regenerated(root).expect("generated");
    assert!(tree.contains_key(Path::new("one/server/one.rs")));
    assert!(tree.contains_key(Path::new("one/client/one.rs")));

    // Another XML than the one pinned.
    std::fs::write(
        root.join("protocols/one.xml"),
        ONE.replace("one\"", "two\""),
    )
    .expect("written");
    let Err(Error::Changed { pinned, found, .. }) = pins::regenerated(root) else {
        panic!("changed");
    };
    assert_eq!(pinned, pins::sha256(ONE.as_bytes()));
    assert_ne!(found, pinned);
    // XML that is no protocol, pinned as it is; and none at all.
    let broken = "<protocol/>";
    protocols_crate(root, broken, &pins::sha256(broken.as_bytes()));
    let Err(Error::Refused(refused)) = pins::regenerated(root) else {
        panic!("refused");
    };
    assert_eq!(
        refused.file,
        root.join("protocols/one.xml").display().to_string()
    );
    assert_eq!((refused.at.line(), refused.at.column()), (1, 1));
    let invalid: &[u8] = &[0xff, 0xfe];
    std::fs::write(root.join("protocols/one.xml"), invalid).expect("written");
    protocols_crate(root, "", &pins::sha256(invalid));
    std::fs::write(root.join("protocols/one.xml"), invalid).expect("written");
    assert!(matches!(
        pins::regenerated(root),
        Err(Error::Encoding { path }) if path == root.join("protocols/one.xml")
    ));
    std::fs::remove_file(root.join("protocols/one.xml")).expect("removed");
    assert!(matches!(pins::regenerated(root), Err(Error::Unread { .. })));
    // Pins that are not text, and none.
    std::fs::write(root.join(pins::PINS), invalid).expect("written");
    assert!(matches!(
        pins::regenerated(root),
        Err(Error::Encoding { path }) if path == root.join(pins::PINS)
    ));
    std::fs::remove_file(root.join(pins::PINS)).expect("removed");
    assert!(matches!(pins::regenerated(root), Err(Error::Unread { .. })));
}

#[test]
fn code_that_is_not_generated_is_said_so() {
    let root = directory();
    let root = root.path();
    let unresolved = "<protocol name=\"one\"><interface name=\"one\" version=\"1\">\
        <request name=\"r\"><arg name=\"o\" type=\"object\" interface=\"nowhere\"/></request>\
        </interface></protocol>";
    protocols_crate(root, unresolved, &pins::sha256(unresolved.as_bytes()));
    assert!(matches!(
        pins::regenerated(root),
        Err(Error::Ungenerated(_))
    ));
}

#[test]
fn a_directory_differs_from_the_code_by_each_file_missing_extra_or_changed() {
    let root = directory();
    let root = root.path();
    let tree: Tree = [
        (PathBuf::from("mod.rs"), "a\n".to_owned()),
        (PathBuf::from("one/mod.rs"), "b\n".to_owned()),
        (PathBuf::from("one/two.rs"), "c\n".to_owned()),
    ]
    .into();
    std::fs::create_dir_all(root.join("one/old")).expect("made");
    std::fs::write(root.join("mod.rs"), "a\n").expect("written");
    std::fs::write(root.join("one/mod.rs"), "B\n").expect("written");
    std::fs::write(root.join("one/old/gone.rs"), "").expect("written");
    assert_eq!(
        pins::differences(&tree, root).expect("compared"),
        [
            Difference::Missing(PathBuf::from("one/two.rs")),
            Difference::Extra(PathBuf::from("one/old/gone.rs")),
            Difference::Changed(PathBuf::from("one/mod.rs")),
        ]
    );
    std::fs::write(root.join("one/two.rs"), "c\n").expect("written");
    std::fs::write(root.join("one/mod.rs"), "b\n").expect("written");
    std::fs::remove_dir_all(root.join("one/old")).expect("removed");
    assert_eq!(pins::differences(&tree, root).expect("compared"), []);
    assert!(matches!(
        pins::differences(&tree, &root.join("nowhere")),
        Err(Error::Unread { .. })
    ));
    // A link to the very bytes generated is no file of the code.
    let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(elsewhere.path().join("two.rs"), "c\n").expect("written");
    std::fs::remove_file(root.join("one/two.rs")).expect("removed");
    std::os::unix::fs::symlink(elsewhere.path().join("two.rs"), root.join("one/two.rs"))
        .expect("linked");
    assert_eq!(
        pins::differences(&tree, root).expect("compared"),
        [Difference::Changed(PathBuf::from("one/two.rs"))]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_pins_the_reader_takes_are_written_back_as_they_were(
        versions in proptest::collection::vec("[0-9]{1,3}(\\.[0-9]{1,3}){0,2}", 1..4),
        sides in proptest::sample::subsequence(vec![Side::Server, Side::Client], 1..=2),
        cap in proptest::option::of(1..=u32::MAX),
    ) {
        let mut pins = pinned();
        pins.releases = versions
            .iter()
            .enumerate()
            .map(|(at, version)| Release {
                project: format!("project-{at}"),
                version: version.clone(),
                sha256: SHA.to_owned(),
                signers: vec![SHA.to_owned()],
            })
            .collect();
        pins.protocols[0].upstream = Some("project-0".to_owned());
        pins.protocols[0]
            .interfaces
            .retain(|side, _| sides.contains(side));
        pins.protocols[0].sides = sides;
        pins.protocols[1].version = cap;
        let text = pins::written(&pins);
        prop_assert_eq!(pins::read(&text, FILE).expect("read"), pins);
    }
}

/// A protocol of two versions: version 2 adds a request, an event, a value
/// and an enumeration, each after what version 1 has.
const TWO: &str = "<protocol name=\"two\"><interface name=\"two\" version=\"2\">\
    <request name=\"first\"/>\
    <event name=\"told\"><arg name=\"kind\" type=\"uint\" enum=\"kind\"/></event>\
    <request name=\"added\" since=\"2\"/><event name=\"also_told\" since=\"2\"/>\
    <enum name=\"kind\"><entry name=\"old\" value=\"0\"/>\
    <entry name=\"newer\" value=\"1\" since=\"2\"/></enum>\
    <enum name=\"error\" since=\"2\"><entry name=\"wrong\" value=\"0\"/></enum>\
    </interface></protocol>";

/// The protocol `xml` pinned at `version` in a protocols' crate at `root`.
fn capped_crate(root: &Path, xml: &str, version: u32) {
    protocols_crate(root, xml, &pins::sha256(xml.as_bytes()));
    let pins = root.join(pins::PINS);
    let mut text = std::fs::read_to_string(&pins).expect("written");
    writeln!(text, "    version: {version}").expect("written");
    std::fs::write(&pins, text).expect("written");
}

#[test]
fn a_protocol_capped_at_a_version_is_generated_without_what_is_newer() {
    let root = directory();
    let root = root.path();
    capped_crate(root, TWO, 1);
    let tree = pins::regenerated(root).expect("generated");
    let server = &tree[Path::new("one/server/two.rs")];
    let client = &tree[Path::new("one/client/two.rs")];
    for code in [server, client] {
        assert!(code.contains("First"), "{code}");
        assert!(code.contains("Told"), "{code}");
        assert!(code.contains("Old"), "{code}");
        for newer in [
            "Added",
            "AlsoTold",
            "Newer",
            "Wrong",
            "since 2",
            "version 2",
        ] {
            assert!(!code.contains(newer), "{newer} in:\n{code}");
        }
    }
    let interfaces = &tree[Path::new("one/interfaces.rs")];
    assert!(
        !interfaces.contains("added") && !interfaces.contains("also_told"),
        "{interfaces}"
    );
    // Uncapped, or capped at the XML's own version, all of it.
    let whole = directory();
    protocols_crate(whole.path(), TWO, &pins::sha256(TWO.as_bytes()));
    let all = pins::regenerated(whole.path()).expect("generated");
    assert!(all[Path::new("one/server/two.rs")].contains("Added"));
    capped_crate(whole.path(), TWO, 2);
    assert_eq!(pins::regenerated(whole.path()).expect("generated"), all);
}

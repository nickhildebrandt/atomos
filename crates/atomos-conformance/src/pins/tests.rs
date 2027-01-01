// SPDX-License-Identifier: Apache-2.0

//! The pins' own tests: each kind's row, each word's form, each source that
//! does not read, and the file held to its sources row by row.

use super::{
    ADOPTING, INSTALLER, Key, LIST, LISTED, PINNED, PINNED_FROM, Pin, RULE, check, listed,
};
use crate::Tree;

/// The tree of `files`.
fn pinning(files: &[(&str, &str)]) -> Tree {
    let mut tree = Tree::new();
    for (path, text) in files {
        tree.insert(*path, text.as_bytes());
    }
    tree
}

/// The rows `tree`'s sources write, the head left out.
fn pinned_rows(tree: &Tree) -> Vec<String> {
    listed(tree)
        .unwrap_or_else(|found| panic!("{found:?}"))
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// What the derivation over `tree` finds, each finding as its place and
/// message.
fn refusals(tree: &Tree) -> Vec<(String, usize, String)> {
    listed(tree)
        .expect_err("refused")
        .into_iter()
        .map(|finding| (finding.path, finding.line, finding.message))
        .collect()
}

/// A manifest of an adopted crate following `upstreams`, each the fields
/// of one upstream.
fn adopting(upstreams: &[&str]) -> String {
    let mut text = "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos.origin]\nkind = \
                    \"adopted\"\n"
        .to_owned();
    for upstream in upstreams {
        text.push_str("\n[[package.metadata.atomos.origin.upstream]]\n");
        text.push_str(upstream);
    }
    text
}

/// The fields of a crates.io upstream named `name`, followed at `follows`,
/// whose `.crate`'s SHA-256 is `digit` 64 times.
fn released(name: &str, follows: &str, digit: char) -> String {
    format!(
        "checksum = \"{}\"\nfollows = \"{follows}\"\nlicence = \"MIT\"\nname = \"{name}\"\n\
         source = \"crates.io\"\nversion = \"{follows}\"\n",
        digit.to_string().repeat(64)
    )
}

/// The fields of an upstream followed at a Git commit, whose release
/// nearest below it is published on crates.io.
const COMMIT: &str = "checksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\
                      follows = \"c1328901\"\nlicence = \"MIT\"\nname = \"smithay\"\n\
                      published = \"0.7.0\"\nsource = \"git+https://github.com/Smithay/smithay\"\n\
                      version = \"c1328900\"\n";

/// The fields of an upstream followed at a Git commit that publishes no
/// crate on crates.io: no release a lock names, and no checksum.
const UNPUBLISHED: &str = "follows = \"1d2e3f40\"\nlicence = \"MIT\"\nname = \"wayland\"\n\
                           source = \"git+https://gitlab.freedesktop.org/wayland/wayland\"\n\
                           version = \"1d2e3f40\"\n";

/// The fields of Vale's row of the list pinning the release `version`.
fn vale_listed(version: &str) -> String {
    format!("program\tvale\t{version}\tdocs\tci/install-vale.sh\tthe manual's style\n")
}

/// Verifies: REQ-CI-6247. Technique: partition (a toolchain with its profile
/// and components and one with neither; a cargo program; Vale; an adopted
/// crate's crates.io release in a crate directly in `crates/` and in one
/// beneath its domain's place, the same release twice, one followed at a Git
/// commit whose release below it is published, and one that publishes none).
/// Oracle: specification (the file's form, the brief's line form; the
/// register's rows, a Git upstream's by its published release).
#[test]
fn each_kind_s_row_is_what_its_source_pins() {
    let nested = adopting(&[&released("rustix", "1.1.7", '0'), COMMIT, UNPUBLISHED]);
    let flat = adopting(&[
        &released("adler2", "2.0.1", 'a'),
        &released("rustix", "1.1.7", '0'),
    ]);
    let tree = pinning(&[
        PINNED,
        LISTED,
        INSTALLER,
        ("crates/tools/atomos-rustix/Cargo.toml", &nested),
        ("crates/atomos-a/Cargo.toml", &flat),
        // A manifest beneath a crate's directory is no crate's: a
        // fixture's, never read.
        ("crates/atomos-a/tests/fixtures/x/Cargo.toml", "[package\n"),
    ]);
    assert_eq!(
        pinned_rows(&tree),
        [
            "toolchain\trust\t1.101.0\tprofile: minimal\tcomponents: rustfmt,clippy",
            "cargo\tcargo-deny\t0.20.2",
            "vale\tvale\t3.31.0\turl: https://github.com/vale-cli/vale/releases/download/\
             v${VERSION}/vale_${VERSION}_Linux_64-bit.tar.gz\tchecksum: \
             78a1eb4c3ba135e90867cad31d4c3833aa14fb996a1ac1c8c15b1bdadf95c407",
            "adopted\tadler2\t2.0.1\tchecksum: \
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "adopted\trustix\t1.1.7\tchecksum: \
             0000000000000000000000000000000000000000000000000000000000000000",
            "adopted\tsmithay\t0.7.0\tchecksum: \
             1111111111111111111111111111111111111111111111111111111111111111",
        ]
    );
    // A toolchain that names neither a profile nor a component, and a list
    // that pins no Vale: no installer read, the toolchain's row its release
    // alone.
    let bare = pinning(&[
        (
            "rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.102.0\"\n",
        ),
        (
            "ci/tools.tsv",
            "cargo\tcargo-afl\t0.18.2\tfuzz\tci/host-setup.sh\tthe fuzzer\n\
             program\tproverif\t2.05\tmodels\tci/host-setup.sh\tthe models\n",
        ),
    ]);
    assert_eq!(
        pinned_rows(&bare),
        ["toolchain\trust\t1.102.0", "cargo\tcargo-afl\t0.18.2"]
    );
}

/// Verifies: REQ-CI-6247. Technique: exhaustive (the head's lines). Oracle:
/// specification (C-GENERATED-1's mark in the first five lines, the lists'
/// declaration, and the readers named).
#[test]
fn the_head_marks_the_file_written_and_declares_its_columns() {
    let head = listed(&Tree::new()).expect("a tree that pins nothing writes its head");
    let lines: Vec<&str> = head.lines().collect();
    assert!(
        lines[0].starts_with("# @generated by `cargo xtask build generated pins` from"),
        "{head}"
    );
    assert!(lines.iter().all(|line| line.starts_with('#')), "{head}");
    assert!(head.contains("The coordination's VM tools read"), "{head}");
    assert_eq!(
        lines[lines.len() - 2..],
        [
            "# kind: data",
            "# columns:\tkind\tname\tversion\t[profile:]\t[components:]\t[url:]\t[checksum:]",
        ]
    );
}

/// Verifies: REQ-CI-6247. Technique: partition (each column's form, refused: a
/// name, a version, a profile, components, an address and a checksum; and a
/// cargo row and an adopted release whose word is refused at their source).
/// Oracle: specification (the words of the coordination's pins: a version
/// `N.N.N`, a name `[a-z0-9][a-z0-9_-]{0,63}`, a SHA-256 of 64 hexadecimal
/// digits).
#[test]
fn a_word_out_of_its_form_is_refused_at_its_source() {
    let pin = |keyed: Vec<(Key, &str)>| Pin {
        from: "ci/tools.tsv".to_owned(),
        kind: "cargo",
        name: "a".to_owned(),
        version: "1.0.0".to_owned(),
        keyed: keyed
            .into_iter()
            .map(|(key, value)| (key, value.to_owned()))
            .collect(),
    };
    let said = |pin: &Pin| pin.refused().map(|finding| finding.message);
    let named = |pinned: &str, column: &str, value: &str, form: &str| {
        Some(format!(
            "the cargo pin {pinned}'s {column} is {value:?}, not {form}: the build machines read \
             the pins' words as data, and trust no other"
        ))
    };
    let form = |column: &str, value: &str, form: &str| named("a", column, value, form);
    let name = "a name of at most 64 lowercase letters, digits, - and _, beginning with a letter \
                or a digit";
    assert_eq!(said(&pin(Vec::new())), None);
    assert_eq!(
        said(&pin(vec![(Key::Profile, "Minimal")])),
        form("profile", "Minimal", name)
    );
    assert_eq!(
        said(&pin(vec![(Key::Components, "rustfmt,,clippy")])),
        form("components", "rustfmt,,clippy", name)
    );
    assert_eq!(
        said(&pin(vec![(Key::Url, "http://example.org")])),
        form(
            "url",
            "http://example.org",
            "an https address of letters, digits and -._~/:, ${VERSION} its one expansion"
        )
    );
    assert_eq!(
        said(&pin(vec![(Key::Checksum, "abc")])),
        form(
            "checksum",
            "abc",
            "a SHA-256 in 64 lowercase hexadecimal digits"
        )
    );
    assert_eq!(
        said(&Pin {
            name: "-a".to_owned(),
            ..pin(Vec::new())
        }),
        named("-a", "name", "-a", name)
    );
    assert_eq!(
        said(&Pin {
            name: "a".repeat(65),
            ..pin(Vec::new())
        }),
        named(&"a".repeat(65), "name", &"a".repeat(65), name)
    );
    let found = refusals(&pinning(&[(
        "ci/tools.tsv",
        "cargo\tCargo-Deny\t0.20.2\tdeps\tci/host-setup.sh\tlicences\n\
         cargo\tcargo-audit\t0.22\tdeps\tci/host-setup.sh\tadvisories\n",
    )]));
    assert_eq!(
        found,
        [
            (
                "ci/tools.tsv".to_owned(),
                0,
                "the cargo pin Cargo-Deny's name is \"Cargo-Deny\", not a name of at most 64 \
                 lowercase letters, digits, - and _, beginning with a letter or a digit: the \
                 build machines read the pins' words as data, and trust no other"
                    .to_owned()
            ),
            (
                "ci/tools.tsv".to_owned(),
                0,
                "the cargo pin cargo-audit's version is \"0.22\", not three numbers apart by \
                 dots, 1.2.3: the build machines read the pins' words as data, and trust no other"
                    .to_owned()
            ),
        ]
    );
    // A name the origin's reader takes, longer than a machine trusts.
    let long = "a".repeat(65);
    let manifest = adopting(&[&released(&long, "0.11.4", '0')]);
    let found = refusals(&pinning(&[("crates/atomos-a/Cargo.toml", &manifest)]));
    assert_eq!(
        found
            .iter()
            .map(|(path, line, _)| (path.as_str(), *line))
            .collect::<Vec<_>>(),
        [("crates/atomos-a/Cargo.toml", 0)]
    );
    assert!(
        found[0]
            .2
            .starts_with(&format!("the adopted pin {long}'s name")),
        "{found:?}"
    );
}

/// Verifies: REQ-CI-6247. Technique: partition (the two apart, the installer
/// not there, the installer out of its form). Oracle: specification (the
/// shell's refusal it replaces, `vm-lib.sh`'s "ci/install-vale.sh pins vale A,
/// ci/tools.tsv B", names both).
#[test]
fn vale_s_release_is_refused_where_the_list_and_its_installer_say_apart() {
    let listing = vale_listed("3.32.0");
    assert_eq!(
        refusals(&pinning(&[("ci/tools.tsv", &listing), INSTALLER])),
        [(
            "ci/install-vale.sh".to_owned(),
            0,
            "pins vale 3.31.0, and ci/tools.tsv pins vale 3.32.0: one release is pinned, in both"
                .to_owned()
        )]
    );
    assert_eq!(
        refusals(&pinning(&[("ci/tools.tsv", &listing)])),
        [(
            "ci/install-vale.sh".to_owned(),
            0,
            "is not there, and ci/tools.tsv pins vale 3.32.0, which it installs".to_owned()
        )]
    );
    assert_eq!(
        refusals(&pinning(&[
            ("ci/tools.tsv", &listing),
            ("ci/install-vale.sh", "VERSION=3.32.0\n"),
        ])),
        [(
            "ci/install-vale.sh".to_owned(),
            0,
            "ci/install-vale.sh assigns no URL: the pin is its VERSION, SHA256 and URL".to_owned()
        )]
    );
}

/// Verifies: REQ-CI-6247. Technique: partition (each source that does not read:
/// the toolchain's pin, the list, a manifest whose origin does not read).
/// Oracle: specification (a file of the pins without a source's pins would pin
/// what the tree does not: refused, at the source).
#[test]
fn a_source_that_does_not_read_is_found_at_it() {
    let found = refusals(&pinning(&[
        ("rust-toolchain.toml", "[toolchain]\nchannel = \"stable\"\n"),
        (
            "ci/tools.tsv",
            "cargo\tcargo-deny\t-\tdeps\tci/host-setup.sh\twhy\n",
        ),
        (
            "crates/atomos-a/Cargo.toml",
            "[package]\nname = \"atomos-a\"\n",
        ),
    ]));
    let places: Vec<(&str, usize)> = found
        .iter()
        .map(|(path, line, _)| (path.as_str(), *line))
        .collect();
    assert_eq!(
        places,
        [
            ("rust-toolchain.toml", 0),
            ("ci/tools.tsv", 1),
            ("crates/atomos-a/Cargo.toml", 0)
        ]
    );
    assert!(
        found[0]
            .2
            .starts_with("pins no toolchain the pins can name: line 2: the channel \"stable\""),
        "{found:?}"
    );
    assert_eq!(
        found[1].2,
        "ci/tools.tsv, line 1: a cargo row names its version"
    );
    assert!(
        found[2]
            .2
            .starts_with("the origin crates/atomos-a/Cargo.toml declares could not be read"),
        "{found:?}"
    );
}

/// Verifies: REQ-CI-6247. Technique: state-transition (the rule's first
/// breaker, the toolchain raised; then the file written as `listed` writes it).
/// Oracle: specification (the brief's breaker).
#[test]
fn the_raised_toolchain_is_found_until_the_pins_are_written_again() {
    let mut tree = RULE.breakers.all()[0].tree();
    assert_eq!(
        check(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.message))
            .collect::<Vec<_>>(),
        [(
            LIST.to_owned(),
            2,
            "says \"toolchain\\trust\\t1.101.0\\tprofile: minimal\\tcomponents: rustfmt,clippy\" \
             where its sources write \"toolchain\\trust\\t1.102.0\\tprofile: \
             minimal\\tcomponents: rustfmt,clippy\": write it again with `cargo xtask build generated \
             pins`"
                .to_owned()
        )]
    );
    let written = listed(&tree).expect("its sources read");
    tree.insert(LIST, written.as_bytes());
    assert_eq!(check(&tree), Vec::new());
}

/// Verifies: REQ-CI-6247. Technique: partition (a row one too many, a file that
/// ends before a row, a file absent, and a tree that pins nothing whose file
/// holds a row; comments and blank lines between rows). Oracle: specification
/// (each row at its line, the rows in the sources' order).
#[test]
fn the_file_is_held_to_its_sources_row_by_row() {
    let said = |files: &[(&str, &str)]| -> Vec<(usize, String)> {
        check(&pinning(files))
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect()
    };
    let toolchain = (
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.101.0\"\n",
    );
    assert_eq!(
        said(&[toolchain, (LIST, "# a\n\ntoolchain\trust\t1.101.0\n# b\n")]),
        []
    );
    assert_eq!(
        said(&[
            toolchain,
            (
                LIST,
                "toolchain\trust\t1.101.0\n\ncargo\tcargo-deny\t0.20.2\n"
            )
        ]),
        [(
            3,
            "says \"cargo\\tcargo-deny\\t0.20.2\", a row its sources do not write: write it \
             again with `cargo xtask build generated pins`"
                .to_owned()
        )]
    );
    assert_eq!(
        said(&[toolchain, (LIST, "# kind: data\n")]),
        [(
            0,
            "ends before the row \"toolchain\\trust\\t1.101.0\" its sources write: write it \
             again with `cargo xtask build generated pins`"
                .to_owned()
        )]
    );
    assert_eq!(
        said(&[(
            "ci/tools.tsv",
            "package\tgit\t-\tall\tci/host-setup.sh\tthe tree\n"
        )]),
        [(
            0,
            "is not there, and the tree pins what rust-toolchain.toml and ci/tools.tsv say: \
             write it with `cargo xtask build generated pins`"
                .to_owned()
        )]
    );
    assert_eq!(said(&[(LIST, "# kind: data\n")]), []);
    // Stage 1 holds the rows, which the file's last line holds without its
    // line's end too; its bytes are stage 2's (`cargo xtask validate
    // generated`).
    assert_eq!(said(&[toolchain, (LIST, "toolchain\trust\t1.101.0")]), []);
    assert_eq!(
        said(&[(LIST, "cargo\tcargo-deny\t0.20.2\n")])
            .into_iter()
            .map(|(line, _)| line)
            .collect::<Vec<_>>(),
        [1]
    );
    // A source that does not read is found at it, and the file not
    // compared.
    assert_eq!(
        check(&pinning(&[
            ("rust-toolchain.toml", "[toolchain]\n"),
            (LIST, "")
        ]))
        .into_iter()
        .map(|finding| finding.path)
        .collect::<Vec<_>>(),
        ["rust-toolchain.toml"]
    );
    // The passer's file is what its sources write, row by row.
    let passer = RULE.passers.all()[0].tree();
    let written: Vec<String> = String::from_utf8_lossy(passer.file(LIST).expect("written"))
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    assert_eq!(written, pinned_rows(&passer));
    assert!(
        pinned_rows(&pinning(&[PINNED, LISTED, INSTALLER, ADOPTING])).len() == 4,
        "every kind of row"
    );
}

/// Verifies: REQ-CI-6247. Technique: partition (each source, the file, a
/// crate's manifest directly in `crates/` and beneath its domain's place, a
/// file of a crate that is no manifest). Oracle: specification (the rule
/// reads everything `cargo xtask build generated pins` reads the working tree by,
/// and derives the same pins from it: of `crates/`, the manifests alone).
#[test]
fn the_rule_reads_the_files_the_pins_are_written_from() {
    let named = |path: &str| {
        PINNED_FROM
            .iter()
            .any(|place| crate::pathspec::named(path, place))
    };
    let read = |path: &str| RULE.places.iter().any(|place| path.starts_with(place));
    // Each source's place, a glob's by the path its pattern starts with,
    // lies under a place of the rule.
    for source in PINNED_FROM {
        let root = source.strip_prefix(":(glob)").unwrap_or(source);
        assert!(read(root), "{source}");
    }
    for path in [
        "rust-toolchain.toml",
        "ci/tools.tsv",
        "ci/install-vale.sh",
        "crates/atomos-a/Cargo.toml",
        "crates/tools/atomos-rustix/Cargo.toml",
    ] {
        assert!(read(path) && named(path), "{path}");
    }
    assert!(read(LIST) && !named(LIST));
    // A file of a crate that is no manifest: handed to the rule, never to
    // the generator, and nothing the pins are derived from.
    let source = "crates/atomos-a/src/lib.rs";
    assert!(read(source) && !named(source));
    let sources = [PINNED, LISTED, INSTALLER, ADOPTING];
    let with_source: Vec<(&str, &str)> = sources
        .into_iter()
        .chain([(source, "pub fn a() {}\n")])
        .collect();
    assert_eq!(
        listed(&pinning(&with_source)).expect("written"),
        listed(&pinning(&sources)).expect("written")
    );
}

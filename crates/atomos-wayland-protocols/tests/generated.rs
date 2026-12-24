// SPDX-License-Identifier: Apache-2.0

//! The generator's output as the crate holds it (roadmap M22.74). That
//! `src/generated/` is what `cargo xtask wayland regenerate` writes from the
//! pinned XML, byte for byte -- every file generated there and no other, each
//! XML held to its SHA-256 -- is this test's, as `cargo xtask wayland check`
//! compares it, and a copy of the crate edited, added to, cut short or given
//! changed XML shows that the comparison fails for each; that generated code
//! is in that directory alone is the lint stage's rule (`atomos-conformance`,
//! M22.74). Here too the pins are written as `cargo xtask wayland update`
//! writes them, and the code of the tests' own protocol of every construct
//! (`tests/every_construct.rs`, which compiles it) is held to the generator:
//! `ATOMOS_BLESS=1` writes it anew instead, for a change of the generator,
//! whose diff is then the change's to show.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_wayland_scanner::pins::Difference;
use atomos_wayland_scanner::{Side, Source, Tree, generate, pins, read};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_pins_are_written_as_the_update_writes_them() {
    let text = std::fs::read_to_string(root().join(pins::PINS)).expect("the pins read");
    let read = pins::read(&text, pins::PINS)
        .unwrap_or_else(|error| panic!("pins: {}", atomos_error::said(&error)));
    assert_eq!(pins::written(&read), text);
}

/// The tests' own protocol of every construct.
fn every_construct() -> PathBuf {
    root().join("tests/fixtures/every-construct/every-construct.xml")
}

/// The protocol's code, generated with the core protocol's server side as
/// its pin chooses it, which it names: its files alone.
fn every_construct_generated() -> Tree {
    let text = std::fs::read_to_string(root().join(pins::PINS)).expect("the pins read");
    let pinned = pins::read(&text, pins::PINS)
        .unwrap_or_else(|error| panic!("pins: {}", atomos_error::said(&error)));
    let core = pinned
        .protocols
        .iter()
        .find(|pinned| pinned.module == "wayland")
        .expect("the core protocol pinned");
    let path = root().join(pins::PROTOCOLS).join(core.file());
    let core = pins::source(core, &path, std::fs::read(&path).expect("the XML read"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let file = "tests/fixtures/every-construct/every-construct.xml";
    let text = std::fs::read_to_string(every_construct()).expect("the XML read");
    let sources = [
        core,
        Source {
            module: "every_construct".to_owned(),
            file: file.to_owned(),
            protocol: read(&text, file)
                .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused))),
            sides: vec![Side::Server, Side::Client],
            interfaces: BTreeMap::new(),
        },
    ];
    generate(&sources)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .into_iter()
        .filter(|(path, _)| path.starts_with("every_construct"))
        .collect()
}

#[test]
fn the_code_of_every_construct_is_the_generator_s_byte_for_byte() {
    let tree = every_construct_generated();
    let directory = root().join("tests/golden/every-construct");
    if std::env::var_os("ATOMOS_BLESS").is_some() {
        if directory.exists() {
            std::fs::remove_dir_all(&directory).expect("the old code removed");
        }
        for (path, text) in &tree {
            let file = directory.join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, text).expect("written");
        }
    }
    let differences = pins::differences(&tree, &directory)
        .unwrap_or_else(|error| panic!("not compared: {}", atomos_error::said(&error)));
    assert!(
        differences.is_empty(),
        "tests/golden/every-construct is not what the generator writes -- \
         ATOMOS_BLESS=1 writes it: {differences:?}"
    );
}

/// How the code in `src/generated/` of the protocols' crate at `root`
/// differs from what its pins generate, as `cargo xtask wayland check`
/// compares them; or why nothing was generated to compare, boxed as the
/// reader's refusals are large.
fn compared(root: &Path) -> Result<Vec<Difference>, Box<pins::Error>> {
    let tree = pins::regenerated(root)?;
    Ok(pins::differences(&tree, &root.join(pins::GENERATED))?)
}

/// Verifies: REQ-CI-54. Technique: exhaustive. Oracle: specification
/// (M22.74: the code is the generator's output from the pinned XML).
/// The crate's own `src/generated/` is what its pins generate, every file
/// and no other, byte for byte.
#[test]
fn the_checked_in_code_is_what_the_pins_generate_byte_for_byte() {
    let differences = compared(root())
        .unwrap_or_else(|error| panic!("not compared: {}", atomos_error::said(&*error)));
    assert!(
        differences.is_empty(),
        "src/generated is not what the pins generate, byte for byte -- run cargo xtask wayland \
         regenerate; change the generator or the pins, never its output: {differences:?}"
    );
}

/// Every file under `from` copied to the same path under `to`.
fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for entry in
        std::fs::read_dir(from).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    {
        let entry = entry.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        if source.is_dir() {
            copied(&source, &target);
        } else {
            std::fs::copy(&source, &target)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
    }
}

/// Verifies: REQ-CI-54. Technique: fault-injection. Oracle: specification
/// (M22.74, and the breakers of the contract stage's check it replaces).
/// The comparison above fails for each way the checked-in code can stop
/// being the generator's: a file edited by hand, a file added, a file
/// taken away, and the XML changed against its pin.
#[test]
fn the_comparison_fails_for_code_edited_added_or_removed_and_for_changed_xml() {
    let copy = tempfile::Builder::new()
        .prefix("protocols-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let crate_root = copy.path();
    copied(
        &root().join(pins::PROTOCOLS),
        &crate_root.join(pins::PROTOCOLS),
    );
    copied(
        &root().join(pins::GENERATED),
        &crate_root.join(pins::GENERATED),
    );
    let said = |root: &Path| {
        compared(root)
            .unwrap_or_else(|error| panic!("not compared: {}", atomos_error::said(&*error)))
    };
    assert_eq!(said(crate_root), [], "the copy is the crate's");
    let generated = crate_root.join(pins::GENERATED);
    let module = generated.join("mod.rs");
    let text =
        std::fs::read(&module).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let write = |path: &Path, bytes: &[u8]| {
        std::fs::write(path, bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    };
    // Edited by hand.
    write(&module, &[text.as_slice(), b"// edited by hand\n"].concat());
    assert_eq!(
        said(crate_root),
        [Difference::Changed(PathBuf::from("mod.rs"))]
    );
    write(&module, &text);
    // A file added that the pins do not generate.
    let extra = generated.join("extra.rs");
    write(&extra, b"//! Not generated.\n");
    assert_eq!(
        said(crate_root),
        [Difference::Extra(PathBuf::from("extra.rs"))]
    );
    std::fs::remove_file(&extra).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A file the pins generate taken away.
    let interfaces = generated.join("xdg_shell/interfaces.rs");
    let kept =
        std::fs::read(&interfaces).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::remove_file(&interfaces)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        said(crate_root),
        [Difference::Missing(PathBuf::from(
            "xdg_shell/interfaces.rs"
        ))]
    );
    write(&interfaces, &kept);
    assert_eq!(said(crate_root), [], "restored");
    // The XML changed: refused by its pin before anything is compared.
    let xml = crate_root.join("protocols/xdg-shell.xml");
    let protocol =
        std::fs::read(&xml).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    write(&xml, &[protocol.as_slice(), b"<!-- changed -->\n"].concat());
    let refused = compared(crate_root).expect_err("the changed XML is refused by its pin");
    let pins::Error::Changed {
        path,
        pinned,
        found,
    } = *refused
    else {
        panic!(
            "refused for another reason: {}",
            atomos_error::said(&*refused)
        );
    };
    assert_eq!(path, xml);
    assert_eq!(pinned, pins::sha256(&protocol));
    assert_eq!(
        found,
        pins::sha256(&[protocol.as_slice(), b"<!-- changed -->\n"].concat())
    );
}

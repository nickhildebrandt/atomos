// SPDX-License-Identifier: Apache-2.0

//! The generator's output as the crate holds it. That `src/generated/` is
//! what `cargo xtask wayland regenerate` writes from the pinned XML, byte for
//! byte, is the contract stage's check (`check_protocol_code_generated` of
//! `ci/run-all.sh`, which `cargo xtask wayland check` answers and whose
//! breakers prove it can fail); here the pins are written as `cargo xtask
//! wayland update` writes them, and the code of the tests' own protocol of
//! every construct (`tests/every_construct.rs`, which compiles it) is held to
//! the generator: `ATOMOS_BLESS=1` writes it anew instead, for a change of
//! the generator, whose diff is then the change's to show.

use std::path::{Path, PathBuf};

use atomos_wayland_scanner::{Side, Source, Tree, generate, pins, read};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_pins_are_written_as_the_update_writes_them() {
    let text = std::fs::read_to_string(root().join(pins::PINS)).expect("the pins read");
    let read =
        pins::read(&text).unwrap_or_else(|error| panic!("pins: {}", atomos_journal::said(&error)));
    assert_eq!(pins::written(&read), text);
}

/// The tests' own protocol of every construct.
fn every_construct() -> PathBuf {
    root().join("tests/fixtures/every-construct/every-construct.xml")
}

/// The protocol's code, generated with the core protocol's server side,
/// which it names: its files alone.
fn every_construct_generated() -> Tree {
    let source = |file: &Path, module: &str, sides: Vec<Side>| {
        let text = std::fs::read_to_string(file).expect("the XML read");
        Source {
            module: module.to_owned(),
            file: file
                .strip_prefix(root())
                .expect("in the crate")
                .display()
                .to_string(),
            protocol: read(&text)
                .unwrap_or_else(|refused| panic!("{}", atomos_journal::said(&refused))),
            sides,
        }
    };
    let core = root().join("protocols/wayland.xml");
    let sources = [
        source(&core, "wayland", vec![Side::Server]),
        source(
            &every_construct(),
            "every_construct",
            vec![Side::Server, Side::Client],
        ),
    ];
    generate(&sources)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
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
        .unwrap_or_else(|error| panic!("not compared: {}", atomos_journal::said(&error)));
    assert!(
        differences.is_empty(),
        "tests/golden/every-construct is not what the generator writes -- \
         ATOMOS_BLESS=1 writes it: {differences:?}"
    );
}

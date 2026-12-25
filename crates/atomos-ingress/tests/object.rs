// SPDX-License-Identifier: Apache-2.0

//! The ingress program as the compiler makes it: Debian's clang-19, with
//! the arguments the build's facility gives it (`layout::COMPILER_ARGUMENTS`),
//! and read by the loader's own reader of an object (`xdp::object`) --
//! what the loader reads on the machine -- held to GNU readelf's reading of
//! the same bytes. Every map the object defines is the one `layout` says,
//! the program is where the loader asks for it, two compiles give the same
//! bytes, and they are the bytes `layout::OBJECT_SHA256` pins. The kernel's
//! verifier judges the program on a booted machine,
//! where `atomos-ingress` loads it (the acceptance tests); this machine's
//! kernel loads no BPF program for an unprivileged user.

use std::path::Path;

use atomos_ingress_definition::layout::{
    COMPILER_ARGUMENTS, MAPS, OBJECT_SHA256, PROGRAM, SOURCE, SOURCES,
};

/// Debian's clang, where Debian installs it: the one the facility runs.
const CLANG: &str = "/usr/bin/clang-19";

/// GNU readelf, binutils', a reader of ELF that shares no code with the
/// loader's.
const READELF: &str = "/usr/bin/readelf";

/// The object compiled from the sources laid in `directory`, under `name`.
fn compiled(directory: &Path, name: &str) -> Vec<u8> {
    for (file, bytes) in SOURCES {
        std::fs::write(directory.join(file), bytes).expect("a source");
    }
    let object = directory.join(name);
    let out = atomos_testkit::run::cleared(CLANG)
        .args(COMPILER_ARGUMENTS)
        .arg(directory.join(SOURCE))
        .arg("-o")
        .arg(&object)
        .output()
        .expect("clang-19 runs");
    assert!(
        out.status.success(),
        "clang-19 refused the program: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "", "no warning");
    std::fs::read(&object).expect("the object")
}

/// What GNU readelf prints of the object at `object` given `arguments`.
fn readelf(arguments: &[&str], object: &Path) -> String {
    let out = atomos_testkit::run::cleared(READELF)
        .args(arguments)
        .arg(object)
        .output()
        .expect("readelf runs");
    assert!(
        out.status.success(),
        "readelf refused the object: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Verifies: REQ-FIREWALL-153. Technique: differential. Oracle: GNU
/// readelf's symbols and relocations of the same object.
#[test]
#[ignore = "an oracle: needs clang-19 and readelf, and the mechanism stage runs it"]
fn the_object_defines_the_maps_and_the_program_the_loader_asks_for() {
    let directory = tempfile::tempdir().expect("a directory");
    let object = compiled(directory.path(), "ingress.o");
    let read = atomos_ingress::xdp::loader::prepared(&object).expect("the loader takes the object");
    assert_eq!(read.licence, "Apache-2.0");
    let names: Vec<&str> = read
        .programs
        .iter()
        .map(|program| program.name.as_str())
        .collect();
    assert_eq!(names, [PROGRAM]);
    assert_eq!(read.maps.len(), MAPS.len());
    for map in MAPS {
        let defined = read
            .maps
            .iter()
            .find(|defined| defined.name == map.name)
            .unwrap_or_else(|| panic!("the object defines no map `{}`", map.name));
        assert_eq!(
            (defined.kind, defined.key, defined.value, defined.entries),
            (map.kind, map.key, map.value, map.entries),
            "the map `{}`",
            map.name
        );
    }
    // GNU readelf's reading: the program's symbol, its bytes, and every
    // relocation of its section -- at which instruction, against which map.
    let path = directory.path().join("ingress.o");
    let program = &read.programs[0];
    let symbols = readelf(&["-s", "-W"], &path);
    let function = symbols
        .lines()
        .find(|line| line.split_whitespace().last() == Some(PROGRAM))
        .unwrap_or_else(|| panic!("readelf finds no {PROGRAM} in:\n{symbols}"));
    let size: usize = function
        .split_whitespace()
        .nth(2)
        .and_then(|size| size.parse().ok())
        .unwrap_or_else(|| panic!("no size in {function}"));
    assert_eq!(program.instructions.len() * 8, size, "{function}");
    let relocations = readelf(&["-r", "-W"], &path);
    let mut theirs: Vec<(usize, String)> = Vec::new();
    let mut in_program = false;
    for line in relocations.lines() {
        if line.starts_with("Relocation section") {
            in_program = line.contains(&format!("'.rel{}'", program.section));
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if in_program && words.len() == 5 && words[2] == "R_BPF_64_64" {
            let offset = usize::from_str_radix(words[0], 16).expect("a hexadecimal offset");
            theirs.push((offset / 8, words[4].to_owned()));
        }
    }
    let ours: Vec<(usize, String)> = program
        .references
        .iter()
        .map(|reference| (reference.instruction, reference.map.clone()))
        .collect();
    assert_ne!(ours, Vec::new());
    assert_eq!(ours, theirs, "{relocations}");
}

#[test]
#[ignore = "an oracle: needs clang-19, and the mechanism stage runs it"]
fn two_compiles_of_the_sources_give_the_same_bytes() {
    let first = tempfile::tempdir().expect("a directory");
    let second = tempfile::tempdir().expect("a directory");
    assert_eq!(
        compiled(first.path(), "ingress.o"),
        compiled(second.path(), "other.o")
    );
}

/// Verifies: REQ-FIREWALL-136. Technique: partition.
/// Oracle: reference (Debian's clang-19's object of the sources).
#[test]
#[ignore = "an oracle: needs clang-19, and the mechanism stage runs it"]
fn the_object_is_the_one_its_digest_pins() {
    let directory = tempfile::tempdir().expect("a directory");
    let object = compiled(directory.path(), "ingress.o");
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    hasher.update(&object);
    let digest = hex::encode(hasher.finish());
    assert_eq!(
        digest, OBJECT_SHA256,
        "the sources or the compiler changed: pin the object's new digest in layout.rs"
    );
}

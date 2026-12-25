// SPDX-License-Identifier: Apache-2.0

//! The ingress program as the compiler makes it: Debian's clang-19, with
//! the arguments the build's facility gives it (`layout::COMPILER_ARGUMENTS`),
//! and read by aya's own reader of an object -- what the loader reads on
//! the machine. Every map the object defines is the one `layout` says, the
//! program is where the loader asks for it, two compiles give the same
//! bytes, and they are the bytes `layout::OBJECT_SHA256` pins. The kernel's verifier judges the program on a booted machine,
//! where `atomos-ingress` loads it (the acceptance tests); this machine's
//! kernel loads no BPF program for an unprivileged user.

use std::path::Path;

use atomos_ingress::xdp::layout::{
    COMPILER_ARGUMENTS, MAPS, OBJECT_SHA256, PROGRAM, SOURCE, SOURCES,
};

/// Debian's clang, where Debian installs it: the one the facility runs.
const CLANG: &str = "/usr/bin/clang-19";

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

#[test]
#[ignore = "an oracle: needs clang-19, and the mechanism stage runs it"]
fn the_object_defines_the_maps_and_the_program_the_loader_asks_for() {
    let directory = tempfile::tempdir().expect("a directory");
    let object = compiled(directory.path(), "ingress.o");
    let parsed = aya_obj::Object::parse(&object).expect("aya reads the object");
    assert_eq!(parsed.license.to_str(), Ok("Apache-2.0"));
    let programs: Vec<&String> = parsed.programs.keys().collect();
    assert_eq!(programs, [PROGRAM]);
    assert_eq!(parsed.maps.len(), MAPS.len());
    for map in MAPS {
        let defined = parsed
            .maps
            .get(map.name)
            .unwrap_or_else(|| panic!("the object defines no map `{}`", map.name));
        assert_eq!(
            (
                defined.map_type(),
                defined.key_size(),
                defined.value_size(),
                defined.max_entries()
            ),
            (map.kind, map.key, map.value, map.entries),
            "the map `{}`",
            map.name
        );
    }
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

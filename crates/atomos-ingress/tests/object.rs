// SPDX-License-Identifier: Apache-2.0

//! The ingress program as the compiler makes it: the compiler
//! `layout::COMPILER` names, by its path and held to its release, with the
//! arguments the build's facility gives it (`layout::COMPILER_ARGUMENTS`),
//! and read by aya's own reader of an object -- what the loader reads on
//! the machine. Every map the object defines is the one `layout` says, the
//! program is where the loader asks for it, two compiles give the same
//! bytes, and they are the bytes whose digest the record holds. The
//! kernel's verifier judges the program on a booted machine, where
//! `atomos-ingress` loads it (the acceptance tests); this machine's kernel
//! loads no BPF program for an unprivileged user.

use std::path::Path;

use atomos_ingress::xdp::layout::{COMPILER, COMPILER_ARGUMENTS, MAPS, PROGRAM, SOURCE, SOURCES};

/// Whether `line`, the first a compiler's `--version` says, names it as
/// clang of `release`: `Debian clang version 19.1.7 (3+b1)` as Debian's
/// says it, `clang version 21.1.8 (https://github.com/llvm/llvm-project
/// ...)` as LLVM's own release does.
fn names_release(line: &str, release: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    words
        .windows(3)
        .any(|three| three == ["clang", "version", release])
}

/// The record's compiler, held to the release the record names: a machine
/// whose compiler is another release says so, rather than a digest that
/// differs for a reason it does not name.
fn compiler() -> &'static str {
    let out = atomos_testkit::run::cleared(COMPILER.path)
        .arg("--version")
        .output()
        .expect("the record's compiler runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let first = said.lines().next().unwrap_or_default();
    assert!(
        out.status.success() && names_release(first, COMPILER.release),
        "{} says {first:?}, where the record names release {}",
        COMPILER.path,
        COMPILER.release
    );
    COMPILER.path
}

/// The object compiled from the sources laid in `directory`, under `name`.
fn compiled(directory: &Path, name: &str) -> Vec<u8> {
    for (file, bytes) in SOURCES {
        std::fs::write(directory.join(file), bytes).expect("a source");
    }
    let object = directory.join(name);
    let out = atomos_testkit::run::cleared(compiler())
        .args(COMPILER_ARGUMENTS)
        .arg(directory.join(SOURCE))
        .arg("-o")
        .arg(&object)
        .output()
        .expect("the compiler runs");
    assert!(
        out.status.success(),
        "the compiler refused the program: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "", "no warning");
    std::fs::read(&object).expect("the object")
}

/// Verifies: REQ-SEC-23. Technique: partition. Oracle: specification
/// (the first line of `--version` of Debian's clang and of LLVM's own
/// release).
#[test]
fn a_version_line_names_a_release_as_debian_s_and_llvm_s_clang_say_it() {
    for (line, release, named) in [
        ("Debian clang version 19.1.7 (3+b1)", "19.1.7", true),
        (
            "clang version 21.1.8 (https://github.com/llvm/llvm-project 2078da43e25a)",
            "21.1.8",
            true,
        ),
        ("clang version 21.1.8", "21.1.8", true),
        ("Debian clang version 19.1.7 (3+b1)", "19.1.8", false),
        ("Debian clang version 19.1.70 (1)", "19.1.7", false),
        ("Debian clang version 19.1.7 (3+b1)", "19.1", false),
        ("gcc version 19.1.7", "19.1.7", false),
        ("", "19.1.7", false),
    ] {
        assert_eq!(
            names_release(line, release),
            named,
            "{line:?} and {release}"
        );
    }
}

/// The programs `ci/oracles.tsv` says the oracle group of `crate_name`
/// needs, whose filter is `filter`: one for each such group.
fn programs_of(crate_name: &str, filter: Option<&str>) -> Vec<&'static str> {
    include_str!("../../../ci/oracles.tsv")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let columns: Vec<&str> = line.split('\t').collect();
            let named = columns
                .get(2)
                .and_then(|column| column.strip_prefix("filter: "));
            (columns.first() == Some(&crate_name) && named == filter)
                .then(|| columns.get(1).copied())
                .flatten()
        })
        .collect()
}

/// Verifies: REQ-SEC-23. Technique: partition. Oracle: specification (the
/// mechanism stage runs an oracle group only where its programs are there,
/// `ci/oracles.tsv`).
#[test]
fn the_oracle_groups_that_compile_the_object_need_the_compiler_the_record_names() {
    // This crate's, and atomos-modules' that compiles by the module's own
    // command.
    assert_eq!(programs_of("atomos-ingress", None), [COMPILER.path]);
    assert_eq!(
        programs_of(
            "atomos-modules",
            Some("clang_compiles_the_program_the_module_builds")
        ),
        [COMPILER.path]
    );
}

/// Verifies: REQ-SEC-23. Technique: scenario. Oracle: reference (aya's own
/// reader of an object, as the loader reads it).
#[test]
#[ignore = "an oracle: needs the compiler atomos-ingress's record names, and the mechanism stage runs it"]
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

/// Verifies: REQ-SEC-23. Technique: metamorphic. Oracle: relation (two
/// compiles in two directories give the same bytes).
#[test]
#[ignore = "an oracle: needs the compiler atomos-ingress's record names, and the mechanism stage runs it"]
fn two_compiles_of_the_sources_give_the_same_bytes() {
    let first = tempfile::tempdir().expect("a directory");
    let second = tempfile::tempdir().expect("a directory");
    assert_eq!(
        compiled(first.path(), "ingress.o"),
        compiled(second.path(), "other.o")
    );
}

/// Verifies: REQ-SEC-23. Technique: scenario. Oracle: specification (the
/// digest the compiler record holds, reviewed against the sources).
#[test]
#[ignore = "an oracle: needs the compiler atomos-ingress's record names, and the mechanism stage runs it"]
fn the_object_is_the_one_whose_digest_the_compiler_record_holds() {
    let directory = tempfile::tempdir().expect("a directory");
    let object = compiled(directory.path(), "ingress.o");
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    hasher.update(&object);
    let digest = hex::encode(hasher.finish());
    assert_eq!(
        digest, COMPILER.object_sha256,
        "the sources, the compiler's arguments or its package's revision changed: review the \
         object and record its digest in layout.rs's COMPILER"
    );
}

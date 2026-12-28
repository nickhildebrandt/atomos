// SPDX-License-Identifier: Apache-2.0

//! The ingress program as the compiler makes it: the compiler
//! `layout::COMPILER` names, by its path and held to its release, with the
//! arguments the build's facility gives it (`layout::COMPILER_ARGUMENTS`),
//! and read by the loader's own reader of an object (`xdp::object`) --
//! what the loader reads on the machine -- held to GNU readelf's reading of
//! the same bytes. Every map the object defines is the one `layout` says,
//! the program is where the loader asks for it, two compiles give the same
//! bytes, and they are the bytes whose digest the record holds. The
//! kernel's verifier judges the program on a booted machine, where
//! `atomos-ingress` loads it (the acceptance tests); this machine's kernel
//! loads no BPF program for an unprivileged user.

use std::path::Path;

use atomos_ingress_definition::layout::{
    COMPILER, COMPILER_ARGUMENTS, MAPS, PROGRAM, SOURCE, SOURCES,
};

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

/// GNU readelf, binutils', a reader of ELF that shares no code with the
/// loader's.
const READELF: &str = "/usr/bin/readelf";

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
/// needs, whose filter is `filter`: one list for each such group.
fn programs_of(crate_name: &str, filter: Option<&str>) -> Vec<Vec<&'static str>> {
    include_str!("../../../ci/oracles.tsv")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let columns: Vec<&str> = line.split('\t').collect();
            let named = columns
                .get(2)
                .and_then(|column| column.strip_prefix("filter: "));
            (columns.first() == Some(&crate_name) && named == filter)
                .then(|| columns.get(1).map(|programs| programs.split(' ').collect()))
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
    assert_eq!(
        programs_of("atomos-ingress", None),
        [[COMPILER.path, READELF]]
    );
    assert_eq!(
        programs_of(
            "atomos-modules",
            Some("clang_compiles_the_program_the_module_builds")
        ),
        [[COMPILER.path]]
    );
}

/// Verifies: REQ-FIREWALL-153, REQ-SEC-23. Technique: differential. Oracle:
/// GNU readelf's symbols and relocations of the same object.
#[test]
#[ignore = "an oracle: needs the compiler atomos-ingress-definition's record names and readelf, and the mechanism stage runs it"]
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

/// Verifies: REQ-SEC-23. Technique: metamorphic. Oracle: relation (two
/// compiles in two directories give the same bytes).
#[test]
#[ignore = "an oracle: needs the compiler atomos-ingress-definition's record names, and the mechanism stage runs it"]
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
/// Verifies: REQ-SEC-23. Technique: scenario. Oracle: specification (the
/// digest the compiler record holds, reviewed against the sources).
#[test]
#[ignore = "an oracle: needs the compiler atomos-ingress-definition's record names, and the mechanism stage runs it"]
fn the_object_is_the_one_whose_digest_the_compiler_record_holds() {
    let directory = tempfile::tempdir().expect("a directory");
    let object = compiled(directory.path(), "ingress.o");
    let mut hasher = atomos_cryptography::digest::Hashing::content();
    hasher.update(&object);
    let digest = hex::encode(hasher.finish());
    assert_eq!(
        digest, COMPILER.object_sha256,
        "the sources, the compiler's arguments or its package's revision changed: review the \
         object and record its digest in layout.rs's COMPILER"
    );
}

// SPDX-License-Identifier: GPL-2.0-only

//! The libraries the built Shell needs, as its ELF dynamic section names
//! them: the C library -- `libc`, its mathematics `libm` and its dynamic
//! linker `ld-linux` --, the compiler's runtime `libgcc_s` and PCRE2 for
//! UTF-32 text, nothing else (CONTRIBUTING §11, "The atomos Shell's licence boundary";
//! the coordinator's ruling 5 of 2026-12-29). A library more is a new
//! dependency of every machine the Shell runs on, and one of another
//! licence a question of the boundary: it is decided, never found linked.

use std::collections::BTreeSet;
use std::process::Command;

/// The libraries `aosh` may need, by the name its dynamic section gives,
/// but the dynamic linker's, whose name is the architecture's.
const ALLOWED: [&str; 4] = [
    "libc.so.6",
    "libgcc_s.so.1",
    "libm.so.6",
    "libpcre2-32.so.0",
];

/// What the dynamic linker's name begins with, on every architecture
/// (`ld-linux-x86-64.so.2`, `ld-linux-aarch64.so.1`).
const DYNAMIC_LINKER: &str = "ld-linux-";

/// Whether `library` is one `aosh` may need.
fn allowed(library: &str) -> bool {
    ALLOWED.contains(&library) || library.starts_with(DYNAMIC_LINKER)
}

/// The libraries the dynamic section of the program at `path` names, each
/// `(NEEDED)` entry's, as `readelf -d` prints them.
fn needed(path: &str) -> BTreeSet<String> {
    let output = Command::new("readelf")
        .args(["--dynamic", "--wide", path])
        .output()
        .expect("readelf runs (binutils, beside the linker)");
    assert!(output.status.success(), "readelf reads {path}: {output:?}");
    String::from_utf8(output.stdout)
        .expect("readelf prints text")
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| {
            let (_, library) = line.split_once('[')?;
            Some(library.strip_suffix(']')?.to_owned())
        })
        .collect()
}

/// Verifies: REQ-SHELL-2.
/// Technique: scenario, over the one program built. Oracle:
/// the ELF dynamic section, as binutils' `readelf` reads it -- the
/// libraries the dynamic linker loads for `aosh`.
#[test]
fn the_shell_needs_the_c_library_its_runtime_and_pcre2_alone() {
    let needed = needed(env!("CARGO_BIN_EXE_aosh"));
    let beyond: Vec<&String> = needed.iter().filter(|library| !allowed(library)).collect();
    assert!(
        beyond.is_empty(),
        "aosh needs {beyond:?} beyond {ALLOWED:?} and the dynamic linker"
    );
    for library in ["libc.so.6", "libpcre2-32.so.0"] {
        assert!(needed.contains(library), "aosh needs {library}: {needed:?}");
    }
}

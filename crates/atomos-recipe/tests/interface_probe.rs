// SPDX-License-Identifier: Apache-2.0

//! The interface digest held to real libraries: a measurement on a build
//! VM, never a check of the gates, which build no library (02-recipekeys;
//! basebuildplan §3.2, whose probes were one C library of five symbols).
//!
//! The probe builds each library twice from other code under one interface
//! -- another optimisation level, a changed function body -- with the
//! line's compilers, links one program against each build, and lays them
//! out under the directory `ATOMOS_INTERFACE_PROBE` names:
//!
//! ```text
//! <library>/a/        the first build's install tree
//! <library>/b/        the second's
//! <library>/a.program the program linked against the first
//! <library>/b.program the program linked against the second
//! ```
//!
//! What holds by construction is checked: where the two builds' interface
//! digests are equal, the two programs are the same bytes -- a key that
//! holds the interface digest never serves a program built against another
//! interface. Where the digests differ, the libraries whose interfaces
//! differ are printed with each interface's text, for the measurement's
//! record: a rebuild the digest asks for, never a wrong key.

use std::collections::BTreeMap;

use atomos_image::elf;
use atomos_recipe::artefact::{Artefact, Content};

/// Every shared library of `artefact`, by its path, with its interface's
/// text.
fn interfaces(artefact: &Artefact) -> BTreeMap<String, String> {
    artefact
        .entries()
        .filter_map(|(path, content)| match content {
            Content::File { bytes, .. } => elf::interface(bytes)
                .ok()
                .flatten()
                .map(|interface| (path.to_owned(), interface.canonical())),
            Content::Link { .. } | Content::Directory { .. } => None,
        })
        .collect()
}

/// Verifies: REQ-BUILD-703. Technique: differential, two builds of one
/// real library. Oracle: the linker's own output -- a program linked
/// against either build is the same bytes wherever the interface digests
/// are equal.
#[test]
#[ignore = "a measurement: run it with --ignored when a build VM has laid out two builds of each library under ATOMOS_INTERFACE_PROBE"]
fn two_builds_of_one_interface_link_one_program() {
    let Some(top) = std::env::var_os("ATOMOS_INTERFACE_PROBE") else {
        panic!("ATOMOS_INTERFACE_PROBE names no directory of builds");
    };
    let top = std::path::Path::new(&top);
    let mut libraries: Vec<std::path::PathBuf> = std::fs::read_dir(top)
        .expect("the probe's directory")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_dir())
        .collect();
    libraries.sort();
    assert!(!libraries.is_empty(), "no library laid out");
    for library in libraries {
        let read = |side: &str| Artefact::read(&library.join(side)).expect("an install tree");
        let (a, b) = (read("a"), read("b"));
        let program =
            |side: &str| std::fs::read(library.join(format!("{side}.program"))).expect("a program");
        let same_interface = a.interface() == b.interface();
        let same_program = program("a") == program("b");
        println!(
            "{}: output {}, interface {}, program {}",
            library.display(),
            if a.output() == b.output() {
                "equal"
            } else {
                "differs"
            },
            if same_interface { "equal" } else { "differs" },
            if same_program { "equal" } else { "differs" },
        );
        if !same_interface {
            let (left, right) = (interfaces(&a), interfaces(&b));
            for path in left
                .keys()
                .chain(right.keys().filter(|path| !left.contains_key(*path)))
            {
                let (one, other) = (left.get(path), right.get(path));
                if one != other {
                    println!(
                        "  {path}: its interface differs\n--- a\n{}--- b\n{}",
                        one.map_or("none\n", String::as_str),
                        other.map_or("none\n", String::as_str)
                    );
                }
            }
        }
        assert!(
            !same_interface || same_program,
            "{}: one interface digest, two programs",
            library.display()
        );
    }
}

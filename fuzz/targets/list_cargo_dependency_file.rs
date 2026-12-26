// SPDX-License-Identifier: Apache-2.0

//! A dependency file cargo writes beside a test program (rustc's
//! `--emit=dep-info`, `<target>: <file> ...`) as the CI's driver reads it
//! for what the program is compiled from (`atomos_ci::verdict::base`): any
//! text is read, the same each time, and every file read lies below the
//! root, said from it with its `.` and `..` resolved, and is a name of the
//! rule's one line.

use std::path::Path;

use atomos_ci::verdict::base::dependencies;

/// One run: the input read as a dependency file of the root `/w`.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let root = Path::new("/w");
    let read = dependencies(&text, root);
    for file in &read {
        assert!(!file.is_empty(), "a file, never the root itself");
        assert!(!file.starts_with('/'), "a file said from the root");
        assert!(!file.contains('\n'), "a file of the rule's one line");
        assert!(
            Path::new(file)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_))),
            "a file named in its own words, no `.` or `..` left"
        );
    }
    assert_eq!(dependencies(&text, root), read, "read the same again");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("list_cargo_dependency_file: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

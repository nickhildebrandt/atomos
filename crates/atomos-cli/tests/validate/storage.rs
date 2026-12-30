// SPDX-License-Identifier: Apache-2.0

//! The storage design's examples (§5.2) validated and held to their golden
//! copies under tests/golden/storage: what `atomos validate` says of each
//! example's pools, a seam of its own.

use super::{atomos, directory, one};

/// What `validate` said of a machine, the way a golden copy holds it: the
/// exit code, then standard output and standard error, the project's
/// directory as `<project>` and each step's seconds as `[..]`.
fn as_golden(at: &std::path::Path, out: &std::process::Output) -> String {
    let directory = at.display().to_string();
    let timed = |line: &str| -> String {
        let Some(rest) = line.strip_suffix("\u{a0}s") else {
            return line.to_owned();
        };
        match rest.rsplit_once(' ') {
            Some((before, seconds))
                if !seconds.is_empty()
                    && seconds.chars().all(|c| c.is_ascii_digit() || c == '.') =>
            {
                format!("{before} [..]\u{a0}s")
            }
            _ => line.to_owned(),
        }
    };
    let lines = |bytes: &[u8]| -> String {
        String::from_utf8_lossy(bytes)
            .replace(&directory, "<project>")
            .lines()
            .map(|line| timed(line) + "\n")
            .collect()
    };
    format!(
        "exit: {}\n--- standard output\n{}--- standard error\n{}",
        out.status
            .code()
            .map_or_else(|| "none".to_owned(), |code| code.to_string()),
        lines(&out.stdout),
        lines(&out.stderr)
    )
}

pub(super) fn the_storage_design_s_examples_validate_as_their_golden_copies_say() {
    // The storage design's §5.2, its storage parts as `atomos validate`
    // says them to a person: the exit, the decision of each pool's
    // redundancy, and every finding it is held to -- a lowering
    // acknowledged and one not. `ATOMOS_BLESS=1` writes the golden copies
    // under tests/golden/storage again, for their diff to be read. The
    // examples are the schema's documentation, not a machine this crate
    // keeps: some are refused on purpose.
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/storage");
    let goldens = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/storage");
    let mut examples: Vec<std::path::PathBuf> = std::fs::read_dir(&fixtures)
        .expect("the examples")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    examples.sort();
    assert_eq!(examples.len(), 8, "{examples:?}");
    for example in examples {
        let name = example
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".atomos.yaml"))
            .expect("an example's file")
            .to_owned();
        let temporary = directory(&format!("storage-{name}"));
        let at = temporary.path();
        one(
            at,
            "box",
            &std::fs::read_to_string(&example).expect("the example"),
        );
        let out = atomos()
            .args(["validate", "box.atomos.yaml"])
            .current_dir(at)
            .output()
            .expect("it runs");
        atomos_testkit::golden::held(goldens.join(format!("{name}.txt")), as_golden(at, &out));
    }
}

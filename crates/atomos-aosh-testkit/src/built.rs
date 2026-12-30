// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! Where cargo built a program, as its messages say it: the Shell is built
//! by `cargo build --message-format=json` from the checks' target, since no
//! crate of atomos may depend on it and so have cargo build it beside the
//! tests -- and built each run, so that the checks judge the tree's own
//! Shell, never a program left in the target directory by another.

use std::path::PathBuf;

/// The executable cargo built for the program `name`, as its messages,
/// `messages`, one JSON object a line, name it: the `executable` of the
/// last `compiler-artifact` of a target of that name that is a program.
/// None where they name none.
#[must_use]
pub fn executable(messages: &str, name: &str) -> Option<PathBuf> {
    messages
        .lines()
        .filter_map(|line| atomos_json::from_str::<atomos_json::Value>(line).ok())
        .filter(|message| {
            message["reason"] == "compiler-artifact"
                && message["target"]["name"] == name
                && message["target"]["kind"]
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "bin"))
        })
        .filter_map(|message| message["executable"].as_str().map(PathBuf::from))
        .next_back()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::executable;

    /// A `compiler-artifact` message of cargo's for the target `name` of
    /// the kind `kind`, built into `executable`.
    fn artifact(name: &str, kind: &str, executable: &str) -> String {
        format!(
            r#"{{"reason":"compiler-artifact","target":{{"name":"{name}","kind":["{kind}"]}},"executable":"{executable}"}}"#
        )
    }

    /// Verifies: REQ-SHELL-446. Technique: partition -- the program's
    /// artifact among a library's, another program's, cargo's other
    /// messages and lines that are no JSON. Oracle: cargo's documented
    /// message format (`compiler-artifact`, its `target` and
    /// `executable`).
    #[test]
    fn the_program_s_executable_is_read_from_cargo_s_messages() {
        let messages = [
            r#"{"reason":"build-script-executed","package_id":"x"}"#.to_owned(),
            artifact("aosh", "lib", "/t/debug/libaosh.rlib"),
            artifact("other", "bin", "/t/debug/other"),
            "   Compiling aosh v0.1.0".to_owned(),
            artifact("aosh", "bin", "/t/debug/aosh"),
            r#"{"reason":"build-finished","success":true}"#.to_owned(),
        ]
        .join("\n");
        assert_eq!(
            executable(&messages, "aosh"),
            Some(PathBuf::from("/t/debug/aosh"))
        );
        assert_eq!(executable(&messages, "absent"), None);
        assert_eq!(
            executable(&artifact("aosh", "lib", "/t/x"), "aosh"),
            None,
            "a library is no program"
        );
    }
}

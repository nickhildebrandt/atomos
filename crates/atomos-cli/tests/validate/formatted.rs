// SPDX-License-Identifier: Apache-2.0

//! A project formatted by `atomos format`, end to end (S-FORM-1): the
//! build plan of each of its machines the same before and after, however
//! its keys were written, and the files in the one form the repository
//! holds. Apart from the target's root so that each file stays within
//! CONTRIBUTING.md 5d rule 10's 3,000 lines.

use crate::{atomos, directory, every_file_copied};

/// The section `Build plan` of what `atomos validate --plan` says of
/// `machine`: every step, its key -- the digest of all it reads -- and its
/// summary.
fn build_plan(machine: &std::path::Path) -> String {
    let out = atomos()
        .args([
            "validate",
            machine.to_str().expect("a path of text"),
            "--plan",
        ])
        .output()
        .expect("run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let Some((_, plan)) = stdout.split_once("Build plan") else {
        panic!("no build plan:\n{stdout}");
    };
    plan.lines()
        .take_while(|line| !line.starts_with('\u{251c}') && !line.starts_with('\u{2514}'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The lines of `text` that are not blank.
fn written_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .collect()
}

/// Verifies: S-FORM-1. Technique: metamorphic -- a project's files written
/// with every block's keys in the reverse of the schema's order, then put
/// in their form by `atomos format`. Oracle: the build plan, each step's
/// key the digest of what it reads, the same all three times; and the form
/// the files the repository holds, line for line but for blank lines.
/// Formatting changes nothing a build reads, and finds the one form
/// however the keys were written.
pub(crate) fn formatting_a_project_changes_no_step_of_its_build_plan() {
    use atomos_config::schema::registry::{self, File};

    for (example, machines) in [("office", &["gw01", "files"][..]), ("ci", &["runner"][..])] {
        let at = directory(&format!("format-{example}"));
        let original = std::path::Path::new("../../examples").join(example);
        every_file_copied(&original, at.path());
        let plans = || -> Vec<String> {
            machines
                .iter()
                .map(|machine| build_plan(&at.path().join(format!("{machine}.atomos.yaml"))))
                .collect()
        };
        let before = plans();
        let files: Vec<(std::path::PathBuf, File)> = std::fs::read_dir(at.path())
            .expect("the project")
            .filter_map(|entry| {
                let path = entry.expect("an entry").path();
                let name = path.file_name()?.to_str()?.to_owned();
                let file = if name == atomos_config::project::FILE {
                    File::Project
                } else {
                    name.strip_suffix(atomos_config::project::IMAGE_SUFFIX)?;
                    File::Image
                };
                Some((path, file))
            })
            .collect();
        assert_eq!(files.len(), machines.len() + 1, "{example}: {files:?}");
        let schema = registry::registry();
        for (path, file) in &files {
            let text = std::fs::read_to_string(path).expect("a file of the project");
            let reversed = atomos_yaml_edit::read(&text)
                .expect("read")
                .canonical(&|at: &atomos_yaml_edit::Path| {
                    let mut keys = schema.keys(*file, &at.segments);
                    keys.reverse();
                    keys
                })
                .expect("written in reverse")
                .into_text();
            std::fs::write(path, reversed).expect("written");
        }
        assert_eq!(plans(), before, "{example}: its keys reversed");

        let out = atomos()
            .args(["format", "-p", at.path().to_str().expect("a path of text")])
            .output()
            .expect("run");
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(plans(), before, "{example}: formatted");
        for (path, _) in &files {
            let formed = std::fs::read_to_string(path).expect("formatted");
            let held = std::fs::read_to_string(original.join(path.file_name().expect("a name")))
                .expect("the repository's");
            assert_eq!(
                written_lines(&formed),
                written_lines(&held),
                "{}",
                path.display()
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A project put in its one canonical form by `atomos tidy` (decision
//! 0282, rule S-FORM-1, roadmap M3.183): its build plan the same before,
//! with every block's keys reversed, and after, and its files then the
//! repository's.

use super::{atomos, directory};

/// Every file below `from` copied to the same place below `to`: a project's
/// files, and the directories it keeps beside them -- the sources its
/// tests place (roadmap M3.151) among them.
pub(super) fn every_file_copied(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("a directory for the project");
    for entry in std::fs::read_dir(from).expect("the fixture") {
        let path = entry.expect("an entry").path();
        let copy = to.join(path.file_name().expect("a name"));
        if path.is_dir() {
            every_file_copied(&path, &copy);
        } else {
            std::fs::copy(&path, &copy).expect("copied");
        }
    }
}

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
/// in their form by `atomos tidy`. Oracle: the build plan, each step's
/// key the digest of what it reads, the same all three times; and the form
/// the files the repository holds, line for line but for blank lines.
/// Tidying changes nothing a build reads, and finds the one form
/// however the keys were written.
pub(super) fn tidying_a_project_changes_no_step_of_its_build_plan() {
    use atomos_config::schema::registry::{self, File};

    for (example, machines) in [("office", &["gw01", "files"][..]), ("ci", &["runner"][..])] {
        let at = directory(&format!("tidy-{example}"));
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
                    name.strip_suffix(atomos_config::project::MACHINE_SUFFIX)?;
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
            .args(["tidy", "-p", at.path().to_str().expect("a path of text")])
            .output()
            .expect("run");
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(plans(), before, "{example}: tidied");
        for (path, _) in &files {
            let formed = std::fs::read_to_string(path).expect("tidied");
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

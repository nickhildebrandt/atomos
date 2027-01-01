// SPDX-License-Identifier: Apache-2.0

//! The project store as the command line meets a project (decision 0375,
//! research `project-store.md` §6.2): what the build reads of a project,
//! gathered once for every command that takes a version of it, and the
//! files of the project's directory nothing reads, which `validate` says.
//!
//! What the build reads is read here as every command reads it: the
//! project's file and each machine's, each rendered with its variables, and
//! every machine assembled, by the one reading a command makes of the
//! project ([`crate::reading::Resolution`]), its sources listed by the one
//! place that resolves them (`atomos_config::inputs::read_by_the_build`).
//! Beside them, the lock list where it is kept, and every file a variable
//! reads.

use std::path::Path;
use std::sync::Arc;

use atomos_error::Error;
use atomos_output::Output;
use atomos_project_store::snapshot::{Reading, Selection};

use crate::reading::Resolution;

/// What the build reads of the project `resolution` read, in its file's
/// directory: the places beside the file no version holds withheld
/// ([`withheld`]).
///
/// # Errors
///
/// The project or a machine of it does not read.
pub(crate) fn selection(resolution: &Arc<Resolution>) -> Result<Selection, Error> {
    let project = resolution.file();
    let root = crate::program::directory_of(project);
    let mut selection = Selection::new(withheld(project));
    with_its_variables(&mut selection, root, project)?;
    let lock = crate::lock::kept_beside(project);
    if lock.is_file() {
        add(&mut selection, root, &lock, Reading::Followed);
    }
    // What the project's own file names for the check to read: its
    // workloads' dashboards and documents.
    for input in atomos_config::inputs::read_for_the_project(resolution.project(), project) {
        added(&mut selection, root, &input);
    }
    // Every machine's place and the machine assembled, both in the order
    // of the project's entries.
    let places = resolution.places();
    for (place, machine) in places.iter().zip(resolution.machines()?) {
        let file = place.file();
        with_its_variables(&mut selection, root, file)?;
        for input in atomos_config::inputs::read_by_the_build(&machine.config, file, Some(project))
        {
            added(&mut selection, root, &input);
        }
    }
    Ok(selection)
}

/// The source `input` of the project in `root`, read as the build or the
/// check reads it: a tree walked, a file a link to which is followed, or
/// one thing as itself.
fn added(selection: &mut Selection, root: &Path, input: &atomos_config::inputs::Input<'_>) {
    let reading = match input.walked() {
        Some(dot_files) => Reading::Tree { dot_files },
        None if input.followed() => Reading::Followed,
        None => Reading::Itself,
    };
    selection.add(&directory_in(root, input.named_in()), input.from(), reading);
}

/// The places the project whose file is `project` keeps beside it
/// ([`crate::program::beside`]) that no version holds, by their names: the
/// ledger's replica, the admission register, the brake's records, the
/// vault and the keys -- every one but the lock list, which the build
/// reads. Each is the project's own, here, and none is a version's to
/// carry or to write over elsewhere.
pub(crate) fn withheld(project: &Path) -> Vec<String> {
    [
        crate::ledger::replica_of(project),
        crate::register::directory(project),
        crate::brake::records(project),
        crate::vault::beside(project),
        crate::material::beside(project),
    ]
    .iter()
    .filter_map(|place| place.file_name())
    .map(|name| name.to_string_lossy().into_owned())
    .collect()
}

/// The file `file` of the project in `root`, and every file a variable it
/// declares reads, beside it.
fn with_its_variables(selection: &mut Selection, root: &Path, file: &Path) -> Result<(), Error> {
    add(selection, root, file, Reading::Followed);
    let display = file.display().to_string();
    let source = crate::reading::hand_written(file)?;
    for variable in atomos_config::schema::variables::declared(&display, &source)? {
        if let Some(read) = &variable.value.file {
            selection.add(&directory_in(root, file), &read.value, Reading::Followed);
        }
    }
    Ok(())
}

/// The file `file`, read as `reading`, by its name in its directory.
fn add(selection: &mut Selection, root: &Path, file: &Path, reading: Reading) {
    let name = file
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    selection.add(&directory_in(root, file), &name, reading);
}

/// The directory `file` is in, as a path in the project's directory `root`:
/// empty for the project's own.
fn directory_in(root: &Path, file: &Path) -> String {
    let directory = crate::program::directory_of(file);
    directory
        .strip_prefix(root)
        .unwrap_or(directory)
        .to_string_lossy()
        .into_owned()
}

/// How a settings file a build is given by `--settings` is named.
const SETTINGS: &str = ".settings.yaml";

/// Whether the file at `path` of a project's directory is never called
/// unread: a README or a licence file, which no build reads and nobody
/// takes for one (version control's own files the survey passes over).
fn never_unread(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_uppercase();
    ["README", "LICENSE", "LICENCE", "COPYING"]
        .iter()
        .any(|stem| {
            name.strip_prefix(stem)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        })
}

/// Said after a command that read every machine of the project
/// `resolution` read: each file of its directory nothing the build reads
/// is, and each source the build reads from outside the project, as a note
/// -- a version holds what the build reads inside the project alone, so
/// nothing is left out of one without a word (research `project-store.md`
/// §6.2).
pub(crate) fn unreferenced(resolution: &Arc<Resolution>, output: &Output) {
    let root = crate::program::directory_of(resolution.file());
    let listed = selection(resolution).and_then(|selection| {
        let survey = selection.survey(root)?;
        let outside: Vec<String> = survey.outside().map(str::to_owned).collect();
        Ok((
            survey.unreferenced(root, &[crate::init::AGENTS_FILE])?,
            outside,
        ))
    });
    let text = match listed {
        Ok((unread, outside)) => {
            let them = |paths: &[String]| if paths.len() == 1 { "it" } else { "them" };
            let (settings, unread): (Vec<String>, Vec<String>) = unread
                .into_iter()
                .filter(|path| !never_unread(path))
                .partition(|path| path.ends_with(SETTINGS));
            let mut said = Vec::new();
            if !unread.is_empty() {
                said.push(format!(
                    "nothing the build reads is {}: a version of the project holds what the \
                     build reads alone, and leaves {} out",
                    unread.join(", "),
                    them(&unread)
                ));
            }
            if !outside.is_empty() {
                said.push(format!(
                    "the build reads {} from outside the project: a version of the project \
                     holds what is inside it alone, and leaves {} out",
                    outside.join(", "),
                    them(&outside)
                ));
            }
            if !settings.is_empty() {
                said.push(format!(
                    "{} {} read only when a build is given {} by --settings",
                    settings.join(", "),
                    if settings.len() == 1 { "is" } else { "are" },
                    them(&settings)
                ));
            }
            if said.is_empty() {
                return;
            }
            said.join("; ")
        }
        Err(error) => format!(
            "what nothing the build reads is could not be listed, as no version of the project \
             could be taken: {}",
            atomos_error::said(error.as_ref())
        ),
    };
    output.finding(&atomos_config::warnings::PROJECT_FILE_UNREFERENCED, &text);
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{selection, withheld};

    /// `text` written at `path` below `root`, its directories made.
    fn write(root: &Path, path: &str, text: &str) {
        let place = root.join(path);
        std::fs::create_dir_all(place.parent().expect("a directory")).expect("made");
        std::fs::write(place, text).expect("written");
    }

    #[test]
    fn a_readme_or_a_licence_is_never_unread_and_another_file_is() {
        // Requirement: the coordinator's ruling of 2026-12-31 (C73-b, 6).
        // Technique: equivalence classes of a file's name, a near miss
        // among them. Oracle: the ruling's list.
        for (path, never) in [
            ("README.md", true),
            ("docs/README", true),
            ("LICENSE", true),
            ("Licence.md", true),
            ("COPYING.txt", true),
            ("READMEs.txt", false),
            ("notes.txt", false),
        ] {
            assert_eq!(super::never_unread(path), never, "{path}");
        }
    }

    #[test]
    fn a_project_s_selection_holds_its_files_its_sources_and_its_variables_files() {
        // Decision 0375 (amended 2026-12-30), research project-store.md
        // §6.2 -- requirement: a version holds exactly what the build and
        // the check read. Technique: equivalence partitions over what a
        // project reads -- its file and a machine's in a directory of its
        // own, the lock list, a variable's file, a copy's source and its
        // security document, a tree, a test's file, a source outside, an
        // absolute source inside the project -- beside a file nothing reads
        // and every place kept beside the project's file but the lock list:
        // the ledger's replica, the admission register, the brake's
        // records, the vault, the keys (the review's finding 5). Oracle:
        // the fields that name each, and `program::beside`'s endings.
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/ci");
        let project = std::fs::read_to_string(example.join("atomos.project.yaml"))
            .expect("the example's project")
            .replace(
                "  - name: runner\n    instances: one\n",
                "  - name: runner\n    instances: one\n    file: machines/runner.atomos.yaml\n",
            );
        write(
            root,
            "atomos.project.yaml",
            &format!("{project}variables:\n  - name: release\n    file: RELEASE\n"),
        );
        // The project's variable, used where a variable is: nothing unused
        // is declared.
        let machine = std::fs::read_to_string(example.join("runner.atomos.yaml"))
            .expect("the example's machine")
            .replace(
                "description: A virtual machine with a pool for work",
                "description: \"A virtual machine with a pool for work, ${release}\"",
            );
        write(
            root,
            "machines/runner.atomos.yaml",
            &format!(
                "{machine}files:\n  - from: motd\n    to: /etc/motd\n    \
                 security_documents:\n      - motd.vex.json\n  - from: site\n    to: \
                 /srv/site\n    recursive: true\n    dot_files: false\n  - from: \
                 /etc/hostname\n    to: /etc/copied\n    mode: \"0644\"\n  - from: \
                 {}/machines/absolute.txt\n    to: /etc/absolute\n    mode: \"0644\"\n",
                root.display()
            ),
        );
        write(root, "RELEASE", "1");
        write(root, "atomos.project.lock", "");
        write(root, "machines/motd", "hi\n");
        write(root, "machines/motd.vex.json", "{}\n");
        write(root, "machines/site/index.html", "<p>\n");
        write(root, "notes.txt", "mine\n");
        write(root, "AGENTS.md", "# Working on this atomos project\n");
        write(root, "machines/absolute.txt", "here\n");
        write(root, "atomos.project.vault", "sealed\n");
        write(root, "atomos.project.keys/gw/db.key", "private\n");
        write(root, "atomos.project.brake/gw.ledger/0001", "record\n");
        write(root, "atomos.project.register/checkpoint", "head\n");
        write(root, "atomos.project.store/objects/sha512/00/x", "object\n");
        let project = root.join("atomos.project.yaml");
        assert_eq!(
            withheld(&project),
            [
                "atomos.project.store",
                "atomos.project.register",
                "atomos.project.brake",
                "atomos.project.vault",
                "atomos.project.keys"
            ]
        );
        let resolution = crate::reading::resolution(&project).expect("the project read");
        let selection = selection(&resolution).expect("a selection");
        let survey = selection.survey(root).expect("surveyed");
        assert_eq!(survey.outside().collect::<Vec<_>>(), ["/etc/hostname"]);
        assert_eq!(
            survey.held().collect::<Vec<_>>(),
            [
                "RELEASE",
                "atomos.project.lock",
                "atomos.project.yaml",
                "machines/absolute.txt",
                "machines/motd",
                "machines/motd.vex.json",
                "machines/runner.atomos.yaml",
                "machines/site",
                "machines/site/index.html",
            ]
        );
        assert_eq!(
            survey
                .unreferenced(root, &[crate::init::AGENTS_FILE])
                .expect("listed"),
            ["notes.txt"]
        );
    }
}

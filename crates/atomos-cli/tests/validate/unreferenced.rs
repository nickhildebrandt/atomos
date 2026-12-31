// SPDX-License-Identifier: Apache-2.0

//! What of a project's directory nothing the build reads (decision 0375):
//! said once as a note by `validate` of every machine of the project, with
//! each source read from outside it and where no version can be taken,
//! and the check's refusal of a copied link that leads out of the project.

use super::atomos;

/// `validate` of every machine of the office: nothing said while every file
/// is read; then a file nothing reads, a copy from outside the project and
/// one from a Git repository, each said once as a note; and a copied link
/// that leads out of the project refused.
pub(super) fn the_files_of_a_project_nothing_reads_are_said_once_as_a_note() {
    let temporary = super::projects::office_project("unread");
    let at = temporary.path();
    // Decision 0375 -- requirement: `validate` of every machine of a
    // project says each file of its directory that nothing the build reads
    // is, and each source it reads from outside the project, once, and
    // that a version cannot be taken where it cannot; and that the check
    // refuses a copied link that leads out of the project, so that a
    // project that validates has a version (the coordinator's ruling on
    // the review's decision 7). Technique: state transition -- every file
    // read, a file nothing reads, a copy from outside, a copy from a Git
    // repository, a copy of a tree holding a link that leads out. Oracle:
    // research project-store.md §6.2, the note `project-file-unreferenced`,
    // the refusal naming the link and its target.
    let notes = |at: &std::path::Path| {
        let every = atomos()
            .args(["validate"])
            .current_dir(at)
            .output()
            .expect("run");
        assert!(
            every.status.success(),
            "{}",
            String::from_utf8_lossy(&every.stderr)
        );
        [every.stdout, every.stderr]
            .iter()
            .flat_map(|said| {
                String::from_utf8_lossy(said)
                    .lines()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|line| line.contains("project-file-unreferenced"))
            .collect::<Vec<_>>()
    };
    assert_eq!(notes(at), Vec::<String>::new(), "every file is read");
    std::fs::write(at.join("notes.txt"), "mine\n").expect("written");
    let listed = notes(at);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(
        listed[0].starts_with(
            "note[project-file-unreferenced]: nothing the build reads is notes.txt: a version"
        ),
        "{listed:?}"
    );
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("read");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!("{files}files:\n  - from: /etc/passwd\n    to: /etc/copied\n    mode: \"0644\"\n"),
    )
    .expect("written");
    let outside = notes(at);
    assert_eq!(outside.len(), 1, "{outside:?}");
    assert!(
        outside[0].contains(
            "leaves it out; the build reads /etc/passwd from outside the project: a version of \
             the project holds what is inside it alone"
        ),
        "{outside:?}"
    );
    std::fs::create_dir_all(at.join(".git")).expect("a repository");
    std::fs::write(at.join(".git/config"), "[core]\n").expect("written");
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("read");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!("{files}  - from: .git/config\n    to: /etc/gitconfig\n"),
    )
    .expect("written");
    let refused = notes(at);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0].contains("no version of the project could be taken")
            && refused[0].contains(".git/config is in a Git repository"),
        "{refused:?}"
    );
    std::fs::write(at.join("files.atomos.yaml"), &files).expect("written back");
    std::fs::create_dir(at.join("site")).expect("a directory");
    std::os::unix::fs::symlink("/etc/passwd", at.join("site/away")).expect("a link");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!(
            "{files}  - from: site\n    to: /srv/site\n    recursive: true\n    dot_files: false\n"
        ),
    )
    .expect("written");
    let out = atomos()
        .args(["validate"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("a link that leads out of the project")
            && said.contains("site/away is a link to \"/etc/passwd\""),
        "{said}"
    );
}

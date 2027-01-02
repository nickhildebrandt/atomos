// SPDX-License-Identifier: Apache-2.0

//! What of a project's directory nothing the build reads (decision 0375):
//! said once as a note by `validate` of every machine of the project, with
//! where no version can be taken, the refusal of a source outside it
//! (REQ-RESOURCE-84) and the check's refusal of a copied link that leads
//! out of the project.

use super::atomos;

/// `validate` of every machine of the office: nothing said while every file
/// is read; then a file nothing reads and a copy from a Git repository,
/// each said once as a note; a copy from outside the project and a copied
/// link that leads out of the project refused.
pub(super) fn the_files_of_a_project_nothing_reads_are_said_once_as_a_note() {
    let temporary = super::projects::office_project("unread");
    let at = temporary.path();
    // Decision 0375 as amended 2026-12-31 -- requirement: `validate` of
    // every machine of a project says each file of its directory that
    // nothing the build reads is, once, and that a version cannot be taken
    // where it cannot; it refuses a source outside the project at its place
    // (REQ-RESOURCE-84) and a copied link that leads out of the project, so
    // that a project that validates has a version (the coordinator's ruling
    // on the review's decision 7). Technique: state transition -- every
    // file read, a file nothing reads, a copy from outside, a copy from a
    // Git repository, a copy of a tree holding a link that leads out.
    // Oracle: research project-store.md §6.2, the note
    // `project-file-unreferenced`, the refusals naming the source, the link
    // and its target.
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
    // A copy from outside the project is no note: every file a
    // configuration names is the project's (REQ-RESOURCE-84), and
    // `validate` refuses it.
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("read");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!("{files}files:\n  - from: /etc/passwd\n    to: /etc/copied\n    mode: \"0644\"\n"),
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
        said.contains("a source on the build machine, outside the project"),
        "{said}"
    );
    std::fs::write(at.join("files.atomos.yaml"), &files).expect("written back");
    std::fs::create_dir_all(at.join(".git")).expect("a repository");
    std::fs::write(at.join(".git/config"), "[core]\n").expect("written");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!("{files}files:\n  - from: .git/config\n    to: /etc/gitconfig\n"),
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
            "{files}files:\n  - from: site\n    to: /srv/site\n    recursive: true\n    dot_files: false\n"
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

/// The example at `from` copied into `to`, its directories with it.
fn copied_example(from: &std::path::Path, to: &std::path::Path) {
    for entry in std::fs::read_dir(from).expect("the example") {
        let entry = entry.expect("an entry");
        let at = to.join(entry.file_name());
        if entry.file_type().expect("its type").is_dir() {
            std::fs::create_dir_all(&at).expect("made");
            copied_example(&entry.path(), &at);
        } else {
            std::fs::copy(entry.path(), &at).expect("copied");
        }
    }
}

/// `validate` of every example calls no README unread, and lobby's names
/// the settings file its README writes, and the office's the two it ships,
/// as read when a build is given them.
pub(super) fn an_example_s_readme_is_never_unread_and_a_settings_file_is_given() {
    // The coordinator's ruling of 2026-12-31 (C73-b, 6) -- requirement: a
    // README, a licence file and version control's own files are never
    // called unread, and a settings file is named with how it is used, not
    // as an error of the person's. Technique: every example, each copied,
    // lobby with the settings file its README writes and the office with
    // the two it ships (realuse-r17-4). Oracle: the note's words.
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    for example in [
        "ci",
        "company",
        "laptop-desktop",
        "lobby",
        "office",
        "studio",
    ] {
        let temporary = tempfile::Builder::new()
            .prefix(&format!("atomos-example-{example}-"))
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let at = temporary.path();
        copied_example(&examples.join(example), at);
        let mut expected = Vec::new();
        if example == "lobby" {
            std::fs::write(at.join("kiosk01.settings.yaml"), "hostname: kiosk01\n")
                .expect("written");
            expected.push(
                "note[project-file-unreferenced]: kiosk01.settings.yaml is read only when a \
                 build is given it by --settings"
                    .to_owned(),
            );
        }
        if example == "office" {
            expected.push(
                "note[project-file-unreferenced]: files.settings.yaml, gw01.settings.yaml are \
                 read only when a build is given them by --settings"
                    .to_owned(),
            );
        }
        let out = atomos()
            .args(["validate"])
            .current_dir(at)
            .output()
            .expect("run");
        let notes: Vec<String> = [out.stdout, out.stderr]
            .iter()
            .flat_map(|said| {
                String::from_utf8_lossy(said)
                    .lines()
                    .filter(|line| line.contains("project-file-unreferenced"))
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(notes, expected, "{example}");
    }
}

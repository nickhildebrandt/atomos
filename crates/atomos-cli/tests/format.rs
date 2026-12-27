// SPDX-License-Identifier: Apache-2.0

//! `atomos format` from the outside (decision 0282, rule S-FORM-1, roadmap
//! M3.183): a project's files put in their one canonical form, written
//! together, rehearsed with `--dry-run`, and checked with `--verify` -- the
//! check the contract stage holds every project of the repository to
//! (`contract/canonical`), whose breaker is the project here that is not
//! in its form.
//!
//! Each test names its technique and its oracle; the oracle of every form
//! is the rulebook's: keys in the schema's order, words in flow style,
//! comments where they were written.

#[expect(
    dead_code,
    reason = "the program's runner and the workspace alone: this target formats files"
)]
mod common;

use std::path::Path;

use atomos_testkit::timeout::Timeout;

use common::Workspace;

/// A project's file out of its form: `machines` before `name`, and a
/// comment above `machines` that goes with it.
const PROJECT: &str = "# p -- a project of one machine.\n\n# Its machine.\nmachines:\n  - \
                       name: gw\n    instances: one\nname: p\n";

/// The project's file in its form.
const PROJECT_FORMED: &str = "# p -- a project of one machine.\n\nname: p\n\n# Its machine.\nmachines:\n  - name: gw\n    \
     instances: one\n";

/// A machine's file out of its form: `sleep` before `keyboard`, a list of
/// words as a block, a comment beside `sleep`.
const MACHINE: &str = "sleep: never  # it serves\npackages:\n  - htop\n  - tcpdump\nkeyboard: us\n";

/// The machine's file in its form.
const MACHINE_FORMED: &str = "keyboard: us\nsleep: never  # it serves\npackages: [htop, tcpdump]\n";

/// A project in a workspace of its own, `name`: its file `project`, and
/// `machine` as `gw.atomos.yaml` where one is given.
fn project_laid(name: &str, project: &str, machine: Option<&str>) -> Workspace {
    let at = Workspace::new(&format!("format-{name}"));
    std::fs::write(at.join("atomos.project.yaml"), project).expect("the project's file");
    if let Some(machine) = machine {
        std::fs::write(at.join("gw.atomos.yaml"), machine).expect("the machine's file");
    }
    at
}

/// `atomos format` with `arguments`, run in `at`: its exit code, and what it
/// said on standard output and standard error together.
fn formatted(at: &Path, arguments: &[&str]) -> (Option<i32>, String) {
    let out = common::atomos()
        .timeout(Timeout::Start)
        .current_dir(at)
        .args(["format"])
        .args(arguments)
        .output()
        .expect("run");
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The file `name` of the project at `at`.
fn file_text(at: &Path, name: &str) -> String {
    std::fs::read_to_string(at.join(name)).expect("a file of the project")
}

/// Verifies: S-FORM-1. Technique: breaker -- a project whose files are
/// out of their form, checked. Oracle: specification (the command-line
/// standard's exit 4, the subject not holding).
#[test]
fn a_check_names_each_file_out_of_its_form_with_its_first_difference_and_exits_4() {
    let at = project_laid("check", PROJECT, Some(MACHINE));
    let (exit, said) = formatted(&at, &["--verify"]);
    assert_eq!(exit, Some(4), "{said}");
    for row in [
        "Format checked",
        "./atomos.project.yaml  not in its form, from line 3: `# Its machine.` is to be `name: p`",
        // A cell of the summary says white space once.
        "./gw.atomos.yaml       not in its form, from line 1: `sleep: never # it serves` is to be",
        "2 files are not in their canonical form: it exits with 4",
    ] {
        assert!(said.contains(row), "{row}:\n{said}");
    }
    assert_eq!(
        file_text(&at, "atomos.project.yaml"),
        PROJECT,
        "nothing written"
    );
    assert_eq!(file_text(&at, "gw.atomos.yaml"), MACHINE, "nothing written");
}

/// Verifies: S-FORM-1. Technique: state transition -- out of the form,
/// rehearsed, written, checked, written again. Oracle: specification (the
/// form the rulebook gives each file).
#[test]
fn a_project_is_rehearsed_then_written_in_its_form_and_stays_in_it() {
    let at = project_laid("write", PROJECT, Some(MACHINE));
    let (exit, said) = formatted(&at, &["--dry-run"]);
    assert_eq!(exit, Some(0), "{said}");
    assert!(said.contains("Format rehearsed"), "{said}");
    assert!(
        said.contains("./gw.atomos.yaml       to be written anew, from line 1"),
        "{said}"
    );
    assert_eq!(file_text(&at, "gw.atomos.yaml"), MACHINE, "nothing written");

    let (exit, said) = formatted(&at, &[]);
    assert_eq!(exit, Some(0), "{said}");
    assert!(said.contains("Format complete"), "{said}");
    assert!(
        said.contains("./gw.atomos.yaml       written anew"),
        "{said}"
    );
    assert_eq!(file_text(&at, "atomos.project.yaml"), PROJECT_FORMED);
    assert_eq!(file_text(&at, "gw.atomos.yaml"), MACHINE_FORMED);

    let (exit, said) = formatted(&at, &["--verify"]);
    assert_eq!(exit, Some(0), "{said}");
    assert!(
        said.contains("./gw.atomos.yaml       in its form"),
        "{said}"
    );
    let (exit, said) = formatted(&at, &[]);
    assert_eq!(exit, Some(0), "{said}");
    assert_eq!(
        file_text(&at, "gw.atomos.yaml"),
        MACHINE_FORMED,
        "the same again"
    );
}

/// Verifies: S-FORM-1. Technique: partition of what is named -- a machine
/// by its name, a machine the project does not have, a machine whose
/// entry names its file, a machine whose file is not there. Oracle:
/// specification (CLI-023: the machines named, all where none is).
#[test]
fn the_machines_named_are_formatted_alone_and_an_unknown_one_is_refused() {
    let at = project_laid("named", PROJECT, Some(MACHINE));
    let (exit, said) = formatted(&at, &["gw"]);
    assert_eq!(exit, Some(0), "{said}");
    assert_eq!(file_text(&at, "gw.atomos.yaml"), MACHINE_FORMED);
    assert_eq!(
        file_text(&at, "atomos.project.yaml"),
        PROJECT,
        "the project's file is not named"
    );

    let (exit, said) = formatted(&at, &["nope"]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(
        said.contains("atomos.project.yaml has no machine called \"nope\"; its machines are gw"),
        "{said}"
    );

    // Two machines of one file, and one whose file is not there.
    let named = project_laid(
        "file",
        "name: p\nmachines:\n  - name: gw\n    instances: one\n    file: router.atomos.yaml\n  - \
         name: twin\n    instances: one\n    file: ./router.atomos.yaml\n  - name: gone\n    \
         instances: one\n",
        None,
    );
    std::fs::write(named.join("router.atomos.yaml"), MACHINE).expect("the machine's file");
    let (exit, said) = formatted(&named, &["-p", "atomos.project.yaml"]);
    assert_eq!(exit, Some(0), "{said}");
    assert_eq!(file_text(&named, "router.atomos.yaml"), MACHINE_FORMED);
    assert_eq!(
        said.matches("Read ./router.atomos.yaml").count(),
        1,
        "a file of two machines formatted once: {said}"
    );
    assert!(
        said.contains("names ./gone.atomos.yaml, which is not there: nothing of it is formatted"),
        "{said}"
    );
    // A machine named alone: the one not named is not looked at.
    std::fs::write(named.join("router.atomos.yaml"), MACHINE).expect("the machine's file");
    let (exit, said) = formatted(&named, &["twin"]);
    assert_eq!(exit, Some(0), "{said}");
    assert_eq!(file_text(&named, "router.atomos.yaml"), MACHINE_FORMED);
    assert!(!said.contains("gone"), "{said}");
}

/// Verifies: S-FORM-1. Technique: partition of what cannot be formatted --
/// no project where it is run, a directory with none, a file that is no
/// project's, an entry with no name, a file the editor does not edit.
/// Oracle: specification (each refused, saying where, nothing written).
#[test]
fn what_is_no_project_or_no_file_the_editor_edits_is_refused_saying_where() {
    let empty = Workspace::new("format-empty");
    let (exit, said) = formatted(&empty, &[]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(
        said.contains("the working directory holds no atomos.project.yaml"),
        "{said}"
    );
    let (exit, said) = formatted(&empty, &["-p", "."]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(said.contains(". holds no atomos.project.yaml"), "{said}");
    std::fs::write(empty.join("gw.atomos.yaml"), MACHINE).expect("a machine's file");
    let (exit, said) = formatted(&empty, &["-p", "gw.atomos.yaml"]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(
        said.contains(
            "gw.atomos.yaml is neither a project's directory nor its atomos.project.yaml"
        ),
        "{said}"
    );

    let outside = project_laid(
        "outside",
        "name: p\nmachines:\n  - name: gw\n    instances: one\n    file: ../gw.atomos.yaml\n",
        None,
    );
    let (exit, said) = formatted(&outside, &[]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(
        said.contains(
            "machines[0] names its file \"../gw.atomos.yaml\", outside the project's directory"
        ),
        "{said}"
    );

    let nameless = project_laid("nameless", "name: p\nmachines:\n  - instances: one\n", None);
    let (exit, said) = formatted(&nameless, &[]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(said.contains("machines[0] has no name"), "{said}");

    let anchored = project_laid(
        "anchored",
        "name: p\nmachines:\n  - name: gw\n    instances: one\n",
        Some("a: &x 1\nb: *x\n"),
    );
    let (exit, said) = formatted(&anchored, &["--verify"]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(said.contains("gw.atomos.yaml"), "{said}");
    assert_eq!(file_text(&anchored, "gw.atomos.yaml"), "a: &x 1\nb: *x\n");
}

/// Verifies: S-FORM-1. Technique: partition of a project's files -- one the
/// form refuses (two comments beside one value) before one out of its
/// form. Oracle: specification (`--verify` names each file; a refusal
/// writes nothing and ends the command after every file is judged).
#[test]
fn a_file_the_form_refuses_is_said_beside_every_other_file_and_nothing_is_written() {
    let refusing = "keyboard: # one\n  us # two\n";
    let at = project_laid(
        "refused",
        "name: p\nmachines:\n  - name: gw\n    instances: one\n  - name: files\n    \
         instances: one\n",
        Some(refusing),
    );
    std::fs::write(at.join("files.atomos.yaml"), MACHINE).expect("the machine's file");
    let (exit, said) = formatted(&at, &["--verify"]);
    assert_eq!(exit, Some(1), "{said}");
    for row in [
        "./gw.atomos.yaml       refused: keyboard: two comments stand beside one value",
        "./files.atomos.yaml    not in its form, from line 1",
        "1 file is not in its canonical form: it exits with 4",
        "1 file is not put in its canonical form: ./gw.atomos.yaml",
    ] {
        assert!(said.contains(row), "{row}:\n{said}");
    }
    let (exit, said) = formatted(&at, &[]);
    assert_eq!(exit, Some(1), "{said}");
    assert!(said.contains("and nothing is written"), "{said}");
    assert_eq!(
        file_text(&at, "gw.atomos.yaml"),
        refusing,
        "nothing written"
    );
    assert_eq!(
        file_text(&at, "files.atomos.yaml"),
        MACHINE,
        "nothing written"
    );
}

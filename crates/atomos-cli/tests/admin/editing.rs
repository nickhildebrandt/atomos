// SPDX-License-Identifier: Apache-2.0

//! What `atomos admin` does with a project file the configuration editor
//! does not edit.

use crate::{PHRASE, project_with, run};

/// Verifies: decision 0101. Technique: example. Oracle: specification.
/// A project file the configuration editor does not edit -- a flow
/// collection whose comma begins a line, which the reader reads and the
/// editor leaves to a person (decision 0101) -- lists nobody: `atomos admin init`
/// is refused at the listing, saying so, and the project's file and vault
/// are as they were.
#[test]
fn a_project_file_the_editor_does_not_edit_lists_nobody() {
    let place = project_with("");
    let at = place.path();
    let file = at.join("atomos.project.yaml");
    let written = std::fs::read_to_string(&file).expect("the project");
    let (head, rest) = written.split_once("machines:\n").expect("its machines");
    let rest = rest.replacen("  - name: gw\n", "  - name: gw\n    site: berlin\n", 1);
    assert!(
        head.starts_with("name: office\nsites:\n  - name: berlin\n"),
        "{head}"
    );
    // The site written as a flow sequence whose comma begins a line: YAML
    // the reader takes, and the editor does not edit.
    let before = format!(
        "name: office\nsites: [\n  {{name: berlin, timezone: Europe/Berlin, people: 1}}\n  , \
         {{name: hamburg, timezone: Europe/Berlin, people: 1}}]\nmachines:\n{rest}"
    );
    std::fs::write(&file, &before).expect("flowed");
    let (ok, said) = run(
        at,
        &["admin", "init", "ada", "--mail", "ada@example.org"],
        &[PHRASE, PHRASE],
    );
    assert!(
        !ok && said.contains("reading the project's file to change it")
            && said.contains("a flow collection's comma that begins a line"),
        "{said}\n{before}"
    );
    assert_eq!(std::fs::read_to_string(&file).expect("the project"), before);
    assert!(!at.join("atomos.project.vault").exists());
}

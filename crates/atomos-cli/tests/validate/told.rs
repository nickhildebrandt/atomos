// SPDX-License-Identifier: Apache-2.0

//! One machine of a project validated beside another machine's file that is
//! refused (roadmap M3.344): judged by the facts it is told of the others,
//! the refusal said whole as a warning where it is told nothing of it, and
//! the project refused for any machine's file.

use super::{atomos, own};

/// The office of `examples/office` beside a third machine, `desk`, a single
/// machine on `private` whose address is derived from its name, every
/// choice written -- its file then given a key no block takes: refused as
/// it is read, what it tells the others readable.
fn office_with_a_refused_desk() -> tempfile::TempDir {
    let office = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
    let at = tempfile::Builder::new()
        .prefix("atomos-validate-told-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    for file in std::fs::read_dir(&office).expect("the office") {
        let file = file.expect("a file of the office").path();
        let name = file.file_name().expect("a name");
        std::fs::copy(&file, at.path().join(name)).expect("copied");
    }
    let project = at.path().join("atomos.project.yaml");
    let text = std::fs::read_to_string(&project).expect("the project");
    let entry = "  - name: files\n    instances: one\n";
    assert_eq!(text.matches(entry).count(), 1, "{text}");
    std::fs::write(
        &project,
        text.replacen(
            entry,
            &format!("{entry}  - name: desk\n    instances: one\n"),
            1,
        ),
    )
    .expect("the desk entered");
    let desk = at.path().join("desk.atomos.yaml");
    std::fs::write(&desk, "networks:\n  - network: private\n").expect("the desk");
    atomos_config::recommended::write(&project).expect("its choices written");
    let written = std::fs::read_to_string(&desk).expect("the desk");
    std::fs::write(&desk, format!("{written}colour: blue\n")).expect("the desk refused");
    at
}

/// Verifies: REQ-CONFIG-712, REQ-CONFIG-713, REQ-CONFIG-714. Technique: partition. Oracle: specification.
///
/// Partitioned by what the machine validated is told of the machine whose
/// file is refused -- nothing, a fact -- and by whom the command is about
/// -- one machine, the project (R82-12, R89-5, the coordinator's ruling of
/// 2026-12-27, Q-271, D-20261225-0413-6): one told nothing runs and says
/// the refusal whole as a warning; one told a fact of it is refused naming
/// the fact; the project is refused for any machine's file.
pub(super) fn a_machine_told_nothing_of_a_refused_file_validates_and_says_the_refusal_whole() {
    let at = office_with_a_refused_desk();
    let validated = |named: &str| {
        let out = atomos()
            .args(["validate", named])
            .current_dir(at.path())
            .output()
            .expect("it runs");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    // The file server is at a fixed address on `private` and provides
    // nothing: the desk's file tells it nothing. Breaker: the warning
    // dropped -- the desk's refusal said nowhere.
    let (valid, said) = validated("files.atomos.yaml");
    assert!(valid, "{said}");
    let warned: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with("warning[another-machine-refused]:"))
        .collect();
    assert_eq!(warned.len(), 2, "{said}");
    assert!(
        warned[0].contains("the file of desk is refused, and files is told nothing it says")
            && warned[0].contains("colour"),
        "{said}"
    );
    // And what waits for the desk's file: the checks across every machine.
    assert!(
        warned[1].contains("is checked of files without it, and again once that refusal is mended"),
        "{said}"
    );
    // Whole: its place and its line, the value masked.
    assert!(said.contains("desk.atomos.yaml:"), "{said}");
    assert!(!said.contains("blue"), "{said}");
    assert!(said.contains("Configuration valid"), "{said}");
    // The router provides `private`, which the desk is on: what it is told
    // of the desk is the desk's file's. Breaker: the told fact ignored.
    let (valid, said) = validated("gw01.atomos.yaml");
    assert!(!valid, "{said}");
    assert!(
        said.contains(
            "gw01 is told the machines on the network \"private\" it provides -- their names, \
             addresses and openings there, which desk's file says, and desk's file is refused"
        ),
        "{said}"
    );
    assert!(!said.contains("Configuration valid"), "{said}");
    // The project's check refuses the project for any machine's file, as
    // that machine's own refusal.
    let (valid, said) = validated(".");
    assert!(!valid, "{said}");
    assert!(said.contains("desk.atomos.yaml:"), "{said}");
    assert!(!said.contains("another-machine-refused"), "{said}");
    // A desk's file that is no YAML says nothing readable: it may provide
    // `private`, and the server is told the provider of `private`.
    let desk = at.path().join("desk.atomos.yaml");
    let text = std::fs::read_to_string(&desk).expect("the desk");
    std::fs::write(&desk, format!("{text}networks: [\n")).expect("no YAML");
    let (valid, said) = validated("files.atomos.yaml");
    assert!(!valid, "{said}");
    assert!(
        said.contains("files is told the provider of the network \"private\" it is on"),
        "{said}"
    );
}

/// Verifies: REQ-CONFIG-712, REQ-CONFIG-714. Technique: fault-injection. Oracle: specification.
///
/// A variable of another machine's file that cannot be filled -- the file
/// it reads not there; its command, `validate` runs none (R139-7) -- is
/// that file's refusal (the coordinator's ruling of 2026-12-28 on R89-5): a
/// machine told nothing of it validates and says it as a warning; the
/// machine whose file it is is refused by it.
pub(super) fn a_variable_another_machine_cannot_fill_is_that_machine_s_refusal() {
    let at = own("atomos-validate-unfilled-");
    let project = at.path().join("atomos.project.yaml");
    std::fs::write(
        &project,
        "name: two\nsites:\n  - name: office\n    timezone: UTC\n    people: 1\nmachines:\n  - \
         name: a\n    instances: one\n  - name: b\n    instances: one\n",
    )
    .expect("the project");
    for name in ["a", "b"] {
        std::fs::write(at.path().join(format!("{name}.atomos.yaml")), "# nothing\n")
            .expect("a machine");
    }
    atomos_config::recommended::write(&project).expect("its choices written");
    let b = at.path().join("b.atomos.yaml");
    let text = std::fs::read_to_string(&b).expect("b");
    std::fs::write(
        &b,
        format!(
            "{text}variables:\n  - name: seat\n    file: atomos-no-such-seat\ndescription: seat \
             ${{seat}}\n"
        ),
    )
    .expect("b's variable");
    let validated = |named: &str| {
        let out = atomos()
            .args(["validate", named])
            .current_dir(at.path())
            .output()
            .expect("it runs");
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    // Breaker: the variable's failure stops the reading of every file.
    let (valid, said) = validated("a.atomos.yaml");
    assert!(valid, "{said}");
    let warned: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with("warning[another-machine-refused]:"))
        .collect();
    assert_eq!(warned.len(), 2, "{said}");
    assert!(
        warned[0].contains("the file of b is refused, and a is told nothing it says"),
        "{said}"
    );
    assert!(said.contains("b.atomos.yaml:"), "{said}");
    assert!(said.contains("atomos-no-such-seat"), "{said}");
    let (valid, said) = validated("b.atomos.yaml");
    assert!(!valid, "{said}");
    assert!(said.contains("atomos-no-such-seat"), "{said}");
    assert!(!said.contains("another-machine-refused"), "{said}");
}

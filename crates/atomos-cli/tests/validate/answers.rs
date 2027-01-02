// SPDX-License-Identifier: Apache-2.0

//! A finding of a place -- a room's or a site's single power feed -- that
//! every machine of the place raises alike, answered by one machine's own
//! file: that answer is for that machine alone, and another machine's stop,
//! or its answer with a reason of its own, is said all the same (decision
//! 0154; roadmap M4.95).

use super::atomos;

/// Each finding that holds `machine`, of the project in `at`, acknowledged
/// in its own file as its stop says to copy it -- identifier, subject and
/// digest -- with `because`.
fn answered_by_its_own_file(at: &std::path::Path, machine: &str, because: &str) {
    use std::fmt::Write as _;
    let out = atomos()
        .args(["validate", machine])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    let mut blocks = String::new();
    for block in said.split("- warning: ").skip(1) {
        let mut lines = block.lines();
        let id = lines.next().expect("its identifier");
        writeln!(blocks, "  - warning: {id}").expect("written");
        for line in lines.map(str::trim) {
            if line.starts_with("because: ") {
                break;
            }
            if line.starts_with("subject: ") || line.starts_with("digest: ") {
                writeln!(blocks, "    {line}").expect("written");
            }
        }
        writeln!(blocks, "    because: {because}").expect("written");
    }
    let file = at.join(format!("{machine}.atomos.yaml"));
    let text = std::fs::read_to_string(&file).expect("written");
    let opened = if text.contains("\nacknowledge:\n") {
        ""
    } else {
        "acknowledge:\n"
    };
    std::fs::write(&file, format!("{text}{opened}{blocks}")).expect("written");
    let out = atomos()
        .args(["validate", machine])
        .current_dir(at)
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Verifies: REQ-RISK-1. Technique: state-transition (the second machine's
/// stop, after the first answered the same finding in its own file; then
/// the second's answer, with a reason of its own). Oracle: specification
/// (decision 0154: a machine's file answers for that machine alone).
pub(super) fn one_machine_s_answer_to_a_place_s_finding_is_no_other_s() {
    // A large project -- 300 people -- whose router and file server stand
    // at one site of one feed: both are named by one single-power-feed
    // finding. The router answers every finding that holds it in its own
    // file; the file server answers none, and the whole project's run is
    // held by it and says so.
    let temporary = super::projects::office_project("one-answer");
    let at = temporary.path();
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    let grown: String = project
        .lines()
        .map(|line| match line.split_once("people: ") {
            Some((indent, _)) => format!("{indent}people: 300\n"),
            None => format!("{line}\n"),
        })
        .collect();
    assert!(grown.contains("people: 300\n"), "{project}");
    std::fs::write(at.join("atomos.project.yaml"), grown).expect("written");
    // The file server hosts a service: it never sleeps, which follows, and
    // the choice written for it before goes.
    let mut files = String::new();
    for line in std::fs::read_to_string(at.join("files.atomos.yaml"))
        .expect("written")
        .lines()
        .filter(|line| !line.starts_with("sleep: "))
    {
        files.push_str(line);
        files.push('\n');
    }
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!(
            "{files}services:\n  - name: shares\n    command: [/usr/sbin/smbd, --foreground]\n    \
             speaks: [smb]\n    reachable_from: [lan]\n"
        ),
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    answered_by_its_own_file(at, "gw", "the router stands on the building's own feed");
    let out = atomos()
        .args(["validate"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("warning[single-power-feed] acknowledged:")
            && said.contains("the router stands on the building's own feed"),
        "{said}"
    );
    // Held for the file server, at the project's line: said of the
    // project's file once, with the one block that answers it for every
    // machine (S-ACK-7), the machines it holds named in its text.
    assert!(
        said.contains(
            "./atomos.project.yaml: warning[single-power-feed] holds the build until it is \
             acknowledged"
        ) && said.contains("files (it hosts services)"),
        "{said}"
    );
    // The file server answers it too, with a reason of its own: each
    // machine's answer is said with its own reason, the router's said once
    // never standing for the file server's.
    answered_by_its_own_file(at, "files", "the shares wait out an outage of the feed");
    let out = atomos()
        .args(["validate"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        said.matches("warning[single-power-feed] acknowledged:")
            .count(),
        2,
        "{said}"
    );
    assert!(
        said.contains("the shares wait out an outage of the feed"),
        "{said}"
    );
}

pub(super) fn a_finding_of_the_project_s_lines_is_said_once_however_many_machines_raise_it() {
    // Requirement: one finding per root cause (Q-617), said once per run
    // (the review's finding 1): a large project of one owner -- 300 people
    // -- raises its one owner on every machine, at the project's line, with
    // one digest; `atomos validate` of the whole project says it once.
    // Technique: state of two machines, both held by it, the second by it
    // alone. Oracle: the count of its stop in what the command said, and
    // the second machine's own held finding said where it is not answered.
    let temporary = super::projects::office_project("said-once");
    let at = temporary.path();
    let administrator = super::an_administrator(at);
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    // Its site's people, as the recommended choices wrote them, become 300.
    let grown: String = project
        .lines()
        .map(|line| match line.split_once("people: ") {
            Some((indent, _)) => format!("{indent}people: 300\n"),
            None => format!("{line}\n"),
        })
        .collect();
    assert!(grown.contains("people: 300\n"), "{project}");
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!("{grown}{administrator}"),
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    let whole = || {
        let out = atomos()
            .args(["validate"])
            .current_dir(at)
            .output()
            .expect("run");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{said}");
        assert_eq!(
            said.matches(
                "warning[sole-owner-at-organisation-scale] holds the build until it is \
                 acknowledged"
            )
            .count(),
            1,
            "{said}"
        );
        said
    };
    // The file server is held by its own receiver too, said beside it.
    let said = whole();
    assert!(
        said.contains("./files.atomos.yaml: warning[unbuilt-receiver] holds the build"),
        "{said}"
    );
    // Its receiver acknowledged (the digest of its facts, its one
    // `administrators: pushed versions`), the project's findings are what
    // hold it, and its owner is said once still.
    let files = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("written");
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!(
            "{files}acknowledge:\n  - warning: unbuilt-receiver\n    digest: \
             0f889928ee61906d388d8e4dd7b074e5b256199a89329e9352409d8bba06c179\n    because: the \
             file server takes its versions by stick\n"
        ),
    )
    .expect("written");
    let said = whole();
    assert!(!said.contains("warning[unbuilt-receiver]"), "{said}");
    // Each machine raises it alike: either alone says it.
    for machine in ["gw", "files"] {
        let out = atomos()
            .args(["validate", machine])
            .current_dir(at)
            .output()
            .expect("run");
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains("warning[sole-owner-at-organisation-scale] holds the build"),
            "{machine}"
        );
    }
}

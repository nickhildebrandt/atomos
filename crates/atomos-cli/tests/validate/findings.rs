// SPDX-License-Identifier: Apache-2.0

//! `atomos validate --report sarif=<file>`, end to end: the findings a
//! person sees, as SARIF 2.1.0 a forge's code scanning reads (decision
//! 0281, R9; roadmap M4.106).

/// The line of `text` that holds `line`, counted from one.
fn line_holding(text: &str, line: &str) -> u64 {
    let index = text
        .lines()
        .position(|one| one == line)
        .unwrap_or_else(|| panic!("{line:?} in {text}"));
    u64::try_from(index + 1).expect("a line number")
}

/// The one result of `rule` among what the report at `file` says -- a
/// finding said and stopped at is one -- of a run that ended as asked.
fn sarif_result_of(file: &std::path::Path, rule: &str) -> atomos_json::Value {
    let log: atomos_json::Value =
        atomos_json::from_slice(&std::fs::read(file).expect("the report written")).expect("JSON");
    assert_eq!(log["version"], "2.1.0", "{log}");
    let run = &log["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "atomos", "{log}");
    assert_eq!(run["columnKind"], "unicodeCodePoints", "{log}");
    assert_eq!(run["invocations"][0]["executionSuccessful"], true, "{log}");
    let of_rule: Vec<&atomos_json::Value> = run["results"]
        .as_array()
        .expect("a list of results")
        .iter()
        .filter(|result| result["ruleId"] == rule)
        .collect();
    assert_eq!(of_rule.len(), 1, "{rule} once in {log}");
    of_rule[0].clone()
}

/// Verifies: REQ-CLI-131. Technique: scenario. Oracle: specification.
/// Where SARIF is asked for, `atomos validate` writes its findings as SARIF
/// 2.1.0, each at the line of its cause, an acknowledged one suppressed
/// with its reason, whether the configuration holds or not (decision 0281,
/// R9): a held finding unacknowledged, an error the command stopped at,
/// then acknowledged, a warning answered. What decides it: the line of the
/// project's file a person wrote (`isolation: none`), and SARIF's result
/// object (sections 3.27.10, 3.27.23, 3.30).
pub(super) fn a_finding_is_written_as_sarif_at_the_line_that_raised_it() {
    let temporary = super::projects::office_project("sarif");
    let at = temporary.path();
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    let isolated = project.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    std::fs::write(at.join("atomos.project.yaml"), &isolated).expect("written");
    let report = at.join("findings.sarif");
    let validated = || {
        super::atomos()
            .args(["validate", "--report", "sarif=findings.sarif"])
            .current_dir(at)
            .output()
            .expect("run")
    };
    let held = validated();
    assert!(
        !held.status.success(),
        "{}",
        String::from_utf8_lossy(&held.stderr)
    );
    let line = line_holding(&isolated, "    isolation: none");
    let result = sarif_result_of(&report, "clients-not-isolated");
    let location = &result["locations"][0]["physicalLocation"];
    assert_eq!(
        location["artifactLocation"]["uri"], "atomos.project.yaml",
        "{result}"
    );
    assert_eq!(
        location["artifactLocation"]["uriBaseId"], "%SRCROOT%",
        "{result}"
    );
    assert_eq!(location["region"]["startLine"], line, "{result}");
    assert_eq!(result["level"], "error", "{result}");
    assert_eq!(result["suppressions"], atomos_json::json!([]), "{result}");
    assert_eq!(result["properties"]["subject"], "lan", "{result}");
    // Acknowledged in the project's file, by the digest of its facts (as
    // the project's acknowledgement test computes it): suppressed, with
    // its reason, at the same line.
    std::fs::write(
        at.join("atomos.project.yaml"),
        format!(
            "{isolated}acknowledge:\n  - warning: clients-not-isolated\n    subject: lan\n    \
             digest: f01a7457a27e5d618fb14a15838d0b5eca0ef3f63cf29f93b1baf128b84dca1d\n    \
             because: the phones of the VLAN call each other\n"
        ),
    )
    .expect("written");
    let answered = validated();
    let result = sarif_result_of(&report, "clients-not-isolated");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["region"]["startLine"],
        line,
        "{result}\n{}",
        String::from_utf8_lossy(&answered.stderr)
    );
    assert_eq!(result["level"], "warning", "{result}");
    assert_eq!(
        result["suppressions"],
        atomos_json::json!([{
            "kind": "external",
            "status": "accepted",
            "justification": "the phones of the VLAN call each other"
        }]),
        "{result}"
    );
}

/// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
/// `atomos validate` writes the findings alone: a report of a test, which
/// it runs none of, is refused before anything is read, in the command's
/// documented words.
pub(super) fn validate_refuses_a_report_of_a_test() {
    let temporary = super::projects::office_project("sarif-junit");
    let at = temporary.path();
    let out = super::atomos()
        .args(["validate", "--report", "junit=report.xml"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains(
            "--report junit=report.xml is a report of a test, and atomos validate runs none"
        ),
        "{said}"
    );
    assert!(!at.join("report.xml").exists());
}

/// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
/// `atomos build` and `atomos test` write the findings they stop at as
/// `atomos validate` does, at the line that raised them -- before anything
/// is built -- and `atomos build` refuses a report of a test without
/// `--test`, in the command's documented words.
pub(super) fn a_build_and_a_test_held_by_a_finding_write_it_as_sarif() {
    let temporary = super::projects::office_project("sarif-build");
    let at = temporary.path();
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    let isolated = project.replace("    vlan: 10\n", "    vlan: 10\n    isolation: none\n");
    std::fs::write(at.join("atomos.project.yaml"), &isolated).expect("written");
    let line = line_holding(&isolated, "    isolation: none");
    // What a build reads of this computer there, which it looks for before
    // it reads a machine.
    let stopping = crate::common::stopping(at, "gw");
    for command in ["build", "test"] {
        let report = format!("{command}.sarif");
        let out = super::atomos()
            .args([command, "gw", "--report", &format!("sarif={report}")])
            .args(&stopping)
            .current_dir(at)
            .output()
            .expect("run");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{said}");
        assert!(said.contains("warning[clients-not-isolated]"), "{said}");
        assert!(at.join(&report).is_file(), "{command}: {said}");
        let result = sarif_result_of(&at.join(&report), "clients-not-isolated");
        assert_eq!(
            result["locations"][0]["physicalLocation"]["region"]["startLine"], line,
            "{command}: {result}"
        );
        let log: atomos_json::Value =
            atomos_json::from_slice(&std::fs::read(at.join(&report)).expect("read")).expect("JSON");
        assert_eq!(
            log["runs"][0]["automationDetails"]["id"],
            format!("atomos {command}/gw/"),
            "{log}"
        );
    }
    let out = super::atomos()
        .args(["build", "gw", "--report", "tap=claims.tap"])
        .current_dir(at)
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains("--report tap=claims.tap is a report of a test, and atomos build runs one only with --test"),
        "{said}"
    );
}

/// Verifies: REQ-CLI-131. Technique: partition. Oracle: specification.
/// `atomos validate` writes what it tells and what it refuses as it writes
/// a held finding: an advisory -- a zone the bundled tzdata does not have --
/// a note at the project's line that names it, and a refusal of a
/// machine's file an error at its line. What decides it: decision 0154's
/// kinds and labels, and SARIF's levels (section 3.27.10) and regions
/// (section 3.30).
pub(super) fn an_advisory_and_a_refusal_are_written_as_sarif_at_their_lines() {
    let temporary = super::projects::office_project("sarif-told");
    let at = temporary.path();
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    let unknown = project.replace("timezone: Europe/Berlin", "timezone: Europe/Atlantis");
    std::fs::write(at.join("atomos.project.yaml"), &unknown).expect("written");
    let report = at.join("findings.sarif");
    let validated = || {
        super::atomos()
            .args(["validate", "--report", "sarif=findings.sarif"])
            .current_dir(at)
            .output()
            .expect("run")
    };
    let told = validated();
    let said = String::from_utf8_lossy(&told.stderr);
    assert!(told.status.success(), "{said}");
    let result = sarif_result_of(&report, "zone-unknown-to-the-bundled-tzdata");
    let location = &result["locations"][0]["physicalLocation"];
    assert_eq!(
        location["artifactLocation"]["uri"], "atomos.project.yaml",
        "{result}"
    );
    assert_eq!(
        location["region"]["startLine"],
        line_holding(&unknown, "    timezone: Europe/Atlantis"),
        "{result}"
    );
    assert_eq!(result["level"], "note", "{result}");
    let machine = std::fs::read_to_string(at.join("files.atomos.yaml")).expect("written");
    let refused = format!("{machine}colour: blue\n");
    std::fs::write(at.join("files.atomos.yaml"), &refused).expect("written");
    let stopped = validated();
    let said = String::from_utf8_lossy(&stopped.stderr);
    assert!(!stopped.status.success(), "{said}");
    let result = sarif_result_of(&report, "schema-mismatch");
    let location = &result["locations"][0]["physicalLocation"];
    assert_eq!(
        location["artifactLocation"]["uri"], "files.atomos.yaml",
        "{result}\n{said}"
    );
    assert_eq!(
        location["region"]["startLine"],
        line_holding(&refused, "colour: blue"),
        "{result}"
    );
    assert_eq!(result["level"], "error", "{result}");
}

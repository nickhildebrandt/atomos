// SPDX-License-Identifier: Apache-2.0

//! The fields of parts of atomos not built yet (D-20261226-1701, roadmap
//! M3.408): refused at their lines by `validate`, `build` and `test` alike,
//! after every other refusal of the files and every finding of the
//! machines, a seam of its own.

use super::{atomos, studio_changed, without_acknowledgement};

/// The studio's wiki, which the example lost when workloads were refused
/// as not built (roadmap M5.35): its database cluster, its bucket and the
/// wiki itself, as the example wrote them.
pub(super) const WIKI: &str = "database_clusters:\n  - name: wiki-db\n    machines: [files, intranet]\n    \
                    memory: 1GiB\n    databases:\n      - name: wiki\nbuckets:\n  - name: \
                    wiki-attachments\nworkloads:\n  - name: wiki\n    image: \
                    registry.example.org/wiki@sha256:\
                    3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b\n    \
                    minimum_replicas: 2\n    maximum_replicas: 6\n    memory: 512MiB\n    \
                    database: wiki\n    migrations: { command: [/app/bin/migrate] }\n    \
                    buckets: [wiki-attachments]\n";

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning of the
/// commands, end to end. Oracle: D-20261226-1701 -- `validate`, `build`
/// and `test` read a project one way: the studio with its wiki written
/// back is refused by each, its workloads and the entries that keep their
/// data each at its line as `part-not-built`, in the same words, after
/// the machine's own findings (the coordinator's ruling 1 on the review
/// of unbuiltfields: the intranet's acknowledged `backups-held-once`),
/// asked of one machine or of every one, and no command takes it.
pub(super) fn the_studio_s_wiki_is_refused_as_not_built_by_validate_build_and_test_alike() {
    let (_at, project) = studio_changed("wiki-not-built", |text| format!("{text}{WIKI}"));
    let machine = project.join("intranet.atomos.yaml");
    let refused = |args: &[&std::ffi::OsStr]| -> Vec<String> {
        let out = atomos().args(args).output().expect("run");
        // The findings and the refusals are said on standard error, in
        // order.
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{said}");
        let finding = said
            .find("warning[backups-held-once] acknowledged")
            .unwrap_or_else(|| panic!("{args:?}: the intranet's finding: {said}"));
        let parts = said
            .find("error[part-not-built]")
            .unwrap_or_else(|| panic!("{args:?}: the parts: {said}"));
        assert!(
            finding < parts,
            "{args:?}: the finding before the parts: {said}"
        );
        said.lines()
            .filter(|line| line.starts_with("error[part-not-built]"))
            .map(str::to_owned)
            .collect()
    };
    let validated = refused(&["validate".as_ref(), project.as_os_str()]);
    assert_eq!(validated.len(), 3, "{validated:#?}");
    let fields = ["database_clusters", "buckets", "workloads"];
    for (line, field) in validated.iter().zip(fields) {
        assert!(
            line.contains(&format!("{field}: not built yet")),
            "{field}: {line}"
        );
    }
    for command in ["build", "test"] {
        let again = refused(&[command.as_ref(), machine.as_os_str()]);
        assert_eq!(again, validated, "{command}");
    }
    // A test of every machine of the project says them as `validate` does
    // (the review of unbuiltfields' fix round 3, finding 1).
    let every = refused(&["test".as_ref(), project.as_os_str()]);
    assert_eq!(every, validated, "test of the project");
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning, end to
/// end -- a field not built in the project's file beside a machine's file
/// the reader refuses. Oracle: D-20261226-1701 -- every refusal of the
/// files is said in one pass, the part not built after the others.
pub(super) fn a_field_not_built_is_said_after_another_file_s_refusal() {
    let (_at, project) = studio_changed("not-built-beside", |text| {
        format!("{text}passwords:\n  minimum_length: 20\n")
    });
    let router = project.join("router.atomos.yaml");
    let text = std::fs::read_to_string(&router).expect("the router's file");
    std::fs::write(&router, format!("{text}no_such_key: 1\n")).expect("written");
    let out = atomos()
        .args([std::ffi::OsStr::new("validate"), project.as_os_str()])
        .output()
        .expect("run");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    let mismatch = said
        .find("error[schema-mismatch]")
        .unwrap_or_else(|| panic!("the router's refusal: {said}"));
    let unbuilt = said
        .find("error[part-not-built]: passwords: not built yet")
        .unwrap_or_else(|| panic!("the policy's refusal: {said}"));
    assert!(mismatch < unbuilt, "{said}");
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning, end to
/// end -- a project whose files ask for parts not built, one finding of
/// its machines acknowledged, one no acknowledgement answers, and one of
/// the lines of its entries (`backed_up: false`). Oracle: D-20261226-1701,
/// the coordinator's ruling 1 on the review of unbuiltfields and Do 3 of
/// the brief (a workload's lines are checked before the refusal) -- every
/// finding of the machines and of the project's own lines is said first,
/// the acknowledged one as acknowledged and the others as what they are,
/// and the parts not built after them, each once.
pub(super) fn the_machines_findings_are_said_before_the_parts_not_built() {
    let (_at, project) = studio_changed("findings-before-parts", |text| {
        let held = without_acknowledgement(text, "unlock-key-without-escrow");
        format!("{held}{}", unkept())
    });
    let out = atomos()
        .args([std::ffi::OsStr::new("validate"), project.as_os_str()])
        .output()
        .expect("run");
    // The findings and the refusals are said on standard error, in order.
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    let parts = said
        .find("error[part-not-built]")
        .unwrap_or_else(|| panic!("the parts' refusals: {said}"));
    for finding in [
        "warning[backups-held-once] acknowledged",
        "warning[unlock-key-without-escrow] holds the build until it is acknowledged",
        "[not-backed-up]",
    ] {
        let at = said
            .find(finding)
            .unwrap_or_else(|| panic!("{finding}: {said}"));
        assert!(at < parts, "{finding}, before the parts: {said}");
    }
    assert_eq!(said.matches("error[part-not-built]").count(), 3, "{said}");
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning, end to
/// end -- a project of several machines, each raising one finding of the
/// project's own lines, acknowledged by the project or not, while its
/// files ask for parts not built; asked of `validate` and of `test` of
/// every machine. Oracle: decision 0154 and Q-617 as `validate` says a
/// sound project (a finding of the project's lines is said once in a run,
/// however many machines raise it), and D-20261226-1701 (`validate`,
/// `build` and `test` say the same words; the review of unbuiltfields'
/// fix round 4) -- a part not built changes nothing of that.
pub(super) fn a_finding_of_the_project_s_lines_is_said_once_while_a_part_is_not_built() {
    // Each case: its name, whether the project's acknowledgement is taken
    // out, and the finding said once.
    let cases = [
        (
            "once-while-not-built",
            false,
            "warning[unlock-key-without-escrow] acknowledged",
        ),
        (
            "held-once-while-not-built",
            true,
            "warning[unlock-key-without-escrow] holds the build until it is acknowledged",
        ),
    ];
    for (name, held, finding) in cases {
        let (_at, project) = studio_changed(name, |text| {
            let text = if held {
                without_acknowledgement(text, "unlock-key-without-escrow")
            } else {
                text.to_owned()
            };
            format!("{text}{WIKI}")
        });
        for command in ["validate", "test"] {
            let out = atomos()
                .args([std::ffi::OsStr::new(command), project.as_os_str()])
                .output()
                .expect("run");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{command} {name}: {said}");
            assert_eq!(said.matches(finding).count(), 1, "{command} {name}: {said}");
            assert_eq!(
                said.matches("error[part-not-built]").count(),
                3,
                "{command} {name}: {said}"
            );
        }
    }
}

/// Verifies: REQ-CONFIG-732. Technique: boundary -- a project whose file
/// asks for one part not built alone, a bucket not backed up. Oracle:
/// D-20261226-1701 and the coordinator's ruling 1 on the review of
/// unbuiltfields -- one part is refused as several are: after every
/// machine's findings and the project's own lines' (`not-backed-up`), once.
pub(super) fn one_part_not_built_is_said_after_the_project_s_findings_as_several_are() {
    let (_at, project) = studio_changed("one-part-not-built", |text| {
        format!("{text}buckets:\n  - name: wiki-attachments\n    backed_up: false\n")
    });
    let out = atomos()
        .args([std::ffi::OsStr::new("validate"), project.as_os_str()])
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    assert_eq!(said.matches("error[part-not-built]").count(), 1, "{said}");
    let part = said
        .find("error[part-not-built]")
        .unwrap_or_else(|| panic!("the part: {said}"));
    for finding in ["warning[backups-held-once] acknowledged", "[not-backed-up]"] {
        let at = said
            .find(finding)
            .unwrap_or_else(|| panic!("{finding}: {said}"));
        assert!(at < part, "{finding}, before the part: {said}");
    }
}

/// The studio's wiki ([`WIKI`]), its bucket written `backed_up: false`:
/// a line of the project's own that raises `not-backed-up`.
fn unkept() -> String {
    let unkept = WIKI.replace(
        "  - name: wiki-attachments\n",
        "  - name: wiki-attachments\n    backed_up: false\n",
    );
    assert_ne!(unkept, WIKI, "the bucket written unkept");
    unkept
}

/// Verifies: REQ-CONFIG-732, REQ-CLI-131. Technique: scenario, end to end
/// -- `validate` asked for SARIF of the studio with its wiki written back,
/// its bucket not backed up. Oracle: decision 0281 R9 (the report holds
/// every finding the run said, and what it stopped at) and the review of
/// unbuiltfields' fix round 2 -- the report holds a machine's finding
/// (`backups-held-once`, acknowledged), one of the project's own lines
/// (`not-backed-up`), and each part not built, three.
pub(super) fn the_report_holds_the_findings_said_before_the_parts_not_built() {
    let (_at, project) = studio_changed("sarif-not-built", |text| format!("{text}{}", unkept()));
    let report = project.join("findings.sarif");
    let out = atomos()
        .args([
            std::ffi::OsStr::new("validate"),
            std::ffi::OsStr::new("--report"),
            std::ffi::OsStr::new(&format!("sarif={}", report.display())),
            project.as_os_str(),
        ])
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{said}");
    let log: atomos_json::Value =
        atomos_json::from_slice(&std::fs::read(&report).expect("the report written"))
            .expect("JSON");
    let rules: Vec<&str> = log["runs"][0]["results"]
        .as_array()
        .expect("a list of results")
        .iter()
        .filter_map(|result| result["ruleId"].as_str())
        .collect();
    for rule in ["backups-held-once", "not-backed-up"] {
        assert!(rules.contains(&rule), "{rule} in {log}");
    }
    assert_eq!(
        rules
            .iter()
            .filter(|rule| **rule == "part-not-built")
            .count(),
        3,
        "{log}"
    );
}

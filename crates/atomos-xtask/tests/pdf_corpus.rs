// SPDX-License-Identifier: Apache-2.0

//! The PDF corpus's job of the driver's own (`cargo xtask __corpus`,
//! `atomos_ci::pdf_corpus`, REQ-PDF-247), end to end through the driver's
//! program over this workspace: the crates whose tests read the corpus said
//! as Cargo says their manifests, and anything else refused as a usage
//! error. Technique: scenario tests over the requirement; the oracle is the
//! job's definition.

mod common;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The driver's PDF corpus job run with `arguments`, in this crate's
/// directory of the workspace.
fn asked(arguments: &[&str]) -> Said {
    Said::from(
        Run::new(PROGRAM)
            .args(["__corpus"])
            .args(arguments)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    )
}

/// Verifies: REQ-PDF-247. Technique: scenario. Oracle: the job's
/// definition -- the crates whose tests take `atomos-pdf-lab` are the
/// corpus's readers, both its gates' crates -- `atomos-pdf-syntax`'s and
/// `atomos-pdf-interpret`'s -- among them, each on a line of its own on the
/// standard output, and the lab itself, whose own tests do not take it as a
/// dependency, none of them.
#[test]
fn the_workspace_s_readers_of_the_corpus_are_said_one_a_line() {
    let said = asked(&["list"]);
    assert_eq!(said.code, Some(0), "{}", said.all());
    let readers: Vec<&str> = said.output.lines().collect();
    assert!(readers.contains(&"atomos-pdf-syntax"), "{readers:?}");
    assert!(readers.contains(&"atomos-pdf-interpret"), "{readers:?}");
    assert!(!readers.contains(&"atomos-pdf-lab"), "{readers:?}");
}

/// Verifies: REQ-PDF-247, CLI-006. Technique: partition. Oracle: the
/// job's tree -- a verb it does not know is refused as the reader refuses
/// any word it does not take, at the usage status, 3, nothing run.
#[test]
fn anything_but_its_verbs_is_refused_as_a_usage_error() {
    let said = asked(&["fetch"]);
    assert_eq!(said.code, Some(3), "{}", said.all());
    assert!(
        said.errors.contains("unknown command 'fetch'"),
        "{}",
        said.all()
    );
    assert!(said.output.is_empty(), "{}", said.all());
}

/// Verifies: REQ-PDF-247. Technique: scenario, the job run by the driver's
/// program beside a Cargo of the test's own (`CARGO`), whose lay says a
/// note on its standard error and an answer on its standard output.
/// Oracle: the job's definition -- the lay inherits the job's standard
/// error, so its notes reach whoever reads the job's as they are said; the
/// job's standard output is the store's place alone, in the target
/// directory Cargo states; and its time is written down under the job's
/// name.
#[test]
fn a_lay_s_notes_reach_the_job_s_errors_and_its_place_alone_is_answered() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let target = directory.path().join("target");
    let cargo = directory.path().join("cargo");
    atomos_testkit_programs::executable::write(
        &cargo,
        format!(
            "#!/bin/sh\n\
             if [ \"$1\" = metadata ] || [ \"$2\" = metadata ]; then\n\
             \x20   echo '{{\"packages\": [], \"workspace_members\": [], \"workspace_root\": \"/r\", \
             \"target_directory\": \"{}\"}}'\n\
             \x20   exit 0\n\
             fi\n\
             echo 'laying the parse gate files: 0 of 1 files' >&2\n\
             echo '/the/lay/s/own/answer'\n",
            target.display()
        ),
        0o755,
    );
    let history = directory.path().join("history.tsv");
    let said = Said::from(
        Run::new(PROGRAM)
            .args(["__corpus", "lay"])
            .args([&history])
            .args(["release", "release"])
            .env("CARGO", &cargo)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .timeout(Timeout::Start)
            .output()
            .expect("the driver ran"),
    );
    assert_eq!(said.code, Some(0), "{}", said.all());
    assert_eq!(
        said.output,
        format!("{}\n", target.join("pdf-corpus").display())
    );
    assert!(
        said.errors
            .contains("laying the parse gate files: 0 of 1 files\n"),
        "{}",
        said.all()
    );
    let written = std::fs::read_to_string(&history).expect("its time written down");
    assert!(
        written
            .lines()
            .any(|row| row.split('\t').nth(5) == Some("pdf-corpus")),
        "{written}"
    );
}

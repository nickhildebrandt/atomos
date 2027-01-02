// SPDX-License-Identifier: Apache-2.0

//! The target of its crate each recorded program was built from
//! (archreview-r50 R50-9(a)): its kind and its name, as cargo says them in
//! the artifact message of the build that linked it -- `--message-format
//! json`'s `compiler-artifact`, whose `executable` is the program's file
//! and whose `target` names its kinds and its name (the Cargo Book,
//! "External tools", "JSON messages"). Never read from the program's file
//! name: a crate's library and its main binary build their unit tests into
//! files of one name (`atomos_wake-<hash>` both), and only cargo knows
//! which is which.
//!
//! A step's recording pass asks cargo for these messages on its standard
//! output (`ci/legacy.sh`, `test_step_recorded`), and `cargo xtask
//! __programs targets RECORDED MESSAGES` writes each program's target into the
//! recording ([`targeted`]); the judging names a failed test by the lists'
//! one identity of a test from it
//! ([`atomos_conformance::lists::identity::TestIdentity`]). A program cargo
//! said no target of -- run past the step's build, or built from a target
//! no test identity names, an example or a benchmark -- refuses the step.

use std::collections::BTreeMap;

use atomos_conformance::lists::identity::{Target, TargetKind};
use serde::Deserialize;

use super::recorded::Recorded;

/// The kinds cargo names a library's target by: a crate type each.
const LIBRARY: &[&str] = &["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"];

atomos_error::error! {
    /// Why a recording's programs could not be given their targets.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Cargo said no target of these programs, by their files.
        #[error(
            "cargo said no target it built {} from: each program a step runs is one its build linked, \
             and its artifact message names its target", .0.join(", ")
        )]
        Unsaid(Vec<String>),
        /// Cargo built a program from a target no test identity names.
        #[error(
            "cargo built {program} from its {kinds} target {name}, which no test identity names: a \
             step runs the tests of a library, a binary or tests/"
        )]
        Unnamed {
            /// The program's file.
            program: String,
            /// The target's kinds, as cargo says them, `+` between.
            kinds: String,
            /// The target's name.
            name: String,
        },
    }
}

/// An artifact message, as far as it is read.
#[derive(Debug, Deserialize)]
struct Artifact {
    /// What the message is: `compiler-artifact` for a unit built.
    reason: String,
    /// The target the unit is of.
    target: Option<Named>,
    /// The profile the unit was built with.
    #[serde(default)]
    profile: Option<Profile>,
    /// The program it linked, where it linked one.
    executable: Option<String>,
    /// The features of its crate it was built with.
    #[serde(default)]
    features: Vec<String>,
}

/// A unit's profile as an artifact message names it.
#[derive(Debug, Deserialize)]
struct Profile {
    /// Whether the unit is a test program: libtest's harness, or a target
    /// of `harness = false` built as a test.
    test: bool,
}

/// A target as an artifact message names it.
#[derive(Debug, Deserialize)]
struct Named {
    /// Its kinds: a crate type each.
    kind: Vec<String>,
    /// Its name.
    name: String,
}

/// The target of the kinds `kinds` and the name `name`, where a test
/// identity names one of them: the one reading of cargo's kinds, the
/// runner's as the judging's of a program on the base
/// ([`crate::verdict::base::counterpart`]).
pub(crate) fn target_of(kinds: &[String], name: &str) -> Option<Target> {
    let kind = if kinds.iter().any(|kind| kind == "test") {
        TargetKind::Test
    } else if kinds.iter().any(|kind| kind == "bin") {
        TargetKind::Bin
    } else if kinds.iter().any(|kind| LIBRARY.contains(&kind.as_str())) {
        TargetKind::Lib
    } else {
        return None;
    };
    Target::of(&format!("{}/{name}", kind.word()))
}

/// `recorded`, each program given the target `messages` -- cargo's
/// standard output under `--message-format json`, a message a line -- says
/// it built it from, and the features it built it with: the artifact
/// message whose `executable` is its file.
/// A line that is no artifact message is passed over.
///
/// # Errors
///
/// [`Error::Unnamed`] for the first program built from a target no test
/// identity names, else [`Error::Unsaid`] naming every program no message
/// names.
pub fn targeted(recorded: &[Recorded], messages: &str) -> Result<Vec<Recorded>, Error> {
    let mut built: BTreeMap<String, (Named, Vec<String>)> = BTreeMap::new();
    for line in messages.lines() {
        if let Ok(Artifact {
            reason,
            target: Some(target),
            executable: Some(executable),
            features,
            ..
        }) = atomos_json::from_str::<Artifact>(line)
            && reason == "compiler-artifact"
        {
            built.insert(executable, (target, features));
        }
    }
    let mut unsaid = Vec::new();
    let mut taken = Vec::with_capacity(recorded.len());
    for program in recorded {
        let mut program = program.clone();
        match built.get(&program.program) {
            Some((named, features)) => {
                program.features.clone_from(features);
                program.target =
                    Some(
                        target_of(&named.kind, &named.name).ok_or_else(|| Error::Unnamed {
                            program: program.program.clone(),
                            kinds: named.kind.join("+"),
                            name: named.name.clone(),
                        })?,
                    );
            }
            None => unsaid.push(program.program.clone()),
        }
        taken.push(program);
    }
    if unsaid.is_empty() {
        Ok(taken)
    } else {
        Err(Error::Unsaid(unsaid))
    }
}

/// The test programs `messages` -- cargo's standard output under
/// `--message-format json` -- say cargo linked, by their files, that no
/// program of `recorded` is: each a program cargo ran past the runner that
/// records them, another runner's, given where it goes before the
/// recording one, as a stage refuses a step whose cargo ran more programs
/// than its runner noted (`ci/legacy.sh`, `programs_unrecorded`). Each
/// once, in the order cargo said them.
#[must_use]
pub fn unrecorded(recorded: &[Recorded], messages: &str) -> Vec<String> {
    let mut unrecorded: Vec<String> = Vec::new();
    for line in messages.lines() {
        if let Ok(Artifact {
            reason,
            profile: Some(Profile { test: true }),
            executable: Some(executable),
            ..
        }) = atomos_json::from_str::<Artifact>(line)
            && reason == "compiler-artifact"
            && !recorded.iter().any(|program| program.program == executable)
            && !unrecorded.contains(&executable)
        {
            unrecorded.push(executable);
        }
    }
    unrecorded
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_conformance::lists::identity::Target;

    use super::{Error, targeted, unrecorded};
    use crate::programs::recorded::Recorded;

    /// A program of the file `program`, as cargo's runner noted it.
    fn program(program: &str) -> Recorded {
        Recorded::new(
            program.to_owned(),
            Vec::new(),
            "/planted".to_owned(),
            BTreeMap::new(),
        )
    }

    /// The artifact message of a unit of the kinds `kinds` and the name
    /// `name` that linked `executable`, as cargo writes it.
    fn artifact(kinds: &[&str], name: &str, executable: &str) -> String {
        atomos_json::json!({
            "reason": "compiler-artifact",
            "package_id": "path+file:///planted#atomos-wake@0.1.0",
            "target": {"kind": kinds, "crate_types": kinds, "name": name, "src_path": "/planted/src/lib.rs", "test": true},
            "profile": {"test": true},
            "executable": executable,
            "fresh": false
        })
        .to_string()
    }

    /// Verifies: REQ-CI-673. Technique: equivalence partitioning over
    /// cargo's kinds of target. Oracle: specification -- the Cargo Book's
    /// JSON messages: a library's and a binary's unit tests of one crate,
    /// one file name each, told apart by their messages alone; a test of
    /// tests/; a library of another crate type; every other line passed
    /// over.
    #[test]
    fn each_program_takes_the_target_its_artifact_message_names() {
        let library = "/t/build/atomos-wake/1/out/atomos_wake-1";
        let binary = "/t/build/atomos-wake/2/out/atomos_wake-2";
        let test = "/t/build/atomos-wake/3/out/linked-3";
        let macros = "/t/build/atomos-macros/4/out/atomos_macros-4";
        let messages = [
            artifact(&["lib"], "atomos_wake", library),
            artifact(&["bin"], "atomos-wake", binary),
            "not a message".to_owned(),
            atomos_json::json!({"reason": "build-finished", "success": true}).to_string(),
            atomos_json::json!({"reason": "compiler-message", "target": {"kind": ["lib"], "name": "x"}, "executable": test}).to_string(),
            artifact(&["test"], "linked", test),
            artifact(&["proc-macro"], "atomos_macros", macros),
            // A unit that linked no program: the library itself.
            atomos_json::json!({"reason": "compiler-artifact", "target": {"kind": ["lib"], "name": "atomos_wake"}, "executable": null}).to_string(),
        ]
        .join("\n");
        let taken = targeted(
            &[
                program(library),
                program(binary),
                program(test),
                program(macros),
            ],
            &messages,
        )
        .expect("every program said");
        let targets: Vec<String> = taken
            .iter()
            .map(|program| program.target.as_ref().map_or_default(Target::to_string))
            .collect();
        assert_eq!(
            targets,
            [
                "lib/atomos_wake",
                "bin/atomos-wake",
                "test/linked",
                "lib/atomos_macros"
            ]
        );
        assert_eq!(taken[0].program, library);
        assert_eq!(targeted(&[], ""), Ok(Vec::new()));
    }

    /// Verifies: REQ-CI-6131. Technique: equivalence partitioning of the
    /// features a unit was built with -- some, none, none said. Oracle:
    /// specification -- the Cargo Book's JSON messages, `features`: each
    /// program takes its artifact message's, kept in its recording's line.
    #[test]
    fn each_program_takes_the_features_its_artifact_message_names() {
        let networked = "/t/build/atomos-modules/1/out/drivers_packages-1";
        let plain = "/t/build/atomos-modules/2/out/drivers_packages-2";
        let unsaid = "/t/build/atomos-modules/3/out/media_packages-3";
        let featuring = |executable: &str, features: &[&str]| {
            atomos_json::json!({
                "reason": "compiler-artifact",
                "target": {"kind": ["test"], "name": "drivers_packages"},
                "features": features,
                "executable": executable
            })
            .to_string()
        };
        let messages = [
            featuring(networked, &["network", "default"]),
            featuring(plain, &[]),
            artifact(&["test"], "media_packages", unsaid),
        ]
        .join("\n");
        let taken = targeted(
            &[program(networked), program(plain), program(unsaid)],
            &messages,
        )
        .expect("every program said");
        let features: Vec<&[String]> = taken
            .iter()
            .map(|program| program.features.as_slice())
            .collect();
        assert_eq!(
            features,
            [&["network".to_owned(), "default".to_owned()][..], &[], &[]]
        );
        let line = taken[0].line();
        assert!(
            line.contains("\"features\":[\"network\",\"default\"]"),
            "{line}"
        );
        assert!(!taken[1].line().contains("features"), "{}", taken[1].line());
        let read: Recorded = atomos_json::from_str(line.trim_end()).expect("the line reads");
        assert_eq!(read, taken[0]);
    }

    /// Verifies: REQ-CI-673. Technique: fault injection over what cargo
    /// says. Oracle: specification -- a program no message names, and one
    /// built from an example or a benchmark, refuse the step by their files.
    #[test]
    fn a_program_cargo_named_no_target_of_is_refused_by_its_file() {
        let named = "/t/linked-3";
        let messages = artifact(&["test"], "linked", named);
        assert_eq!(
            targeted(
                &[program(named), program("/t/a-1"), program("/t/b-2")],
                &messages
            ),
            Err(Error::Unsaid(vec![
                "/t/a-1".to_owned(),
                "/t/b-2".to_owned()
            ]))
        );
        assert_eq!(
            Error::Unsaid(vec!["/t/a-1".to_owned(), "/t/b-2".to_owned()]).to_string(),
            "cargo said no target it built /t/a-1, /t/b-2 from: each program a step runs is one \
             its build linked, and its artifact message names its target"
        );
        let example = artifact(&["example"], "demo", "/t/demo-5");
        let refused = targeted(&[program("/t/demo-5")], &example);
        assert_eq!(
            refused.map_err(|error| error.to_string()),
            Err(
                "cargo built /t/demo-5 from its example target demo, which no test identity \
                 names: a step runs the tests of a library, a binary or tests/"
                    .to_owned()
            )
        );
        // A name no identity can hold is no target either.
        let spaced = artifact(&["test"], "a b", "/t/spaced-6");
        assert!(matches!(
            targeted(&[program("/t/spaced-6")], &spaced),
            Err(Error::Unnamed { .. })
        ));
    }

    /// Verifies: REQ-CI-6272. Technique: partition -- over cargo's
    /// artifact messages: a test program recorded, one not, the same one
    /// said twice, a program linked outside the test profile, a library
    /// that linked none, a line of no message. Oracle: specification -- the
    /// Cargo Book's JSON messages: every test program cargo linked and the
    /// runner did not note is named once; nothing else is.
    #[test]
    fn a_test_program_cargo_linked_and_nobody_recorded_is_named() {
        let test = |executable: &str| artifact(&["test"], "linked", executable);
        let messages = [
            test("/t/recorded-1"),
            test("/t/unrecorded-2"),
            test("/t/unrecorded-2"),
            atomos_json::json!({"reason": "compiler-artifact", "target": {"kind": ["bin"], "name": "tool"}, "profile": {"test": false}, "executable": "/t/tool"}).to_string(),
            atomos_json::json!({"reason": "compiler-artifact", "target": {"kind": ["lib"], "name": "a"}, "profile": {"test": true}, "executable": null}).to_string(),
            "not a message".to_owned(),
        ]
        .join("\n");
        assert_eq!(
            unrecorded(&[program("/t/recorded-1")], &messages),
            vec!["/t/unrecorded-2".to_owned()]
        );
        assert_eq!(
            unrecorded(
                &[program("/t/recorded-1"), program("/t/unrecorded-2")],
                &messages
            ),
            Vec::<String>::new()
        );
    }
}

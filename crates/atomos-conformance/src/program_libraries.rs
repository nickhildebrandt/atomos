// SPDX-License-Identifier: Apache-2.0

//! §5d rule 4: a program's library is no other program's dependency.
//!
//! A program is a member with a `src/main.rs`; its `src/lib.rs` holds what
//! its own fuzz targets and integration tests link -- the tests through the
//! crate's development dependency on itself, where they turn on a feature
//! of the library no program has (`atomos-compositor`'s `harness`) --, and
//! what the
//! workspace's own tasks link ([`TASKS`]) -- and nothing another crate
//! needs of it: a protocol between two programs, a record one writes and
//! another reads, a socket's place, lives in an interface crate both
//! depend on (§5's direction, archreview-r3 R3-7), and a test that runs a
//! program end to end with its consumer is the program's own, its consumer
//! a development dependency of it. The rule reads the manifests and the
//! members' files from the index ([`crate::workspace`]) and holds every
//! edge any target of a crate links -- `[dependencies]`,
//! `[build-dependencies]` and `[dev-dependencies]`, a target's among them,
//! by the package each is ([`workspace::Workspace::every_edge`]) -- onto a
//! program to what its linker is: one of the tasks, or a row of [`LIST`],
//! an edge older than the rule that M3.262 moves onto an interface crate
//! or into the program's own tests, which only shrinks.
//!
//! The rule is positive (decision 0279, class P): it states what each
//! crate that links a program is, against the workspace's members as the
//! index holds them.

use crate::listed::Listed;
use crate::manifests::ROOT;
use crate::{
    Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree, workspace,
};

/// The rule's id (decision 0279, section 1).
const ID: &str = "C-DEPS-3";

/// The debts: edges onto a program older than the rule.
const LIST: &str = "ci/program-libraries.tsv";

/// A row of the list, as its finding asks for it.
const FORM: &str = "<crate>\\t<program>\\tuntil: <day>\\trow: M<m>.<n>\\t<why>";

/// The workspace's own tasks, which link the programs whose grammar and
/// pages they build from (decisions 0070 and 0200): never shipped, never
/// started by a program.
pub(crate) const TASKS: &[&str] = &["atomos-manual-build"];

/// Whether the member `name` is a program: its crate builds `src/main.rs`.
fn is_program(tree: &Tree, workspace: &workspace::Workspace, name: &str) -> bool {
    workspace.member(name).is_some_and(|member| {
        tree.file(&format!("{}/src/main.rs", member.directory))
            .is_some()
    })
}

/// Every crate a target of which links a program's library and that is
/// neither one of the tasks nor a debt of the list, and every row of the
/// list that names no such edge.
fn check(tree: &Tree) -> Vec<Finding> {
    if let Some(absent) = Listed::absent(tree, LIST, ID) {
        return vec![absent];
    }
    let (list, mut findings) = Listed::read(tree, LIST, 2, ID, FORM);
    let workspace = workspace::read(tree);
    let mut kept = Vec::new();
    for member in &workspace.members {
        if TASKS.contains(&member.name.as_str()) {
            continue;
        }
        for (kind, linked) in workspace.every_edge(member) {
            let linked = linked.name.as_str();
            // The program's own targets link it: its tests, by the crate's
            // dependency on itself.
            if linked == member.name || !is_program(tree, &workspace, linked) {
                continue;
            }
            if list.admits(&[member.name.as_str(), linked]) {
                kept.push(vec![member.name.clone(), linked.to_owned()]);
                continue;
            }
            findings.push(Finding {
                path: member.path(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "{} links the library of the program {linked} (a {kind} dependency), which \
                     only that program's own targets and the workspace's tasks link: move what \
                     it needs into the interface crate both depend on, {}-interface, or a test \
                     that runs the program into the program's own tests",
                    member.name, linked
                ),
            });
        }
    }
    // A manifest unread -- the `deps` stage's §5 says it -- leaves its
    // crate's edges unknown: whether a row's edge is gone is then not known
    // either.
    if !workspace.complete {
        return findings;
    }
    // A row short of its program is said for its columns already and kept
    // under the one column it has.
    findings.extend(list.unused(tree, &kept, ID, |key| match key {
        [linker, program, ..] => {
            format!("lists {linker} linking {program}, which none of its targets does now")
        }
        _ => format!(
            "lists {}, which names no program a target of it links",
            key.join(" ")
        ),
    }));
    findings
}

/// The root manifest of a program, `atomos-b`, and two crates that may
/// link it, `atomos-a` and the manual's build.
const ROOT_OF_THREE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-b\", \
     \"crates/atomos-manual-build\"]\n",
);

/// The program's manifest.
const PROGRAM: (&str, &str) = (
    "crates/atomos-b/Cargo.toml",
    "[package]\nname = \"atomos-b\"\n",
);

/// The program's `main`.
const MAIN: (&str, &str) = ("crates/atomos-b/src/main.rs", "fn main() {}\n");

/// The manual's build, which links the program.
const TASK: (&str, &str) = (
    "crates/atomos-manual-build/Cargo.toml",
    "[package]\nname = \"atomos-manual-build\"\n\n[dependencies]\natomos-b = \"0\"\n",
);

/// A crate that links the program's library in its build.
const LINKER: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\n\n[dependencies]\natomos-b = \"0\"\n",
);

/// The list's header, which excepts nothing.
const HEADER: (&str, &str) = (
    LIST,
    "# kind: exceptions\n# columns:\tcrate\tprogram\twhy\n",
);

/// The list with the linker's edge a debt.
const DEBT: (&str, &str) = (
    LIST,
    "# kind: exceptions\n# columns:\tcrate\tprogram\twhy\n\
     atomos-a\tatomos-b\tuntil: 2027-03-24\trow: M3.262\tits socket's place, until the interface \
     crate holds it\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every crate any of whose targets -- its build, its build script, its tests -- links \
            another program's library is one of the workspace's tasks or a debt of \
            ci/program-libraries.tsv, and every row of that list is such an edge",
    verifies: &[],
    // Positive (decision 0279): what each linker of a program is, against
    // the members and their files.
    class: Class::Positive,
    set: Set::Deps,
    // A crate's edges and whether what it links is a program rest on other
    // files than the manifest a finding is about.
    reach: Reach::Tree,
    places: &[ROOT, "crates/", LIST],
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a crate that links a program's library in its build",
            files: &[ROOT_OF_THREE, PROGRAM, MAIN, TASK, LINKER, HEADER],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a links the library of the program atomos-b (a normal dependency), which only that program's own targets and the workspace's tasks link: move what it",
            }]),
        },
        Breaker {
            name: "a program's library linked by its build script alone",
            files: &[
                ROOT_OF_THREE,
                PROGRAM,
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[build-dependencies]\natomos-b = \"0\"\n",
                ),
                HEADER,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a links the library of the program atomos-b (a build dependency), which only that program's own targets and the workspace's tasks link: move what it",
            }]),
        },
        Breaker {
            name: "a program's library linked for a target alone",
            files: &[
                ROOT_OF_THREE,
                PROGRAM,
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                     [target.'cfg(unix)'.dependencies]\natomos-b = \"0\"\n",
                ),
                HEADER,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a links the library of the program atomos-b (a normal dependency), which only that program's own targets and the workspace's tasks link: move what it",
            }]),
        },
        Breaker {
            name: "a program's library linked under another name",
            files: &[
                ROOT_OF_THREE,
                PROGRAM,
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\n\
                     feed = { package = \"atomos-b\", path = \"../atomos-b\" }\n",
                ),
                HEADER,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a links the library of the program atomos-b (a normal dependency), which only that program's own targets and the workspace's tasks link: move what it",
            }]),
        },
        Breaker {
            name: "a program's library linked by another crate's tests alone",
            files: &[
                ROOT_OF_THREE,
                PROGRAM,
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dev-dependencies]\natomos-b = \"0\"\n",
                ),
                HEADER,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a links the library of the program atomos-b (a development dependency), which only that program's own targets and the workspace's tasks link: move what",
            }]),
        },
        Breaker {
            name: "a debt whose edge is gone",
            files: &[
                ROOT_OF_THREE,
                PROGRAM,
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                DEBT,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/program-libraries.tsv",
                line: 3,
                says: "lists atomos-a linking atomos-b, which none of its targets does now: take the row out, the list only shrinks",
            }]),
        },
        Breaker {
            name: "the list moved away",
            files: &[ROOT_OF_THREE, PROGRAM, MAIN, TASK],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/program-libraries.tsv",
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there: restore the list -- its header alone, where nothing is excepted",
            }]),
        },
        Breaker {
            name: "a program's library linked by another crate's tests for a target alone",
            files: &[
                ROOT_OF_THREE,
                PROGRAM,
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n\
                     [target.'cfg(unix)'.dev-dependencies]\natomos-b = \"0\"\n",
                ),
                HEADER,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a links the library of the program atomos-b (a development dependency), which only that program's own targets and the workspace's tasks link: move what",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a program linked by the manual's build and by a debt",
            files: &[ROOT_OF_THREE, PROGRAM, MAIN, TASK, LINKER, DEBT],
            links: &[],
        },
        Case {
            name: "a program whose own tests run it with its consumer's library",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-b/Cargo.toml",
                    "[package]\nname = \"atomos-b\"\n\n[dev-dependencies]\natomos-a = \"0\"\n",
                ),
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                HEADER,
            ],
            links: &[],
        },
        Case {
            name: "a program whose own tests turn on a feature of its library",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-b/Cargo.toml",
                    "[package]\nname = \"atomos-b\"\n\n[features]\nharness = []\n\n\
                     [dev-dependencies]\natomos-b = { features = [\"harness\"], path = \".\" }\n",
                ),
                MAIN,
                TASK,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                HEADER,
            ],
            links: &[],
        },
        Case {
            name: "a library without a program, which every crate may link",
            files: &[
                ROOT_OF_THREE,
                PROGRAM,
                ("crates/atomos-b/src/lib.rs", "//! A library.\n"),
                TASK,
                LINKER,
                HEADER,
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// What the rule says of the breaker `case`, sorted.
    fn said(case: usize) -> Vec<String> {
        let mut said: Vec<String> = (RULE.check)(&RULE.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        said.sort();
        said
    }

    /// Verifies: REQ-CI-782. Technique: partition, each way a crate links
    /// a program and each state of the list. Oracle: specification,
    /// CONTRIBUTING §5d rule 4: a crate that links a program's library is
    /// said with the interface crate its remedy is, by the kind of its
    /// dependency, a test's development dependency among them, of every
    /// target or of one; a debt that excepts nothing any more, and a list
    /// gone, are said at the list.
    #[test]
    fn each_linker_of_a_program_is_said_with_its_remedy() {
        assert_eq!(
            said(0),
            [
                "crates/atomos-a/Cargo.toml:0:0: atomos-a links the library of the program \
                 atomos-b (a normal dependency), which only that program's own targets and the \
                 workspace's tasks link: move what it needs into the interface crate both depend \
                 on, atomos-b-interface, or a test that runs the program into the program's own \
                 tests (C-DEPS-3)"
            ]
        );
        assert_eq!(said(1).len(), 1);
        assert!(said(1)[0].contains("(a build dependency)"), "{:?}", said(1));
        assert_eq!(said(2), said(0));
        assert_eq!(said(3), said(0));
        assert_eq!(said(4).len(), 1);
        assert!(
            said(4)[0].contains("(a development dependency)"),
            "{:?}",
            said(4)
        );
        assert_eq!(
            said(5),
            [
                "ci/program-libraries.tsv:3:0: lists atomos-a linking atomos-b, which none of \
                 its targets does now: take the row out, the list only shrinks (C-DEPS-3)"
            ]
        );
        assert_eq!(said(6).len(), 1);
        assert!(said(6)[0].starts_with("ci/program-libraries.tsv:0:0: is no file of the tree"));
        // A test's dependency for a target alone is a development
        // dependency as much as one of every target (the coordinator's
        // ruling on bootleaves: dev edges are counted by the rule).
        assert_eq!(said(7), said(4));
    }

    /// Verifies: REQ-CI-782. Technique: fault-injection. Oracle:
    /// specification (one cause, one finding: the `deps` stage's §5 says a
    /// manifest it cannot read). A linker's manifest that cannot be read
    /// leaves its edges unknown, so no debt of it is called gone.
    #[test]
    fn a_manifest_unread_calls_no_debt_gone() {
        let mut tree = RULE.breakers.all()[5].tree();
        tree.insert("crates/atomos-a/Cargo.toml", "[package\n");
        assert_eq!((RULE.check)(&tree), []);
    }

    /// Verifies: REQ-CI-782. Technique: fault-injection, the fuzz target
    /// `check_dependency_rules`' crash of 2026-12-25 (seed
    /// `program-library-short-row`). Oracle: specification, a row short of
    /// its program is said for its columns and as excepting nothing, and
    /// the rule never stops.
    #[test]
    fn a_row_short_of_its_program_is_said_and_stops_nothing() {
        let mut tree = RULE.passers.all()[0].tree();
        tree.insert(super::LIST, "atomos-a\n");
        let said: Vec<String> = (RULE.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(said.len(), 3, "{said:?}");
        assert!(
            said.iter()
                .any(|finding| finding.contains("without all of its columns"))
        );
        assert!(
            said.iter()
                .any(|finding| finding.contains("names no program"))
        );
        assert!(
            said.iter()
                .any(|finding| finding.contains("atomos-a links the library"))
        );
    }

    /// Verifies: REQ-CI-782. Technique: partition, the crates the rule
    /// lets link a program. Oracle: specification, §5d rule 4's own set: the
    /// workspace's tasks and a debt of the list; a program's own tests,
    /// which run it with its consumer's library, or link its own library
    /// with a feature only they turn on; and a crate with no program,
    /// which is no program's library. Breaker: a program's dependency on
    /// itself judged as another crate's is said for the fourth passer.
    #[test]
    fn the_tasks_a_debt_and_a_program_s_own_tests_link_it_and_anyone_a_library() {
        for passer in RULE.passers.all() {
            assert_eq!((RULE.check)(&passer.tree()), [], "{}", passer.name);
        }
    }
}

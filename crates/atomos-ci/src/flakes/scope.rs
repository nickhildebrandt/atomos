// SPDX-License-Identifier: Apache-2.0

//! What the flakes stage repeats ([`super`]'s "The scope, by the tier"):
//! every crate's test programs in stage 3, some crates' where a failure is
//! judged against the base, and in stage 2 the tests a change adds or edits,
//! read from the working tree against the base -- and what `cargo test` is
//! asked to build for it and which of the programs it built run, each with
//! the tests it is handed by name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_conformance::Tree;
use atomos_conformance::obsolete::inventory::{Edited, Inventory, edited};

use super::Error;
use super::rounds::Unit;
use crate::model::Tier;

/// What the stage repeats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every crate's test programs.
    Every,
    /// The test programs of these crates: what the judging of a failure
    /// against the base builds of the failure's crate
    /// ([`crate::verdict::base`]).
    Crates(Vec<String>),
    /// The tests a change adds or edits, by their programs -- each by its
    /// crate's directory and its target as cargo names it, `<kind>/<name>`
    /// -- each program's by their full names, or all of them
    /// ([`Edited`]).
    Tests(BTreeMap<(String, String), Edited>),
    /// None: the change adds or edits no test.
    Nothing,
}

/// The scope of a run in `tier` of the repository at `root`, with what it
/// was taken since said: stage 3's every crate, any other tier's the tests
/// a change since `named` -- or the driver's own base -- adds or edits.
///
/// # Errors
///
/// [`Error::Baseless`] where the change has no base, and what Git met
/// saying what changed or reading the crates it touches.
pub fn scope(root: &Path, tier: Tier, named: Option<&str>) -> Result<(Scope, String), Error> {
    if tier == Tier::Release {
        return Ok((
            Scope::Every,
            "the release tier repeats every crate's tests".to_owned(),
        ));
    }
    let base = crate::base::resolved(root, named)?;
    let changed = crate::repository::changed(root, base.compared()).map_err(Error::Changed)?;
    let crates: BTreeSet<String> = changed
        .iter()
        .filter_map(|path| path.strip_prefix("crates/")?.split_once('/'))
        .map(|(krate, _)| krate.to_owned())
        .filter(|krate| root.join("crates").join(krate).join("Cargo.toml").is_file())
        .collect();
    if crates.is_empty() {
        return Ok((
            Scope::Nothing,
            format!(
                "nothing changed since the base ({base}) is a crate's own: stage 3 repeats every \
                 test"
            ),
        ));
    }
    // Only a crate the change touches holds a test it adds or edits: those
    // crates are read, as the working tree holds them and as the base did.
    let places: Vec<String> = crates
        .iter()
        .map(|krate| format!("crates/{krate}/"))
        .collect();
    let places: Vec<&str> = places.iter().map(String::as_str).collect();
    let tree = crate::repository::working(root, &places).map_err(Error::Tests)?;
    let before = crate::repository::commit(root, base.compared(), &places)
        .map_err(Error::Tests)?
        .unwrap_or_else(Tree::new);
    let programs = repeated(&Inventory::read(&tree), &Inventory::read(&before));
    if programs.is_empty() {
        return Ok((
            Scope::Nothing,
            format!(
                "no test is added or edited since the base ({base}): stage 3 repeats every test"
            ),
        ));
    }
    let said = format!(
        "the tests added or edited since the base ({base}): {}",
        repeating(&programs)
    );
    Ok((Scope::Tests(programs), said))
}

/// What `programs` repeat, as the scope says it: the tests named, of how
/// many programs, and how many programs run whole.
fn repeating(programs: &BTreeMap<(String, String), Edited>) -> String {
    let by_name: usize = programs
        .values()
        .map(|what| match what {
            Edited::Tests(tests) => tests.len(),
            Edited::Whole => 0,
        })
        .sum();
    let whole = programs
        .values()
        .filter(|what| **what == Edited::Whole)
        .count();
    match (by_name, whole) {
        (by_name, 0) => format!("{by_name} test(s) of {} program(s)", programs.len()),
        (0, whole) => format!("every test of {whole} program(s) whose trials are not all named"),
        (by_name, whole) => format!(
            "{by_name} test(s) of {} program(s), and every test of {whole} program(s) whose trials are not all named",
            programs.len() - whole
        ),
    }
}

/// The tests of `tree` a change adds or edits since `base` ([`edited`]),
/// by their programs as cargo names them -- but those `#[ignore]`d,
/// `Test::ignored`'s among them, which no round runs: a program left none
/// is none of them.
fn repeated(tree: &Inventory, base: &Inventory) -> BTreeMap<(String, String), Edited> {
    edited(tree, base)
        .into_iter()
        .filter_map(|(program, what)| {
            let what = match what {
                Edited::Tests(names) => {
                    let run: BTreeSet<String> = names
                        .into_iter()
                        .filter(|name| tree.test(&program, name).is_none_or(|test| !test.ignored))
                        .collect();
                    if run.is_empty() {
                        return None;
                    }
                    Edited::Tests(run)
                }
                Edited::Whole => Edited::Whole,
            };
            let (krate, target) = program;
            Some(((krate, target.to_string()), what))
        })
        .collect()
}

/// The programs of `units` that `scope` runs, each with the tests it runs
/// ([`Unit::tests`]): for every crate's, or some crates', every program
/// and test; for a change's, the programs that hold the tests it adds or
/// edits, each handed them by name -- every test of one whose trials are
/// not all named -- each said to `say` with how many of its tests it
/// runs, and which. A program of a change's scope that cargo did not build
/// is said too, never passed over.
pub fn scoped(units: Vec<Unit>, scope: &Scope, say: &mut dyn FnMut(&str)) -> Vec<Unit> {
    let Scope::Tests(programs) = scope else {
        return units;
    };
    let mut kept: Vec<Unit> = Vec::new();
    for mut unit in units {
        let Some(what) = programs.get(&(unit.krate.clone(), unit.target.clone())) else {
            continue;
        };
        match what {
            Edited::Tests(names) => {
                let names: Vec<String> = names.iter().cloned().collect();
                say(&format!(
                    "flakes: {} {}: {} of its tests repeated: {}",
                    unit.krate,
                    unit.target,
                    names.len(),
                    names.join(" ")
                ));
                unit.tests = Some(names);
            }
            Edited::Whole => {
                say(&format!(
                    "flakes: {} {}: every test repeated: its trials are not all named by a literal, and its files changed",
                    unit.krate, unit.target
                ));
                unit.tests = None;
            }
        }
        kept.push(unit);
    }
    for ((krate, target), what) in programs {
        if !kept
            .iter()
            .any(|unit| &unit.krate == krate && &unit.target == target)
        {
            let changed = match what {
                Edited::Tests(names) => format!("{} test(s) added or edited", names.len()),
                Edited::Whole => "its files changed".to_owned(),
            };
            say(&format!(
                "flakes: {krate} {target}: {changed}, but cargo built no such program: not repeated"
            ));
        }
    }
    kept
}

/// What `cargo test` is asked to build the scope's L1-L2 tests with: the
/// workspace less the crates out of scope (for a change's, those that hold
/// none of its tests), as the affected stage asks, so that the features
/// cargo resolves are the workspace's and nothing is built again -- and
/// `--lib` only where a crate of the scope has one, as cargo refuses it
/// otherwise.
#[must_use]
pub fn selection(root: &Path, scope: &Scope, workspace: &[String]) -> Vec<String> {
    let mut words = vec!["--workspace".to_owned()];
    let crates: Option<BTreeSet<&str>> = match scope {
        Scope::Every | Scope::Nothing => None,
        Scope::Crates(crates) => Some(crates.iter().map(String::as_str).collect()),
        Scope::Tests(programs) => Some(programs.keys().map(|(krate, _)| krate.as_str()).collect()),
    };
    let library = crates.is_none_or(|crates| {
        for krate in workspace
            .iter()
            .filter(|krate| !crates.contains(krate.as_str()))
        {
            words.extend(["--exclude".to_owned(), krate.clone()]);
        }
        crates
            .iter()
            .any(|krate| root.join("crates").join(krate).join("src/lib.rs").is_file())
    });
    if library {
        words.push("--lib".to_owned());
    }
    words.extend(["--bins".to_owned(), "--tests".to_owned()]);
    words
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_conformance::Tree;
    use atomos_conformance::obsolete::inventory::{Edited, Inventory};

    use super::{Scope, repeated, repeating, scope, scoped, selection};
    use crate::flakes::rounds::Unit;
    use crate::flakes::tests::unit;
    use crate::model::Tier;

    /// The scope of a change's tests: each program by its crate and its
    /// target, with what of it the change adds or edits.
    fn tests_of(programs: &[(&str, &str, Option<&[&str]>)]) -> Scope {
        Scope::Tests(edits_of(programs))
    }

    /// What a change edits of `programs`, each its crate, its target and
    /// the tests it names, or none where it runs whole.
    fn edits_of(programs: &[(&str, &str, Option<&[&str]>)]) -> BTreeMap<(String, String), Edited> {
        programs
            .iter()
            .map(|(krate, target, names)| {
                let what = names.map_or(Edited::Whole, |names| {
                    Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect())
                });
                (((*krate).to_owned(), (*target).to_owned()), what)
            })
            .collect()
    }

    /// Verifies: REQ-CI-655, REQ-CI-6110. Technique: partition over the
    /// scopes. Oracle: the affected stage's selection -- the workspace
    /// less the crates out of scope, for a change's those that hold none
    /// of its tests, `--lib` only where a crate of the scope has a library.
    #[test]
    fn the_scope_is_selected_as_the_affected_stage_selects_it() {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("crates/atomos-a/src")).expect("made");
        std::fs::write(root.path().join("crates/atomos-a/src/lib.rs"), "").expect("written");
        let all = [
            "atomos-a".to_owned(),
            "atomos-cli".to_owned(),
            "atomos-z".to_owned(),
        ];
        assert_eq!(
            selection(root.path(), &Scope::Every, &all),
            ["--workspace", "--lib", "--bins", "--tests"]
        );
        assert_eq!(
            selection(
                root.path(),
                &tests_of(&[
                    ("atomos-a", "lib/atomos_a", Some(&["tests::new"])),
                    ("atomos-a", "test/window", None)
                ]),
                &all
            ),
            [
                "--workspace",
                "--exclude",
                "atomos-cli",
                "--exclude",
                "atomos-z",
                "--lib",
                "--bins",
                "--tests"
            ]
        );
        assert_eq!(
            selection(
                root.path(),
                &Scope::Crates(vec!["atomos-a".to_owned()]),
                &all
            ),
            selection(
                root.path(),
                &tests_of(&[("atomos-a", "test/window", None)]),
                &all
            )
        );
        assert_eq!(
            selection(
                root.path(),
                &tests_of(&[("atomos-cli", "bin/atomos", Some(&["tests::new"]))]),
                &all
            ),
            [
                "--workspace",
                "--exclude",
                "atomos-a",
                "--exclude",
                "atomos-z",
                "--bins",
                "--tests"
            ]
        );
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over a
    /// program cargo built -- of a change's tests by name, of a change
    /// whose trials are not all named, of none of them -- a program of
    /// the scope cargo did not build, and every crate's scope. Oracle:
    /// specification -- a change's scope runs only the programs that hold
    /// its tests, each handed them by name or run whole, each said with how
    /// many; one not built is said, never passed over; every crate's scope
    /// runs every program whole.
    #[test]
    fn a_change_s_scope_runs_the_programs_of_its_tests_handing_them_their_names() {
        let built = vec![
            unit("atomos-a", "lib/atomos_a"),
            unit("atomos-a", "test/window"),
            unit("atomos-a", "test/other"),
            unit("atomos-b", "test/x"),
        ];
        let scope = tests_of(&[
            (
                "atomos-a",
                "lib/atomos_a",
                Some(&["tests::one", "tests::two"]),
            ),
            ("atomos-a", "test/window", None),
            ("atomos-c", "test/gone", Some(&["z"])),
            ("atomos-c", "test/table", None),
        ]);
        let heard = |scope: &Scope| {
            let mut said = Vec::new();
            let kept = scoped(built.clone(), scope, &mut |line| said.push(line.to_owned()));
            (kept, said)
        };
        let (kept, said) = heard(&scope);
        assert_eq!(
            kept,
            [
                Unit {
                    tests: Some(vec!["tests::one".to_owned(), "tests::two".to_owned()]),
                    ..unit("atomos-a", "lib/atomos_a")
                },
                unit("atomos-a", "test/window"),
            ]
        );
        assert_eq!(
            said,
            [
                "flakes: atomos-a lib/atomos_a: 2 of its tests repeated: tests::one tests::two",
                "flakes: atomos-a test/window: every test repeated: its trials are not all named by a literal, and its files changed",
                "flakes: atomos-c test/gone: 1 test(s) added or edited, but cargo built no such program: not repeated",
                "flakes: atomos-c test/table: its files changed, but cargo built no such program: not repeated",
            ]
        );
        let (every, none) = heard(&Scope::Every);
        assert_eq!(every, built);
        assert_eq!(none, Vec::<String>::new());
    }

    /// Verifies: REQ-CI-6110. Technique: partition of a scope by the
    /// programs it hands tests by name and those it runs whole. Oracle:
    /// specification -- the scope's line says the tests named and of how
    /// many programs, and how many programs run whole, each where there
    /// are any.
    #[test]
    fn a_scope_says_what_it_repeats_by_name_and_whole() {
        let said = |programs: &[(&str, &str, Option<&[&str]>)]| repeating(&edits_of(programs));
        assert_eq!(
            said(&[("atomos-a", "lib/atomos_a", Some(&["one", "two"]))]),
            "2 test(s) of 1 program(s)"
        );
        assert_eq!(
            said(&[("atomos-a", "test/window", None)]),
            "every test of 1 program(s) whose trials are not all named"
        );
        assert_eq!(
            said(&[
                ("atomos-a", "lib/atomos_a", Some(&["one"])),
                ("atomos-a", "test/window", None),
            ]),
            "1 test(s) of 1 program(s), and every test of 1 program(s) whose trials are not all named"
        );
    }

    /// The inventory of the files `files`.
    fn inventory(files: &[(&str, &str)]) -> Inventory {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        Inventory::read(&tree)
    }

    /// Verifies: REQ-CI-6110. Technique: equivalence partitioning over a
    /// test a change adds -- run by default, `#[ignore]`d, a trial of
    /// `Test::ignored` -- and a program left none. Oracle: specification
    /// -- the tests repeated are those added or edited that a round runs,
    /// by their programs as cargo names them; one `#[ignore]`d is none of
    /// them, nor is a program left none.
    #[test]
    fn the_tests_repeated_are_those_added_or_edited_that_a_round_runs() {
        let base = inventory(&[("crates/atomos-a/src/lib.rs", "#[test]\nfn kept() {}\n")]);
        let tree = inventory(&[
            (
                "crates/atomos-a/src/lib.rs",
                "#[test]\nfn kept() {}\n#[test]\nfn added() {}\n\
                 #[test]\n#[ignore = \"an oracle\"]\nfn consulted() {}\n",
            ),
            (
                "crates/atomos-a/tests/oracle.rs",
                "#[test]\n#[ignore]\nfn only_ignored() {}\n",
            ),
            (
                "crates/atomos-a/tests/window.rs",
                "fn main() {\n    run(vec![\n        Test::new(\"drawn\", drawn),\n        \
                 Test::ignored(\"measured\", \"a measurement\", measured),\n    ]);\n}\n\
                 fn drawn() {}\nfn measured() {}\n",
            ),
        ]);
        let tests =
            |names: &[&str]| Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect());
        assert_eq!(
            repeated(&tree, &base),
            BTreeMap::from([
                (
                    ("atomos-a".to_owned(), "lib/atomos_a".to_owned()),
                    tests(&["added"])
                ),
                (
                    ("atomos-a".to_owned(), "test/window".to_owned()),
                    tests(&["drawn"])
                ),
            ])
        );
        assert_eq!(repeated(&tree, &tree), BTreeMap::new());
    }

    /// Verifies: REQ-CI-6110, REQ-CI-655. Technique: scenario over a
    /// repository of the test's own -- a test edited in a commit since the
    /// base, one added in a file not tracked yet, one edited in its
    /// documentation alone, a crate changed in a comment alone, and no
    /// change. Oracle: specification -- stage 2's scope is the tests the
    /// change adds or edits, read from the working tree against the base;
    /// a change of no test repeats nothing, said by name; the release
    /// tier's scope is every crate's.
    #[test]
    fn a_change_s_scope_is_the_tests_it_adds_or_edits() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let git = |arguments: &[&str]| {
            let said = atomos_testkit::run::Run::new("git")
                .args([
                    "-c",
                    "user.name=tests",
                    "-c",
                    "user.email=",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(arguments)
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("git ran");
            assert!(said.status.success(), "git {arguments:?}: {said:?}");
        };
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        write("crates/atomos-a/Cargo.toml", "");
        write("crates/atomos-b/Cargo.toml", "");
        write(
            "crates/atomos-a/src/lib.rs",
            "mod fresh;\n/// Old.\n#[test]\nfn documented() {}\n#[test]\nfn edited() { assert!(true); }\n",
        );
        write("crates/atomos-b/src/lib.rs", "#[test]\nfn untouched() {}\n");
        git(&["init", "-q", "-b", "work"]);
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "the base"]);
        write(
            "crates/atomos-a/src/lib.rs",
            "mod fresh;\n/// New.\n#[test]\nfn documented() {}\n#[test]\nfn edited() { assert!(false); }\n",
        );
        git(&["commit", "-q", "-a", "-m", "an edit"]);
        write("crates/atomos-a/src/fresh.rs", "#[test]\nfn added() {}\n");
        let program = ("atomos-a".to_owned(), "lib/atomos_a".to_owned());
        let tests =
            |names: &[&str]| Edited::Tests(names.iter().map(|name| (*name).to_owned()).collect());
        let commit = |name: &str| crate::flakes::git(root, &["rev-parse", name]).expect("a commit");
        assert_eq!(
            scope(root, Tier::Feature, Some("HEAD~1")).map_err(|error| atomos_error::said(&error)),
            Ok((
                Scope::Tests(BTreeMap::from([(
                    program.clone(),
                    tests(&["edited", "fresh::added"])
                )])),
                format!(
                    "the tests added or edited since the base ({}, HEAD~1 as ATOMOS_AFFECTED_BASE \
                     names it): 2 test(s) of 1 program(s)",
                    commit("HEAD~1").trim()
                )
            ))
        );
        assert_eq!(
            scope(root, Tier::Commit, Some("HEAD"))
                .ok()
                .map(|(scope, _)| scope),
            Some(Scope::Tests(BTreeMap::from([(
                program,
                tests(&["fresh::added"])
            )])))
        );
        assert_eq!(
            scope(root, Tier::Release, Some("HEAD"))
                .ok()
                .map(|(scope, _)| scope),
            Some(Scope::Every)
        );
        std::fs::remove_file(root.join("crates/atomos-a/src/fresh.rs")).expect("removed");
        write(
            "crates/atomos-b/src/lib.rs",
            "// A note.\n#[test]\nfn untouched() {}\n",
        );
        assert_eq!(
            scope(root, Tier::Feature, Some("HEAD")).map_err(|error| atomos_error::said(&error)),
            Ok((
                Scope::Nothing,
                format!(
                    "no test is added or edited since the base ({}, HEAD as ATOMOS_AFFECTED_BASE \
                     names it): stage 3 repeats every test",
                    commit("HEAD").trim()
                )
            ))
        );
    }
}

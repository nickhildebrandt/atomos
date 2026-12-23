// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask generate [--check] [<name>...]`: every generated file of the
//! repository written again by the one command (STD-STRUCT-15, STD-UNI-05),
//! each by the command `ci/generated.tsv` names for it; `--check` writes
//! nothing and fails where a file is not what its command writes now.
//!
//! The registry is read as the conformance rule C-GENERATED-1 reads it
//! ([`atomos_conformance::generated::registered`]), and each row's
//! generator is run where it is one of the tree's:
//!
//! - `cargo xtask generate host-tools`, the driver's own: `docs/host-tools.md`
//!   from `ci/tools.tsv` ([`crate::tools::page`]), which the driver writes
//!   without the product;
//! - every other `cargo xtask generate <name>`: handed to
//!   `atomos-manual-build`, which links the product the driver does not,
//!   told which names are the driver's so that it holds the rest of the
//!   registry to its own generators;
//! - `cargo xtask bless [--ignored] <package> <test> ...`: that test, run
//!   with `ATOMOS_BLESS=1` to write its files ([`crate::bless`]), or
//!   without it under `--check`, where it fails on a file it would write
//!   otherwise.
//!
//! Generators named after the options run alone, each a `cargo xtask
//! generate <name>` some row names; with none named, every row's command
//! runs, and a row written from outside the tree -- an upstream's data, a
//! package, the network -- is said with its command, and not run: a row
//! that names no tree's generator, or one whose check is its own (`held:`),
//! whichever command writes it. A run that writes
//! lists every file it changed, as `cargo xtask bless` lists a test's,
//! once, in `target/bless/written.tsv`: the list a build machine's files
//! are brought back by (decision 0252).
//!
//! Verifies: STD-STRUCT-15, STD-UNI-05.

use std::path::Path;
use std::process::ExitCode;

use atomos_conformance::generated::{REGISTRY, Registered, registered};
use atomos_output::{Outcome, Output};

use crate::bless::{self, Test};
use crate::process::Program;
use crate::tools;

/// The command of a generator of `cargo xtask generate`, before its name.
const GENERATE: &str = "cargo xtask generate ";

/// The command of a test that writes its files, before its words.
const BLESS: &str = "cargo xtask bless ";

/// The generator the driver runs itself: the page of the host's tools.
pub const HOST_TOOLS: &str = "host-tools";

/// A command line of `generate`, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked {
    /// Write nothing; fail where a file differs.
    pub check: bool,
    /// The generators named; every row's command where none is.
    pub names: Vec<String>,
}

/// What is wrong with a command line of `generate`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// An option it does not take, or `--check` twice.
    #[error("generate takes --check once, then the names of generators: not {0}")]
    Option(String),
}

/// A command line of `generate`, read.
///
/// # Errors
///
/// An option other than one `--check`.
pub fn read_command(arguments: &[String]) -> Result<Asked, Misused> {
    let mut asked = Asked::default();
    for word in arguments {
        if word == "--check" && !asked.check {
            asked.check = true;
        } else if word.starts_with('-') {
            return Err(Misused::Option(word.clone()));
        } else {
            asked.names.push(word.clone());
        }
    }
    Ok(asked)
}

/// Why the generated files were not written or compared.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The registry could not be read.
    #[error("{REGISTRY} could not be read")]
    Unread(#[source] std::io::Error),
    /// A name of no generator a row names.
    #[error("`{name}` is no generator a row of {REGISTRY} names: {known}")]
    Unknown {
        /// The name.
        name: String,
        /// The names the rows give, one after another.
        known: String,
    },
    /// The driver's own generator has no row.
    #[error(
        "{REGISTRY} names no file `{GENERATE}{HOST_TOOLS}` writes: {}",
        tools::PAGE
    )]
    Unregistered,
    /// A row's command verifies a list, and writes nothing.
    #[error(
        "{path}: `{generator}` verifies what a bless wrote and writes nothing: name the test \
         that writes the file"
    )]
    Verifying {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
    },
    /// A row's test is no command line of `bless`.
    #[error("{path}: `{generator}` is no test `cargo xtask bless` runs")]
    Untestable {
        /// The row's path.
        path: String,
        /// Its generator.
        generator: String,
        /// Why.
        #[source]
        source: bless::Misused,
    },
    /// The list of the host's tools.
    #[error(transparent)]
    Tools(#[from] tools::Error),
    /// The page of the host's tools could not be written.
    #[error("writing {} failed", tools::PAGE)]
    Unwritten(#[source] std::io::Error),
    /// A program could not be started or waited for.
    #[error(transparent)]
    Program(#[from] crate::process::Error),
    /// A test's files could not be listed.
    #[error(transparent)]
    Bless(#[from] bless::Error),
}

/// What a run of `generate` does, from the registry: each part said
/// before anything runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Whether the driver writes the page of the host's tools.
    pub host_tools: bool,
    /// What `atomos-manual-build generate` is told after the driver's
    /// names, where it is run at all: the generators named, or none for
    /// every one.
    pub product: Option<Vec<String>>,
    /// The tests that write files, each once, in the registry's order.
    pub tests: Vec<Test>,
    /// The rows written from outside the tree: each path, and its command.
    pub outside: Vec<(String, String)>,
}

/// What `asked` makes of the registry's `rows`.
///
/// # Errors
///
/// [`Error::Unknown`] for a name no row gives; [`Error::Unregistered`]
/// where no row names the driver's own generator; [`Error::Untestable`]
/// for a test that is no command line of `bless`.
pub fn plan(rows: &[Registered], asked: &Asked) -> Result<Plan, Error> {
    let mut names: Vec<&str> = Vec::new();
    for row in rows {
        if let Some(name) = row.generator.strip_prefix(GENERATE)
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    if !names.contains(&HOST_TOOLS) {
        return Err(Error::Unregistered);
    }
    if let Some(name) = asked
        .names
        .iter()
        .find(|name| !names.contains(&name.as_str()))
    {
        return Err(Error::Unknown {
            name: name.clone(),
            known: names.join(", "),
        });
    }
    let every = asked.names.is_empty();
    let product: Vec<String> = asked
        .names
        .iter()
        .filter(|name| *name != HOST_TOOLS)
        .cloned()
        .collect();
    let mut plan = Plan {
        host_tools: every || asked.names.iter().any(|name| name == HOST_TOOLS),
        product: (every || !product.is_empty()).then_some(product),
        tests: Vec::new(),
        outside: Vec::new(),
    };
    if !every {
        return Ok(plan);
    }
    for row in rows {
        if row.generator.starts_with(GENERATE) {
            continue;
        }
        let Some(words) = row.generator.strip_prefix(BLESS).filter(|_| !row.held) else {
            plan.outside.push((row.path.clone(), row.generator.clone()));
            continue;
        };
        let words: Vec<String> = words.split(' ').map(str::to_owned).collect();
        let test = match bless::read_command(&words) {
            Ok(bless::Command::Bless(test)) => test,
            Ok(bless::Command::Verify { .. }) => {
                return Err(Error::Verifying {
                    path: row.path.clone(),
                    generator: row.generator.clone(),
                });
            }
            Err(source) => {
                return Err(Error::Untestable {
                    path: row.path.clone(),
                    generator: row.generator.clone(),
                    source,
                });
            }
        };
        if !plan.tests.contains(&test) {
            plan.tests.push(test);
        }
    }
    Ok(plan)
}

/// Whether `docs/host-tools.md` of the repository at `root` is what
/// `ci/tools.tsv` writes, and it written where `write` and it is not:
/// whether it was as written.
///
/// # Errors
///
/// The list not read, or the page not written.
pub fn host_tools(root: &Path, write: bool) -> Result<bool, Error> {
    let page = tools::page(&tools::read_file(&root.join(tools::LIST))?);
    let path = root.join(tools::PAGE);
    let is = std::fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_file())
        && std::fs::read(&path).ok().as_deref() == Some(page.as_bytes());
    if !is && write {
        // A link where the page goes is replaced, never written through.
        if std::fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink()) {
            std::fs::remove_file(&path).map_err(Error::Unwritten)?;
        }
        // Its directory made where it is not there.
        std::fs::create_dir_all(path.parent().unwrap_or(root)).map_err(Error::Unwritten)?;
        std::fs::write(&path, page).map_err(Error::Unwritten)?;
    }
    Ok(is)
}

/// What runs the parts of a plan that start programs: the product's
/// generators, handed their arguments, and a test, written or held.
pub(crate) struct Runners<'a> {
    /// `atomos-manual-build` with these arguments: whether it passed.
    pub(crate) product: &'a dyn Fn(&[String]) -> Result<bool, Error>,
    /// The test, with its files written where `true`: whether it passed.
    pub(crate) test: &'a dyn Fn(&Test, bool) -> Result<bool, Error>,
}

/// `asked` run on the repository at `root`, its parts said to `output`:
/// whether every part held.
///
/// # Errors
///
/// The registry not read or not in agreement with what was asked, or a
/// part that could not run.
pub(crate) fn run(
    root: &Path,
    asked: &Asked,
    output: &Output,
    runners: &Runners<'_>,
) -> Result<bool, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unread)?;
    let plan = plan(&registered(&text), asked)?;
    let mut held = true;
    if plan.host_tools {
        let was = host_tools(root, !asked.check)?;
        let (outcome, said) = match (was, asked.check) {
            (true, _) => (Outcome::Held, "as the list writes it"),
            (false, true) => (Outcome::Failed, "not what the list writes"),
            (false, false) => (Outcome::Held, "written"),
        };
        held &= was || !asked.check;
        output.outcome(outcome, tools::PAGE, said);
    }
    if let Some(names) = &plan.product {
        let mut arguments = vec!["generate".to_owned()];
        if asked.check {
            arguments.push("--check".to_owned());
        }
        arguments.extend(["--driver".to_owned(), HOST_TOOLS.to_owned()]);
        arguments.extend(names.iter().cloned());
        held &= (runners.product)(&arguments)?;
    }
    for test in &plan.tests {
        let passed = (runners.test)(test, !asked.check)?;
        held &= passed;
        output.outcome(
            if passed {
                Outcome::Held
            } else {
                Outcome::Failed
            },
            &format!("{BLESS}{}", said(test)),
            if passed { "" } else { "the test failed" },
        );
    }
    for (path, generator) in &plan.outside {
        output.note(&format!(
            "{path}: written from outside the tree, by `{generator}`; not run here"
        ));
    }
    Ok(held)
}

/// [`run`], and where it writes, every file it changed listed once, as
/// `cargo xtask bless` lists a test's ([`bless::listed_since`]), and said.
fn listed_around(
    root: &Path,
    asked: &Asked,
    output: &Output,
    runners: &Runners<'_>,
) -> Result<bool, Error> {
    let before = if asked.check {
        None
    } else {
        Some(bless::changed(root)?)
    };
    let held = run(root, asked, output, runners)?;
    let Some(before) = before else {
        return Ok(held);
    };
    let written = bless::listed_since(root, &before)?;
    output.note(&format!(
        "{} file(s) written, listed in {}",
        written.len(),
        bless::LIST
    ));
    atomos_output::answer(&bless::listed(&written));
    Ok(held)
}

/// The words `bless` is told for `test`.
fn said(test: &Test) -> String {
    let mut words = Vec::new();
    if test.ignored {
        words.push("--ignored");
    }
    words.push(&test.package);
    words.push(&test.test);
    words.extend(test.filters.iter().map(String::as_str));
    words.join(" ")
}

/// `cargo xtask generate ...`.
pub fn task(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let asked = match read_command(arguments) {
        Ok(asked) => asked,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    let root = match crate::repository::root(&here) {
        Ok(root) => root,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            return ExitCode::FAILURE;
        }
    };
    let product = |arguments: &[String]| -> Result<bool, Error> {
        let exit = Program::cargo()
            .args(["run", "--quiet", "--package", "atomos-manual-build", "--"])
            .args(arguments)
            .current_dir(&root)
            .run_in_place()?;
        Ok(exit.status() == 0)
    };
    let test = |test: &Test, write: bool| -> Result<bool, Error> {
        Ok(test.program(&root, write).run_in_place()?.status() == 0)
    };
    let runners = Runners {
        product: &product,
        test: &test,
    };
    match listed_around(&root, &asked, &output, &runners) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use atomos_conformance::generated::registered;
    use atomos_output::Output;

    use super::{
        Asked, Error, HOST_TOOLS, Misused, Plan, Runners, host_tools, plan, read_command, run,
    };
    use crate::bless::Test;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// The registry of a test's own: a row of each kind.
    const ROWS: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
        docs/host-tools.md\tcargo xtask generate host-tools\tci/tools.tsv\tthe page\n\
        docs/r.md\tcargo xtask generate requirements\tcrates/c/src/r.rs\tpart: tail\tthe table\n\
        manual/a.txt\tcargo xtask generate vocabulary\tmanual/t.yaml\tthe words\n\
        crates/a/po/a.pot\tcargo xtask bless a translations\tcrates/a/\tthe template\n\
        crates/a/po/LINGUAS\tcargo xtask bless a translations\tcrates/a/po/\tthe list\n\
        crates/p/data/l.tsv\tcargo xtask bless --ignored p oracle the_table\tl.xml\tthe table\n\
        crates/p/data/u.tsv\tcargo xtask bless --ignored p upstream all\tu.xml\theld: all\tthe data\n\
        Cargo.lock\tcargo update\tCargo.toml\theld: --locked\tthe lock\n";

    fn translations() -> Test {
        Test {
            package: "a".to_owned(),
            test: "translations".to_owned(),
            filters: Vec::new(),
            ignored: false,
        }
    }

    fn oracle() -> Test {
        Test {
            package: "p".to_owned(),
            test: "oracle".to_owned(),
            filters: vec!["the_table".to_owned()],
            ignored: true,
        }
    }

    #[test]
    fn the_command_line_is_check_once_and_names() {
        assert_eq!(read_command(&[]), Ok(Asked::default()));
        assert_eq!(
            read_command(&words("--check vocabulary wayland")),
            Ok(Asked {
                check: true,
                names: words("vocabulary wayland"),
            })
        );
        assert_eq!(
            read_command(&words("--check --check")),
            Err(Misused::Option("--check".to_owned()))
        );
        assert_eq!(
            read_command(&words("--all")),
            Err(Misused::Option("--all".to_owned()))
        );
    }

    /// Partition of what is asked: nothing named (every row's command, a
    /// test's row held by a check of its own among those written from
    /// outside), the driver's generator alone, the product's alone, both.
    #[test]
    fn a_plan_runs_every_row_s_command_or_the_generators_named_alone() {
        let rows = registered(ROWS);
        assert_eq!(
            plan(&rows, &Asked::default()).expect("planned"),
            Plan {
                host_tools: true,
                product: Some(Vec::new()),
                tests: vec![translations(), oracle()],
                outside: vec![
                    (
                        "crates/p/data/u.tsv".to_owned(),
                        "cargo xtask bless --ignored p upstream all".to_owned()
                    ),
                    ("Cargo.lock".to_owned(), "cargo update".to_owned())
                ],
            }
        );
        let named = |names: &str| {
            plan(
                &rows,
                &Asked {
                    check: false,
                    names: words(names),
                },
            )
            .expect("planned")
        };
        assert_eq!(
            named(HOST_TOOLS),
            Plan {
                host_tools: true,
                product: None,
                tests: Vec::new(),
                outside: Vec::new(),
            }
        );
        assert_eq!(
            named("vocabulary"),
            Plan {
                host_tools: false,
                product: Some(words("vocabulary")),
                tests: Vec::new(),
                outside: Vec::new(),
            }
        );
        assert_eq!(
            named("requirements host-tools").product,
            Some(words("requirements"))
        );
    }

    /// What a plan refuses: a name no row gives, a registry without the
    /// driver's own generator, and a test that is no command of `bless`.
    #[test]
    fn a_plan_refuses_a_name_of_none_a_registry_without_the_page_and_an_untestable_row() {
        let rows = registered(ROWS);
        let refused = plan(
            &rows,
            &Asked {
                check: true,
                names: words("tools"),
            },
        )
        .expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "`tools` is no generator a row of ci/generated.tsv names: host-tools, requirements, \
             vocabulary"
        );
        let without = ROWS.replace(
            "cargo xtask generate host-tools",
            "cargo xtask generate page",
        );
        assert!(matches!(
            plan(&registered(&without), &Asked::default()),
            Err(Error::Unregistered)
        ));
        for broken in ["cargo xtask bless a --features qemu", "cargo xtask bless a"] {
            let rows = ROWS.replace("cargo xtask bless a translations", broken);
            let refused = plan(&registered(&rows), &Asked::default()).expect_err("refused");
            assert!(
                matches!(refused, Error::Untestable { .. }),
                "{broken}: {refused:?}"
            );
        }
        let rows = ROWS.replace(
            "cargo xtask bless a translations",
            "cargo xtask bless --verify list",
        );
        let refused = plan(&registered(&rows), &Asked::default()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "crates/a/po/a.pot: `cargo xtask bless --verify list` verifies what a bless wrote and \
             writes nothing: name the test that writes the file"
        );
    }

    /// A workspace of a test's own: the registry, the list of the host's
    /// tools from the repository, and the page as it writes it or not.
    fn workspace(root: &std::path::Path) {
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::create_dir_all(root.join("docs")).expect("made");
        std::fs::write(root.join("ci/generated.tsv"), ROWS).expect("written");
        std::fs::write(
            root.join("ci/tools.tsv"),
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv"))
                .expect("the list read"),
        )
        .expect("written");
    }

    /// State transition of a run: the page missing, written, held; a link
    /// in its place replaced; the product handed the driver's names and
    /// `--check`; each test written or held; a failure of either the run's.
    #[test]
    fn a_run_writes_or_holds_every_part_and_fails_with_any() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let output = Output::new(false);
        let handed = RefCell::new(Vec::new());
        let tested = RefCell::new(Vec::new());
        let product_passes = RefCell::new(true);
        let test_passes = RefCell::new(true);
        let product = |arguments: &[String]| -> Result<bool, Error> {
            handed.borrow_mut().push(arguments.join(" "));
            Ok(*product_passes.borrow())
        };
        let test = |test: &Test, write: bool| -> Result<bool, Error> {
            tested.borrow_mut().push((test.package.clone(), write));
            Ok(*test_passes.borrow())
        };
        let runners = Runners {
            product: &product,
            test: &test,
        };
        let checked = Asked {
            check: true,
            names: Vec::new(),
        };
        assert!(
            !run(root, &checked, &output, &runners).expect("ran"),
            "no page yet"
        );
        assert!(!root.join("docs/host-tools.md").exists(), "nothing written");
        assert!(run(root, &Asked::default(), &output, &runners).expect("ran"));
        assert!(host_tools(root, false).expect("compared"));
        assert!(run(root, &checked, &output, &runners).expect("ran"));
        assert_eq!(
            handed.borrow().as_slice(),
            [
                "generate --check --driver host-tools",
                "generate --driver host-tools",
                "generate --check --driver host-tools",
            ]
        );
        assert_eq!(
            tested.borrow().as_slice(),
            [
                ("a".to_owned(), false),
                ("p".to_owned(), false),
                ("a".to_owned(), true),
                ("p".to_owned(), true),
                ("a".to_owned(), false),
                ("p".to_owned(), false),
            ]
        );
        // A link in the page's place: found, and replaced, never written
        // through.
        let elsewhere = root.join("elsewhere");
        std::fs::write(&elsewhere, "outside").expect("written");
        std::fs::remove_file(root.join("docs/host-tools.md")).expect("removed");
        std::os::unix::fs::symlink(&elsewhere, root.join("docs/host-tools.md")).expect("linked");
        assert!(!host_tools(root, true).expect("written"));
        assert_eq!(
            std::fs::read_to_string(&elsewhere).expect("read"),
            "outside"
        );
        assert!(host_tools(root, false).expect("compared"));
        // A failure of the product's or of a test's is the run's.
        *product_passes.borrow_mut() = false;
        assert!(!run(root, &checked, &output, &runners).expect("ran"));
        *product_passes.borrow_mut() = true;
        *test_passes.borrow_mut() = false;
        assert!(!run(root, &checked, &output, &runners).expect("ran"));
        // Named generators alone: the product told the names after the
        // driver's, and no test run.
        tested.borrow_mut().clear();
        handed.borrow_mut().clear();
        let named = Asked {
            check: true,
            names: vec!["vocabulary".to_owned()],
        };
        assert!(run(root, &named, &output, &runners).expect("ran"));
        assert_eq!(
            handed.borrow().as_slice(),
            ["generate --check --driver host-tools vocabulary"]
        );
        assert!(tested.borrow().is_empty());
    }

    /// What stops a run before anything runs: the registry unread, the
    /// list of the host's tools unread, the page unwritable.
    #[test]
    fn a_run_without_its_registry_or_its_list_or_its_page_fails() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let output = Output::new(false);
        let never = |_: &[String]| -> Result<bool, Error> { Ok(true) };
        let untested = |_: &Test, _: bool| -> Result<bool, Error> { Ok(true) };
        let runners = Runners {
            product: &never,
            test: &untested,
        };
        assert!(matches!(
            run(root, &Asked::default(), &output, &runners),
            Err(Error::Unread(_))
        ));
        workspace(root);
        std::fs::create_dir(root.join("docs/host-tools.md")).expect("made");
        let refused = run(root, &Asked::default(), &output, &runners).expect_err("refused");
        assert_eq!(refused.to_string(), "writing docs/host-tools.md failed");
        std::fs::remove_file(root.join("ci/tools.tsv")).expect("removed");
        assert!(matches!(host_tools(root, false), Err(Error::Tools(_))));
    }
}

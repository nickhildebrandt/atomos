// SPDX-License-Identifier: Apache-2.0

//! A recipe of the base line (decision 0300, roadmap M24.2), as atomos-recipe
//! reads it with the line's component lists (`read_with`): a file of
//! atomos's configuration language that a person writes and a bump of a pin
//! rewrites (CONTRIBUTING.md 7: every parser boundary). What is checked, and
//! nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a recipe read has a plan and a key, worked out without a panic and the
//!   same each time: the plan is a function of the recipe and its line;
//! - given an artefact for each recipe it is built with among the line's --
//!   its `link` inputs and theirs, its closure, and its `run` inputs -- it
//!   is keyed, and its build is laid with exactly those, the closure in its
//!   one root and each `run` input at a place of its own; an input of no
//!   recipe of the line is refused as its closure is, and an artefact of
//!   none of them is refused;
//! - a kernel is keyed only given the certificate its modules are signed
//!   for, and no other recipe's key reads one;
//! - its compile line, where it has one, begins with the line's baseline,
//!   which no recipe can name;
//! - every switch it holds is one its build system spells;
//! - its compiler is its plan's: `CC` where the environment reaches the
//!   build, the kernel's own make variable where it does not, and no
//!   compiler or flag at all for a GN build, which takes them from its
//!   build files;
//! - the same text read as a finished release (roadmap M24.15), the line's
//!   other shape, is read or refused the same each time, and a path of
//!   the release is laid the same each time, under its place.
//!
//! Checksums: none.

use std::collections::BTreeMap;

use atomos_recipe::BASE;
use atomos_recipe::components::ComponentList;
use atomos_recipe::input::Use;
use atomos_recipe::key::{
    Compilers, Digests, Environment, Given, Issued, ModuleCertificate, closure,
};
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::system::Build;
use atomos_recipe::{Recipe, finished, read_with};

/// The text read as a finished release.
fn exercise_finished(text: &str) {
    let first = finished::read("fuzzed", text);
    let again = finished::read("fuzzed", text);
    assert_eq!(
        first.as_ref().map_err(|error| atomos_error::said(error)),
        again.as_ref().map_err(|error| atomos_error::said(error)),
        "read, or refused, the same each time"
    );
    let Ok(release) = first else {
        return;
    };
    for path in text
        .lines()
        .map(|line| format!("{}/{}", release.directory.as_str(), line.trim()))
    {
        let laid = release.laid(&path);
        assert_eq!(laid, release.laid(&path), "laid the same each time");
        if let (Some(laid), finished::Lays::Directories(directories)) = (&laid, &release.lays) {
            assert!(
                directories
                    .iter()
                    .any(|directory| laid.starts_with(&format!("{}/", directory.to))),
                "{laid} under a place the release lays"
            );
        }
    }
}

/// One run, `lists` the line's component lists and `line` its recipes.
fn exercise(data: &[u8], (lists, line): &(Vec<(&str, ComponentList)>, Vec<Recipe>)) {
    let text = String::from_utf8_lossy(data);
    exercise_finished(&text);
    let lists: Vec<(&str, &ComponentList)> =
        lists.iter().map(|(name, list)| (*name, list)).collect();
    let first = read_with("fuzzed", &text, &lists);
    let again = read_with("fuzzed", &text, &lists);
    assert_eq!(
        first.as_ref().map_err(|error| atomos_error::said(error)),
        again.as_ref().map_err(|error| atomos_error::said(error)),
        "read, or refused, the same each time"
    );
    let Ok(recipe) = first else {
        return;
    };
    let planned = plan(&recipe, &BASE);
    assert_eq!(planned, plan(&recipe, &BASE), "a plan is a function");
    let environment = Environment {
        output: [1; 32],
        description: [2; 32],
    };
    let compilers = Compilers {
        clang: [3; 32],
        gcc: [4; 32],
        rust: Some([5; 32]),
    };
    let reached = match closure(&recipe, line) {
        Ok(reached) => reached,
        Err(unknown) => {
            let given = Given {
                protocol: &[0; 32],
                environment: &environment,
                root: None,
                compilers: &compilers,
                recipes: line,
                inputs: &BTreeMap::new(),
                module_certificate: None,
            };
            assert_eq!(
                recipe.keyed(&BASE, &given).err(),
                Some(unknown),
                "refused as its closure is"
            );
            return;
        }
    };
    let inputs: BTreeMap<String, Digests> = (reached.iter())
        .map(|(name, _)| {
            let digests = Digests {
                output: [6; 32],
                interface: [7; 32],
            };
            (name.to_string(), digests)
        })
        .collect();
    let certificate = ModuleCertificate {
        issued: Issued::Test,
        sha256: [10; 32],
    };
    let given = |inputs, module_certificate| Given {
        protocol: &[0; 32],
        environment: &environment,
        root: Some(&[11; 32]),
        compilers: &compilers,
        recipes: line,
        inputs,
        module_certificate,
    };
    let keyed = recipe
        .keyed(&BASE, &given(&inputs, Some(&certificate)))
        .expect("every input given");
    assert_eq!(
        Ok(&keyed),
        recipe
            .keyed(&BASE, &given(&inputs, Some(&certificate)))
            .as_ref()
    );
    let uncertified = recipe.keyed(&BASE, &given(&inputs, None));
    if matches!(recipe.build, Build::Kernel(_)) {
        assert!(
            uncertified.is_err(),
            "a kernel keyed without its certificate"
        );
    } else {
        assert_eq!(Ok(&keyed), uncertified.as_ref(), "a certificate read");
    }
    // Each `link` way's recipe of the one root, each `run` input at its
    // place, in the order of their names.
    let of = |wanted: Use| -> Vec<&str> {
        (reached.iter())
            .filter(|(_, used)| *used == wanted)
            .map(|(name, _)| name.as_str())
            .collect()
    };
    let members: Vec<&str> = (keyed.closure().iter())
        .map(|member| member.recipe.as_str())
        .collect();
    assert_eq!(members, of(Use::Link));
    let places: Vec<&str> = (keyed.places().iter())
        .map(|place| place.recipe.as_str())
        .collect();
    assert_eq!(places, of(Use::Run));
    let mut more = inputs.clone();
    more.insert(
        "undeclared-by-any".to_owned(),
        Digests {
            output: [8; 32],
            interface: [9; 32],
        },
    );
    if !reached
        .iter()
        .any(|(name, _)| name.as_str() == "undeclared-by-any")
    {
        assert!(
            recipe
                .keyed(&BASE, &given(&more, Some(&certificate)))
                .is_err()
        );
    }
    if let Some((_, flags)) = planned
        .environment
        .iter()
        .find(|(name, _)| name == "CFLAGS")
    {
        assert!(
            flags.starts_with(&format!("-march={} ", BASE.baseline.word())),
            "the baseline first: {flags}"
        );
        assert_eq!(
            flags.matches("-march=").count(),
            1,
            "the baseline alone: {flags}"
        );
    }
    if recipe.build.kernel_s_own() {
        let kernel = recipe.compiler.kernel();
        assert!(
            planned.steps.iter().any(|step| matches!(
                step,
                Step::Run { command, .. } if command.iter().any(|word| word == kernel)
            )),
            "the kernel's make lines name {kernel}"
        );
    } else if recipe.build.own_compiler() {
        assert!(
            !planned
                .environment
                .iter()
                .any(|(name, _)| ["CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS"]
                    .contains(&name.as_str())),
            "a gn build reads no compiler and no flag from its environment"
        );
    } else {
        let cc = ("CC".to_owned(), recipe.compiler.c().to_owned());
        assert!(planned.environment.contains(&cc), "{cc:?}");
    }
    for switch in recipe.build.switches() {
        assert!(!switch.spelled().is_empty(), "{switch:?}");
        for citation in switch.verified_in().iter() {
            assert!(citation.at(recipe.tag.as_str()).contains(':'));
        }
    }
}

/// The line's component lists every input is read with and its recipes,
/// of which a recipe's closure is laid, or the end of the run.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn line() -> (Vec<(&'static str, ComponentList)>, Vec<Recipe>) {
    let lists = atomos_base_line::component_lists().unwrap_or_else(|error| {
        eprintln!("read_recipe: the line's component lists are refused: {error}");
        std::process::exit(3);
    });
    let recipes = atomos_base_line::recipes().unwrap_or_else(|error| {
        eprintln!("read_recipe: the line's recipes are refused: {error}");
        std::process::exit(3);
    });
    (lists, recipes)
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(line, |line, data| exercise(data, line));
}

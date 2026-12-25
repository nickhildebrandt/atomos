// SPDX-License-Identifier: Apache-2.0

//! A recipe of the base line (decision 0300, roadmap M24.2), as atomos-recipe
//! reads it: a file of atomos's configuration language that a person writes
//! and a bump of a pin rewrites (CONTRIBUTING.md 7: every parser
//! boundary). What is checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a recipe read has a plan and a key, worked out without a panic and the
//!   same each time: the plan is a function of the recipe and its line;
//! - its compile line, where it has one, begins with the line's baseline,
//!   which no recipe can name;
//! - every switch it holds is one its build system spells;
//! - its compiler is its plan's: `CC` where the environment reaches the
//!   build, the kernel's own make variable where it does not;
//! - the same text read as a finished release (roadmap M24.15), the line's
//!   other shape, is read or refused the same each time, and a path of
//!   the release is laid the same each time, under its place.

use atomos_recipe::line::BASE;
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::system::Build;
use atomos_recipe::{Inputs, finished, read};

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

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    exercise_finished(&text);
    let first = read("fuzzed", &text);
    let again = read("fuzzed", &text);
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
    let inputs = Inputs {
        environment: &[0; 32],
        epoch: b"fuzzed",
    };
    assert_eq!(recipe.key(&BASE, inputs), recipe.key(&BASE, inputs));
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
    if matches!(recipe.build, Build::Kernel(_)) {
        let kernel = recipe.compiler.kernel();
        assert!(
            planned.steps.iter().any(|step| matches!(
                step,
                Step::Run { command, .. } if command.iter().any(|word| word == kernel)
            )),
            "the kernel's make lines name {kernel}"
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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_recipe: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

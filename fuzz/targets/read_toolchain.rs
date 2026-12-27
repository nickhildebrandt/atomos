// SPDX-License-Identifier: Apache-2.0

//! The base line's toolchain (decision 0300, roadmap M24.5), as
//! atomos-recipe reads it and holds it to the line's recipes: a file of
//! atomos's configuration language that a person writes and a bump of its
//! pins rewrites (CONTRIBUTING.md 7: every parser boundary). What is
//! checked, and nothing more:
//!
//! - the text, read as UTF-8 with what is not replaced, is read or refused
//!   without a panic, and the same each time;
//! - a toolchain read has its plans and its key, worked out without a panic
//!   and the same each time;
//! - the sysroot's links come first and the proof last, and every pass is
//!   configured for the machines its place says: the tools for the target,
//!   the rest for it as their host -- never natively.

use atomos_base_line::BASE;
use atomos_recipe::key::Environment;
use atomos_recipe::plan::Step;
use atomos_recipe::toolchain::{self, BUILD, Place, TARGET};

/// One run.
fn exercise(data: &[u8], recipes: &[atomos_recipe::Recipe]) {
    let text = String::from_utf8_lossy(data);
    let first = toolchain::read(&text, recipes);
    let again = toolchain::read(&text, recipes);
    assert_eq!(
        first.as_ref().map_err(|error| atomos_error::said(error)),
        again.as_ref().map_err(|error| atomos_error::said(error)),
        "read, or refused, the same each time"
    );
    let Ok(read) = first else {
        return;
    };
    let plans = read
        .plan(recipes, &BASE)
        .expect("a toolchain read is planned");
    assert_eq!(
        Ok(&plans),
        read.plan(recipes, &BASE).as_ref(),
        "a plan is a function"
    );
    let environment = Environment {
        output: [0; 32],
        description: [1; 32],
    };
    let given = (&environment, &[2; 32]);
    assert_eq!(
        read.key(recipes, &BASE, given),
        read.key(recipes, &BASE, given)
    );
    assert_eq!(plans[0].0, "sysroot", "the sysroot's links first");
    assert_eq!(
        plans.last().map(|(title, _)| title.as_str()),
        Some("probe"),
        "the proof last"
    );
    let passes = read
        .passes(recipes)
        .expect("a toolchain read has its passes");
    for (planned, (title, plan)) in passes.iter().zip(&plans[1..]) {
        for step in &plan.steps {
            let Step::Run { command, .. } = step else {
                continue;
            };
            if !command[0].ends_with("configure") {
                continue;
            }
            assert!(command.contains(&format!("--build={BUILD}")), "{title}");
            let machine = if planned.pass.place == Place::Tools {
                format!("--target={TARGET}")
            } else {
                format!("--host={TARGET}")
            };
            assert!(command.contains(&machine), "{title}: {command:?}");
        }
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    let recipes = atomos_base_line::toolchain_recipes().expect("the toolchain's recipes");
    afl::fuzz!(|data: &[u8]| {
        exercise(data, &recipes);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_toolchain: could not read the input from stdin");
        std::process::exit(3);
    }
    let Ok(recipes) = atomos_base_line::toolchain_recipes() else {
        eprintln!("read_toolchain: the line's recipes are refused");
        std::process::exit(3);
    };
    exercise(&data, &recipes);
}

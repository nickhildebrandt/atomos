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
//! - the destination's links come first and the proof last, each pass's
//!   plan titled by its recipe, and every pass configured natively: no
//!   configure names another machine (D-20261227-0946).
//!
//! Checksums: none.

use atomos_recipe::BASE;
use atomos_recipe::key::Environment;
use atomos_recipe::plan::Step;
use atomos_recipe::toolchain::{self, DESTINATION_LINKS};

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
    let links: Vec<Step> = (plans.first().iter())
        .flat_map(|(_, plan)| plan.steps.iter().take(DESTINATION_LINKS.len()).cloned())
        .collect();
    let laid: Vec<Step> = (DESTINATION_LINKS.iter())
        .map(|(path, target)| Step::Link {
            path: (*path).to_owned(),
            target: (*target).to_owned(),
        })
        .collect();
    assert_eq!(links, laid, "the destination's links first");
    assert_eq!(
        plans.last().map(|(title, _)| title.as_str()),
        Some("probe"),
        "the proof last"
    );
    let passes = read
        .passes(recipes)
        .expect("a toolchain read has its passes");
    for (planned, (title, plan)) in passes.iter().zip(&plans) {
        assert!(
            title.starts_with(&format!("{}: ", planned.recipe.name)),
            "{title}"
        );
        for step in &plan.steps {
            let Step::Run { command, .. } = step else {
                continue;
            };
            if !command[0].ends_with("configure") {
                continue;
            }
            assert!(
                !command
                    .iter()
                    .any(|word| ["--build=", "--host=", "--target="]
                        .iter()
                        .any(|machine| word.starts_with(machine))),
                "{title}: {command:?}"
            );
        }
    }
}

/// The line's recipes every input is read against, or the end of the run.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn recipes() -> Vec<atomos_recipe::Recipe> {
    atomos_base_line::toolchain_recipes().unwrap_or_else(|error| {
        eprintln!("read_toolchain: the line's recipes are refused: {error}");
        std::process::exit(3);
    })
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run_with(recipes, |recipes, data| exercise(data, recipes));
}

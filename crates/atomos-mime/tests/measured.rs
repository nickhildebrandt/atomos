// SPDX-License-Identifier: Apache-2.0

//! The time a guess takes over the machine's definitions: a name made for
//! every glob and as many names no glob matches, by the name alone, and a
//! content made for every rule of magic after a name no glob matches -- so
//! that a program that guesses for every file of a folder (Files, a
//! directory of ten thousand) is not held up by it.

mod common;

use std::hint::black_box;
use std::time::Instant;

/// How many times each set of guesses is made, the fastest taken.
const ROUNDS: usize = 5;

/// Verifies: a guess is quick enough for a folder of ten thousand files.
/// Technique: every glob's name, as many unknown names, and every rule's
/// content, timed over five rounds, the fastest taken. Oracle: none -- the
/// figures are said, to be compared before and after a change.
#[test]
#[ignore = "a measurement: run it with --ignored when a guess's speed is measured again, in a release build"]
fn a_guess_s_time_over_the_machine_s_definitions() {
    let packages = common::packages();
    let directory = common::directory("mime-measured-");
    let (database, _, _) = common::compiled(&packages, directory.path());
    let mut names: Vec<String> = database
        .globs()
        .iter()
        .filter_map(common::named)
        .flat_map(|name| [name.to_ascii_uppercase(), name])
        .collect();
    let known = names.len();
    names.extend((0..known).map(|index| format!("unknown-{index}.nothing")));
    let contents: Vec<Vec<u8>> = database
        .magic()
        .iter()
        .map(|magic| common::content(&magic.matchlets, true))
        .collect();
    let fastest = |guesses: &dyn Fn()| {
        (0..ROUNDS)
            .map(|_| {
                let started = Instant::now();
                guesses();
                started.elapsed()
            })
            .min()
            .unwrap_or_default()
    };
    let by_name = fastest(&|| {
        for name in &names {
            black_box(database.guess(Some(name), None));
        }
    });
    let by_content = fastest(&|| {
        for content in &contents {
            black_box(database.guess(Some("unknown.nothing"), Some(content)));
        }
    });
    let each = |total: std::time::Duration, count: usize| {
        total.as_nanos() / u128::try_from(count.max(1)).unwrap_or(1)
    };
    println!(
        "{} names: {:?}, {} ns each; {} contents: {:?}, {} ns each",
        names.len(),
        by_name,
        each(by_name, names.len()),
        contents.len(),
        by_content,
        each(by_content, contents.len())
    );
}

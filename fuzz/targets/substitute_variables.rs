// SPDX-License-Identifier: Apache-2.0

//! The configuration before its values are in: the file read as YAML, its
//! `variables` taken from it, their values resolved, and each `${name}`
//! substituted on the tree the file was read into, as a machine's file of a
//! project that declares a variable of its own (§7: every parser boundary;
//! §14b; decision 0282, T1-T5).
//!
//! `check_machine` starts at the machine's file with nothing to substitute;
//! this is where a strange input meets the scanner of `${`, the escape, the
//! splicing of a value into text, the typed value put in whole, and the
//! project's variables beside the file's own -- each ending in a machine's
//! file or in a refusal, never a panic, and within the bounds of what a file
//! holds whatever the values come to.
//!
//! A literal is resolved, and a `command:` as every reading that builds no
//! image resolves it: not run, its stand-in put in (R139-7) -- and where
//! such a value stands is found as that reading finds it
//! (`substitution::standing`). A `file:` is the build machine's to read,
//! and a fuzzer that read the files its inputs named would read whatever it
//! made up.
//!
//! Checksums: none.

use atomos_config::schema::variables::{Datum, From, Variable};
use atomos_config::substitution::{Inherited, Scope, Values};
use atomos_yaml::Spanned;

/// The project's file the machine's is one of, and what it declares: a
/// variable every machine's file knows, a list -- what the input may put
/// whole where a list goes, or refused inside text.
const PROJECT: &str = "variables:\n  - name: shared\n    value: [a, b]\n";

/// One run: the variables, their values, then the file with them put in.
fn exercise(data: &[u8], project: &[Spanned<Variable>], shared: &Values) {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(declared) = atomos_config::schema::variables::declared("fuzz.atomos.yaml", source)
    else {
        return;
    };
    let unread = |variable: &Spanned<Variable>| {
        matches!(
            variable.value.from(),
            Some(From::Literal(_) | From::Command { .. })
        )
    };
    if !declared.iter().all(unread) {
        return;
    }
    let Ok(resolved) = atomos_engine::variables::resolve(
        "fuzz.atomos.yaml",
        &declared,
        std::path::Path::new("/nonexistent"),
        None,
        atomos_engine::variables::Commands::NotRun(atomos_engine::variables::StandIn::First),
    ) else {
        return;
    };
    let not_run = resolved
        .how
        .iter()
        .filter(|filled| filled.had == atomos_engine::variables::Had::NotRun)
        .map(|filled| filled.name.clone())
        .collect();
    let _ = atomos_config::substitution::standing("fuzz.atomos.yaml", source, &not_run);
    let scope = Scope {
        own: Some(&resolved.values),
        project: Some(Inherited {
            file: atomos_config::project::FILE,
            declared: project,
            values: shared,
        }),
    };
    let _ = atomos_config::project::image_with("fuzz.atomos.yaml", source, &scope);
}

/// The project's variables and their values, read once.
fn project() -> (Vec<Spanned<Variable>>, Values) {
    let declared =
        atomos_config::schema::variables::declared(atomos_config::project::FILE, PROJECT)
            .unwrap_or_default();
    let shared = Values::from([(
        "shared".to_owned(),
        Datum::List(vec![
            Datum::Text("a".to_owned()),
            Datum::Text("b".to_owned()),
        ]),
    )]);
    (declared, shared)
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), with
/// the project's variables read once, before the first input.
fn main() {
    atomos_fuzz::run_with(project, |(declared, shared), data| {
        exercise(data, declared, shared);
    });
}

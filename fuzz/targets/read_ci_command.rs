// SPDX-License-Identifier: Apache-2.0

//! The command lines of `cargo xtask`, as the CI's driver reads them: by
//! its one tree, `atomos_task_grammar::grammar::PROGRAM`, through the one
//! reader of command lines, `atomos-arguments` (decisions 0200 and 0285,
//! roadmap M3.221 and M15.49): the words a person, the commit hook, a
//! script, a QEMU suite or a machine's timer hands it, a line each.
//! Whatever they are, the reader answers a command to run, its help, the
//! version, or a refusal in the usage status whose report names the
//! program and points to the help of the command reached; a command run is
//! a leaf of the tree or a command that runs alone, never a noun; and
//! where it is a tier's verb -- `validate`, `test`, `publish` -- what it
//! asks reads as the tree declared it, never a fault of the program: the
//! verb's tier, none for `test` with stages named, `validate` and `test
//! --after-landing` naming no stage, a message's file or a range handed to the commit stage alone,
//! named first, and a part of the effect stage named alone, or a misuse
//! said; and the scope `--for` gives `setup` and `doctor`, where it is
//! given, names some stage.
//!
//! Checksums: none.

use std::ffi::{OsStr, OsString};

use atomos_arguments::{Asked as Read, Environment};
use atomos_ci::commits::Messages;
use atomos_ci::model::Stage;
use atomos_ci::task::asked_of;
use atomos_ci::tools::{Scope, scope};
use atomos_task_grammar::grammar::{self, FOR, PROGRAM};
use atomos_task_grammar::model::Tier;

/// One run: the input's lines read as one command line.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let words: Vec<OsString> = text.split('\n').map(OsString::from).collect();
    match atomos_arguments::read(&PROGRAM, &words, &Environment::default()) {
        Ok(Read::Run(invocation)) => {
            let command = invocation.command();
            assert!(
                command.commands.is_empty() || command.alone,
                "a command run is a leaf, or one that runs alone: {}",
                command.name
            );
            // The tiers' verbs, as the driver runs them: `test` with stages
            // named runs them in no tier.
            let tier = match (command.name, invocation.path.len()) {
                ("validate", 2) => Some(Some(Tier::Commit)),
                ("test", 2) if invocation.flag(&grammar::AFTER_LANDING) => {
                    Some(Some(Tier::AfterLanding))
                }
                ("test", 2) => Some(invocation.operands.is_empty().then_some(Tier::Feature)),
                ("publish", 2) => Some(Some(Tier::Release)),
                _ => None,
            };
            if let Some(tier) = tier {
                let asked = asked_of(&invocation, tier)
                    .expect("what the tree took reads as it declared it");
                if let Ok(asked) = asked {
                    assert_eq!(asked.tier, tier, "the verb's tier");
                    assert!(
                        tier != Some(Tier::Commit) || asked.stages.is_empty(),
                        "validate names no stage: {asked:?}"
                    );
                    assert!(
                        tier != Some(Tier::AfterLanding) || asked.stages.is_empty(),
                        "the tier after landing names no stage: {asked:?}"
                    );
                    assert!(
                        asked.messages == Messages::Block
                            || asked.stages.first() == Some(&Stage::Commit),
                        "only the commit stage, named first, is handed messages: {asked:?}"
                    );
                    assert!(
                        asked.part.is_none() || asked.stages == [Stage::Effect],
                        "a part is of the effect stage named alone: {asked:?}"
                    );
                }
            }
            if command.flags.iter().any(|flag| std::ptr::eq(*flag, &FOR))
                && let Some(Scope(stages)) = invocation
                    .value::<Scope>(&FOR)
                    .expect("a scope the reader took reads")
            {
                assert!(!stages.is_empty(), "a scope names some stage");
            }
        }
        Ok(Read::Help(path)) => {
            let said = atomos_arguments::help(&PROGRAM, &path);
            assert!(said.starts_with("Usage: "), "help begins with its usage");
        }
        Ok(Read::Version) => {}
        Err(error) => {
            assert_eq!(
                error.status,
                grammar::USAGE.status,
                "a refusal is a usage error"
            );
            let said = error.report(OsStr::new(grammar::NAME));
            assert!(
                said.starts_with(b"cargo xtask: ")
                    && said.ends_with(b"--help' for more information.\n"),
                "GNU's report and pointer"
            );
        }
    }
    if let Some(first) = text.split('\n').next()
        && let Ok(stages) = scope(first)
    {
        assert!(!stages.is_empty(), "a scope names a stage: {first:?}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

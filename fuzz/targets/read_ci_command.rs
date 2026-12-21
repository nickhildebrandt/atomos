// SPDX-License-Identifier: Apache-2.0

//! The command lines of `cargo xtask ci` and `cargo xtask setup`, as the
//! CI's driver reads them (decision 0200): the words a person, a hook or a
//! script hands it, a line each. Whatever they are, `ci`'s is a run, a plan
//! or the list, its arguments the commit stage's alone, or a usage error;
//! `setup`'s is whether to look and the stages to set up for, never none,
//! or a usage error; and a scope of `--for` names stages or is refused.

use atomos_ci::model::Stage;
use atomos_ci::task::{Command, read_command, read_setup};
use atomos_ci::tools::scope;

/// One run: the input's lines read as each command line.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let words: Vec<String> = text.split('\n').map(str::to_owned).collect();
    match read_command(&words) {
        Ok(Command::Run(asked) | Command::Plan(asked)) => {
            assert!(
                asked.arguments.is_empty() || asked.stages == [Stage::Commit],
                "only the commit stage takes arguments: {asked:?}"
            );
        }
        Ok(Command::List) | Err(_) => {}
    }
    if let Ok((_, stages)) = read_setup(&words) {
        assert!(!stages.is_empty(), "a setup is for some stage");
    }
    if let Some(first) = words.first()
        && let Ok(stages) = scope(first)
    {
        assert!(!stages.is_empty(), "a scope names a stage: {first:?}");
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
        eprintln!("read_ci_command: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

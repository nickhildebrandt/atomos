// SPDX-License-Identifier: Apache-2.0

//! The command lines of `cargo xtask ci`, `cargo xtask setup`, `cargo
//! xtask frametrace` and `cargo xtask bench`, as the CI's driver reads them
//! (decisions 0200 and 0225, roadmap M15.49): the words a person, a hook, a
//! script or a QEMU suite hands it, a line each. Whatever they are, `ci`'s
//! is a run, a plan or the list, its arguments the commit stage's alone,
//! or a usage error; `setup`'s is whether to look and the stages to set up
//! for, never none, or a usage error; a scope of `--for` names stages or is
//! refused; `frametrace`'s is a command of the harness whose judges are
//! given a trace at least and whose trigger has a name a mark can carry, or
//! a usage error; and `bench`'s is a comparison with an even count of
//! rounds from six to fifty and none but known scenarios, or a usage error.

use atomos_ci::bench;
use atomos_ci::frametrace::{self, Asked, Task};
use atomos_ci::model::Stage;
use atomos_ci::task::{Command, read_command, read_setup};
use atomos_ci::tools::scope;
use atomos_frametrace::marker::Marker;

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
    if let Ok(bench::Command::Run(asked)) = bench::read(&words) {
        // Six to fifty, even: five are the fewest that reach 99 %, and an
        // even count lets each version go first as often (USAGE).
        for rounds in [asked.rounds, asked.warm_rounds] {
            assert!(
                (6..=50).contains(&rounds) && rounds % 2 == 0,
                "a comparison's rounds are an even count from 6 to 50: {asked:?}"
            );
        }
        assert!(
            asked
                .scenarios
                .iter()
                .all(|name| bench::scenario::named(name).is_some()),
            "every scenario named is one: {asked:?}"
        );
    }
    match frametrace::read(&words) {
        Ok(Asked {
            task: Task::Judge { traces, .. } | Task::Latency { traces, .. },
            ..
        }) => {
            assert!(!traces.is_empty(), "a judge is given a trace");
        }
        Ok(Asked {
            task:
                Task::Mark {
                    marker: marker @ Marker::Trigger(_),
                    ..
                },
            ..
        }) => {
            assert_eq!(
                marker.line().parse::<Marker>().as_ref(),
                Ok(&marker),
                "a trigger read is one a mark carries"
            );
        }
        Ok(_) | Err(_) => {}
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

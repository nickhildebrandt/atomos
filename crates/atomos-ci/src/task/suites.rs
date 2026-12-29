// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask suites list` and `suites network|effect|measurements
//! [<crate>...]` ([`suites`]): every test of the workspace in its suite and
//! the stages that run it, and the targets of a suite, of the crates named
//! or of all, as the shell script's stages run them ([`crate::suites`]) --
//! a network's crate that reads the pinned corpora named with their store,
//! laid first ([`crate::corpora`]).

use std::process::ExitCode;

use atomos_output::Output;

use super::{Error, USAGE, failed, usage_error};
use crate::process::Program;

/// `cargo xtask suites list`: every test of the workspace, a line each --
/// its crate, what it is, its name, its gates, its suite and the stages that
/// run it; `cargo xtask suites <suite> [<crate>...]`: the targets of the
/// suite of the crates named, or of every crate, as the stages of the shell
/// script read them ([`crate::suites::Inventory::listed`]). A test in no
/// suite fails both, each said: a stage runs every target of its suite or
/// none, never fewer than the tree has.
pub(super) fn suites(arguments: &[String], output: &Output) -> ExitCode {
    let suite = match arguments {
        [list] if list == "list" => None,
        [word, ..] => {
            if let Some(suite) = crate::suites::LISTED
                .into_iter()
                .find(|suite| suite.word() == word)
            {
                Some(suite)
            } else {
                usage_error(
                    output,
                    &format!(
                        "suites takes list, or a suite -- network, effect, measurements or \
                     feature-gated -- and crates: not {word}"
                    ),
                );
                return ExitCode::from(USAGE);
            }
        }
        [] => {
            usage_error(
                output,
                "suites takes list, or a suite and crates: suites network [<crate>...]",
            );
            return ExitCode::from(USAGE);
        }
    };
    let root = match std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| crate::repository::root(&here).map_err(Error::from))
    {
        Ok(root) => root,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    // The tree the next commit would be, as the contract stage reads it.
    let crates = match crate::repository::index(&root, &["crates"]) {
        Ok(crates) => crates,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let inventory = match crate::suites::asked(&root, &Program::cargo(), &crates) {
        Ok(inventory) => inventory,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    if !inventory.findings.is_empty() {
        for finding in &inventory.findings {
            output.error(finding);
        }
        return failed(
            output,
            "a test is in no suite: the stages run none of a suite rather than fewer than the \
             tree has",
        );
    }
    let lines = match suite {
        None => inventory.table(),
        // The network's crates that read the pinned corpora named with
        // their store, laid first (decision 0442).
        Some(suite @ crate::suites::Suite::Network) => {
            let listed = inventory.listed(suite, &arguments[1..]);
            match crate::corpora::network(
                (&root, &Program::cargo()),
                &listed,
                || {
                    crate::corpora::Placed::of(
                        &atomos_directories::Directories::of_this_process(),
                        |name| std::env::var(name).ok(),
                    )
                },
                &mut |error| output.error(&atomos_error::said(error)),
            ) {
                Ok(lines) => lines,
                Err(error) => return failed(output, &atomos_error::said(&error)),
            }
        }
        Some(suite) => inventory.listed(suite, &arguments[1..]),
    };
    output.answer(&lines.iter().fold(String::new(), |mut said, line| {
        said.push_str(line);
        said.push('\n');
        said
    }));
    ExitCode::SUCCESS
}

// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask suite list` and `__suites <suite> [<crate>...]`
//! ([`suites`]): every test of the workspace in its suite and the stages
//! that run it, and the targets of a suite, of the crates named or of all,
//! as the shell script's stages run them ([`crate::suites`]).

use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::Output;

use super::{Error, Misread, failed, operand, operands};
use crate::process::Program;

/// `cargo xtask __suites <suite> [<crate>...]`: the targets of the suite,
/// of the crates named or of every crate, as the stages of the shell script
/// read them.
pub(super) fn listed_suite(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let suite = operand::<crate::suites::Suite>(invocation, 0)?;
    let crates = operands::<String>(invocation, 1)?;
    Ok(suites(Some((suite, &crates)), output))
}

/// `cargo xtask suite list`: every test of the workspace, a line each --
/// its crate, what it is, its name, its gates, its suite and the stages that
/// run it; with `asked`, the targets of the suite of the crates named, or
/// of every crate, as the stages of the shell script read them
/// ([`crate::suites::Inventory::listed`]). A test in no suite fails both,
/// each said: a stage runs every target of its suite or none, never fewer
/// than the tree has.
pub(super) fn suites(
    asked: Option<(crate::suites::Suite, &[String])>,
    output: &Output,
) -> ExitCode {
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
    let lines = match asked {
        None => inventory.table(),
        Some((suite, crates)) => inventory.listed(suite, crates),
    };
    output.answer(&lines.iter().fold(String::new(), |mut said, line| {
        said.push_str(line);
        said.push('\n');
        said
    }));
    ExitCode::SUCCESS
}

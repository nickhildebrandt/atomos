// SPDX-License-Identifier: Apache-2.0

//! What a command tells of its reading as it ends: every finding it raised
//! ([`warned`]), and why it failed, its last word ([`failed`]) -- a
//! configuration's refusals each as the diagnostic it is, any other failure
//! whole.

use atomos_config::warnings::{Said, Warning};
use atomos_output::Output;

/// Every finding a command raised, said together at the end of what it says
/// (decision 0042): each by its entry, its label its kind's
/// ([`Output::finding`]), or, where the configuration acknowledged it, grey,
/// as acknowledged and why (round 16).
pub(crate) fn warned(output: &Output, warnings: &[Said]) {
    for said in warnings {
        match &said.because {
            Some(because) => output.acknowledged(said.warning.entry, because),
            None => warn(output, &said.warning),
        }
    }
}

/// One finding, said by its entry.
pub(crate) fn warn(output: &Output, warning: &Warning) {
    output.finding(warning.entry, &warning.text);
}

/// Why a command failed, said as its last word (§5d rule 39): a
/// configuration's error as each diagnostic it is, under its entry's label
/// -- `error[value-refused]:`, the identifier said once, by the label
/// (roadmap M3.114) -- its line shown, masked, from the text the command
/// read (`atomos_config::diagnostic`), after what the layers above it add,
/// and how many there were after the last (D-20261225-0413-6); any other
/// failure whole, every cause once, as an error.
pub(crate) fn failed(output: &Output, error: &atomos_error::Error) {
    let mut above: Vec<String> = Vec::new();
    for cause in error.chain() {
        if let Some(refused) = cause.downcast_ref::<atomos_config::error::Error>() {
            let source = |file: &str| super::READ.with_borrow(|read| read.get(file).cloned());
            let diagnostics = refused.diagnostics();
            let context = above.join(": ");
            for diagnostic in &diagnostics {
                output.diagnostic(
                    diagnostic.entry,
                    &diagnostic.rendered(&source).within(&context),
                );
            }
            for entry in refused.named() {
                output.named(entry);
            }
            output.error(&counted(diagnostics.len()));
            return;
        }
        if let Some(held) = cause.downcast_ref::<atomos_hardware::judged::Unmet>()
            && let Some(diagnostic) = crate::doctor::unacknowledged(held)
        {
            output.diagnostic(
                &atomos_config::warnings::FINDING_NOT_ACKNOWLEDGED,
                &diagnostic.within(&above.join(": ")),
            );
            output.error(&counted(1));
            return;
        }
        above.push(cause.to_string());
    }
    output.error(&atomos_error::said(error.as_ref()));
}

/// How many refusals were said, as the last line after them says it.
fn counted(refusals: usize) -> String {
    match refusals {
        1 => "refused: 1 refusal above".to_owned(),
        many => format!("refused: {many} refusals above, each of them to mend"),
    }
}

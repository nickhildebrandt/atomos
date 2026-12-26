// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-calculator-answers`: the helper that answers the shell's search
//! for the Calculator (decisions 0139 and 0262), installed as
//! `/usr/libexec/atomos/atomos-calculator-answers` and started by the
//! Calculator's search provider
//! (`atomos_calculator_model::answers::answerer`), one while questions
//! come.
//!
//! It is handed its channel as descriptor 0 and the Calculator's standard
//! error as 2. Before it reads a question it takes its channel, while a
//! descriptor may still be copied, and confines itself; then it answers
//! each question until the Calculator ends it.

#![forbid(unsafe_code)]

use atomos_calculator_answers::{confine, given, work};

fn main() {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let given = given();
    confine();
    work(given.as_ref().ok());
    // The Calculator closed the channel without ending the helper, or it
    // was handed no channel: nothing is left to do. A confined helper does
    // not end by itself (decision 0139) -- its end is a call off its list,
    // and its filter ends it there.
    std::process::exit(0);
}

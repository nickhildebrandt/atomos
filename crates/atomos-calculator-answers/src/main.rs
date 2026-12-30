// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-calculator-answers`: the helper that answers the shell's search
//! for the Calculator (decisions 0139 and 0262), installed as
//! `/usr/libexec/atomos/atomos-calculator-answers` and started by the
//! Calculator's search provider
//! (`atomos_calculator_model::answers::answerer`), one while questions
//! come.
//!
//! It is handed its channel as descriptor 1 and the Calculator's standard
//! error as 2. Before it reads a question it takes its channel, while a
//! descriptor may still be copied, and confines itself; then it says it is
//! ready and answers each question until the Calculator ends it.

#![forbid(unsafe_code)]

fn main() {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    atomos_calculator_answers::main()
}

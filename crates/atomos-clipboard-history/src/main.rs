// SPDX-License-Identifier: Apache-2.0

//! `atomos-clipboard-history`, the atomos Desktop's clipboard history:
//! started with the person's session by its own unit, it keeps the text a
//! program copied after the program has closed ([`atomos_clipboard_history`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    atomos_clipboard_history::program::run()
}

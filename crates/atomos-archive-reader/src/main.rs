// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-archive-reader`: the helper that reads an archive for the
//! Archive Manager (decisions 0114 and 0139), installed as
//! `/usr/libexec/atomos/atomos-archive-reader` and started by the engine
//! (`atomos_archive_manager_model::reading`), one for each open archive.
//!
//! It is handed the archive as descriptor 0, its channel as descriptor 1
//! and the engine's standard error as 2. Before it reads a byte of the
//! archive it takes its descriptors, while a descriptor may still be
//! copied, and confines itself; then it answers each request until the
//! engine ends it.

#![forbid(unsafe_code)]

use atomos_archive_reader::{confine, given, work};

fn main() {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let given = given();
    confine();
    work(&given);
    // The engine closed the channel without ending the reader, or it
    // failed, or the reader was handed no descriptors to copy, and it said
    // why: nothing is left to do. A confined
    // helper does not end by itself (decision 0139) -- its end is a call
    // off its list, and its filter ends it there.
    std::process::exit(0);
}

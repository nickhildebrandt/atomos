// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-archive-reader`: the helper that reads an archive for the
//! Archive Manager (decisions 0114 and 0139), installed as
//! `/usr/libexec/atomos/atomos-archive-reader` and started by the engine
//! (`atomos_archive_manager_model::reading`), one for each open archive.
//!
//! It is handed the archive as descriptor 0, its channel as descriptor 1
//! and the engine's standard error as 2. It takes no word of its own
//! ([`atomos_archive_reader::command_line`]): its words are read first,
//! `--help` and `--version` answered on standard output only when asked.
//! Before it reads a byte of the archive it takes its descriptors, while
//! a descriptor may still be copied, and confines itself; then it answers
//! each request until the engine ends it.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_archive_reader::command_line::COMMAND_LINE;

fn main() {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_output::invoked(&COMMAND_LINE, &identity) {
        std::process::exit(i32::from(status));
    }
    atomos_archive_reader::main()
}

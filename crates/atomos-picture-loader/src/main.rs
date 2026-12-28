// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-picture-loader`: the decode helper (decisions 0139 and 0247),
//! installed as `/usr/libexec/atomos/atomos-picture-loader` and started by
//! `atomos_picture::client::Loader`.
//!
//! It is handed the picture's file as descriptor 0, its channel as
//! descriptor 1 and the program's standard error as 2. Before it reads a
//! byte of the picture it takes its descriptors, while a descriptor may
//! still be copied, and confines itself; then it reads the picture and
//! answers each request on its channel until the program ends it.
//!
//! It takes no word of its own ([`atomos_picture_loader::command_line`])
//! and answers `--help` and `--version`.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;

use atomos_picture_loader::command_line::COMMAND_LINE;
use atomos_picture_loader::{confine, given, work};

fn main() {
    // Its words first: help and version on its standard output, its
    // channel, only where they are asked for -- never by its client.
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    if let ControlFlow::Break(status) = atomos_arguments::invoked(&COMMAND_LINE, &identity) {
        std::process::exit(i32::from(status));
    }
    let mut given = given();
    confine();
    work(&mut given);
    // Its work ended, or it was handed no descriptors to copy, and it said
    // why: nothing is left to do. A confined helper does not end by
    // itself (decision 0139) -- its end is a call off its list, and its
    // filter ends it there.
    std::process::exit(0);
}

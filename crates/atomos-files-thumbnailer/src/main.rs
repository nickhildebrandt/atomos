// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-files-thumbnailer`: the helper that makes Files's thumbnails
//! (decision 0139), installed as `/usr/libexec/atomos/atomos-files-thumbnailer`
//! and started by Files's model (`atomos_files_model::thumbnail::make`).
//!
//! It is handed the image as descriptor 0, its channel as descriptor 1 and
//! Files's standard error as 2. Before it reads a byte of the image it
//! takes its descriptors, while a descriptor may still be copied, and
//! confines itself;
//! then it reads the request, answers the thumbnail or its refusal, and
//! waits on its channel until Files ends it.

#![forbid(unsafe_code)]

use atomos_files_thumbnailer::{confine, given, work};

fn main() {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let mut given = given();
    confine();
    work(&mut given);
    // Its parent closed the channel without ending it, or it failed, or it
    // was handed no descriptors to copy, and it said why: nothing is left
    // to do. A confined helper does
    // not end by itself (decision 0139) -- its end is a call off its list,
    // and its filter ends it there.
    std::process::exit(0);
}

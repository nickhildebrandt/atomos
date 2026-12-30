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

#![forbid(unsafe_code)]

fn main() {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    atomos_picture_loader::main()
}

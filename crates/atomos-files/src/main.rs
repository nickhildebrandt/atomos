// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-files`, Files of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_files::application::run()
}

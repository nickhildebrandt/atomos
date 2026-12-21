// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-shell`, the atomos Desktop's shell: one component per process,
//! `atomos-shell panel|overview|switcher`.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_shell::application::run()
}

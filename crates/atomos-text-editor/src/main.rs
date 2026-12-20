// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-text-editor`, the Text Editor of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_text_editor::application::run()
}

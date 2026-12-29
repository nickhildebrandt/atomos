// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `atomos-document-scanner`, the Document Scanner of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    // What GTK and the libraries under it say, in the program's journal
    // (decision 0256).
    atomos_desktop_kit::journal::library::install(atomos_journal::Process);
    atomos_document_scanner::application::run()
}

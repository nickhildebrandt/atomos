// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-document-scanner`, the Document Scanner of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_document_scanner::application::run()
}

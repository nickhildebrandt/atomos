// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-archive-manager`, the Archive Manager of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_archive_manager::application::run()
}

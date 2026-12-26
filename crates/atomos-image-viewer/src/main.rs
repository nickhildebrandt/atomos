// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-image-viewer`, the Image Viewer of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_image_viewer::application::run()
}

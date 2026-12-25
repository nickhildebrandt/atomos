// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-camera`, the Camera of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_camera::application::run(atomos_gstreamer::start())
}

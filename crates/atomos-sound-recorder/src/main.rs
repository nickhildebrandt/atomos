// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-sound-recorder`, the Sound Recorder of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_sound_recorder::application::run(atomos_gstreamer::start())
}

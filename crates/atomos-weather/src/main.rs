// SPDX-License-Identifier: GPL-3.0-or-later

//! `atomos-weather`, the Weather of the atomos Desktop.

#![forbid(unsafe_code)]

fn main() -> glib::ExitCode {
    atomos_weather::application::run()
}

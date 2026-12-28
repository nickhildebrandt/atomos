// SPDX-License-Identifier: Apache-2.0

//! `atomos-tablet-group <syspath>`: the group udev gives the event device
//! at `syspath` (`LIBINPUT_DEVICE_GROUP`), in place of libinput's
//! `libinput-device-group`, which udev starts by the same rule
//! (`installed/80-atomos-tablet-group.rules`: `IMPORT{program}` for an
//! event device with a `phys` above it, `%S%p`). The decision is
//! [`atomos_drawing_tablets::group`]'s; this is its shell: the system's
//! devices and the carried database asked, the group printed as udev reads
//! a program's properties, a line `LIBINPUT_DEVICE_GROUP=<group>`, and exit
//! 0; nothing printed and exit 1 where no device gives a `phys`, or where
//! it is started with other than one path, as libinput's helper ends then;
//! and the status of a reader gone where the line is not written whole, as
//! every tool's answer ends then ([`atomos_output::answer_bytes`]): udev
//! takes no property of a program that does not exit 0.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::path::Path;

use atomos_drawing_tablets::{database, group};

/// udev reads a program's properties from its standard output (udev(7),
/// `IMPORT{program}`): the line is the program's answer, written as every
/// tool's is.
fn main() {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let read: Vec<String> = arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    if let Some(status) = atomos_version::answered(&read, env!("CARGO_BIN_NAME")) {
        std::process::exit(i32::from(status));
    }
    let [syspath] = arguments.as_slice() else {
        std::process::exit(1);
    };
    let Some(found) = group::group(
        &group::Sysfs::system(),
        database::carried(),
        Path::new(syspath),
    ) else {
        std::process::exit(1);
    };
    atomos_output::answer_bytes(&group::told(&found));
}

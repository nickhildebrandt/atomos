// SPDX-License-Identifier: Apache-2.0

//! `atomos-tablet-group` as udev starts it: one device's path, the group
//! printed as udev reads a program's properties; nothing printed and exit
//! 1 where no device gives a `phys` and where it is started with other
//! than one path; and `--version` answered (decision 0068).

use std::path::Path;
use std::process::Output;

use atomos_testkit::run::Run;

/// The program's output, started with `arguments`.
fn started(arguments: &[&str]) -> Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-tablet-group"))
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `text` written at `path`, its directories made.
fn written(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
    std::fs::write(path, text).expect("written");
}

/// Verifies: REQ-COMPOSITOR-19. Technique: scenario (an event device
/// beneath an input device with a `phys` and a `PRODUCT` laid out as
/// sysfs holds them; one beneath none; no path, two paths; `--version`).
/// Oracle: specification (libinput 1.33.1's `libinput-device-group`: its
/// line, its exit status; udev(7), `IMPORT{program}`).
#[test]
fn the_program_prints_the_group_as_udev_reads_it() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    let input = root.path().join("usb1/1-1/input/input5");
    written(&input.join("uevent"), "PRODUCT=3/256c/6d/111\n");
    written(&input.join("phys"), "usb-0000:00:14.0-6.3.1/input0\n");
    written(&input.join("event5/uevent"), "MAJOR=13\nMINOR=69\n");
    let event = input.join("event5");
    let out = started(&[event.to_str().expect("a path of text")]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "LIBINPUT_DEVICE_GROUP=3/256c/6d:usb-0000:00:14.0-6.3\n"
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");

    let alone = root.path().join("alone/event6");
    written(&alone.join("uevent"), "MAJOR=13\nMINOR=70\n");
    let event = alone.to_str().expect("a path of text");
    for arguments in [&[event][..], &[], &[event, event]] {
        let out = started(arguments);
        assert_eq!(out.status.code(), Some(1), "{arguments:?}: {out:?}");
        assert_eq!(out.stdout, b"", "{arguments:?}");
    }

    let version = started(&["--version"]);
    assert_eq!(version.status.code(), Some(0), "{version:?}");
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-tablet-group"))
    );
}

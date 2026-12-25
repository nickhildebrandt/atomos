// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-OBSERVE-5. Technique: syntax, property. Oracle: invariant.
//! The kernel's announcement of a device as its netlink socket hands it
//! over (`NETLINK_KOBJECT_UEVENT`; roadmap M7.16, §7: every parser
//! boundary), which wakes the health watch. Whatever the bytes are, the
//! reader refuses them or reads an announcement that begins with its
//! action and its path, whose subsystem is one of its fields, the same each
//! time, never a crash.

use atomos_hardware::uevent;

/// One run: read the bytes as an announcement, and hold what is read to
/// what they say.
fn exercise(data: &[u8]) {
    if let Some(announcement) = uevent::Announcement::read(data) {
        let header = [
            announcement.action().word().as_bytes(),
            b"@",
            announcement.path(),
            b"\0",
        ]
        .concat();
        assert!(data.starts_with(&header));
        assert!(announcement.path().starts_with(b"/"));
        if let Some(subsystem) = announcement.subsystem() {
            let field = [b"SUBSYSTEM=", subsystem].concat();
            assert!(data.windows(field.len()).any(|window| window == field));
        }
        assert_eq!(uevent::Announcement::read(data), Some(announcement));
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_kernel_announcements: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

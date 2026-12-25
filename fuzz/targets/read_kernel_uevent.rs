// SPDX-License-Identifier: Apache-2.0

//! An announcement of the kernel's own group of `NETLINK_KOBJECT_UEVENT`,
//! as atomos-syscall's one reader reads it for PID 1's wait for its disk
//! and for the power service (CONTRIBUTING.md 7: every parser boundary).
//! What is checked: it reads or refuses, never panics; an announcement
//! read is the very bytes it was read from -- its header the action and
//! the path, then every field as `KEY=VALUE`, each ended by a NUL --, its
//! `ACTION`, `DEVPATH` and `SUBSYSTEM` the accessors', its sequence the
//! first `SEQNUM`'s number; a key holds no `=`, no part a NUL; and a
//! block device added or changed always calls for PID 1's look.
//!
//! Checksums: none.

use atomos_syscall::net::netlink::uevent::{Action, Announcement, Heard};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(read) = Announcement::read(data) else {
        return;
    };
    let mut written = read.action().word().as_bytes().to_vec();
    written.push(b'@');
    written.extend(read.devpath());
    written.push(0);
    for (key, value) in read.fields() {
        assert!(!key.is_empty() && !key.contains(&b'=') && !key.contains(&0));
        assert!(!value.contains(&0));
        written.extend(*key);
        written.push(b'=');
        written.extend(*value);
        written.push(0);
    }
    assert_eq!(written, data, "the announcement is not its bytes");
    assert_eq!(read.field("ACTION"), Some(read.action().word().as_bytes()));
    assert_eq!(read.field("DEVPATH"), Some(read.devpath()));
    assert_eq!(read.field("SUBSYSTEM"), Some(read.subsystem()));
    assert_eq!(
        read.field("SEQNUM")
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| digits.parse().ok()),
        Some(read.sequence())
    );
    let block =
        read.subsystem() == b"block" && matches!(read.action(), Action::Add | Action::Change);
    let looks = atomos_init::arrival::calls_for_a_look(&Heard::Announced(read));
    assert!(
        !block || looks,
        "a block device's announcement called for no look"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_kernel_uevent: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

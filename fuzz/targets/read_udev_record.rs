// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-50. Technique: fuzz, property. Oracle: invariant.
//! A record of udev's database, `/run/udev/data/b<major>:<minor>`, as
//! atomos-syscall's one reader of `KEY=VALUE` reads it for the media
//! service, which takes a stick's file system's type and label from it --
//! what libblkid read off bytes a stranger chose (CONTRIBUTING.md 7: every
//! parser boundary). What is checked: it reads or refuses, never panics; a
//! record read that holds any byte ends with a newline and holds no NUL;
//! each property read is a line `E:KEY=VALUE` of the bytes, in their
//! order, no key empty or holding an `=`, no key twice, and a property
//! asked for by its key is that line's value.
//!
//! Checksums: none.

use atomos_syscall::net::netlink::uevent::Record;

/// One run.
fn exercise(data: &[u8]) {
    let Ok(read) = Record::read(data) else {
        return;
    };
    assert!(
        data.is_empty() || data.ends_with(b"\n"),
        "no newline at the end"
    );
    assert!(!data.contains(&0), "a NUL read");
    let mut lines = data
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"E:"));
    for (key, value) in read.properties() {
        assert!(
            !key.is_empty() && !key.contains(&b'='),
            "a key that is none"
        );
        let mut line = key.to_vec();
        line.push(b'=');
        line.extend(*value);
        assert_eq!(
            lines.next(),
            Some(&line[..]),
            "a property that is not the next E: line"
        );
        let key = String::from_utf8_lossy(key);
        if !key.contains('\u{fffd}') {
            assert_eq!(read.property(&key), Some(*value), "another value asked for");
        }
    }
    assert_eq!(lines.next(), None, "an E: line not read");
    let keys: std::collections::HashSet<_> = read.properties().iter().map(|(key, _)| key).collect();
    assert_eq!(keys.len(), read.properties().len(), "a key twice");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

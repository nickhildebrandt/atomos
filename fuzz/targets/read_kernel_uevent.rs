// SPDX-License-Identifier: Apache-2.0

//! An announcement of the kernel's own group of `NETLINK_KOBJECT_UEVENT`,
//! as atomos-syscall's one reader reads it for every listener of them --
//! PID 1's wait for its disk, the power service, the hotplug service and
//! the health watch (CONTRIBUTING.md 7: every parser boundary).
//! What is checked: it reads or refuses, never panics; an announcement
//! read is the very bytes it was read from -- its header the action and
//! the path, then every field as `KEY=VALUE`, each ended by a NUL --, its
//! `ACTION`, `DEVPATH` and `SUBSYSTEM` the accessors', its sequence the
//! first `SEQNUM`'s number; a key holds no `=`, no part a NUL; a block
//! device added or changed always calls for PID 1's look; and an
//! announcement is matched by matchers made of its own subsystem, path,
//! action and fields, alone and composed, each a program the kernel takes
//! as a socket's filter.
//!
//! Checksums: none.

use atomos_syscall::net::filter::Filter;
use atomos_syscall::net::netlink::uevent::{Action, Announcement, Heard, Matcher};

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
    let subsystems = [read.subsystem()];
    let actions = [read.action()];
    let own = [
        Matcher::Subsystem(&subsystems),
        Matcher::Under(read.devpath()),
        Matcher::Action(&actions),
    ];
    let mut matchers = own.to_vec();
    let fields: Vec<(String, &[u8])> = read
        .fields()
        .iter()
        .filter_map(|(key, value)| Some((String::from_utf8(key.to_vec()).ok()?, *value)))
        // A key the kernel wrote twice is read as its first.
        .filter(|(key, value)| read.field(key) == Some(*value))
        .collect();
    matchers.extend(
        fields
            .iter()
            .map(|(key, value)| Matcher::Field(key.as_str(), value)),
    );
    let all = Matcher::All(&own);
    let any = Matcher::Any(&own);
    matchers.extend([all, any]);
    for matcher in &matchers {
        assert!(matcher.matches(&read), "{matcher:?} does not match its own");
        assert!(
            Filter::new(&matcher.program()).is_ok(),
            "{matcher:?} makes no filter"
        );
    }
    let others: Vec<Action> = Action::ALL
        .into_iter()
        .filter(|action| *action != read.action())
        .collect();
    assert!(!Matcher::Action(&others).matches(&read));
    let block =
        read.subsystem() == b"block" && matches!(read.action(), Action::Add | Action::Change);
    let looks = atomos_init::arrival::calls_for_a_look(&Heard::Announced(read));
    assert!(
        !block || looks,
        "a block device's announcement called for no look"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

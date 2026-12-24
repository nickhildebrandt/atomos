// SPDX-License-Identifier: Apache-2.0

//! What a machine's console says, waited for as QEMU writes it: the rest
//! of the console after a place in it, the first line after it that holds
//! a word, a question asked again only as the guest's console says what it
//! asks may have changed, and the moment people may log in over SSH.

use std::time::{Duration, Instant};

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::timeout::Timeout;

/// What `said` -- a machine's console -- holds after its first `from`
/// bytes, from the character that holds the byte `from` on; nothing where
/// it holds no more.
pub(crate) fn console_rest(said: &str, from: usize) -> &str {
    let at = (0..=from.min(said.len()))
        .rev()
        .find(|at| said.is_char_boundary(*at))
        .unwrap_or_default();
    said.get(at..).unwrap_or_default()
}

/// The first line of `machine`'s console after its first `from` bytes
/// that `holds` holds of, escape sequences taken out ([`plain`]): looked
/// for as QEMU writes to the console ([`Machine::waiting_for`]), within
/// `patience`. Where none is said by then, or QEMU ended first, all the
/// console said, escape sequences taken out.
pub(crate) fn line_said_after(
    machine: &Machine,
    from: usize,
    patience: Duration,
    holds: impl Fn(&str) -> bool,
) -> Result<String, String> {
    let found = |said: &str| {
        plain(console_rest(said, from))
            .lines()
            .find(|line| holds(line))
            .map(str::to_owned)
    };
    let said = machine
        .try_waiting_for(patience, |said| found(said).is_some())
        .unwrap_or_else(|unheard| unheard.said);
    found(&said).ok_or_else(|| plain(&said))
}

/// What `ask` answers once it answers at all, asked within `deadline`:
/// asked, and asked again each time `machine`'s console says a line after
/// the last ask that `changes` holds of -- the guest's own word that what
/// is asked may have changed, a unit started or a session made, as its
/// journal says it on the console -- never after a while. None where no
/// such line was said by `deadline` without `ask` answering, where
/// `deadline` passed -- however often such lines were said -- or QEMU
/// ended.
pub(crate) fn asked_as_said<T>(
    machine: &Machine,
    deadline: Instant,
    mut ask: impl FnMut() -> Option<T>,
    changes: impl Fn(&str) -> bool,
) -> Option<T> {
    loop {
        // Read before it is asked: a line said while it is asked is after it.
        let from = machine.said().len();
        if let Some(answer) = ask() {
            return Some(answer);
        }
        // Lines said at every ask -- a unit started again and again -- ask
        // no more once the deadline passed.
        let left = deadline.checked_duration_since(Instant::now())?;
        line_said_after(machine, from, left, &changes).ok()?;
    }
}

/// What the guest's service manager says once people may log in over SSH:
/// its SSH server started, and `systemd-user-sessions` finished, which
/// lifts `/run/nologin` for everyone but root (`systemd-user-sessions(8)`).
const LOGINS_OPEN: [&str; 2] = [
    "Started ssh.service",
    "Finished systemd-user-sessions.service",
];

/// Waits until `machine` lets people log in over SSH, as its service
/// manager says it on the console ([`LOGINS_OPEN`]), within a boot's
/// patience.
pub(crate) fn logins_open(machine: &Machine) {
    let _ = machine.waiting_for(
        &format!("{LOGINS_OPEN:?}: nobody may log in"),
        Timeout::Boot.duration(),
        |said| {
            let said = plain(said);
            LOGINS_OPEN.iter().all(|marker| said.contains(marker))
        },
    );
}

/// Verifies: STD-TEST-12. Technique: boundary. Oracle: specification.
#[test]
fn a_console_s_rest_after_a_byte_begins_at_a_whole_character() {
    // A two-byte character at bytes 2 and 3: a rest from its second byte
    // begins with it whole, and one past the end is empty.
    let said = "ab\u{e9}c\n";
    assert_eq!(console_rest(said, 0), said);
    assert_eq!(console_rest(said, 2), "\u{e9}c\n");
    assert_eq!(console_rest(said, 3), "\u{e9}c\n");
    assert_eq!(console_rest(said, 4), "c\n");
    assert_eq!(console_rest(said, said.len()), "");
    assert_eq!(console_rest(said, said.len() + 1), "");
}

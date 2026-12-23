// SPDX-License-Identifier: Apache-2.0

//! What the bus's launcher reads of the sockets systemd hands it
//! (`atomos_bus::launcher::listening`, `sd_listen_fds(3)`): the first four
//! bytes the process's own ID, the rest `LISTEN_PID`, `LISTEN_FDS` and
//! `LISTEN_FDNAMES` separated by byte 255, a variable missing where the
//! rest has fewer parts. Anything is read or refused, never a panic; one
//! socket is handed exactly where the protocol says: `LISTEN_PID` this
//! process's in its digits, `LISTEN_FDS` a count of one, and as many names
//! as sockets where any are named.

use atomos_bus::launcher::listening;

/// One run.
fn exercise(data: &[u8]) {
    let Some((ours, rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let ours = u32::from_le_bytes(*ours);
    let parts: Vec<String> = rest
        .split(|byte| *byte == 255)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    let part = |index: usize| parts.get(index).map(String::as_str);
    let (pid, fds, names) = (part(0), part(1), part(2));
    let read = listening::read(pid, fds, names, ours);
    let handed = pid == Some(ours.to_string().as_str())
        && fds.is_some_and(|fds| {
            !fds.is_empty()
                && fds.bytes().all(|byte| byte.is_ascii_digit())
                && fds.parse() == Ok(1_u64)
        })
        && names.is_none_or(|names| !names.contains(':'));
    assert_eq!(
        read.is_ok(),
        handed,
        "{read:?} of {pid:?} {fds:?} {names:?} for {ours}"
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
        eprintln!("read_listen_fds: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

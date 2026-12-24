// SPDX-License-Identifier: Apache-2.0

//! The control data a receive of `recvmsg(2)` holds, as atomos-syscall's
//! `net::ControlMessages` reads it for every message that may carry
//! descriptors or its sender (§7: every parser boundary, decision 0125):
//! headers of a length, a level and a type, each message padded to eight
//! bytes (cmsg(3)), `SCM_RIGHTS`'s numbers, `SCM_CREDENTIALS`'s sender
//! and `SCM_TIMESTAMPNS`'s moment.
//! The bytes are walked again here, by cmsg(3)'s rules and none of the
//! reader's code: every number read lies in an `SCM_RIGHTS` message whose
//! header and data lie whole in the bytes, the sender is the last such
//! `SCM_CREDENTIALS` message as long as a `struct ucred`, a shorter one
//! names nobody, the moment the first whole `SCM_TIMESTAMPNS` message's,
//! and nothing is read past the bytes.

use atomos_syscall::net::ControlMessages;

/// A header's bytes, `struct cmsghdr` on a 64-bit target: the length, a
/// `size_t`, then the level and the type, an `int` each.
const HEADER: usize = 16;

/// `SOL_SOCKET`, the level of both messages read.
const SOL_SOCKET: i32 = 1;

/// `SCM_RIGHTS`.
const SCM_RIGHTS: i32 = 1;

/// `SCM_CREDENTIALS`.
const SCM_CREDENTIALS: i32 = 2;

/// The bytes of a `struct ucred`: a process, a user and a group.
const UCRED: usize = 12;

/// `SCM_TIMESTAMPNS`: the moment the kernel received a datagram.
const SCM_TIMESTAMPNS: i32 = 35;

/// The bytes of a `struct timespec`: two 64-bit words.
const TIMESPEC: usize = 16;

/// The four bytes at `at` of `bytes`.
fn word(bytes: &[u8], at: usize) -> [u8; 4] {
    [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]
}

/// What cmsg(3)'s walk finds in `control`: the numbers of every whole
/// `SCM_RIGHTS` message, the bytes those messages' data hold, and the ids
/// of the last whole `SCM_CREDENTIALS` message as long as a `struct ucred`,
/// and the moment of the first whole `SCM_TIMESTAMPNS` message as long as a
/// `struct timespec`.
fn walked(control: &[u8]) -> (Vec<i32>, usize, Option<(i32, u32, u32)>, Option<(i64, i64)>) {
    let (mut numbers, mut held, mut sender, mut moment) = (Vec::new(), 0, None, None);
    let mut rest = control;
    while rest.len() >= HEADER {
        let mut length = [0_u8; 8];
        length.copy_from_slice(&rest[..8]);
        let length = usize::from_ne_bytes(length);
        if length < HEADER || length > rest.len() {
            break;
        }
        let level = i32::from_ne_bytes(word(rest, 8));
        let kind = i32::from_ne_bytes(word(rest, 12));
        let data = &rest[HEADER..length];
        if level == SOL_SOCKET && kind == SCM_RIGHTS {
            held += data.len();
            numbers
                .extend((0..data.len() / 4).map(|index| i32::from_ne_bytes(word(data, index * 4))));
        }
        if level == SOL_SOCKET && kind == SCM_CREDENTIALS && data.len() >= UCRED {
            sender = Some((
                i32::from_ne_bytes(word(data, 0)),
                u32::from_ne_bytes(word(data, 4)),
                u32::from_ne_bytes(word(data, 8)),
            ));
        }
        if level == SOL_SOCKET
            && kind == SCM_TIMESTAMPNS
            && data.len() >= TIMESPEC
            && moment.is_none()
        {
            let mut seconds = [0_u8; 8];
            let mut nanoseconds = [0_u8; 8];
            seconds.copy_from_slice(&data[..8]);
            nanoseconds.copy_from_slice(&data[8..16]);
            moment = Some((i64::from_ne_bytes(seconds), i64::from_ne_bytes(nanoseconds)));
        }
        // The next header at the length rounded up to eight, or none.
        rest = rest.get(length.next_multiple_of(8)..).unwrap_or_default();
    }
    (numbers, held, sender, moment)
}

/// One run: the bytes as a receive's control data.
fn exercise(data: &[u8]) {
    let read = ControlMessages::of(data);
    let (numbers, held, sender, moment) = walked(data);
    assert_eq!(
        read.time.map(|time| (time.tv_sec, time.tv_nsec)),
        moment,
        "the first whole moment"
    );
    assert!(
        read.numbers.len() * 4 <= held,
        "numbers past their messages"
    );
    assert_eq!(read.numbers, numbers);
    match (read.credentials, sender) {
        (Some(said), Some((pid, uid, gid))) => {
            // A process the reader cannot see is nought: no process.
            assert_eq!(
                said.pid.map(|pid| pid.as_raw_nonzero().get()),
                (pid > 0).then_some(pid)
            );
            assert_eq!((said.uid.as_raw(), said.gid.as_raw()), (uid, gid));
        }
        // User -1, which the kernel never writes in a message, names nobody.
        (None, Some((_, uid, _))) => assert_eq!(uid, u32::MAX),
        (None, None) => {}
        (Some(said), None) => panic!("a sender no whole message names: {said:?}"),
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
        eprintln!("walk_control_messages: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

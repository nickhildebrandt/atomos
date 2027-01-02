// SPDX-License-Identifier: Apache-2.0

//! Verifies: SC-21. Technique: property. Oracle: model.
//!
//! What the record of a process's start reads of its environment before
//! `main` (§7: every parser boundary; `atomos_syscall::io`'s take of what
//! a program was handed): the variables its parent wrote -- a number
//! named, atomos's count `ATOMOS_HANDED`, systemd's `LISTEN_PID` and
//! `LISTEN_FDS` -- raw bytes, as `io::handed_at_start` reads them.
//!
//! The input: four bytes the process's own number, eight a mask of the
//! numbers 3 to 66 open, bit 0 for 3, then the variables, apart by a NUL
//! byte as the C library's vector holds them. What reads is what a model
//! of SC-21 reads: each number a variable names in ASCII digits alone from
//! 3 on, the count's and -- for this process alone -- systemd's numbers
//! from 3 on, each where it is open, once, in that order, and the record
//! overflowed where it holds more than 64 or a count is beyond them.
//!
//! Checksums: none.

use atomos_syscall::io::{Handed, INHERITED_START, handed_at_start};

/// How many numbers the record holds.
const ROOM: usize = 64;

/// One run: split the input as the header says and read its variables.
fn exercise(data: &[u8]) {
    let Some((ours, rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let Some((mask, environment)) = rest.split_first_chunk::<8>() else {
        return;
    };
    let ours = i32::from_ne_bytes(*ours);
    let mask = u64::from_ne_bytes(*mask);
    let open = |number: i32| {
        number
            .checked_sub(INHERITED_START)
            .and_then(|bit| u32::try_from(bit).ok())
            .and_then(|bit| mask.checked_shr(bit))
            .is_some_and(|bits| bits & 1 == 1)
    };
    let variables: Vec<&[u8]> = environment.split(|&byte| byte == 0).collect();
    let read = handed_at_start(variables.iter().copied(), ours, open);
    assert_eq!(read, modelled(&variables, ours, open));
}

/// A number as SC-21 words it: ASCII digits alone, one an `i32` holds.
fn number(value: &[u8]) -> Option<i32> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// What SC-21 says the record holds of `variables`.
fn modelled(variables: &[&[u8]], ours: i32, open: impl Fn(i32) -> bool) -> Handed {
    let mut handed = Handed {
        numbers: Vec::new(),
        overflowed: false,
    };
    let note = |handed: &mut Handed, number: i32| {
        if !open(number) || handed.numbers.contains(&number) {
            return;
        }
        if handed.numbers.len() == ROOM {
            handed.overflowed = true;
        } else {
            handed.numbers.push(number);
        }
    };
    let (mut pid, mut listening, mut counted) = (None, None, None);
    for variable in variables {
        let Some(equals) = variable.iter().position(|&byte| byte == b'=') else {
            continue;
        };
        let (name, value) = variable.split_at(equals);
        let Some(value) = value.get(1..).and_then(number) else {
            continue;
        };
        match name {
            b"LISTEN_PID" => pid = Some(value),
            b"LISTEN_FDS" => listening = Some(value),
            b"ATOMOS_HANDED" => counted = Some(value),
            _ if value >= INHERITED_START => note(&mut handed, value),
            _ => {}
        }
    }
    let systemd = listening.filter(|_| pid == Some(ours));
    for count in [counted, systemd].into_iter().flatten() {
        if usize::try_from(count).is_ok_and(|count| count <= ROOM) {
            for number in INHERITED_START..INHERITED_START + count {
                note(&mut handed, number);
            }
        } else {
            handed.overflowed = true;
        }
    }
    handed
}

fn main() {
    atomos_fuzz::run(exercise);
}

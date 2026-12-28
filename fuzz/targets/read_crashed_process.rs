// SPDX-License-Identifier: Apache-2.0

//! What atomos's crash handler reads of a crashed process (§7: every parser
//! boundary, measurement 0410), the first byte choosing:
//!
//! - `0`: the rest as the words the kernel starts the handler with,
//!   split at spaces, through `arguments::read`: a crash read is seven
//!   numbers of their kinds -- a process and a thread from 1, a signal of
//!   1 to 64, a descriptor that is no standard stream's, the handler's own
//!   account's user and group -- each the number its word says;
//! - `1`: the rest as a thread's `stat`, through `stat::read`: an
//!   instruction read is a number a field after the name says;
//! - `2`: eight bytes of an address, then the rest as a process's `maps`,
//!   through `maps::ranged`, as root reads it, and `maps::holding`, as the
//!   reading helper reads the line root kept: a mapping found holds the
//!   address, its name under `map_files` is its range, and the helper's
//!   reading of the kept line is of the same range;
//! - `3`: the rest as the frame the handler hands its reading helper,
//!   through `exchange::Kept::read`: one read is written again alike;
//! - `4`: the rest as the reading helper's answer, through
//!   `exchange::answered`, which the handler reads: one read is written
//!   again alike.
//!
//! The words come from the kernel's pattern, the files from the kernel,
//! whose `stat` holds a name the crashed program chose and whose `maps`
//! holds the names of the files it mapped; the frames from the other side
//! of the channel between the handler and its helper.
//!
//! Checksums: none.

use atomos_crash_handler::exchange::{self, Kept};
use atomos_crash_handler::{arguments, maps, stat};

/// The rest as the handler's words.
fn words(text: &str) {
    let words: Vec<&str> = text.split(' ').collect();
    let Ok(crash) = arguments::read(&words) else {
        return;
    };
    assert_eq!(words.len(), 7, "a crash read from other than seven words");
    assert!(
        crash.process >= 1 && crash.thread >= 1,
        "process nought read"
    );
    assert!(
        (1..=64).contains(&crash.signal.as_raw()),
        "a signal read beyond signal(7)'s"
    );
    assert!(crash.pidfd >= 3, "a standard stream read as the pidfd");
    let said = [
        u64::from(crash.process),
        u64::from(crash.thread),
        u64::try_from(crash.signal.as_raw()).unwrap_or(0),
        u64::from(crash.user),
        u64::try_from(crash.pidfd).unwrap_or(0),
        u64::from(crash.own_user),
        u64::from(crash.own_group),
    ];
    for (word, number) in words.iter().zip(said) {
        assert_eq!(
            word.parse::<u64>(),
            Ok(number),
            "a number its word does not say"
        );
    }
}

/// The rest as a thread's `stat`.
fn thread(text: &str) {
    let Ok(thread) = stat::read(text) else {
        return;
    };
    let (_, after) = text
        .rsplit_once(')')
        .expect("a stat read has its name's end");
    assert!(
        after
            .split_ascii_whitespace()
            .any(|field| field.parse::<u64>() == Ok(thread.instruction)),
        "an instruction read that no field says"
    );
}

/// The address and the rest as a process's `maps`.
fn mapping(rest: &[u8]) {
    let Some((address, text)) = rest.split_first_chunk::<8>() else {
        return;
    };
    let address = u64::from_le_bytes(*address);
    if let Some(found) = maps::holding(text, address) {
        assert!(
            found.start <= address && address < found.end,
            "a mapping found that does not hold the address"
        );
        assert!(
            found.file_offset(address) >= found.offset,
            "an offset in the file before the mapping's"
        );
    }
    let Some(ranged) = maps::ranged(text, address) else {
        return;
    };
    assert!(
        ranged.start <= address && address < ranged.end,
        "a range root read that does not hold the address"
    );
    assert_eq!(
        ranged.map_file(),
        format!("{:x}-{:x}", ranged.start, ranged.end),
        "a name under map_files other than the range"
    );
    if let Some(kept) = maps::holding(ranged.line, address) {
        assert_eq!(
            (kept.start, kept.end, kept.executable),
            (ranged.start, ranged.end, ranged.executable),
            "the helper read the kept line otherwise than root"
        );
    }
}

/// The rest as the frame the handler hands its helper.
fn kept(rest: &[u8]) {
    if let Ok(kept) = Kept::read(rest) {
        assert_eq!(
            kept.framed().get(4..),
            Some(rest),
            "a frame read that is not written again alike"
        );
    }
}

/// The rest as the helper's answer.
fn answer(rest: &[u8]) {
    if let Ok(described) = exchange::answered(rest) {
        assert_eq!(
            exchange::answer(&described).get(4..),
            Some(rest),
            "an answer read that is not written again alike"
        );
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 5 {
        0 | 1 => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if selector % 5 == 0 {
                words(text);
            } else {
                thread(text);
            }
        }
        2 => mapping(rest),
        3 => kept(rest),
        _ => answer(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

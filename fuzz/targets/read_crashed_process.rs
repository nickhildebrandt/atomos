// SPDX-License-Identifier: Apache-2.0

//! What atomos's crash handler reads of a crashed process (§7: every parser
//! boundary, measurement 0410), the first byte choosing:
//!
//! - `0`: the rest as the words the kernel starts the handler with,
//!   split at spaces, through `arguments::read`: a crash read is five
//!   numbers of their kinds -- a process and a thread from 1, a signal of
//!   1 to 64, a descriptor that is no standard stream's -- each the number
//!   its word says;
//! - `1`: the rest as a thread's `stat`, through `stat::read`: an
//!   instruction read is a number a field after the name says;
//! - `2`: eight bytes of an address, then the rest as a process's `maps`,
//!   through `maps::holding`: a mapping found holds the address, and its
//!   name under `map_files` is its range.
//!
//! The words come from the kernel's pattern, the files from the kernel,
//! whose `stat` holds a name the crashed program chose and whose `maps`
//! holds the names of the files it mapped.

use atomos_crash_handler::{arguments, maps, stat};

/// The rest as the handler's words.
fn words(text: &str) {
    let words: Vec<&str> = text.split(' ').collect();
    let Ok(crash) = arguments::read(&words) else {
        return;
    };
    assert_eq!(words.len(), 5, "a crash read from other than five words");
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
    let Some(found) = maps::holding(text, address) else {
        return;
    };
    assert!(
        found.start <= address && address < found.end,
        "a mapping found that does not hold the address"
    );
    assert!(
        found.file_offset(address) >= found.offset,
        "an offset in the file before the mapping's"
    );
    assert_eq!(
        found.map_file(),
        format!("{:x}-{:x}", found.start, found.end),
        "a name under map_files other than the range"
    );
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 | 1 => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if selector % 3 == 0 {
                words(text);
            } else {
                thread(text);
            }
        }
        _ => mapping(rest),
    }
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
        eprintln!("read_crashed_process: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

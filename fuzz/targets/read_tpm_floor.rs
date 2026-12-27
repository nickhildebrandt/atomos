// SPDX-License-Identifier: Apache-2.0

//! What the units that read the TPM leave in `/run` for the programs that
//! reach none, as those read it (decisions 0078, 0094 and 0097, §7: every
//! parser boundary): the counter's eight bytes, the record's, and the
//! velocity brake's anchor as `atomos-update brake anchor` leaves it --
//! files a process that may write `/run` may have left otherwise. The
//! input's first eight bytes are a count, the next eight the day it is
//! today, then a byte of which anchor files are there, then their text,
//! the reading before a nought byte and what the unit said after it.
//! Whatever it is, the minimum is placed against the clock, the
//! record is of a day or of none, and the anchor is read or refused, the
//! same each time and never a crash; a reading, written as the unit writes
//! one, reads back the same.

use atomos_image::floor::proven::Record;
use atomos_image::floor::{Floor, count, day};
use atomos_ledger::anchor::Reading;
use atomos_update::floor::Minimum;
use atomos_update::kept::{Unleft, anchor_left};
use atomos_vault::administrator::Day;

/// The eight bytes at the start of `data`, most significant first, and
/// the rest; nought where fewer are there.
fn eight(data: &[u8]) -> (u64, &[u8]) {
    let (head, rest) = data.split_at(data.len().min(8));
    let mut bytes = [0; 8];
    bytes[..head.len()].copy_from_slice(head);
    (u64::from_be_bytes(bytes), rest)
}

/// One run: the count as the minimum and as the record, against today;
/// the anchor's files as the writer reads them.
fn exercise(data: &[u8]) {
    let (counted, rest) = eight(data);
    let (now, rest) = eight(rest);
    let floor = Floor { count: counted };
    assert_eq!(floor.day(), day(counted));
    if (1..1 << 40).contains(&counted) {
        assert_eq!(count(day(counted)), counted);
    }
    let today = Day::at(0).days_later(i64::from_be_bytes(now.to_be_bytes()));
    let minimum = Minimum::of(floor, today);
    assert_eq!(Minimum::of(floor, today), minimum);
    match minimum.enforced() {
        Some(enforced) => assert!(enforced <= today.days_later(1)),
        None => assert!(atomos_update::floor::day(floor) > today.days_later(1)),
    }
    let record = Record { count: counted };
    assert_eq!(record.day().is_none(), counted == 0);
    let Some((&there, text)) = rest.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(text);
    let (reading, failed) = text.split_once('\0').unwrap_or((&text, ""));
    let reading = (there & 1 != 0).then_some(reading);
    let failed = (there & 2 != 0).then_some(failed);
    let read = anchor_left(reading, failed);
    assert_eq!(anchor_left(reading, failed), read);
    match &read {
        Ok(found) => {
            assert!(failed.is_none());
            let written = match found {
                Reading::Counted(at) => format!("counted {at}\n"),
                Reading::Begun(at) => format!("begun {at}\n"),
                Reading::Undefined => "undefined\n".to_owned(),
            };
            assert_eq!(anchor_left(Some(&written), None), Ok(*found));
        }
        Err(Unleft::Refused(said)) => {
            assert_eq!(failed.map(str::trim_end), Some(said.as_str()));
        }
        Err(Unleft::Unread(said)) => {
            assert!(failed.is_none());
            assert_eq!(said, reading.unwrap_or_default());
        }
    }
    if let Err(error) = read {
        let _ = error.to_string();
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
        eprintln!("read_tpm_floor: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

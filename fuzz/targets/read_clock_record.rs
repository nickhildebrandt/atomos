// SPDX-License-Identifier: Apache-2.0

//! A field of the journal as the journal's retention reads it for the
//! steerer's record of the clock (decision 0295): the input's first line
//! names the catalogue's message the entry is an instance of, the rest is
//! its field's value -- any bytes read as a step or a status, or as no
//! record; a record read said as the very value it was read from, which
//! reads as itself again.

/// One run: the bytes as a message's name and its field's value.
fn exercise(data: &[u8]) {
    use atomos_time::record::{KINDS, Record};
    let (name, value) = data
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or((data, &[][..]), |at| (&data[..at], &data[at + 1..]));
    for (message, _) in KINDS {
        let read = Record::read(message, value);
        if message.name.as_bytes() != name {
            continue;
        }
        if let Ok(record) = read {
            assert_eq!(record.value().as_bytes(), value);
            assert_eq!(record.message().id, message.id);
            assert_eq!(
                Record::read(message, record.value().as_bytes()),
                Ok(record)
            );
        }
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
        eprintln!("read_clock_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

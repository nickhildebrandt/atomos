// SPDX-License-Identifier: Apache-2.0

//! The minimum version a machine's TPM holds, as the updater reads it
//! (decision 0078, §7: every parser boundary): what `tpm2_nvreadpublic`
//! said of the counter and what `tpm2_nvread` wrote of it, read from a
//! directory of `/run` before anything is judged by it -- and, where the
//! TPM refused the unit, the record of what it refused. The input's first
//! eight bytes are the count, the rest the public area's text, and the same
//! text the record. Whatever it is, the reader refuses it or reads the count
//! it was handed, the same each time, and the record is named a refusal or
//! no record of the unit's -- never a crash.

use atomos_image::floor::{Error, SIZE, read, refused};

/// One run: read the counter, and hold what is read to what it says; read
/// the record, and hold what it names to what it says.
fn exercise(data: &[u8]) {
    let (count, public) = data.split_at(data.len().min(SIZE));
    let public = String::from_utf8_lossy(public);
    if let Ok(floor) = read(&public, count) {
        assert_eq!(count.len(), SIZE);
        assert_eq!(floor.count.to_be_bytes(), count);
        assert_eq!(read(&public, count), Ok(floor));
        let _ = floor.day();
    }
    let named = refused(&public);
    assert_eq!(refused(&public), named);
    match &named {
        Error::Refused { step, said, .. } => {
            assert_eq!(public.lines().next().map(str::trim), Some(step.word()));
            assert!(said.len() <= 404, "{said}");
        }
        Error::Unrecorded => {}
        other => panic!("a record named {other:?}"),
    }
    let _ = named.to_string();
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

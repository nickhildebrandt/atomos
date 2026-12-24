// SPDX-License-Identifier: Apache-2.0

//! A `Range` header as atomos-s3 reads it for a GET (§7: every parser
//! boundary; roadmap M23.1): any bytes read as a range or refused, never a
//! panic; a range read written as a value that reads as the same range;
//! and resolved against an object of the length the input's first eight
//! bytes give, either to bytes inside the object or to the 416 S3 answers.

/// One run: the object's length, then the header's value.
fn exercise(data: &[u8]) {
    let Some((length, value)) = data.split_first_chunk::<8>() else {
        return;
    };
    let length = u64::from_be_bytes(*length);
    let Ok(value) = std::str::from_utf8(value) else {
        return;
    };
    let Ok(range) = atomos_s3::range::read(value) else {
        return;
    };
    assert_eq!(
        atomos_s3::range::read(&range.to_string()),
        Ok(range),
        "a range read is written as one that reads the same"
    );
    match range.resolve(length) {
        Ok(served) => {
            assert!(
                served.first() <= served.last(),
                "a resolved range is in order"
            );
            assert!(
                served.last() < length,
                "a resolved range lies inside its object"
            );
        }
        Err(refused) => assert_eq!(
            refused.length, length,
            "a refusal names the object's length"
        ),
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
        eprintln!("read_s3_range: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

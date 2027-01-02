// SPDX-License-Identifier: Apache-2.0

//! A `Range` header as atomos-s3 reads it for a GET (§7: every parser
//! boundary; decision 0348, roadmap M23.1): any bytes read as a range or
//! refused, never a panic; a range read written as a value that reads as
//! the same range; and resolved against an object of the length the
//! input's first eight bytes give, either to bytes inside the object or to
//! the 416 S3 answers.
//!
//! Checksums: none: a request is read whether it is signed or anonymous,
//! and SigV4's signature, where it has one, is `verify`'s to hold.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

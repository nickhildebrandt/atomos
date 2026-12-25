// SPDX-License-Identifier: Apache-2.0

//! A `Retry-After` as the build's fetch scheduler and the threat feeds'
//! fetcher reckon it (§7: every parser boundary; PF-3): seconds, or an HTTP
//! date in any of RFC 9110 section 5.6.7's three forms, against a moment
//! the input names. Whatever the text and the moment, the reckoning ends
//! without a panic; seconds are what they say, a date is never past the
//! year 9999, and a date in the IMF-fixdate or asctime form names the same
//! moment whenever it is read.
//!
//! Checksums: none.

/// The end of the year 9999, in seconds after 1970: past every date read.
const LAST: u64 = 253_402_300_800;

/// One run: the first eight bytes as the moment now, the rest as the
/// header's value.
fn exercise(data: &[u8]) {
    let mut moment = [0u8; 8];
    for (index, byte) in data.iter().take(8).enumerate() {
        moment[index] = *byte;
    }
    let now = u64::from_le_bytes(moment);
    let Some(text) = data
        .get(8..)
        .and_then(|rest| std::str::from_utf8(rest).ok())
    else {
        return;
    };
    let Some(seconds) = atomos_https::retry_after(text, now) else {
        return;
    };
    let trimmed = text.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        assert_eq!(Ok(seconds), trimmed.parse::<u64>(), "{text:?}");
        return;
    }
    assert!(seconds <= LAST.saturating_sub(now), "{text:?} at {now}");
    // A date that does not name its year in two digits -- RFC 850's, the
    // one form with `-` in it -- names one moment: read at the start of
    // 1970, it is that moment, and read now, what is left of it.
    if !trimmed.contains('-') {
        let Some(at) = atomos_https::retry_after(text, 0) else {
            panic!("{text:?} read at {now} and not at 0");
        };
        assert_eq!(seconds, at.saturating_sub(now), "{text:?} at {now}");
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
        eprintln!("reckon_retry_after: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

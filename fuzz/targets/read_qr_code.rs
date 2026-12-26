// SPDX-License-Identifier: Apache-2.0

//! A camera's frame, read for QR codes by `atomos-qr` (decision 0265): the
//! viewfinder shows whatever is held before it, and a code is anybody's
//! to print (§7: every parser boundary). The input's first three bytes are
//! the frame's width, its height and the padding after each row, the rest
//! its pixels. A frame is refused or read, never a panic; reading it again
//! gives the same answer; and every code read is a version from 1 to 40
//! with a mask from 0 to 7, its payload no longer than the version's
//! capacity at its level.

use atomos_qr::{Grey, capacity};

/// One run: the frame described by the input, read twice and held.
fn exercise(data: &[u8]) {
    let [width, height, padding, pixels @ ..] = data else {
        return;
    };
    let (width, height) = (usize::from(*width), usize::from(*height));
    let stride = width + usize::from(*padding % 8);
    let Ok(frame) = Grey::new(width, height, stride, pixels) else {
        return;
    };
    let codes = atomos_qr::read(&frame);
    assert!(
        codes.len() <= 8,
        "at most eight symbols are read from a frame"
    );
    for code in codes.iter().flatten() {
        assert!((1..=40).contains(&code.version), "version {}", code.version);
        assert!(code.mask < 8, "mask {}", code.mask);
        let most = capacity(code.version, code.ecc).unwrap_or(0);
        assert!(
            code.payload.len() <= most,
            "{} bytes from a symbol of version {} at {}, which holds {most}",
            code.payload.len(),
            code.version,
            code.ecc
        );
    }
    assert_eq!(
        atomos_qr::read(&frame),
        codes,
        "the same frame reads the same"
    );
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
        eprintln!("read_qr_code: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

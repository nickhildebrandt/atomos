// SPDX-License-Identifier: GPL-3.0-or-later

//! A monitor's EDID as the compositor reads it from a connector's `EDID`
//! property, through `atomos_compositor::monitor::edid::read`
//! (CONTRIBUTING.md 7: every parser boundary). What is checked: it reads or
//! refuses, never panics; the base block alone decides what is read, the
//! bytes after it only counted; the maker is three letters of the PNP
//! alphabet or `?`; a name and a serial text are printable ASCII of at most
//! the thirteen bytes a descriptor holds, without padding; a size is of
//! whole millimetres both ways; a timing's totals reach its picture.
//!
//! Checksums: the one-byte sum to nought that ends EDID's base block.

use atomos_compositor::monitor::edid;

/// The bytes of a base block.
const BLOCK: usize = 128;

/// Whether `text` is what a descriptor's text may be read as.
fn descriptor_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 13
        && text == text.trim()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// One run.
fn exercise(data: &[u8]) {
    let Ok(read) = edid::read(data) else {
        return;
    };
    let base = edid::read(&data[..BLOCK]).ok();
    assert_eq!(base.as_ref(), Some(&read), "bytes past the base block read");
    assert_eq!(read.manufacturer.len(), 3, "{:?}", read.manufacturer);
    assert!(
        read.manufacturer
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'?'),
        "{:?}",
        read.manufacturer
    );
    for text in [&read.name, &read.serial_text].into_iter().flatten() {
        assert!(descriptor_text(text), "{text:?}");
    }
    assert_ne!(read.serial, Some(0), "a serial of nought");
    if let Some((across, down)) = read.size_millimetres {
        assert!(across > 0 && down > 0, "{across}x{down} mm");
    }
    if let Some(timing) = read.preferred {
        assert!(
            timing.htotal >= timing.width && timing.vtotal >= timing.height,
            "{timing:?}"
        );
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
        eprintln!("read_edid: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

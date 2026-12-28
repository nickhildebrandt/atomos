// SPDX-License-Identifier: GPL-3.0-or-later

//! Verifies: R22.41, REQ-DISPLAY-13. Technique: syntax. Oracle: invariant.
//!
//! A monitor's EDID as the compositor reads it from a connector's `EDID`
//! property, through `atomos_monitor::edid::read`
//! (CONTRIBUTING.md 7: every parser boundary). What is checked: it reads or
//! refuses, never panics; the base block alone decides whether it reads and
//! what it says of the monitor, the extension blocks only its colours; the
//! maker is three letters of the PNP alphabet or `?`; a name and a serial
//! text are printable ASCII of at most the thirteen bytes a descriptor
//! holds, without padding; a size is of whole millimetres both ways; a
//! timing's totals reach its picture; colours are read only where every
//! extension block the base block names is there and sums to nought, the
//! base gamut's fields are ten bits and a `DisplayID` gamut's twelve.
//!
//! Checksums: the one-byte sum to nought that ends EDID's base block and
//! each extension block, and a `DisplayID` section's own.

use atomos_monitor::edid;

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

/// Asserts what `colour`, read of `data`, may be.
fn colours(data: &[u8], colour: &Result<edid::Colour, edid::Unread>) {
    let Ok(colour) = colour else {
        return;
    };
    let named = usize::from(data[126]);
    let blocks: Vec<&[u8; BLOCK]> = data[BLOCK..]
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .take(named)
        .collect();
    assert_eq!(blocks.len(), named, "colours read of missing blocks");
    for block in blocks {
        let sum = block.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
        assert_eq!(sum, 0, "colours read past a broken block");
    }
    let base = colour.base;
    assert_eq!(base.denominator, 1024);
    for field in [base.red, base.green, base.blue, base.white]
        .iter()
        .flatten()
    {
        assert!(*field < 1024, "{field}");
    }
    if let Some(fine) = colour.display_id {
        assert_eq!(fine.denominator, 4096);
        for field in [fine.red, fine.green, fine.blue, fine.white]
            .iter()
            .flatten()
        {
            assert!(*field < 4096, "{field}");
        }
    }
    if let Ok(gamut) = colour.gamut() {
        assert!(Some(gamut) == colour.display_id || gamut == base);
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let Ok(read) = edid::read(data) else {
        return;
    };
    let base = edid::read(&data[..BLOCK]).ok();
    // All but the colours, which the extension blocks may state.
    assert_eq!(
        base.map(|base| edid::Edid {
            colour: read.colour,
            ..base
        })
        .as_ref(),
        Some(&read),
        "bytes past the base block read as the monitor's"
    );
    colours(data, &read.colour);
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

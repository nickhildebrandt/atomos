// SPDX-License-Identifier: Apache-2.0

//! Verifies: R22.41, REQ-DISPLAY-13. Technique: syntax. Oracle: invariant.
//!
//! A display's EDID as `atomos_hardware::edid` reads it -- the one reader,
//! which the hardware test harness's display capture reads and scrubs a
//! panel with and the compositor reads a connector's `EDID` property with
//! (§7: every parser boundary; decision 0263's capture): read or refused,
//! never a panic; what is read is what VESA's layout puts at its bytes;
//! what reads scrubs to an EDID that reads again, as long, its base block
//! summing to nought, its serial nought and every serial-number
//! descriptor's text `0`, its extension blocks and all else it says as
//! they were, and a scrub of it is itself; one with a `DisplayID`
//! extension, whose own serial is not read, is refused instead. Its
//! colours (decision 0430) are read only where every extension block sums
//! to nought, the base gamut's fields ten bits and a `DisplayID` gamut's
//! twelve, the gamut shown by one of the two; a scrub keeps them.
//!
//! Checksums: the one-byte sum to nought that ends EDID's base block and
//! each extension block, and a `DisplayID` section's own.

use atomos_hardware::edid::{BLOCK, DISPLAY_ID, Edid, Gamut, read};

/// What a scrub leaves as it was: all that is read but the serials.
fn unscrubbed(edid: &Edid) -> impl PartialEq + std::fmt::Debug {
    (
        edid.manufacturer(),
        edid.product(),
        edid.product_name(),
        edid.size_millimetres(),
        edid.preferred(),
        edid.extensions(),
        edid.colour(),
    )
}

/// Holds the colours read of `edid`, whose bytes are `data`: read only
/// where every extension block sums to nought, each gamut's fields within
/// its denominator, and the gamut shown one of the two stated.
fn colours(edid: &Edid, data: &[u8]) {
    let Ok(colour) = edid.colour() else {
        return;
    };
    for block in data[BLOCK..].chunks(BLOCK) {
        let sum = block.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
        assert_eq!(sum, 0, "colours read past a broken block");
    }
    let within = |gamut: &Gamut, denominator: u16| {
        assert_eq!(gamut.denominator, denominator);
        for field in [gamut.red, gamut.green, gamut.blue, gamut.white]
            .iter()
            .flatten()
        {
            assert!(*field < denominator, "{field}");
        }
    };
    within(&colour.base, 1024);
    if let Some(fine) = &colour.display_id {
        within(fine, 4096);
    }
    if let Ok(gamut) = colour.gamut() {
        assert!(Some(gamut) == colour.display_id || gamut == colour.base);
    }
}

/// Holds what is read of `data` to the bytes VESA's layout names: the
/// product code and the serial number little-endian at 10 and 12, each
/// text printable ASCII with no space at either end, its characters in
/// order among one descriptor's thirteen bytes of text before their line
/// feed -- the reader leaves out what is not printable -- and the blocks
/// counted whole.
fn as_laid_out(edid: &Edid, data: &[u8]) {
    assert_eq!(edid.as_bytes(), data);
    assert_eq!(edid.product(), u16::from_le_bytes([data[10], data[11]]));
    let serial = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
    assert_eq!(edid.serial().unwrap_or(0), serial);
    for text in edid.product_name().iter().chain(&edid.serial_texts()) {
        assert!(
            text.bytes().all(|byte| (b' '..=b'~').contains(&byte))
                && text.trim_matches(' ') == text,
            "{text:?} is no printable text without spaces at its ends"
        );
        assert!(
            data[54..126].chunks(18).any(|descriptor| {
                let mut field = descriptor[5..].split(|&byte| byte == b'\n');
                let mut before = field.next().unwrap_or_default().iter();
                text.bytes().all(|byte| before.any(|&found| found == byte))
            }),
            "{text:?} is drawn from no descriptor's text"
        );
    }
    assert_eq!((edid.extensions() + 1) * BLOCK, data.len());
}

/// One run: read the input as an EDID, and hold it and its scrubbed copy.
fn exercise(data: &[u8]) {
    let Ok(edid) = read(data) else {
        return;
    };
    as_laid_out(&edid, data);
    colours(&edid, data);
    let Ok(scrubbed) = edid.scrubbed() else {
        assert!(
            data.chunks(BLOCK)
                .skip(1)
                .any(|block| block[0] == DISPLAY_ID),
            "only a DisplayID extension is refused"
        );
        return;
    };
    let written = scrubbed.as_bytes();
    assert_eq!(written.len(), data.len());
    assert_eq!(
        written[..BLOCK]
            .iter()
            .fold(0_u8, |sum, byte| sum.wrapping_add(*byte)),
        0
    );
    let again = read(written).expect("a scrubbed EDID reads");
    assert_eq!(again.serial(), None);
    assert!(again.serial_texts().iter().all(|text| text == "0"));
    assert_eq!(written[BLOCK..], data[BLOCK..]);
    assert_eq!(unscrubbed(&again), unscrubbed(&edid));
    assert_eq!(scrubbed.scrubbed().as_ref(), Ok(&scrubbed));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

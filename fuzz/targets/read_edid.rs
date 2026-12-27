// SPDX-License-Identifier: Apache-2.0

<<<<<<< 0f483eae02
//! A display's EDID as `atomos_hardware::edid` reads it -- the one reader,
//! which the hardware test harness's display capture reads and scrubs a
//! panel with and the compositor reads a connector's `EDID` property with
//! (§7: every parser boundary; decision 0263's capture): read or refused,
//! never a panic; what is read is what VESA's layout puts at its bytes;
//! what reads scrubs to an EDID that reads again, as long, its base block
//! summing to nought, its serial nought and every serial-number
//! descriptor's text `0`, its extension blocks and all else it says as
//! they were, and a scrub of it is itself; one with a `DisplayID`
//! extension, whose own serial is not read, is refused instead.
||||||| 9cf6fc58702b
//! A monitor's EDID as the compositor reads it from a connector's `EDID`
//! property, through `atomos_compositor::monitor::edid::read`
//! (CONTRIBUTING.md 7: every parser boundary). What is checked: it reads or
//! refuses, never panics; the base block alone decides what is read, the
//! bytes after it only counted; the maker is three letters of the PNP
//! alphabet or `?`; a name and a serial text are printable ASCII of at most
//! the thirteen bytes a descriptor holds, without padding; a size is of
//! whole millimetres both ways; a timing's totals reach its picture.
=======
//! Verifies: R22.41. Technique: syntax. Oracle: invariant.
//!
//! A monitor's EDID as the compositor reads it from a connector's `EDID`
//! property, through `atomos_monitor::edid::read`
//! (CONTRIBUTING.md 7: every parser boundary). What is checked: it reads or
//! refuses, never panics; the base block alone decides what is read, the
//! bytes after it only counted; the maker is three letters of the PNP
//! alphabet or `?`; a name and a serial text are printable ASCII of at most
//! the thirteen bytes a descriptor holds, without padding; a size is of
//! whole millimetres both ways; a timing's totals reach its picture.
>>>>>>> caa90019f4
//!
//! Checksums: the one-byte sum to nought that ends EDID's base block.

<<<<<<< 0f483eae02
use atomos_hardware::edid::{BLOCK, DISPLAY_ID, Edid, read};
||||||| 9cf6fc58702b
use atomos_compositor::monitor::edid;
=======
use atomos_monitor::edid;
>>>>>>> caa90019f4

/// What a scrub leaves as it was: all that is read but the serials.
fn unscrubbed(edid: &Edid) -> impl PartialEq + std::fmt::Debug {
    (
        edid.manufacturer(),
        edid.product(),
        edid.product_name(),
        edid.size_millimetres(),
        edid.preferred(),
        edid.extensions(),
    )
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

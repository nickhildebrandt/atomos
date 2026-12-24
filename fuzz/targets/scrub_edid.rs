// SPDX-License-Identifier: Apache-2.0

//! A display's EDID as the hardware test harness's display capture reads
//! it (§7: every parser boundary; decision 0263's capture): read or
//! refused, never a panic; what reads scrubs to an EDID that reads again,
//! as long, its base block summing to nought, its serial nought and every
//! serial-number descriptor's text `0`; one with a `DisplayID` extension,
//! whose own serial is not read, is refused instead.
//!
//! Checksums: none: the base block's sum is not held to on reading.

use atomos_hardware_harness::capture::edid::{BLOCK, DISPLAY_ID, read};

/// One run: read the input as an EDID, and hold its scrubbed copy.
fn exercise(data: &[u8]) {
    let Ok(edid) = read(data) else {
        return;
    };
    let Ok(scrubbed) = edid.scrubbed() else {
        assert!(
            data.chunks(BLOCK)
                .skip(1)
                .any(|block| block[0] == DISPLAY_ID),
            "only a DisplayID extension is refused"
        );
        return;
    };
    assert_eq!(scrubbed.len(), data.len());
    assert_eq!(
        scrubbed[..BLOCK]
            .iter()
            .fold(0_u8, |sum, byte| sum.wrapping_add(*byte)),
        0
    );
    let again = read(&scrubbed).expect("a scrubbed EDID reads");
    assert_eq!(again.serial(), 0);
    assert!(again.serial_texts().iter().all(|text| text == "0"));
    assert_eq!(scrubbed[BLOCK..], data[BLOCK..]);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

// SPDX-License-Identifier: Apache-2.0

//! An ICC profile nobody vouches for -- a picture's `iCCP` chunk or APP2
//! segments, a PDF's `ICCBased` stream -- read by the one reader of ICC
//! profiles, `atomos-colour` (ci/formats.tsv; decisions 0247 and 0254;
//! CONTRIBUTING.md §7: every parser boundary), and a transform of it made and
//! applied as the decode helper and the display list make and apply them.
//! The first byte chooses the samples and the target, the rest is the
//! profile. What is checked, and nothing more:
//!
//! - the profile is read or refused, never a panic, and refused as large
//!   only past the bound;
//! - a profile read has a kind or none, and a transform of a kind is
//!   made or refused; one made takes a pixel of its layout and gives one,
//!   and refuses samples that are no whole pixel.
//!
//! Checksums: none: the profile ID, the MD5 of the profile its header may
//! carry, is read by moxcms and never checked.

use atomos_colour::{Layout, MOST_PROFILE_BYTES, Profile, Unusable};

/// The profiles a transform is made into.
fn targets() -> [Profile; 3] {
    [
        Profile::srgb(),
        Profile::display_p3(),
        Profile::rec2020_srgb_transfer(),
    ]
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&chosen, bytes)) = data.split_first() else {
        return;
    };
    let profile = match Profile::read(bytes) {
        Ok(profile) => profile,
        Err(Unusable::Large { bytes: size }) => {
            assert!(size > MOST_PROFILE_BYTES, "{size} bytes refused as large");
            return;
        }
        Err(_) => return,
    };
    let Some(kind) = profile.kind() else {
        return;
    };
    let from = kind.layout();
    let [srgb, p3, rec2020] = targets();
    let target = match chosen % 3 {
        0 => srgb,
        1 => p3,
        _ => rec2020,
    };
    let to = if chosen & 0x10 == 0 {
        Layout::Rgb
    } else {
        Layout::Rgba
    };
    let channels = from.channels();
    match chosen >> 6 {
        0 => {
            if let Ok(transform) = profile.transform_8bit(from, &target, to) {
                let pixel = vec![128_u8; channels];
                let mut out = vec![0; to.channels()];
                assert!(
                    transform.apply(&pixel, &mut out).is_ok(),
                    "{kind:?} into {to:?}"
                );
                if channels > 1 {
                    assert!(transform.apply(&pixel[1..], &mut out).is_err());
                }
            }
        }
        1 => {
            if let Ok(transform) = profile.transform_16bit(from, &target, to) {
                let pixel = vec![40_000_u16; channels];
                let mut out = vec![0; to.channels()];
                assert!(
                    transform.apply(&pixel, &mut out).is_ok(),
                    "{kind:?} into {to:?}"
                );
            }
        }
        _ => {
            if let Ok(transform) = profile.transform_f32(from, &target, to) {
                let pixel = vec![0.5_f32; channels];
                let mut out = vec![0.0; to.channels()];
                assert!(
                    transform.apply(&pixel, &mut out).is_ok(),
                    "{kind:?} into {to:?}"
                );
            }
        }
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
        eprintln!("read_icc_profile: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}

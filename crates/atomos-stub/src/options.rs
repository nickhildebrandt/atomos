// SPDX-License-Identifier: Apache-2.0

//! The profile a start asks for, read from the load options the stub was
//! started with: systemd-boot hands a profile's entry `@<n>` (the UAPI
//! Group's UKI specification; atomos Setup is `@1`, decision 0260), as
//! UCS-2 text, and nothing else of them is taken -- the command line is
//! the UKI's own `.cmdline` alone, whatever the load options say
//! (REQ-BOOT-276).
//!
//! The load options are whatever started the stub handed it: a boot
//! loader's text, a firmware's boot entry's optional data, or nothing.
//! They are read as a structure from firmware (fuzzed: `read_stub_options`):
//! UCS-2 code units, little-endian, up to a nought or their end; a first
//! word `@` and decimal digits names a profile, and anything else -- other
//! text, bytes that are no UCS-2, an odd length -- names none, profile
//! nought, the system's.

/// The most digits a profile's number is read with: a `u32`'s ten.
const DIGITS: usize = 10;

atomos_error::error! {
    /// Why load options name no profile that can be started.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// `@` and digits that are no `u32`.
        #[error("the load options ask for a profile past the largest number a profile has")]
        TooLarge,
    }
}

/// The profile `options`, the load options as handed, ask for.
///
/// # Errors
///
/// [`Error::TooLarge`] for `@` and a number past a `u32`: asked for, and
/// none the image can carry.
pub fn read(options: &[u8]) -> Result<u32, Error> {
    let (units, _) = options.as_chunks::<2>();
    let text = units
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .take_while(|unit| *unit != 0);
    let mut words = text.skip_while(|unit| *unit == u16::from(b' '));
    if words.next() != Some(u16::from(b'@')) {
        return Ok(0);
    }
    let mut number: u32 = 0;
    let mut digits = 0;
    for unit in words {
        let Some(digit) = char::from_u32(u32::from(unit)).and_then(|unit| unit.to_digit(10)) else {
            if unit == u16::from(b' ') {
                break;
            }
            return Ok(0);
        };
        digits += 1;
        if digits > DIGITS {
            return Err(Error::TooLarge);
        }
        number = number
            .checked_mul(10)
            .and_then(|number| number.checked_add(digit))
            .ok_or(Error::TooLarge)?;
    }
    Ok(if digits == 0 { 0 } else { number })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read};

    /// `text` as UCS-2, little-endian, as a loader hands it.
    fn ucs2(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// Verifies: REQ-BOOT-276. Technique: partition. Oracle: the UAPI
    /// Group's UKI specification -- `@<n>` names profile `n`; any other
    /// load options name none.
    #[test]
    fn a_profile_is_at_and_digits_and_anything_else_is_the_system_s() {
        assert_eq!(read(&ucs2("@1")), Ok(1));
        assert_eq!(read(&ucs2("@1\0")), Ok(1));
        assert_eq!(read(&ucs2("@12 quiet")), Ok(12));
        assert_eq!(read(&ucs2("  @3")), Ok(3));
        assert_eq!(read(&ucs2("@0")), Ok(0));
        assert_eq!(read(&ucs2("@4294967295")), Ok(u32::MAX));
        for none in ["", "@", "@x", "@1x", "quiet @1", "\0@1", "init=/bin/sh"] {
            assert_eq!(read(&ucs2(none)), Ok(0), "{none:?}");
        }
        // An odd byte at the end is no code unit, and is passed over.
        let mut odd = ucs2("@2");
        odd.push(0x41);
        assert_eq!(read(&odd), Ok(2));
        // A firmware entry's optional data of its own: no text at all.
        assert_eq!(read(&[0xff, 0xfe, 0x00, 0xd8]), Ok(0));
    }

    /// Verifies: REQ-BOOT-276. Technique: boundary. Oracle: a `u32`'s
    /// range -- one past it is asked for and refused, never wrapped into a
    /// profile the image carries.
    #[test]
    fn a_profile_past_a_u32_is_refused_never_wrapped() {
        assert_eq!(read(&ucs2("@4294967296")), Err(Error::TooLarge));
        assert_eq!(read(&ucs2("@00000000001")), Err(Error::TooLarge));
        assert_eq!(
            atomos_error::said(&Error::TooLarge),
            "the load options ask for a profile past the largest number a profile has"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-276. Technique: property. Oracle: invariant
        /// -- `@n` round-trips every `u32`, with or without what follows.
        #[test]
        fn every_number_written_is_the_profile_read(number: u32, rest in "( [a-z=]{0,8})?") {
            prop_assert_eq!(read(&ucs2(&format!("@{number}{rest}"))), Ok(number));
        }
    }
}

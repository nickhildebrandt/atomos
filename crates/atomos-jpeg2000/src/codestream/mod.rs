// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the planes as plain lists in the caller's reserved bytes (no SIMD
// padding), the scalar level shift and the guess of a raw codestream's
// colour space moved to the crate root are atomos's own.

//! A JPEG 2000 codestream (T.800 Annex A): its main header read, its
//! tiles decoded into one plane of samples for each component.

mod arithmetic;
mod bitplane;
mod component_transform;
mod decode;
pub(crate) mod header;
mod packet;
mod progression;
mod rectangle;
mod structure;
mod tag_tree;
mod tile;
mod wavelet;

use atomos_budget::Budget;

use crate::reader::CodestreamReader;
use crate::{Error, Settings};

pub(crate) use decode::{Planes, decode};
pub(crate) use header::Header;

/// A component's decoded samples, one `f32` each, in rows of the
/// decoded image's width.
#[derive(Debug)]
pub(crate) struct ComponentData {
    pub(crate) samples: Vec<f32>,
    pub(crate) bit_depth: u8,
    pub(crate) is_signed: bool,
}

impl ComponentData {
    /// Undoes the DC level shift of an unsigned component (T.800 G.1.2)
    /// and holds every sample to the component's range.
    pub(crate) fn level_shift_and_clamp(&mut self) {
        let half = power_of_two(i32::from(self.bit_depth) - 1);
        let (offset, low, high) = if self.is_signed {
            (0.0, -half, half - 1.0)
        } else {
            (half, 0.0, 2.0 * half - 1.0)
        };
        for sample in &mut self.samples {
            *sample = (*sample + offset).max(low).min(high);
        }
    }
}

/// 2 to the power `exponent`, for an exponent from -126 to 127: the
/// exponent field of an `f32` holds it exactly.
pub(crate) fn power_of_two(exponent: i32) -> f32 {
    let biased = u32::try_from(exponent.clamp(-126, 127) + 127).unwrap_or(127);
    f32::from_bits(biased << 23)
}

/// A codestream's main header and the bytes after it.
#[derive(Debug)]
pub(crate) struct Codestream<'a> {
    pub(crate) header: Header,
    pub(crate) data: &'a [u8],
}

/// Reads a codestream's SOC marker and main header.
pub(crate) fn read<'a>(
    stream: &'a [u8],
    settings: &Settings,
    budget: &Budget,
) -> Result<Codestream<'a>, Error> {
    let mut reader = CodestreamReader::new(stream);
    if reader.read_marker()? != header::markers::SOC {
        return Err(Error::MarkerExpected("SOC"));
    }
    let header = header::read_header(&mut reader, settings, budget)?;
    let data = reader.tail().unwrap_or_default();
    Ok(Codestream { header, data })
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::{ComponentData, decode, power_of_two, read};
    use crate::Settings;

    /// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
    /// (T.800 G.1.2: an unsigned component of precision P is shifted up by
    /// 2^(P-1) and held to 0 to 2^P - 1; a signed one is held to
    /// -2^(P-1) to 2^(P-1) - 1.)
    #[test]
    fn the_level_shift_moves_unsigned_samples_and_clamps_to_the_range() {
        let mut unsigned = ComponentData {
            samples: vec![-200.0, -128.0, 0.0, 127.0, 300.0],
            bit_depth: 8,
            is_signed: false,
        };
        unsigned.level_shift_and_clamp();
        assert_eq!(unsigned.samples, [0.0, 0.0, 128.0, 255.0, 255.0]);
        let mut signed = ComponentData {
            samples: vec![-9.0, 7.0, 8.0],
            bit_depth: 4,
            is_signed: true,
        };
        signed.level_shift_and_clamp();
        assert_eq!(signed.samples, [-8.0, 7.0, 7.0]);
        assert_eq!(power_of_two(-1), 0.5);
        assert_eq!(power_of_two(33), 8_589_934_592.0);
    }

    /// The planes of the fixture stream `name`, decoded at the full
    /// resolution.
    fn planes(name: &str) -> Vec<ComponentData> {
        let path = format!(
            "{}/tests/fixtures/streams/{name}.j2k",
            env!("CARGO_MANIFEST_DIR")
        );
        let data = std::fs::read(&path).expect("the fixture reads");
        let budget = Budget::new(Limits::UNLIMITED);
        let codestream = read(&data, &Settings::default(), &budget).expect("the header reads");
        decode(codestream.data, &codestream.header, &budget)
            .expect("the planes decode")
            .planes
    }

    /// Verifies: REQ-PDF-19. Technique: metamorphic. Oracle: relation.
    /// (Upstream's `check_signed`: the signed 16-bit stream's samples are
    /// the unsigned one's less 2^15, sample for sample.)
    #[test]
    #[expect(
        clippy::float_cmp,
        reason = "the samples are integers an f32 holds exactly; the relation is equality"
    )]
    fn signed_samples_are_the_unsigned_ones_less_half_their_range() {
        let signed = planes("codestream_signed_16");
        let unsigned = planes("codestream_precision_16");
        assert_eq!(signed.len(), unsigned.len());
        for (signed, unsigned) in signed.iter().zip(&unsigned) {
            assert!(signed.is_signed && !unsigned.is_signed);
            assert_eq!(signed.bit_depth, 16);
            assert!(
                signed
                    .samples
                    .iter()
                    .zip(&unsigned.samples)
                    .all(|(signed, unsigned)| *signed == unsigned - 32_768.0)
            );
        }
    }

    /// Verifies: REQ-PDF-19. Technique: boundary. Oracle: invariant.
    /// (Upstream's `check_in_range`: streams whose wavelet carries samples
    /// past their range give planes within it, unsigned and signed.)
    #[test]
    fn samples_carried_out_of_range_are_held_within_it() {
        for name in ["codestream_out_of_range", "codestream_out_of_range_signed"] {
            for plane in planes(name) {
                let half = power_of_two(i32::from(plane.bit_depth) - 1);
                let range = if plane.is_signed {
                    -half..=half - 1.0
                } else {
                    0.0..=2.0 * half - 1.0
                };
                assert!(
                    plane.samples.iter().all(|sample| range.contains(sample)),
                    "{name}"
                );
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `jp2::colr` and `jp2::icc` at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the profile borrowed from the file instead of
// copied, and the two files made one, are atomos's own.

//! The colour specification box (T.800 I.5.3.3, with the enumerated
//! colour spaces of T.801 Table M.25) and the colour space an ICC
//! profile's header names (ICC.1 7.2.6).

use crate::Error;
use crate::reader::CodestreamReader;

/// What a colour specification box says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ColourSpecification<'a> {
    Enumerated(EnumeratedColourSpace),
    /// An ICC profile, method 2 (restricted ICC).
    Icc(&'a [u8]),
    /// A method this decoder does not read (method 3, any ICC, and the
    /// vendor methods of T.801).
    Unknown,
}

/// The enumerated colour spaces of T.801 Table M.25 that a JP2 or JPX
/// file names; the decoder converts or names some, the rest are refused
/// where they are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnumeratedColourSpace {
    Cmyk,
    Ycck,
    CieLab(CieLab),
    Srgb,
    Greyscale,
    Sycc,
    EsRgb,
    RommRgb,
    /// One the decoder neither converts nor names: bi-level, YCbCr, Photo
    /// YCC, CMY, `CIEJab`, `YPbPr`, `esYCC`, `scRGB`.
    Other,
}

impl EnumeratedColourSpace {
    /// The colour space of `EnumCS` `value`; a `CIELab` space reads its
    /// parameters after it (T.801 M.11.7.4). None for a value Table M.25
    /// does not define.
    fn read(value: u32, reader: &mut CodestreamReader<'_>) -> Option<Self> {
        Some(match value {
            0 | 1 | 3 | 4 | 9 | 11 | 15 | 19 | 22..=26 => Self::Other,
            12 => Self::Cmyk,
            13 => Self::Ycck,
            14 => {
                let mut parameter = || reader.read_u32();
                let lab = CieLab {
                    range_l: parameter(),
                    offset_l: parameter(),
                    range_a: parameter(),
                    offset_a: parameter(),
                    range_b: parameter(),
                    offset_b: parameter(),
                };
                Self::CieLab(lab)
            }
            16 => Self::Srgb,
            17 => Self::Greyscale,
            18 => Self::Sycc,
            20 => Self::EsRgb,
            21 => Self::RommRgb,
            _ => return None,
        })
    }
}

/// The ranges and offsets of a `CIELab` colour space (T.801 M.11.7.4);
/// each missing where the box ends before it, and its default then used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CieLab {
    pub(crate) range_l: Option<u32>,
    pub(crate) offset_l: Option<u32>,
    pub(crate) range_a: Option<u32>,
    pub(crate) offset_a: Option<u32>,
    pub(crate) range_b: Option<u32>,
    pub(crate) offset_b: Option<u32>,
}

/// Reads a colour specification box: METH, PREC, APPROX and the method's
/// data.
pub(crate) fn read(data: &[u8]) -> Result<ColourSpecification<'_>, Error> {
    let mut reader = CodestreamReader::new(data);
    let method = reader.read_byte().ok_or(Error::BrokenBox)?;
    reader.read_bytes(2).ok_or(Error::BrokenBox)?;
    Ok(match method {
        1 => {
            let value = reader.read_u32().ok_or(Error::BrokenBox)?;
            ColourSpecification::Enumerated(
                EnumeratedColourSpace::read(value, &mut reader).ok_or(Error::BrokenBox)?,
            )
        }
        2 => ColourSpecification::Icc(reader.tail().unwrap_or_default()),
        _ => ColourSpecification::Unknown,
    })
}

/// The channels of the colour space an ICC profile's header names at
/// bytes 16 to 19 (ICC.1 Table 19); none where it names none of them.
pub(crate) fn icc_channels(profile: &[u8]) -> Option<u8> {
    let signature: [u8; 4] = profile.get(16..20)?.try_into().ok()?;
    match &signature {
        b"GRAY" | b"1CLR" => Some(1),
        b"XYZ " | b"Lab " | b"Luv " | b"YCbr" | b"Yxy " | b"LMS " | b"RGB " | b"HSV " | b"HLS "
        | b"CMY " | b"3CLR" => Some(3),
        b"CMYK" | b"4CLR" => Some(4),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::icc_channels;

    /// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
    /// (ICC.1 Table 19: the data colour space signatures and their
    /// channels; an unknown signature or a short header names none.)
    #[test]
    fn an_icc_header_names_the_channels_of_its_colour_space() {
        let profile = |signature: &[u8; 4]| {
            let mut bytes = vec![0; 16];
            bytes.extend(signature);
            bytes
        };
        for (signature, channels) in [
            (b"GRAY", Some(1)),
            (b"1CLR", Some(1)),
            (b"RGB ", Some(3)),
            (b"Lab ", Some(3)),
            (b"XYZ ", Some(3)),
            (b"Luv ", Some(3)),
            (b"YCbr", Some(3)),
            (b"Yxy ", Some(3)),
            (b"LMS ", Some(3)),
            (b"HSV ", Some(3)),
            (b"HLS ", Some(3)),
            (b"CMY ", Some(3)),
            (b"3CLR", Some(3)),
            (b"CMYK", Some(4)),
            (b"4CLR", Some(4)),
            (b"5CLR", None),
        ] {
            assert_eq!(icc_channels(&profile(signature)), channels);
        }
        assert_eq!(icc_channels(b"short"), None);
    }
}

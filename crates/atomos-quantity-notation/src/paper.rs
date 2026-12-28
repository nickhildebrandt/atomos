// SPDX-License-Identifier: Apache-2.0

//! Paper sizes: the one catalogue a scanner's page and a printer's media
//! take their sizes, their names and their dimensions from, keyed by PWG
//! 5101.1's self-describing names (`iso_a4_210x297mm`,
//! `na_letter_8.5x11in`), which IPP names a medium by; and the one reader
//! of such a name's size, which the print service reads a printer's
//! media by.
//!
//! The ISO sizes come first, from the smallest, then North America's and
//! the photographs'; each has the person's name of it ("A4", "US Letter")
//! and its dimensions in the unit of the locale's measurement system:
//! millimetres where it is metric, inches where it is the United States'.

use atomos_gettext::Message;

use crate::figure::{Rounding, in_unit};
use crate::{Measurement, Notation, symbols};

/// A size of paper of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Paper {
    /// Its self-describing name, PWG 5101.1 section 5.
    pub name: &'static str,
    /// The person's name of it.
    pub title: Message,
}

/// The context of a paper's name.
const PAPER: &str = "paper size";

/// The catalogue, in the order a person chooses from: ISO's A sizes from
/// the smallest, then North America's, then the photograph's.
pub const PAPERS: [Paper; 7] = [
    Paper {
        name: "iso_a6_105x148mm",
        title: Message::in_context(PAPER, "A6"),
    },
    Paper {
        name: "iso_a5_148x210mm",
        title: Message::in_context(PAPER, "A5"),
    },
    Paper {
        name: "iso_a4_210x297mm",
        title: Message::in_context(PAPER, "A4"),
    },
    Paper {
        name: "iso_a3_297x420mm",
        title: Message::in_context(PAPER, "A3"),
    },
    Paper {
        name: "na_letter_8.5x11in",
        title: Message::in_context(PAPER, "US Letter"),
    },
    Paper {
        name: "na_legal_8.5x14in",
        title: Message::in_context(PAPER, "US Legal"),
    },
    Paper {
        name: "na_index-4x6_4x6in",
        title: Message::in_context(PAPER, "10 \u{d7} 15 cm (4 \u{d7} 6 in)"),
    },
];

impl Paper {
    /// The paper of the catalogue whose self-describing name is `name`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        PAPERS.into_iter().find(|paper| paper.name == name)
    }

    /// Its width and height in hundredths of a millimetre.
    #[must_use]
    pub fn size(self) -> (u32, u32) {
        read(self.name).unwrap_or_default()
    }

    /// The person's name of it, in the person's language.
    #[must_use]
    pub fn titled(self, notation: &Notation<'_>) -> String {
        notation.translation.text(&self.title)
    }

    /// Its width and height in the unit of `measurement`: "210 × 297 mm",
    /// "8.5 × 11 in".
    #[must_use]
    pub fn dimensions(self, measurement: Measurement, notation: &Notation<'_>) -> String {
        let (width, height) = self.size();
        let (unit, symbol) = match measurement {
            Measurement::Metric => (100, symbols::MILLIMETRE),
            Measurement::UnitedStates => (2540, symbols::INCH),
        };
        let figure = |hundredths: u32| in_unit(hundredths.into(), unit, Rounding::Nearest);
        let both = atomos_gettext::filled(
            &notation.translation.text(&symbols::BY),
            &[
                figure(width).written(notation.numbers),
                figure(height).written(notation.numbers),
            ],
        );
        atomos_gettext::filled(
            &notation.translation.text(&symbols::QUANTITY),
            &[both, notation.translation.text(&symbol)],
        )
    }
}

/// The size, in hundredths of a millimetre, a medium's self-describing
/// name (PWG 5101.1 section 5) says: its last part, a width and a height
/// in millimetres or inches -- `iso_a4_210x297mm` is 21000 by 29700,
/// `na_letter_8.5x11in` 21590 by 27940; none where its last part is no
/// such size.
#[must_use]
pub fn read(name: &str) -> Option<(u32, u32)> {
    let size = name.rsplit('_').next()?;
    let (size, per_unit) = if let Some(size) = size.strip_suffix("mm") {
        (size, 100)
    } else {
        (size.strip_suffix("in")?, 2540)
    };
    let (width, height) = size.split_once('x')?;
    Some((hundredths(width, per_unit)?, hundredths(height, per_unit)?))
}

/// `decimal` -- at most five digits, and at most four after a point -- of
/// a unit of `per_unit` hundredths of a millimetre, in hundredths, rounded
/// to the nearest; none where it is not such a number, or no positive
/// size.
fn hundredths(decimal: &str, per_unit: u64) -> Option<u32> {
    let (whole, fraction) = decimal.split_once('.').unwrap_or((decimal, ""));
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if whole.is_empty()
        || whole.len() > 5
        || fraction.len() > 4
        || !digits(whole)
        || !digits(fraction)
    {
        return None;
    }
    let scale = 10_u64.pow(u32::try_from(fraction.len()).ok()?);
    let number: u64 = format!("{whole}{fraction}").parse().ok()?;
    let size = (number * per_unit + scale / 2) / scale;
    u32::try_from(size).ok().filter(|size| *size > 0)
}

/// The catalogue's messages: each paper's name.
pub(crate) fn messages() -> Vec<Message> {
    PAPERS.iter().map(|paper| paper.title).collect()
}

/// The note to translators of a paper's name.
pub(crate) fn note(message: &Message) -> Option<&'static str> {
    (message.context == Some(PAPER)).then_some(
        "The name of a size of paper, as a print dialog and a scanner offer it; ISO's A sizes keep their names.",
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{PAPERS, Paper, read};
    use crate::{Measurement, Notation};

    const ENGLISH: Notation<'static> = Notation::ENGLISH;

    /// Verifies: PWG 5101.1 section 5 (a medium's size read from its
    /// self-describing name, in hundredths of a millimetre, as
    /// `media-col`'s `media-size` holds it). Technique: equivalence
    /// partitioning and boundary value analysis. Oracle: the PWG's table
    /// of sizes for the named ones.
    #[test]
    fn a_self_describing_name_says_its_size_in_hundredths_of_a_millimetre() {
        assert_eq!(read("iso_a4_210x297mm"), Some((21000, 29700)));
        assert_eq!(read("na_letter_8.5x11in"), Some((21590, 27940)));
        assert_eq!(read("na_index-4x6_4x6in"), Some((10160, 15240)));
        assert_eq!(read("oe_a2plus_17x24in"), Some((43180, 60960)));
        assert_eq!(read("jpn_hagaki_100x148mm"), Some((10000, 14800)));
        assert_eq!(read("custom_x_0.0002x1in"), Some((1, 2540)));
        assert_eq!(read("custom_x_99999x1mm"), Some((9_999_900, 100)));
        for refused in [
            "",
            "a4",
            "iso_a4",
            "iso_a4_210x297",
            "iso_a4_210x297cm",
            "iso_a4_210-297mm",
            "iso_a4_x297mm",
            "iso_a4_210xmm",
            "iso_a4_210mm",
            "iso_a4_0x297mm",
            "iso_a4_210x0mm",
            "custom_x_0.0001x1in",
            "iso_a4_.5x297mm",
            "iso_a4_210.12345x297mm",
            "iso_a4_1.23456x1mm",
            "iso_a4_100000x1mm",
            "iso_a4_123456x1mm",
            "iso_a4_-210x297mm",
            "iso_a4_+1x1mm",
            "iso_a4_2a0x297mm",
            "iso_a4_210x2.9.7mm",
            "iso_a4_1.2.3x1mm",
        ] {
            assert_eq!(read(refused), None, "{refused}");
        }
    }

    #[test]
    fn the_catalogue_s_papers_are_named_and_sized() {
        let a4 = Paper::named("iso_a4_210x297mm").expect("A4 is in the catalogue");
        assert_eq!(a4.titled(&ENGLISH), "A4");
        assert_eq!(a4.size(), (21000, 29700));
        assert_eq!(Paper::named("iso_a0_841x1189mm"), None);
        for paper in PAPERS {
            let (width, height) = paper.size();
            assert!(width > 0 && height > width, "{}", paper.name);
        }
        // ISO's sizes first, from the smallest.
        let iso: Vec<u32> = PAPERS
            .iter()
            .filter(|paper| paper.name.starts_with("iso_"))
            .map(|paper| paper.size().0)
            .collect();
        assert_eq!(iso, [10500, 14800, 21000, 29700]);
        assert!(
            PAPERS[..4]
                .iter()
                .all(|paper| paper.name.starts_with("iso_"))
        );
    }

    #[test]
    fn dimensions_are_written_in_the_locale_s_measurement_system() {
        let a4 = PAPERS[2];
        let letter = PAPERS[4];
        assert_eq!(
            a4.dimensions(Measurement::Metric, &ENGLISH),
            "210 \u{d7} 297\u{a0}mm"
        );
        assert_eq!(
            letter.dimensions(Measurement::UnitedStates, &ENGLISH),
            "8.5 \u{d7} 11\u{a0}in"
        );
        assert_eq!(
            letter.dimensions(Measurement::Metric, &ENGLISH),
            "216 \u{d7} 279\u{a0}mm"
        );
        assert_eq!(
            a4.dimensions(Measurement::UnitedStates, &ENGLISH),
            "8.3 \u{d7} 11.7\u{a0}in"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Any name is read to a positive size or to none.
        #[test]
        fn any_name_is_read_to_a_positive_size_or_none(name in ".{0,40}") {
            if let Some((width, height)) = read(&name) {
                prop_assert!(width > 0 && height > 0, "{name}");
            }
        }

        /// Every size a name says is read: the size written into the
        /// name, scaled (PWG 5101.1 section 5).
        #[test]
        fn every_size_a_name_says_is_read(
            width in 1_u32..=99_999,
            height in 1_u32..=99_999,
            hundredths in 0_u32..100,
        ) {
            prop_assert_eq!(
                read(&format!("custom_any_{width}x{height}mm")),
                Some((width * 100, height * 100))
            );
            prop_assert_eq!(
                read(&format!("custom_any_{width}.{hundredths:02}x1in")),
                Some((width * 2540 + (hundredths * 254 + 5) / 10, 2540))
            );
        }
    }
}

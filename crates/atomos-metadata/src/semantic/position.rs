// SPDX-License-Identifier: Apache-2.0

//! A place as coordinates -- latitude, longitude and altitude -- and the
//! two forms the standards write them in: EXIF's `GPSLatitude`,
//! `GPSLongitude` and `GPSAltitude` with their references (CIPA
//! DC-008-2023, the GPS attribute section) and XMP's `GPSCoordinate` and
//! Rational of the EXIF schema for XMP (CIPA DC-010). An angle is held in
//! whole nanodegrees and an altitude in whole millimetres; each reader
//! rounds exactly to the nearest of them, a half away from zero, and
//! refuses what its form's grammar does not allow; each writer gives the
//! form back so that its reader gives the same value.
//!
//! **Exactness of the writers.** Of an angle of `n` nanodegrees EXIF
//! writes the whole degrees `d = n / 10^9`, the whole minutes
//! `m = 60 r / 10^9` of the rest `r = n mod 10^9`, and the seconds in
//! units of `10^-7` as `s = 60 q / 100` of the rest in nanominutes
//! `q = 60 r mod 10^9`. `q` is a multiple of 20, as `60 r` and `10^9` are,
//! so `s = 3 q / 5` is whole: no rounding. Read back,
//! `m / 60 + s / (3600 * 10^7)` degrees are `(m * 10^9 + q) / 60 = r`
//! nanodegrees exactly. XMP writes the minutes `60 r / 10^9` with eight
//! decimals, which hold `q / 10` exactly, `q` being a multiple of 10.

use std::fmt;

/// Nanodegrees in a degree.
const DEGREE: u64 = 1_000_000_000;

/// The widest latitude in nanodegrees, a pole.
const LATITUDE_LIMIT: i64 = 90_000_000_000;

/// The widest longitude in nanodegrees, the antimeridian.
const LONGITUDE_LIMIT: i64 = 180_000_000_000;

/// The denominator EXIF's seconds of arc are written with: tenths of a
/// microsecond, fine enough for a nanodegree (3.6 microseconds of arc).
const SECONDS_DENOMINATOR: u32 = 10_000_000;

/// The widest altitude in millimetres: what EXIF's RATIONAL of 32 bits
/// holds in millimetres.
const ALTITUDE_LIMIT: i64 = 4_294_967_295;

/// Millimetres in a metre, the denominator EXIF's altitude is written with.
const MILLIMETRES_PER_METRE: u32 = 1000;

/// The most decimals of a minute XMP's `GPSCoordinate` is read with.
const MINUTE_DECIMALS: usize = 18;

/// An angle of latitude or longitude in whole nanodegrees, north and east
/// positive; at most 180 degrees either way (a latitude at most 90).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Angle(i64);

impl Angle {
    /// The angle of `nanodegrees`, held to 180 degrees either way: a value
    /// past it is the nearest that is not.
    #[must_use]
    pub fn from_nanodegrees(nanodegrees: i64) -> Self {
        Self(nanodegrees.clamp(-LONGITUDE_LIMIT, LONGITUDE_LIMIT))
    }

    /// The angle in nanodegrees, north and east positive.
    #[must_use]
    pub fn nanodegrees(self) -> i64 {
        self.0
    }

    /// The angle of EXIF's `GPSLatitude` or `GPSLongitude`: three RATIONALs
    /// of degrees, minutes and seconds, any of them fractional, and the
    /// reference `N`, `S`, `E` or `W` (`GPSLatitudeRef`,
    /// `GPSLongitudeRef`) that says the axis and the side. `None` for
    /// another reference, another number of RATIONALs, a part that is no
    /// RATIONAL (a numerator or denominator outside 32 bits unsigned, a
    /// zero denominator), minutes or seconds of 60 or more, and an angle
    /// past 90 degrees for a latitude or 180 for a longitude.
    #[must_use]
    pub fn from_exif(reference: &str, fractions: &[(i64, i64)]) -> Option<Self> {
        let &[degrees, minutes, seconds] = fractions else {
            return None;
        };
        let (degrees, minutes, seconds) = (
            exif_rational(degrees)?,
            exif_rational(minutes)?,
            exif_rational(seconds)?,
        );
        if !below_sixty(minutes) || !below_sixty(seconds) {
            return None;
        }
        let nanodegrees = |(numerator, denominator): (u32, u32), unit: u128| {
            (
                u128::from(numerator) * u128::from(DEGREE),
                u128::from(denominator) * unit,
            )
        };
        let terms = [
            nanodegrees(degrees, 1),
            nanodegrees(minutes, 60),
            nanodegrees(seconds, 3600),
        ];
        Self::signed(reference, nearest_sum(terms))
    }

    /// The EXIF `GPSLatitudeRef` and `GPSLatitude` of this angle as a
    /// latitude: `N` or `S`, and whole degrees, whole minutes and seconds
    /// in units of `10^-7`, which read back as the same angle exactly.
    #[must_use]
    pub fn exif_latitude(self) -> (String, [(u32, u32); 3]) {
        self.exif("N", "S")
    }

    /// The EXIF `GPSLongitudeRef` and `GPSLongitude` of this angle as a
    /// longitude: `E` or `W`, and whole degrees, whole minutes and seconds
    /// in units of `10^-7`, which read back as the same angle exactly.
    #[must_use]
    pub fn exif_longitude(self) -> (String, [(u32, u32); 3]) {
        self.exif("E", "W")
    }

    /// The angle of XMP's `GPSCoordinate`: `DDD,MM,SSk` (whole degrees,
    /// minutes and seconds) or `DDD,MM.mmk` (whole degrees and decimal
    /// minutes), `k` one of `N`, `S`, `E` and `W`. Degrees are 1 to 3
    /// digits, minutes and seconds 1 or 2 and below 60, decimals 1 to 18.
    /// `None` for any other text and for an angle past 90 degrees for a
    /// latitude or 180 for a longitude.
    #[must_use]
    pub fn from_xmp(text: &str) -> Option<Self> {
        let (body, reference) = text.split_at_checked(text.len().checked_sub(1)?)?;
        let (degrees, minutes) = body.split_once(',')?;
        let degrees = u128::from(digits(degrees, 3)?);
        let magnitude = if let Some((minutes, seconds)) = minutes.split_once(',') {
            let minutes = u128::from(digits(minutes, 2)?);
            let seconds = u128::from(digits(seconds, 2)?);
            if minutes >= 60 || seconds >= 60 {
                return None;
            }
            let seconds = degrees * 3600 + minutes * 60 + seconds;
            nearest(seconds * u128::from(DEGREE), 3600)
        } else {
            let (minutes, decimals) = minutes.split_once('.')?;
            let minutes = u128::from(digits(minutes, 2)?);
            let fraction = u128::from(digits(decimals, MINUTE_DECIMALS)?);
            if minutes >= 60 {
                return None;
            }
            let scale = 10_u128.pow(u32::try_from(decimals.len()).ok()?);
            let scaled_minutes = (minutes * scale + fraction) * u128::from(DEGREE);
            degrees * u128::from(DEGREE) + nearest(scaled_minutes, 60 * scale)
        };
        Self::signed(reference, magnitude)
    }

    /// The XMP `GPSCoordinate` of this angle as a latitude,
    /// `DDD,MM.mmmmmmmmk` with `k` `N` or `S`: eight decimals of a minute,
    /// which read back as the same angle exactly.
    #[must_use]
    pub fn xmp_latitude(self) -> String {
        self.xmp('N', 'S')
    }

    /// The XMP `GPSCoordinate` of this angle as a longitude,
    /// `DDD,MM.mmmmmmmmk` with `k` `E` or `W`: eight decimals of a minute,
    /// which read back as the same angle exactly.
    #[must_use]
    pub fn xmp_longitude(self) -> String {
        self.xmp('E', 'W')
    }

    /// The angle of `magnitude` nanodegrees on the axis and side of
    /// `reference`, where it is within the axis's limit.
    fn signed(reference: &str, magnitude: u128) -> Option<Self> {
        let (limit, negative) = match reference {
            "N" => (LATITUDE_LIMIT, false),
            "S" => (LATITUDE_LIMIT, true),
            "E" => (LONGITUDE_LIMIT, false),
            "W" => (LONGITUDE_LIMIT, true),
            _ => return None,
        };
        let magnitude = i64::try_from(magnitude)
            .ok()
            .filter(|&magnitude| magnitude <= limit)?;
        Some(Self(if negative { -magnitude } else { magnitude }))
    }

    /// The whole degrees of the angle's magnitude and the rest in
    /// nanominutes.
    fn degrees_and_nanominutes(self) -> (u64, u64) {
        let magnitude = self.0.unsigned_abs();
        (magnitude / DEGREE, magnitude % DEGREE * 60)
    }

    /// The EXIF reference and RATIONALs, `positive` or `negative` by the
    /// side (see the module's proof of exactness).
    fn exif(self, positive: &str, negative: &str) -> (String, [(u32, u32); 3]) {
        let reference = if self.0 < 0 { negative } else { positive };
        let (degrees, nanominutes) = self.degrees_and_nanominutes();
        let minutes = nanominutes / DEGREE;
        let seconds = nanominutes % DEGREE * 60 / 100;
        let fractions = [
            (narrow(degrees), 1),
            (narrow(minutes), 1),
            (narrow(seconds), SECONDS_DENOMINATOR),
        ];
        (reference.to_owned(), fractions)
    }

    /// The XMP `GPSCoordinate`, `positive` or `negative` by the side (see
    /// the module's proof of exactness).
    fn xmp(self, positive: char, negative: char) -> String {
        let letter = if self.0 < 0 { negative } else { positive };
        let (degrees, nanominutes) = self.degrees_and_nanominutes();
        let minutes = nanominutes / DEGREE;
        let decimals = nanominutes % DEGREE / 10;
        format!("{degrees},{minutes:02}.{decimals:08}{letter}")
    }
}

/// A height in whole millimetres above sea level, negative below it; at
/// most what EXIF holds, 4,294,967.295 metres, either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Altitude(i64);

impl Altitude {
    /// The altitude of `millimetres`, held to 4,294,967.295 metres either
    /// way: a value past it is the nearest that is not.
    #[must_use]
    pub fn from_millimetres(millimetres: i64) -> Self {
        Self(millimetres.clamp(-ALTITUDE_LIMIT, ALTITUDE_LIMIT))
    }

    /// The altitude in millimetres, negative below sea level.
    #[must_use]
    pub fn millimetres(self) -> i64 {
        self.0
    }

    /// The altitude of EXIF's `GPSAltitudeRef` (0 above sea level, 1
    /// below) and `GPSAltitude` (a RATIONAL of metres). EXIF 3.0 adds the
    /// references 2 and 3 for a height above or below the reference
    /// ellipsoid; that is another height than above sea level, and they are
    /// refused until a property holds it. `None` too for any other
    /// reference, a part that is no RATIONAL (outside 32 bits unsigned, a
    /// zero denominator) and a height past 4,294,967.295 metres.
    #[must_use]
    pub fn from_exif(reference: u8, fraction: (i64, i64)) -> Option<Self> {
        let negative = match reference {
            0 => false,
            1 => true,
            _ => return None,
        };
        let (numerator, denominator) = exif_rational(fraction)?;
        let millimetres = u128::from(numerator) * u128::from(MILLIMETRES_PER_METRE);
        let magnitude = i64::try_from(nearest(millimetres, u128::from(denominator)))
            .ok()
            .filter(|&magnitude| magnitude <= ALTITUDE_LIMIT)?;
        Some(Self(if negative { -magnitude } else { magnitude }))
    }

    /// The EXIF `GPSAltitudeRef` and `GPSAltitude` of this altitude: 0
    /// above sea level or 1 below, and the millimetres over 1000.
    #[must_use]
    pub fn exif(self) -> (u8, (u32, u32)) {
        let reference = u8::from(self.0 < 0);
        (
            reference,
            (narrow(self.0.unsigned_abs()), MILLIMETRES_PER_METRE),
        )
    }

    /// The altitude of XMP's `GPSAltitudeRef` (`0` or `1`) and
    /// `GPSAltitude` (a Rational `n/d` of metres, each of 1 to 10 digits),
    /// as [`Altitude::from_exif`] reads them.
    #[must_use]
    pub fn from_xmp(reference: &str, rational: &str) -> Option<Self> {
        let reference = match reference {
            "0" => 0,
            "1" => 1,
            _ => return None,
        };
        let (numerator, denominator) = rational.split_once('/')?;
        let numerator = i64::try_from(digits(numerator, 10)?).ok()?;
        let denominator = i64::try_from(digits(denominator, 10)?).ok()?;
        Self::from_exif(reference, (numerator, denominator))
    }

    /// The XMP `GPSAltitudeRef` and `GPSAltitude` of this altitude: `0`
    /// above sea level or `1` below, and the millimetres over 1000.
    #[must_use]
    pub fn xmp(self) -> (String, String) {
        let (reference, (numerator, denominator)) = self.exif();
        (reference.to_string(), format!("{numerator}/{denominator}"))
    }
}

/// A place: its latitude and longitude, and its altitude where known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Position {
    /// The latitude, north positive, at most 90 degrees either way.
    pub latitude: Angle,
    /// The longitude, east positive.
    pub longitude: Angle,
    /// The height above sea level, where known.
    pub altitude: Option<Altitude>,
}

impl fmt::Display for Position {
    /// The text a person reads: decimal degrees to six places, south and
    /// west negative, as `52.520008, 13.404954`, and the altitude in metres
    /// where known, as ` at 34.5 m`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let latitude = decimal_degrees(self.latitude);
        let longitude = decimal_degrees(self.longitude);
        write!(formatter, "{latitude}, {longitude}")?;
        if let Some(altitude) = self.altitude {
            write!(formatter, " at {} m", metres(altitude))?;
        }
        Ok(())
    }
}

/// An angle in degrees to six decimals, the nearest microdegree, a half
/// away from zero; no sign where it rounds to zero.
fn decimal_degrees(angle: Angle) -> String {
    let microdegrees = (angle.0.unsigned_abs() + 500) / 1000;
    let sign = if angle.0 < 0 && microdegrees != 0 {
        "-"
    } else {
        ""
    };
    format!(
        "{sign}{}.{:06}",
        microdegrees / 1_000_000,
        microdegrees % 1_000_000
    )
}

/// An altitude in metres with as many decimals as its millimetres need.
fn metres(altitude: Altitude) -> String {
    let magnitude = altitude.0.unsigned_abs();
    let sign = if altitude.0 < 0 { "-" } else { "" };
    let whole = magnitude / 1000;
    let millimetres = magnitude % 1000;
    if millimetres == 0 {
        format!("{sign}{whole}")
    } else {
        let decimals = format!("{millimetres:03}");
        format!("{sign}{whole}.{}", decimals.trim_end_matches('0'))
    }
}

/// An EXIF RATIONAL: a numerator and a non-zero denominator, both of 32
/// bits unsigned.
fn exif_rational((numerator, denominator): (i64, i64)) -> Option<(u32, u32)> {
    let numerator = u32::try_from(numerator).ok()?;
    let denominator = u32::try_from(denominator)
        .ok()
        .filter(|&denominator| denominator != 0)?;
    Some((numerator, denominator))
}

/// Whether a RATIONAL of minutes or seconds is below 60.
fn below_sixty((numerator, denominator): (u32, u32)) -> bool {
    u64::from(numerator) < 60 * u64::from(denominator)
}

/// The nearest whole number to `numerator / denominator`, a half up.
/// `denominator` is not zero and both are below 2^120, so nothing
/// overflows.
fn nearest(numerator: u128, denominator: u128) -> u128 {
    (2 * numerator + denominator) / (2 * denominator)
}

/// The nearest whole number to the sum of three fractions, a half up,
/// exactly: their whole parts are summed and their remainders over the
/// product of the denominators. Each numerator is below 2^63 and the
/// denominators below 2^32, 2^38 and 2^44 (a RATIONAL's times 1, 60 and
/// 3600), so the product stays below 2^114 and the sum of the remainders
/// below 2^116: nothing overflows.
fn nearest_sum(terms: [(u128, u128); 3]) -> u128 {
    let mut whole = 0;
    let mut numerator = 0;
    let mut denominator = 1;
    for (term_numerator, term_denominator) in terms {
        whole += term_numerator / term_denominator;
        numerator = numerator * term_denominator + term_numerator % term_denominator * denominator;
        denominator *= term_denominator;
    }
    whole + nearest(numerator, denominator)
}

/// The value of 1 to `most` ASCII digits (`most` at most 19).
fn digits(text: &str, most: usize) -> Option<u64> {
    if text.is_empty() || text.len() > most || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.bytes().try_fold(0_u64, |value, digit| {
        value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
    })
}

/// A part of a written angle or altitude, which the limits keep within 32
/// bits.
fn narrow(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert, prop_assert_eq, prop_oneof, proptest};
    use proptest::strategy::Strategy;

    use super::{ALTITUDE_LIMIT, Altitude, Angle, LATITUDE_LIMIT, LONGITUDE_LIMIT, Position};

    /// The angle EXIF's reference and RATIONALs read as.
    fn read_exif((reference, fractions): (String, [(u32, u32); 3])) -> Option<Angle> {
        let wide = fractions
            .map(|(numerator, denominator)| (i64::from(numerator), i64::from(denominator)));
        Angle::from_exif(&reference, &wide)
    }

    /// The angle of `nanodegrees`, unclamped.
    fn angle(nanodegrees: i64) -> Angle {
        Angle(nanodegrees)
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn exif_degrees_minutes_and_seconds_read_as_their_decimal_degrees() {
        // 52 deg 31' 12.0288" = 52 + 31/60 + 12.0288/3600 = 52.520008 deg.
        let example = [(52, 1), (31, 1), (120_288, 10_000)];
        assert_eq!(Angle::from_exif("N", &example), Some(angle(52_520_008_000)));
        assert_eq!(
            Angle::from_exif("S", &example),
            Some(angle(-52_520_008_000))
        );
        // 13 deg 24.27' = 13 + 24.27/60 = 13.4045 deg.
        let decimal_minutes = [(13, 1), (2427, 100), (0, 1)];
        assert_eq!(
            Angle::from_exif("E", &decimal_minutes),
            Some(angle(13_404_500_000))
        );
        assert_eq!(
            Angle::from_exif("W", &decimal_minutes),
            Some(angle(-13_404_500_000))
        );
        let decimal_degrees = [(52_520_008, 1_000_000), (0, 1), (0, 1)];
        assert_eq!(
            Angle::from_exif("N", &decimal_degrees),
            Some(angle(52_520_008_000))
        );
    }

    /// Verifies: REQ-METADATA-15. Technique: boundary. Oracle: specification.
    #[test]
    fn exif_angles_round_to_the_nearest_nanodegree_a_half_up() {
        // 1.8e-6 seconds are 0.5 nanodegrees.
        let seconds = |numerator| Angle::from_exif("N", &[(0, 1), (0, 1), (numerator, 10_000_000)]);
        assert_eq!(seconds(17), Some(angle(0)));
        assert_eq!(seconds(18), Some(angle(1)));
        assert_eq!(seconds(19), Some(angle(1)));
        let third = Angle::from_exif("N", &[(1, 3), (0, 1), (0, 1)]);
        assert_eq!(third, Some(angle(333_333_333)));
        let two_thirds = Angle::from_exif("N", &[(2, 3), (0, 1), (0, 1)]);
        assert_eq!(two_thirds, Some(angle(666_666_667)));
        // A quarter nanodegree of degrees and a quarter of minutes: the
        // halves of their sum round up, where each alone rounds down.
        let quarters = [(1, 4_000_000_000), (15, 1_000_000_000), (0, 1)];
        assert_eq!(Angle::from_exif("N", &quarters), Some(angle(1)));
        let smallest = [(1, 4_294_967_295), (1, 4_294_967_295), (1, 4_294_967_295)];
        assert_eq!(Angle::from_exif("N", &smallest), Some(angle(0)));
    }

    /// Verifies: REQ-METADATA-15. Technique: boundary. Oracle: specification.
    #[test]
    fn exif_angles_outside_the_grammar_or_the_axis_are_refused() {
        let zero = [(0, 1), (0, 1), (0, 1)];
        for reference in ["X", "n", "NS", ""] {
            assert_eq!(Angle::from_exif(reference, &zero), None, "{reference:?}");
        }
        assert_eq!(Angle::from_exif("N", &[(0, 1), (0, 1)]), None);
        assert_eq!(
            Angle::from_exif("N", &[(0, 1), (0, 1), (0, 1), (0, 1)]),
            None
        );
        for refused in [
            [(1, 0), (0, 1), (0, 1)],
            [(0, 1), (0, 0), (0, 1)],
            [(0, 1), (0, 1), (0, 0)],
            [(-1, 1), (0, 1), (0, 1)],
            [(1, -1), (0, 1), (0, 1)],
            [(4_294_967_296, 1), (0, 1), (0, 1)],
            [(0, 1), (60, 1), (0, 1)],
            [(0, 1), (0, 1), (60, 1)],
            [(0, 1), (6_000, 100), (0, 1)],
            [(90, 1), (0, 1), (18, 10_000_000)],
            [(4_294_967_295, 1), (0, 1), (0, 1)],
        ] {
            assert_eq!(Angle::from_exif("N", &refused), None, "{refused:?}");
        }
        let pole = [(90, 1), (0, 1), (0, 1)];
        assert_eq!(Angle::from_exif("S", &pole), Some(angle(-LATITUDE_LIMIT)));
        // 59' 59.9999999" is 0.03 nanodegrees short of a whole degree.
        let almost = [(0, 1), (59, 1), (599_999_999, 10_000_000)];
        assert_eq!(Angle::from_exif("N", &almost), Some(angle(1_000_000_000)));
        let below = [(0, 1), (59, 1), (599_999_900, 10_000_000)];
        assert_eq!(Angle::from_exif("N", &below), Some(angle(999_999_997)));
        let east = [(91, 1), (0, 1), (0, 1)];
        assert_eq!(Angle::from_exif("E", &east), Some(angle(91_000_000_000)));
        let antimeridian = [(180, 1), (0, 1), (0, 1)];
        assert_eq!(
            Angle::from_exif("W", &antimeridian),
            Some(angle(-LONGITUDE_LIMIT))
        );
        let past = [(180, 1), (0, 1), (18, 10_000_000)];
        assert_eq!(Angle::from_exif("E", &past), None);
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn exif_angles_are_written_in_whole_degrees_minutes_and_fine_seconds() {
        let written = |reference: &str, degrees, minutes, seconds| {
            (
                reference.to_owned(),
                [(degrees, 1), (minutes, 1), (seconds, 10_000_000)],
            )
        };
        let berlin = angle(52_520_008_000).exif_latitude();
        assert_eq!(berlin, written("N", 52, 31, 120_288_000));
        // 13.404954 deg = 13 deg 24' 17.8344".
        let west = angle(-13_404_954_000).exif_longitude();
        assert_eq!(west, written("W", 13, 24, 178_344_000));
        assert_eq!(angle(0).exif_latitude(), written("N", 0, 0, 0));
        // A nanodegree is 3.6e-6 seconds.
        assert_eq!(angle(-1).exif_latitude(), written("S", 0, 0, 36));
        assert_eq!(
            angle(LONGITUDE_LIMIT).exif_longitude(),
            written("E", 180, 0, 0)
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: exhaustive. Oracle: relation.
    #[test]
    fn every_edge_angle_written_reads_back_as_itself() {
        // From zero, around a minute, a degree and the example, and up to
        // either pole and the antimeridian.
        let mut magnitudes: Vec<i64> = (0..20_000).collect();
        for centre in [16_666_667, 1_000_000_000, 52_520_008_000] {
            magnitudes.extend(centre - 10_000..=centre + 10_000);
        }
        for limit in [LATITUDE_LIMIT, LONGITUDE_LIMIT] {
            magnitudes.extend(limit - 20_000..=limit);
        }
        for magnitude in magnitudes {
            for nanodegrees in [magnitude, -magnitude] {
                let value = angle(nanodegrees);
                if magnitude <= LATITUDE_LIMIT {
                    assert_eq!(read_exif(value.exif_latitude()), Some(value));
                    assert_eq!(Angle::from_xmp(&value.xmp_latitude()), Some(value));
                }
                assert_eq!(read_exif(value.exif_longitude()), Some(value));
                assert_eq!(Angle::from_xmp(&value.xmp_longitude()), Some(value));
            }
        }
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn xmp_coordinates_read_in_both_forms() {
        assert_eq!(Angle::from_xmp("52,31.20048N"), Some(angle(52_520_008_000)));
        // 52 + 31/60 + 12/3600 = 52.52 deg.
        assert_eq!(Angle::from_xmp("52,31,12N"), Some(angle(52_520_000_000)));
        assert_eq!(
            Angle::from_xmp("13,24.29724W"),
            Some(angle(-13_404_954_000))
        );
        assert_eq!(Angle::from_xmp("052,5.5E"), Some(angle(52_091_666_667)));
        assert_eq!(Angle::from_xmp("90,0.0S"), Some(angle(-LATITUDE_LIMIT)));
        assert_eq!(
            Angle::from_xmp("180,00.00000000E"),
            Some(angle(LONGITUDE_LIMIT))
        );
        // One second is 277,777.78 nanodegrees.
        assert_eq!(Angle::from_xmp("0,0,1N"), Some(angle(277_778)));
        // 3e-8 minutes are 0.5 nanodegrees, 2e-8 a third.
        assert_eq!(Angle::from_xmp("0,0.00000003N"), Some(angle(1)));
        assert_eq!(Angle::from_xmp("0,0.00000002N"), Some(angle(0)));
        let finest = Angle::from_xmp("0,59.999999999999999999N");
        assert_eq!(finest, Some(angle(1_000_000_000)));
    }

    /// Verifies: REQ-METADATA-15. Technique: syntax. Oracle: specification.
    #[test]
    fn xmp_coordinates_outside_the_grammar_or_the_axis_are_refused() {
        for refused in [
            "",
            "N",
            "52N",
            "52,31N",
            "52,31.N",
            ",31.2N",
            "52,.2N",
            "52,,12N",
            "52,31,N",
            "52,60.0N",
            "52,31,60N",
            "52,123.0N",
            "52,31,123N",
            "1234,00.0E",
            "91,00.0N",
            "90,00.00000003N",
            "181,00.0E",
            "52,31.2X",
            "52,31.2n",
            "-52,31.2N",
            "+52,31.2N",
            "52,31.1234567890123456789N",
            "52,31.2\u{e4}",
            "52;31.2N",
            "52,31,12.5N",
            "52,31.2.3N",
            "52,31.2 N",
        ] {
            assert_eq!(Angle::from_xmp(refused), None, "{refused}");
        }
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn xmp_coordinates_are_written_with_eight_decimals_of_a_minute() {
        assert_eq!(angle(52_520_008_000).xmp_latitude(), "52,31.20048000N");
        assert_eq!(angle(-13_404_954_000).xmp_longitude(), "13,24.29724000W");
        // A nanodegree is 6e-8 minutes.
        assert_eq!(angle(-1).xmp_latitude(), "0,00.00000006S");
        assert_eq!(angle(LONGITUDE_LIMIT).xmp_longitude(), "180,00.00000000E");
    }

    /// Verifies: REQ-METADATA-15. Technique: boundary. Oracle: specification.
    #[test]
    fn exif_altitudes_read_to_the_nearest_millimetre() {
        assert_eq!(Altitude::from_exif(0, (345, 10)), Some(Altitude(34_500)));
        assert_eq!(Altitude::from_exif(1, (345, 10)), Some(Altitude(-34_500)));
        assert_eq!(Altitude::from_exif(0, (1, 3)), Some(Altitude(333)));
        assert_eq!(Altitude::from_exif(0, (2, 3)), Some(Altitude(667)));
        assert_eq!(Altitude::from_exif(0, (1, 2000)), Some(Altitude(1)));
        assert_eq!(Altitude::from_exif(0, (1, 2001)), Some(Altitude(0)));
        let highest = Altitude::from_exif(0, (4_294_967_295, 1000));
        assert_eq!(highest, Some(Altitude(ALTITUDE_LIMIT)));
        for (reference, fraction) in [
            (2, (1, 1)),
            (3, (1, 1)),
            (255, (1, 1)),
            (0, (1, 0)),
            (0, (-1, 1)),
            (0, (1, -1)),
            (0, (4_294_967_296, 1)),
            (0, (4_294_967_295, 1)),
            (0, (4_294_967_296, 1000)),
        ] {
            let read = Altitude::from_exif(reference, fraction);
            assert_eq!(read, None, "{reference} {fraction:?}");
        }
    }

    /// Verifies: REQ-METADATA-15. Technique: syntax. Oracle: specification.
    #[test]
    fn xmp_altitudes_read_as_their_exif_values() {
        assert_eq!(Altitude::from_xmp("0", "345/10"), Some(Altitude(34_500)));
        assert_eq!(Altitude::from_xmp("1", "345/10"), Some(Altitude(-34_500)));
        assert_eq!(Altitude::from_xmp("1", "0/1"), Some(Altitude(0)));
        for (reference, rational) in [
            ("2", "1/1"),
            ("", "1/1"),
            ("00", "1/1"),
            ("0", "345"),
            ("0", "a/1"),
            ("0", "/10"),
            ("0", "345/"),
            ("0", "-1/1"),
            ("0", "1/-1"),
            ("0", "12345678901/1"),
            ("0", "1/12345678901"),
            ("0", "1/0"),
            ("0", "1/2/3"),
        ] {
            let read = Altitude::from_xmp(reference, rational);
            assert_eq!(read, None, "{reference:?} {rational:?}");
        }
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn altitudes_are_written_in_millimetres_over_a_thousand() {
        assert_eq!(Altitude(-34_500).exif(), (1, (34_500, 1000)));
        assert_eq!(Altitude(34_500).exif(), (0, (34_500, 1000)));
        assert_eq!(Altitude(0).exif(), (0, (0, 1000)));
        assert_eq!(
            Altitude(-34_500).xmp(),
            ("1".to_owned(), "34500/1000".to_owned())
        );
        let highest = Altitude(ALTITUDE_LIMIT).xmp();
        assert_eq!(highest, ("0".to_owned(), "4294967295/1000".to_owned()));
    }

    /// Verifies: REQ-METADATA-15. Technique: boundary. Oracle: specification.
    #[test]
    fn constructed_values_are_held_within_their_limits() {
        assert_eq!(Angle::from_nanodegrees(5).nanodegrees(), 5);
        assert_eq!(
            Angle::from_nanodegrees(i64::MAX).nanodegrees(),
            LONGITUDE_LIMIT
        );
        assert_eq!(
            Angle::from_nanodegrees(i64::MIN).nanodegrees(),
            -LONGITUDE_LIMIT
        );
        assert_eq!(Altitude::from_millimetres(-5).millimetres(), -5);
        assert_eq!(
            Altitude::from_millimetres(i64::MAX).millimetres(),
            ALTITUDE_LIMIT
        );
        assert_eq!(
            Altitude::from_millimetres(i64::MIN).millimetres(),
            -ALTITUDE_LIMIT
        );
    }

    /// Verifies: REQ-METADATA-15. Technique: partition. Oracle: specification.
    #[test]
    fn a_position_reads_as_decimal_degrees_and_metres() {
        let place = |latitude, longitude, altitude: Option<i64>| {
            Position {
                latitude: angle(latitude),
                longitude: angle(longitude),
                altitude: altitude.map(Altitude),
            }
            .to_string()
        };
        assert_eq!(
            place(52_520_008_000, 13_404_954_000, None),
            "52.520008, 13.404954"
        );
        let high = place(52_520_008_000, 13_404_954_000, Some(34_500));
        assert_eq!(high, "52.520008, 13.404954 at 34.5 m");
        let south_west = place(-33_868_820_000, -151_209_296_000, Some(-2000));
        assert_eq!(south_west, "-33.868820, -151.209296 at -2 m");
        assert_eq!(place(499, -500, Some(5)), "0.000000, -0.000001 at 0.005 m");
        assert_eq!(
            place(-499, 1_234_567_891, Some(0)),
            "0.000000, 1.234568 at 0 m"
        );
        assert_eq!(place(0, 0, Some(-1_050)), "0.000000, 0.000000 at -1.05 m");
    }

    /// RATIONALs of every kind: EXIF's own and any pair.
    fn rationals() -> impl Strategy<Value = (i64, i64)> {
        prop_oneof![(0..=200_i64, 0..=200_i64), (any::<i64>(), any::<i64>())]
    }

    /// Any text, and text of the characters coordinates are made of.
    fn texts() -> impl Strategy<Value = String> {
        let characters = proptest::sample::select("0123456789,./NSEW".chars().collect::<Vec<_>>());
        prop_oneof![
            any::<String>(),
            proptest::collection::vec(characters, 0..24).prop_map(String::from_iter),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-METADATA-16. Technique: property. Oracle: relation.
        #[test]
        fn every_latitude_written_reads_back_as_itself(
            nanodegrees in -LATITUDE_LIMIT..=LATITUDE_LIMIT,
        ) {
            let value = angle(nanodegrees);
            prop_assert_eq!(read_exif(value.exif_latitude()), Some(value));
            prop_assert_eq!(Angle::from_xmp(&value.xmp_latitude()), Some(value));
        }

        /// Verifies: REQ-METADATA-16. Technique: property. Oracle: relation.
        #[test]
        fn every_longitude_written_reads_back_as_itself(
            nanodegrees in -LONGITUDE_LIMIT..=LONGITUDE_LIMIT,
        ) {
            let value = angle(nanodegrees);
            prop_assert_eq!(read_exif(value.exif_longitude()), Some(value));
            prop_assert_eq!(Angle::from_xmp(&value.xmp_longitude()), Some(value));
        }

        /// Verifies: REQ-METADATA-16. Technique: property. Oracle: relation.
        #[test]
        fn every_altitude_written_reads_back_as_itself(
            millimetres in -ALTITUDE_LIMIT..=ALTITUDE_LIMIT,
        ) {
            let value = Altitude(millimetres);
            let (reference, fraction) = value.exif();
            let wide = (i64::from(fraction.0), i64::from(fraction.1));
            prop_assert_eq!(Altitude::from_exif(reference, wide), Some(value));
            let (reference, rational) = value.xmp();
            prop_assert_eq!(Altitude::from_xmp(&reference, &rational), Some(value));
        }

        /// Verifies: REQ-METADATA-20. Technique: property. Oracle: invariant.
        #[test]
        fn any_input_reads_to_a_value_within_its_limit_or_a_refusal(
            reference in prop_oneof![
                proptest::sample::select(vec!["N", "S", "E", "W", "X"]).prop_map(str::to_owned),
                any::<String>(),
            ],
            fractions in proptest::collection::vec(rationals(), 0..5),
            text in texts(),
            altitude_reference in any::<u8>(),
            fraction in rationals(),
            rational in texts(),
        ) {
            let limit = if matches!(reference.as_str(), "N" | "S") { LATITUDE_LIMIT } else { LONGITUDE_LIMIT };
            if let Some(read) = Angle::from_exif(&reference, &fractions) {
                prop_assert!(read.nanodegrees().abs() <= limit);
            }
            if let Some(read) = Angle::from_xmp(&text) {
                prop_assert!(read.nanodegrees().abs() <= LONGITUDE_LIMIT);
            }
            if let Some(read) = Altitude::from_exif(altitude_reference, fraction) {
                prop_assert!(read.millimetres().abs() <= ALTITUDE_LIMIT);
            }
            if let Some(read) = Altitude::from_xmp(&text, &rational) {
                prop_assert!(read.millimetres().abs() <= ALTITUDE_LIMIT);
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! FIRST's Exploit Prediction Scoring System, as its daily file says it
//! (`https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, once
//! unpacked): for every CVE, the probability that it is exploited in the
//! next thirty days, and where that stands among every CVE's.
//!
//! A comment line names the model and the moment it scored --
//! `#model_version:v2026.06.15,score_date:2026-12-13T12:00:20Z` -- then a
//! header, `cve,epss,percentile`, then a line a CVE. Each number is a
//! decimal fraction of up to five places, read exactly as such, never
//! through a floating-point number: [`Likelihood`] keeps hundred-
//! thousandths.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::time::SystemTime;

/// One day's scores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scores {
    /// The model that scored them: `v2026.06.15`.
    pub model: String,
    /// When it scored them, as the file's `score_date` says: the moment its
    /// content is of.
    pub scored: SystemTime,
    /// Every CVE's, by the CVE.
    pub scores: BTreeMap<String, Likelihood>,
}

/// One CVE's score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Likelihood {
    /// The probability it is exploited within thirty days, in
    /// hundred-thousandths: 3324 for 0.03324.
    pub probability: u32,
    /// The share of every CVE's probability at or below it, the same way.
    pub percentile: u32,
}

/// How many hundred-thousandths make one.
pub const WHOLE: u32 = 100_000;

atomos_error::error! {
    /// Why the file does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The comment naming the model and its moment is missing, or names
        /// no moment RFC 3339 reads.
        #[error("EPSS's file does not begin with its model and its score date")]
        Model,
        /// The header is not `cve,epss,percentile`.
        #[error("EPSS's file has no header of cve, epss and percentile")]
        Header,
        /// A line that is not a CVE and two fractions from nought to one.
        #[error("EPSS's file's line {0} is not a CVE and two fractions from 0 to 1")]
        Line(usize),
        /// The file could not be read to its end: it does not unpack.
        #[error("EPSS's file could not be read: {0}")]
        Read(String),
    }
}

/// The scores `input` holds, read a line at a time as it streams in.
///
/// # Errors
///
/// [`Error`], for a file not of the form above, or one that could not be
/// read.
pub fn read(input: impl BufRead) -> Result<Scores, Error> {
    let mut lines = input
        .split(b'\n')
        .map(|line| line.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()));
    let mut next = || {
        lines
            .next()
            .transpose()
            .map_err(|error| Error::Read(atomos_error::said(&error)))
    };
    let first = next()?;
    let comment = first
        .as_deref()
        .and_then(|line| line.strip_prefix('#'))
        .ok_or(Error::Model)?;
    let said = |key: &str| {
        comment
            .split(',')
            .find_map(|pair| pair.strip_prefix(key)?.strip_prefix(':'))
            .map(|value| value.trim_end().to_owned())
            .ok_or(Error::Model)
    };
    let (model, date) = (said("model_version")?, said("score_date")?);
    let moment = crate::feeds::instant(&date).ok_or(Error::Model)?;
    if next()?.as_deref().map(str::trim_end) != Some("cve,epss,percentile") {
        return Err(Error::Header);
    }
    let mut scores = BTreeMap::new();
    let mut number = 2;
    while let Some(line) = next()? {
        number += 1;
        if line.trim().is_empty() {
            continue;
        }
        let refused = || Error::Line(number);
        let mut fields = line.trim_end().split(',');
        let (Some(cve), Some(probability), Some(percentile), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(refused());
        };
        if !cve.starts_with("CVE-") {
            return Err(refused());
        }
        let likelihood = Likelihood {
            probability: fraction(probability).ok_or_else(refused)?,
            percentile: fraction(percentile).ok_or_else(refused)?,
        };
        scores.insert(cve.to_owned(), likelihood);
    }
    Ok(Scores {
        model,
        scored: moment,
        scores,
    })
}

/// A decimal fraction from nought to one of up to five places, in
/// hundred-thousandths: `0.03324` is 3324, `1` and `1.0` are [`WHOLE`] --
/// or as FIRST's file writes the smallest, in scientific notation: `4e-05`
/// is 4. Read exactly: a fraction finer than five places is refused.
fn fraction(text: &str) -> Option<u32> {
    let (number, exponent) = match text.split_once(['e', 'E']) {
        Some((number, exponent)) => (number, exponent.parse::<i32>().ok()?),
        None => (text, 0),
    };
    let (whole, places) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(places.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    // The number is `digits` times ten to the power of `-scale`.
    let mut digits = format!("{whole}{places}")
        .trim_start_matches('0')
        .to_owned();
    let mut scale = i64::try_from(places.len()).ok()? - i64::from(exponent);
    while scale > 5 && digits.ends_with('0') {
        digits.pop();
        scale -= 1;
    }
    if digits.is_empty() {
        return Some(0);
    }
    // Finer than five places, or a million hundred-thousandths and more.
    if scale > 5 || digits.len() > 6 {
        return None;
    }
    let value = digits
        .parse::<u64>()
        .ok()?
        .checked_mul(10_u64.checked_pow(u32::try_from(5 - scale).ok()?)?)?;
    u32::try_from(value).ok().filter(|value| *value <= WHOLE)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use proptest::prelude::{any, proptest};

    use super::{Error, Likelihood, WHOLE, fraction, read};

    #[test]
    fn every_cves_score_is_read_exactly_with_the_model_that_made_it() {
        let scores = read(
            &b"#model_version:v2026.06.15,score_date:2026-12-13T12:00:20Z\n\
             cve,epss,percentile\n\
             CVE-1999-0001,0.03324,0.89233\n\
             CVE-2024-6387,0.1915,1.0\n\
             \n\
             CVE-2026-1,0,0.0\r\n"[..],
        )
        .expect("the file");
        assert_eq!(scores.model, "v2026.06.15");
        assert_eq!(
            scores.scored,
            UNIX_EPOCH + Duration::from_secs(1_797_163_220)
        );
        assert_eq!(
            scores.scores["CVE-1999-0001"],
            Likelihood {
                probability: 3324,
                percentile: 89233
            }
        );
        assert_eq!(scores.scores["CVE-2024-6387"].probability, 19150);
        assert_eq!(scores.scores["CVE-2024-6387"].percentile, WHOLE);
        assert_eq!(scores.scores["CVE-2026-1"].probability, 0);
    }

    #[test]
    fn a_file_not_of_its_form_is_refused_at_its_line() {
        let head = "#model_version:v1,score_date:2026-12-13T12:00:20Z\ncve,epss,percentile\n";
        for (text, refused) in [
            (String::new(), Error::Model),
            ("cve,epss,percentile\n".to_owned(), Error::Model),
            ("#score_date:d\n".to_owned(), Error::Model),
            ("#model_version:v1\n".to_owned(), Error::Model),
            // A score date that is no moment.
            ("#model_version:v1,score_date:d\n".to_owned(), Error::Model),
            (
                "#model_version:v1,score_date:2026-12-13T12:00:20Z\ncve,epss\n".to_owned(),
                Error::Header,
            ),
            (format!("{head}CVE-1,0.1\n"), Error::Line(3)),
            (format!("{head}CVE-1,0.1,0.2,0.3\n"), Error::Line(3)),
            (
                format!("{head}CVE-1,0.1,0.2\nGHSA-1,0.1,0.2\n"),
                Error::Line(4),
            ),
            (format!("{head}CVE-1,1.1,0.2\n"), Error::Line(3)),
            (format!("{head}CVE-1,0.1,x\n"), Error::Line(3)),
        ] {
            assert_eq!(read(text.as_bytes()), Err(refused.clone()), "{text:?}");
            assert_ne!(refused.to_string(), "");
        }
        // A file that stops reading -- a gzip stream cut short -- is said so.
        let broken = std::io::BufReader::new(Failing(head.as_bytes()));
        let refused = read(broken).expect_err("cut short");
        assert!(matches!(refused, Error::Read(_)), "{refused:?}");
        assert!(
            refused
                .to_string()
                .starts_with("EPSS's file could not be read: ")
        );
        for (text, value) in [
            ("1", Some(WHOLE)),
            ("1.00000", Some(WHOLE)),
            ("0.000001", None),
            ("2", None),
            ("0.-1", None),
            ("-0.1", None),
            ("1.00001", None),
            ("0.5", Some(50_000)),
            // FIRST's file writes its smallest so, line 206524 of 2026-12-13.
            ("4e-05", Some(4)),
            ("1.2E-04", Some(12)),
            ("1.", Some(WHOLE)),
            ("0.0000100e0", Some(1)),
            ("1e0", Some(WHOLE)),
            ("0e-99999", Some(0)),
            ("4e-06", None),
            ("1e1", None),
            ("1e30", None),
            ("1234567e-7", None),
            ("1e", None),
            ("e-05", None),
            (".5", None),
        ] {
            assert_eq!(fraction(text), value, "{text}");
        }
    }

    /// A reader of `.0` that fails once it is read out.
    struct Failing<'a>(&'a [u8]);

    impl std::io::Read for Failing<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::other("corrupt deflate stream"));
            }
            std::io::Read::read(&mut self.0, buffer)
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_never_panics(text in any::<String>()) {
            let _ = read(text.as_bytes());
        }

        #[test]
        fn every_fraction_of_five_places_is_read_as_its_hundred_thousandths(value in 0..=WHOLE) {
            let text = format!("{}.{:05}", value / WHOLE, value % WHOLE);
            proptest::prop_assert_eq!(fraction(&text), Some(value));
            // As Python's repr writes a float, which FIRST's file is: the
            // scientific notation below a ten-thousandth.
            let written = format!("{:e}", f64::from(value) / f64::from(WHOLE));
            proptest::prop_assert_eq!(fraction(&written), Some(value), "{}", written);
        }
    }
}

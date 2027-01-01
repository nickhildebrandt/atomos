// SPDX-License-Identifier: GPL-3.0-or-later

//! The notation an edit is written in, shared by the draft
//! ([`crate::draft`]) and the style file ([`crate::style`]): a header
//! line, then one line a parameter, its word and its value -- a number in
//! its shortest form that reads back to the same bits, or a curve's points
//! as `x,y` pairs. Only the parameters that are not neutral are written,
//! in the fixed order of [`Scalar::all`], the curves last.
//!
//! The text is the person's to read and anyone's to write, so `lines`
//! bounds it -- [`LONGEST`] bytes, UTF-8, its header -- and `read` each
//! value: a known word, a value of its form, in its range.

use std::fmt::Write as _;

use crate::curve::{self, Curve, Point};
use crate::edit::{self, Adjustments, Curves, Scalar};

/// The longest text read, in bytes.
pub const LONGEST: usize = 64 * 1024;

atomos_error::error! {
    /// Why bytes are not a draft or a style.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Error {
        /// Longer than [`LONGEST`].
        #[error("a text of {0} bytes is longer than {LONGEST}")]
        Length(usize),
        /// Not UTF-8.
        #[error("the text is not UTF-8")]
        Encoding,
        /// The first line is not the header.
        #[error("the text does not begin with its header")]
        Header,
        /// A line that is not a known word with a value of its form.
        #[error("line {0} is not a parameter")]
        Line(usize),
        /// A word written twice.
        #[error("line {0} repeats a parameter")]
        Repeated(usize),
        /// A curve's points are no curve.
        #[error("line {line} is no curve")]
        Curve {
            /// The line.
            line: usize,
            /// Why.
            #[source]
            source: curve::Error,
        },
        /// A style's name that is missing, or a built-in's word that is none,
        /// at a line.
        #[error("line {0} names no style")]
        Name(usize),
        /// The edit is out of its bounds.
        #[error("the edit is out of its bounds")]
        Edit(#[from] edit::Error),
    }
}

/// The lines of `input` after its first, which is `header`, each as its
/// number, its word and the rest.
///
/// # Errors
///
/// [`Error::Length`], [`Error::Encoding`] and [`Error::Header`] for a
/// text that is none of `header`'s; [`Error::Line`] at the first line
/// without a value.
pub(crate) fn lines<'a>(
    input: &'a [u8],
    header: &str,
) -> Result<Vec<(usize, &'a str, &'a str)>, Error> {
    if input.len() > LONGEST {
        return Err(Error::Length(input.len()));
    }
    let text = std::str::from_utf8(input).map_err(|_| Error::Encoding)?;
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return Err(Error::Header);
    }
    lines
        .enumerate()
        .map(|(place, line)| {
            let number = place + 2;
            let (word, value) = line.split_once(' ').ok_or(Error::Line(number))?;
            Ok((number, word, value))
        })
        .collect()
}

/// The lines of `adjustments`' parameters that are not neutral, each word
/// after `prefix`, added to `text`.
pub(crate) fn write(text: &mut String, prefix: &str, adjustments: &Adjustments) {
    for scalar in Scalar::all() {
        if let Some(value) = scalar.of_adjustments(adjustments)
            && value.to_bits() != scalar.neutral().to_bits()
        {
            let _ = writeln!(text, "{prefix}{} {value}", scalar.word());
        }
    }
    for (word, curve) in curves(&adjustments.curves) {
        if !curve.points().is_empty() {
            let _ = writeln!(text, "{prefix}{word} {}", points(curve.points()));
        }
    }
}

/// The words of the four curves.
const CURVES: [&str; 4] = ["curve-master", "curve-red", "curve-green", "curve-blue"];

/// The curves of `curves` with their words.
fn curves(curves: &Curves) -> [(&'static str, &Curve); 4] {
    let [master, red, green, blue] = CURVES;
    [
        (master, &curves.master),
        (red, &curves.red),
        (green, &curves.green),
        (blue, &curves.blue),
    ]
}

/// Points as `x,y` pairs, a space between.
pub(crate) fn points(points: &[Point]) -> String {
    points
        .iter()
        .map(|point| format!("{},{}", point.x, point.y))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `adjustments` with the parameter of the line `word value`, number
/// `line`, set.
///
/// # Errors
///
/// [`Error::Line`] for a word that is no adjustment's or a value not of
/// its form, [`Error::Curve`] for points that make no curve,
/// [`Error::Edit`] for a number out of its range.
pub(crate) fn read(
    word: &str,
    value: &str,
    line: usize,
    adjustments: &mut Adjustments,
) -> Result<(), Error> {
    let fields: Vec<&str> = value.split(' ').collect();
    if let Some(place) = CURVES.iter().position(|curve| *curve == word) {
        let points = pairs(&fields).ok_or(Error::Line(line))?;
        let curve = Curve::new(&points).map_err(|source| Error::Curve { line, source })?;
        let curves = &mut adjustments.curves;
        *[
            &mut curves.master,
            &mut curves.red,
            &mut curves.green,
            &mut curves.blue,
        ][place] = curve;
        return Ok(());
    }
    let scalar = Scalar::all()
        .into_iter()
        .find(|scalar| scalar.word() == word && scalar.of_adjustments(adjustments).is_some())
        .ok_or(Error::Line(line))?;
    let [number] = numbers(&fields).ok_or(Error::Line(line))?;
    scalar.set_in(adjustments, number)?;
    Ok(())
}

/// `N` finite numbers.
pub(crate) fn numbers<const N: usize>(fields: &[&str]) -> Option<[f32; N]> {
    let values: Vec<f32> = fields
        .iter()
        .map(|field| field.parse::<f32>().ok().filter(|value| value.is_finite()))
        .collect::<Option<_>>()?;
    values.try_into().ok()
}

/// Points written as `x,y`, at most a curve's.
pub(crate) fn pairs(fields: &[&str]) -> Option<Vec<Point>> {
    if fields.len() > curve::MOST_POINTS {
        return None;
    }
    fields
        .iter()
        .map(|field| {
            let (x, y) = field.split_once(',')?;
            let [x, y] = numbers(&[x, y])?;
            Some(Point { x, y })
        })
        .collect()
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The draft: a photo's edit kept between runs, until it is saved
//! (rulebook R22.13; the research's §7.3).
//!
//! An edit is parameters, so its draft is a few lines of text: a header,
//! what the photo was when the edit began -- its length and modification
//! time, so that a draft of a photo another program changed since is not
//! laid over the new pixels -- and one line per parameter that is not
//! neutral, its word and its value, in a fixed order. Numbers are written
//! in their shortest form that reads back to the same bits, so a draft
//! read again renders the same pixels. The words are [`Scalar::word`]'s,
//! which the project file will carry as attributes too.
//!
//! ```text
//! atomos-image-viewer draft
//! source-length 2481337
//! source-modified 1766300000 250000000
//! orientation 1
//! crop 0.1 0.05 0.8 0.9
//! exposure 0.7
//! curve-master 0,0 0.4,0.5 1,1
//! ```
//!
//! The file is the person's to read and anyone's to write, so [`read`]
//! bounds it: 64 KiB, UTF-8, each word once but `red-eye`, every value in
//! its range, and the whole edit checked.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::curve::{self, Curve, Point};
use crate::edit::{self, Circle, Crop, Edit, SQUARE, Scalar};
use crate::geometry::Orientation;

/// The first line of every draft.
pub const HEADER: &str = "atomos-image-viewer draft";

/// The longest draft read, in bytes.
pub const LONGEST: usize = 64 * 1024;

/// What a draft says the photo was when its edit began.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Identity {
    /// The file's length in bytes.
    pub length: u64,
    /// The file's modification time, seconds since the epoch.
    pub seconds: i64,
    /// The modification time's nanoseconds, below a billion.
    pub nanoseconds: u32,
}

/// A draft: the photo it belongs to and its edit.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Draft {
    /// What the photo was.
    pub identity: Identity,
    /// The edit.
    pub edit: Edit,
}

/// Why bytes are not a draft.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    /// Longer than [`LONGEST`].
    #[error("a draft of {0} bytes is longer than {LONGEST}")]
    Length(usize),
    /// Not UTF-8.
    #[error("a draft is not UTF-8 text")]
    Encoding,
    /// The first line is not [`HEADER`].
    #[error("the draft does not begin with its header")]
    Header,
    /// A line that is not a known word with a value of its form.
    #[error("line {0} of the draft is not a parameter")]
    Line(usize),
    /// A word written twice.
    #[error("line {0} of the draft repeats a parameter")]
    Repeated(usize),
    /// A curve's points are no curve.
    #[error("line {line} of the draft is no curve")]
    Curve {
        /// The line.
        line: usize,
        /// Why.
        #[source]
        source: curve::Error,
    },
    /// The edit is out of its bounds.
    #[error("the draft's edit is out of its bounds")]
    Edit(#[from] edit::Error),
}

impl Draft {
    /// The draft as the bytes of its file.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let edit = &self.edit;
        let mut text = format!(
            "{HEADER}\nsource-length {}\nsource-modified {} {}\n",
            self.identity.length, self.identity.seconds, self.identity.nanoseconds
        );
        let framing = &edit.framing;
        if framing.orientation != Orientation::UPRIGHT {
            let _ = writeln!(
                text,
                "orientation {}{}",
                framing.orientation.quarter_turns(),
                if framing.orientation.mirrored() {
                    " mirrored"
                } else {
                    ""
                }
            );
        }
        if framing.perspective != SQUARE {
            let _ = writeln!(text, "perspective {}", points(&framing.perspective));
        }
        if let Some(crop) = framing.crop {
            let _ = writeln!(
                text,
                "crop {} {} {} {}",
                crop.x, crop.y, crop.width, crop.height
            );
        }
        if let Some((width, height)) = framing.size {
            let _ = writeln!(text, "size {width} {height}");
        }
        for circle in &edit.red_eye {
            let _ = writeln!(text, "red-eye {} {} {}", circle.x, circle.y, circle.radius);
        }
        for scalar in Scalar::all() {
            let value = scalar.of(edit);
            if value.to_bits() != scalar.neutral().to_bits() {
                let _ = writeln!(text, "{} {value}", scalar.word());
            }
        }
        for (word, curve) in curves(edit) {
            if !curve.points().is_empty() {
                let _ = writeln!(text, "{word} {}", points(curve.points()));
            }
        }
        text.into_bytes()
    }
}

/// The curves of `edit` with their words.
fn curves(edit: &Edit) -> [(&'static str, &Curve); 4] {
    [
        ("curve-master", &edit.curves.master),
        ("curve-red", &edit.curves.red),
        ("curve-green", &edit.curves.green),
        ("curve-blue", &edit.curves.blue),
    ]
}

/// Points as `x,y` pairs, a space between.
fn points(points: &[Point]) -> String {
    points
        .iter()
        .map(|point| format!("{},{}", point.x, point.y))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The draft `input` holds.
///
/// # Errors
///
/// The first thing that makes it no draft: its length, its encoding, its
/// header, a line, a repeated word, a curve, or the edit's bounds.
pub fn read(input: &[u8]) -> Result<Draft, Error> {
    if input.len() > LONGEST {
        return Err(Error::Length(input.len()));
    }
    let text = std::str::from_utf8(input).map_err(|_| Error::Encoding)?;
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err(Error::Header);
    }
    let mut draft = Draft::default();
    let mut seen = BTreeSet::new();
    let scalars = Scalar::all();
    for (place, line) in lines.enumerate() {
        let number = place + 2;
        let (word, value) = line.split_once(' ').ok_or(Error::Line(number))?;
        if word != "red-eye" && !seen.insert(word) {
            return Err(Error::Repeated(number));
        }
        let fields: Vec<&str> = value.split(' ').collect();
        let malformed = Error::Line(number);
        match word {
            "source-length" => {
                draft.identity.length = value.parse().map_err(|_| malformed)?;
            }
            "source-modified" => {
                let [seconds, nanoseconds] = fields[..] else {
                    return Err(malformed);
                };
                draft.identity.seconds = seconds.parse().map_err(|_| malformed.clone())?;
                draft.identity.nanoseconds = nanoseconds
                    .parse()
                    .ok()
                    .filter(|nanoseconds| *nanoseconds < 1_000_000_000)
                    .ok_or(malformed)?;
            }
            "orientation" => {
                draft.edit.framing.orientation = match fields[..] {
                    [turns] => Orientation::new(quarter_turns(turns).ok_or(malformed)?, false),
                    [turns, "mirrored"] => {
                        Orientation::new(quarter_turns(turns).ok_or(malformed)?, true)
                    }
                    _ => return Err(malformed),
                };
            }
            "perspective" => {
                let corners = pairs(&fields).ok_or(malformed.clone())?;
                draft.edit.framing.perspective = corners.try_into().map_err(|_| malformed)?;
            }
            "crop" => {
                let [x, y, width, height] = numbers(&fields).ok_or(malformed)?;
                draft.edit.framing.crop = Some(Crop {
                    x,
                    y,
                    width,
                    height,
                });
            }
            "size" => {
                let [width, height] = fields[..] else {
                    return Err(malformed);
                };
                draft.edit.framing.size = Some((
                    width.parse().map_err(|_| malformed.clone())?,
                    height.parse().map_err(|_| malformed)?,
                ));
            }
            "red-eye" => {
                if draft.edit.red_eye.len() == edit::MOST_CIRCLES {
                    return Err(Error::Edit(edit::Error::Circle(edit::MOST_CIRCLES)));
                }
                let [x, y, radius] = numbers(&fields).ok_or(malformed)?;
                draft.edit.red_eye.push(Circle { x, y, radius });
            }
            "curve-master" | "curve-red" | "curve-green" | "curve-blue" => {
                let points = pairs(&fields).ok_or(malformed)?;
                let curve = Curve::new(&points).map_err(|source| Error::Curve {
                    line: number,
                    source,
                })?;
                let curves = &mut draft.edit.curves;
                *match word {
                    "curve-master" => &mut curves.master,
                    "curve-red" => &mut curves.red,
                    "curve-green" => &mut curves.green,
                    _ => &mut curves.blue,
                } = curve;
            }
            _ => {
                let scalar = scalars
                    .iter()
                    .find(|scalar| scalar.word() == word)
                    .ok_or(malformed.clone())?;
                let [number] = numbers(&fields).ok_or(malformed)?;
                scalar.set(&mut draft.edit, number)?;
            }
        }
    }
    draft.edit.check()?;
    Ok(draft)
}

/// A count of quarter turns, 0 to 3.
fn quarter_turns(text: &str) -> Option<u8> {
    text.parse().ok().filter(|turns| *turns < 4)
}

/// `N` finite numbers.
fn numbers<const N: usize>(fields: &[&str]) -> Option<[f32; N]> {
    let values: Vec<f32> = fields
        .iter()
        .map(|field| field.parse::<f32>().ok().filter(|value| value.is_finite()))
        .collect::<Option<_>>()?;
    values.try_into().ok()
}

/// Points written as `x,y`, at most a curve's.
fn pairs(fields: &[&str]) -> Option<Vec<Point>> {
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

#[cfg(test)]
mod tests {
    use super::{Draft, Error, HEADER, Identity, LONGEST, read};
    use crate::curve::{Curve, Point};
    use crate::edit::{self, Circle, Crop, Edit};
    use crate::geometry::Orientation;

    fn edited() -> Edit {
        let mut edit = Edit::default();
        edit.framing.orientation = Orientation::new(3, true);
        edit.framing.perspective[0] = Point { x: 0.1, y: 0.05 };
        edit.framing.straighten = -2.5;
        edit.framing.crop = Some(Crop {
            x: 0.1,
            y: 0.2,
            width: 0.5,
            height: 0.6,
        });
        edit.framing.size = Some((640, 480));
        edit.red_eye = vec![
            Circle {
                x: 0.4,
                y: 0.3,
                radius: 0.01,
            },
            Circle {
                x: 0.6,
                y: 0.3,
                radius: 0.012,
            },
        ];
        edit.light.exposure = 0.7;
        edit.mix[4].hue = -0.25;
        edit.curves.master = Curve::new(&[
            Point { x: 0.0, y: 0.0 },
            Point { x: 0.4, y: 0.5 },
            Point { x: 1.0, y: 1.0 },
        ])
        .expect("a curve");
        edit.curves.blue = Curve::new(&[Point { x: 0.5, y: 0.4 }]).expect("a curve");
        edit.curves.red = Curve::new(&[Point { x: 0.2, y: 0.3 }]).expect("a curve");
        edit.curves.green = Curve::new(&[Point { x: 0.7, y: 0.6 }]).expect("a curve");
        edit
    }

    #[test]
    fn a_draft_is_read_back_as_it_was_written() {
        let draft = Draft {
            identity: Identity {
                length: 2_481_337,
                seconds: 1_766_300_000,
                nanoseconds: 250_000_000,
            },
            edit: edited(),
        };
        assert_eq!(read(&draft.bytes()), Ok(draft));
        let plain = Draft::default();
        assert_eq!(read(&plain.bytes()), Ok(plain));
    }

    #[test]
    fn a_turned_draft_without_a_mirror_reads_back() {
        let mut draft = Draft::default();
        draft.edit.framing.orientation = Orientation::new(2, false);
        let text = String::from_utf8(draft.bytes()).expect("text");
        assert!(text.contains("orientation 2\n"));
        assert_eq!(read(text.as_bytes()), Ok(draft));
    }

    fn line(text: &str) -> Result<Draft, Error> {
        read(format!("{HEADER}\n{text}\n").as_bytes())
    }

    #[test]
    fn a_draft_refuses_what_is_no_draft() {
        assert_eq!(
            read(&vec![b' '; LONGEST + 1]),
            Err(Error::Length(LONGEST + 1))
        );
        assert_eq!(read(&[0xff]), Err(Error::Encoding));
        assert_eq!(read(b"something else\n"), Err(Error::Header));
        for malformed in [
            "exposure",
            "unknown 1",
            "exposure one",
            "exposure 1 2",
            "exposure inf",
            "source-length -1",
            "source-modified 1",
            "source-modified x 1",
            "source-modified 1 1000000000",
            "orientation 4",
            "orientation x mirrored",
            "orientation 1 upside",
            "perspective 0,0 1,0 1,1",
            "perspective 0,0 1,0 1,1 0",
            "crop 0 0 1",
            "size 10",
            "size x 10",
            "size 10 x",
            "red-eye 0.5 0.5",
            "curve-red 0,0 0.1,0.1 0.2,0.2 0.3,0.3 0.4,0.4 0.5,0.5 0.6,0.6 0.7,0.7 0.8,0.8",
        ] {
            assert_eq!(line(malformed), Err(Error::Line(2)), "{malformed}");
        }
        assert_eq!(line("exposure 1\nexposure 2"), Err(Error::Repeated(3)));
        assert!(matches!(
            line("curve-green 0.5,0.5 0.4,0.6"),
            Err(Error::Curve { line: 2, .. })
        ));
        assert!(matches!(line("exposure 9"), Err(Error::Edit(_))));
        assert_eq!(
            line("crop 0.5 0 0.9 1"),
            Err(Error::Edit(edit::Error::Crop))
        );
        let many = "red-eye 0.5 0.5 0.01\n".repeat(65);
        assert_eq!(
            read(format!("{HEADER}\n{many}").as_bytes()),
            Err(Error::Edit(edit::Error::Circle(64)))
        );
    }
}

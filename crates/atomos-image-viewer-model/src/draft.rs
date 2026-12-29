// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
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
//! A style laid over the edit is written whole, after the edit's own
//! adjustments: its name, its adjustments and its intensity, each word
//! after `style-` (the notation of [`crate::style`]), so that a draft
//! renders the same pixels whatever becomes of the style it was made with.
//!
//! No code keeps it yet: the Image Viewer has no window, and so writes no
//! draft. Its window, once built, is to keep it as a part of its draft in
//! the one store of unsaved work of every app (`atomos-drafts`,
//! D-20261224-1434-7); until then the move waits in roadmap row M22.384.
//!
//! The file is the person's to read and anyone's to write, so [`read`]
//! bounds it: [`crate::notation::LONGEST`] bytes, UTF-8, each word once
//! but `red-eye`, every value in its range, and the whole edit checked.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_metadata::Orientation;

use crate::edit::{self, Circle, Crop, Edit, SQUARE, Scalar};
use crate::notation::{self, Error, numbers, pairs, points};
use crate::style::{self, Applied};

/// The first line of every draft.
pub const HEADER: &str = "atomos-image-viewer draft";

/// The prefix of a laid-over style's words.
const STYLE: &str = "style-";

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
        if framing.straighten.to_bits() != Scalar::Straighten.neutral().to_bits() {
            let _ = writeln!(text, "{} {}", Scalar::Straighten.word(), framing.straighten);
        }
        notation::write(&mut text, "", &edit.adjustments);
        if let Some(applied) = &edit.style {
            applied.style.write(&mut text, STYLE);
            let _ = writeln!(text, "{STYLE}{} {}", Applied::INTENSITY, applied.intensity);
        }
        text.into_bytes()
    }
}

/// The draft `input` holds.
///
/// # Errors
///
/// The first thing that makes it no draft: its length, its encoding, its
/// header, a line, a repeated word, a curve, a style without a name, or
/// the edit's bounds.
pub fn read(input: &[u8]) -> Result<Draft, Error> {
    let mut draft = Draft::default();
    let mut seen = BTreeSet::new();
    // The style's lines, and the number of its first.
    let mut style: Option<(usize, style::Reading)> = None;
    let mut intensity = None;
    for (number, word, value) in notation::lines(input, HEADER)? {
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
            "straighten" => {
                let [degrees] = numbers(&fields).ok_or(malformed)?;
                Scalar::Straighten.set(&mut draft.edit, degrees)?;
            }
            "style-intensity" => {
                let [value] = numbers(&fields).ok_or(malformed)?;
                intensity = Some((number, value));
            }
            _ => match word.strip_prefix(STYLE) {
                Some(word) => style
                    .get_or_insert_with(|| (number, style::Reading::default()))
                    .1
                    .line(word, value, number)?,
                None => notation::read(word, value, number, &mut draft.edit.adjustments)?,
            },
        }
    }
    draft.edit.style = match (style, intensity) {
        (Some((first, reading)), intensity) => Some(Applied {
            style: reading.style(first)?,
            intensity: intensity.map_or(1.0, |(_, value)| value),
        }),
        (None, Some((number, _))) => return Err(Error::Name(number)),
        (None, None) => None,
    };
    draft.edit.check()?;
    Ok(draft)
}

/// A count of quarter turns, 0 to 3.
fn quarter_turns(text: &str) -> Option<u8> {
    text.parse().ok().filter(|turns| *turns < 4)
}

#[cfg(test)]
mod tests {
    use atomos_metadata::Orientation;

    use super::{Draft, HEADER, Identity, read};
    use crate::curve::{Curve, Point};
    use crate::edit::{self, Circle, Crop, Edit};
    use crate::notation::{Error, LONGEST};
    use crate::style::{Applied, Builtin, Name, Style};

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
        edit.adjustments.light.exposure = 0.7;
        edit.adjustments.mix[4].hue = -0.25;
        edit.adjustments.curves.master = Curve::new(&[
            Point { x: 0.0, y: 0.0 },
            Point { x: 0.4, y: 0.5 },
            Point { x: 1.0, y: 1.0 },
        ])
        .expect("a curve");
        edit.adjustments.curves.blue = Curve::new(&[Point { x: 0.5, y: 0.4 }]).expect("a curve");
        edit.adjustments.curves.red = Curve::new(&[Point { x: 0.2, y: 0.3 }]).expect("a curve");
        edit.adjustments.curves.green = Curve::new(&[Point { x: 0.7, y: 0.6 }]).expect("a curve");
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

    #[test]
    fn a_draft_keeps_the_style_laid_over_its_edit_whole() {
        let mut style = Builtin::Matte.style();
        style.adjustments.light.exposure = 0.25;
        let mut draft = Draft {
            identity: Identity::default(),
            edit: edited(),
        };
        draft.edit.adjustments.auto = 0.6;
        draft.edit.style = Some(Applied {
            style,
            intensity: 0.4,
        });
        let text = String::from_utf8(draft.bytes()).expect("text");
        assert!(text.contains("\nauto 0.6\n"), "{text}");
        assert!(text.contains("\nstyle-builtin matte\n"), "{text}");
        assert!(text.contains("\nstyle-exposure 0.25\n"), "{text}");
        assert!(
            text.contains("\nstyle-curve-master 0,0.08 0.5,0.52 1,0.95\n"),
            "{text}"
        );
        assert!(text.ends_with("\nstyle-intensity 0.4\n"), "{text}");
        assert_eq!(read(text.as_bytes()), Ok(draft.clone()));
        let own = Applied::whole(Style::own("Harbour at dusk", &draft.edit.adjustments));
        draft.edit.style = Some(own);
        assert_eq!(read(&draft.bytes()), Ok(draft));
    }

    #[test]
    fn a_style_s_lines_are_read_as_its_file_s() {
        assert_eq!(
            line("style-intensity 0.5"),
            Err(Error::Name(2)),
            "an intensity without a style"
        );
        assert_eq!(line("style-exposure 0.5"), Err(Error::Name(2)));
        assert_eq!(
            line("style-exposure 0.5\nexposure 1\nstyle-vibrance 0.2"),
            Err(Error::Name(2)),
            "a style without a name, at its first line"
        );
        assert_eq!(line("style-name A\nstyle-name B"), Err(Error::Repeated(3)));
        assert_eq!(
            line("style-name A\nstyle-straighten 1"),
            Err(Error::Line(3))
        );
        assert!(matches!(
            line("style-name A\nstyle-intensity 2"),
            Err(Error::Edit(edit::Error::Range {
                word: "intensity",
                ..
            }))
        ));
        assert_eq!(line("style-intensity x"), Err(Error::Line(2)));
        // A built-in's word names the style; its adjustments are the
        // draft's lines, written whole, not the built-in's of today.
        let named = line("style-builtin noir").expect("a draft");
        assert_eq!(
            named.edit.style,
            Some(Applied::whole(Style {
                name: Name::Builtin(Builtin::Noir),
                adjustments: crate::edit::Adjustments::default(),
            }))
        );
        let named = line("style-name Mine\nstyle-vibrance 0.5").expect("a draft");
        let style = named.edit.style.expect("a style").style;
        assert_eq!(style.name, Name::Own("Mine".to_owned()));
        assert!((style.adjustments.colour.vibrance - 0.5).abs() < f32::EPSILON);
    }
}

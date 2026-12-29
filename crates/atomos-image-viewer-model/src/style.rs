// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Styles: a set of [`Adjustments`] saved under a name and laid over a
//! photo's own at an intensity (the research's §3.1 and §7.3).
//!
//! A style is the adjustments of steps 3 to 7 -- the automatic
//! correction's strength, noise reduction, white balance, the light, the
//! curves, the colour and its mix, sharpening and the vignette -- never
//! the framing or red-eye, which belong to one photo. Laid over a photo
//! ([`Applied`]), it moves each of the photo's own numbers by the
//! intensity times its own distance from neutral, and its curves go before
//! the photo's: the person's sliders stay theirs and act on the look, the
//! intensity can be changed at any time, and the style can be taken off
//! again, as with Lightroom's profiles rather than its presets, which
//! overwrite the sliders. The intensity is folded into the parameters,
//! not blended between two renders, so a style costs no second render.
//!
//! The model brings eight styles ([`Builtin`]); a person's own are kept
//! as small text files in the notation of a draft ([`crate::notation`]):
//!
//! ```text
//! atomos-image-viewer style
//! name Harbour at dusk
//! temperature -0.3
//! vibrance 0.25
//! curve-master 0,0.05 0.5,0.5 1,0.97
//! ```
//!
//! A style file is anyone's to write, so [`read`] bounds it as
//! [`crate::draft::read`] bounds a draft.

use std::collections::BTreeSet;

use crate::curve::{Curve, Point};
use crate::edit::{Adjustments, Band, Error as EditError};
use crate::notation::{self, Error};

/// The first line of every style file.
pub const HEADER: &str = "atomos-image-viewer style";

/// The most characters a style's own name has.
pub const LONGEST_NAME: usize = 64;

/// The styles the model brings, each a look a person can start from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Builtin {
    /// Stronger colour and a little contrast.
    Vivid,
    /// Warmer light, the dull colours livelier.
    Warm,
    /// Cooler light.
    Cool,
    /// Deep contrast, the highlights held and the shadows opened, the
    /// edges darkened.
    Dramatic,
    /// Lifted blacks and softened contrast, as on matte paper.
    Matte,
    /// Faded, warm colour on lifted blacks.
    Vintage,
    /// Black and white.
    Mono,
    /// Black and white in hard contrast, the edges darkened.
    Noir,
}

impl Builtin {
    /// The styles, in the order the Styles section shows them.
    pub const ALL: [Self; 8] = [
        Self::Vivid,
        Self::Warm,
        Self::Cool,
        Self::Dramatic,
        Self::Matte,
        Self::Vintage,
        Self::Mono,
        Self::Noir,
    ];

    /// The word the style is written with, and the identifier of its
    /// translated name (rule R3.1).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Vivid => "vivid",
            Self::Warm => "warm",
            Self::Cool => "cool",
            Self::Dramatic => "dramatic",
            Self::Matte => "matte",
            Self::Vintage => "vintage",
            Self::Mono => "mono",
            Self::Noir => "noir",
        }
    }

    /// The style.
    #[must_use]
    pub fn style(self) -> Style {
        let mut adjustments = Adjustments::default();
        let point = |x, y| Point { x, y };
        match self {
            Self::Vivid => {
                adjustments.light.contrast = 0.15;
                adjustments.colour.saturation = 0.2;
                adjustments.colour.vibrance = 0.35;
            }
            Self::Warm => {
                adjustments.white_balance.temperature = 0.35;
                adjustments.white_balance.tint = 0.05;
                adjustments.colour.vibrance = 0.1;
            }
            Self::Cool => {
                adjustments.white_balance.temperature = -0.35;
                adjustments.white_balance.tint = -0.05;
            }
            Self::Dramatic => {
                adjustments.light.contrast = 0.45;
                adjustments.light.highlights = -0.45;
                adjustments.light.shadows = 0.35;
                adjustments.colour.vibrance = 0.15;
                adjustments.sharpening.amount = 0.4;
                adjustments.vignette.amount = -0.3;
            }
            Self::Matte => {
                adjustments.light.contrast = -0.15;
                adjustments.colour.saturation = -0.1;
                adjustments.curves.master =
                    curve(&[point(0.0, 0.08), point(0.5, 0.52), point(1.0, 0.95)]);
            }
            Self::Vintage => {
                adjustments.white_balance.temperature = 0.4;
                adjustments.light.contrast = -0.2;
                adjustments.colour.saturation = -0.4;
                adjustments.mix[Band::Blue.place()].hue = -0.3;
                adjustments.curves.master = curve(&[point(0.0, 0.1), point(1.0, 0.92)]);
                adjustments.vignette.amount = -0.2;
            }
            Self::Mono => {
                adjustments.colour.saturation = -1.0;
                adjustments.light.contrast = 0.1;
            }
            Self::Noir => {
                adjustments.colour.saturation = -1.0;
                adjustments.light.contrast = 0.6;
                adjustments.light.blacks = -0.3;
                adjustments.light.whites = 0.2;
                adjustments.vignette.amount = -0.4;
                adjustments.vignette.roundness = 0.5;
            }
        }
        Style {
            name: Name::Builtin(self),
            adjustments,
        }
    }

    /// The style written with `word`.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|builtin| builtin.word() == word)
    }
}

/// A built-in style's curve, through points known to rise.
fn curve(points: &[Point]) -> Curve {
    Curve::new(points).unwrap_or_default()
}

/// Whose a style is: the model's, by its word, or the person's, by the
/// name they gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name {
    /// One of the model's.
    Builtin(Builtin),
    /// The person's own, by its name.
    Own(String),
}

impl Name {
    /// The name, if it is one a person can be shown: a built-in's always;
    /// an own one of 1 to [`LONGEST_NAME`] characters, no control or
    /// bidirectional formatting character in it and no space at either
    /// end.
    ///
    /// # Errors
    ///
    /// [`EditError::Name`] for an own name that is none of that.
    pub fn check(&self) -> Result<(), EditError> {
        match self {
            Self::Builtin(_) => Ok(()),
            Self::Own(name) => {
                let length = name.chars().count();
                if (1..=LONGEST_NAME).contains(&length)
                    && name.trim() == name
                    && !name
                        .chars()
                        .any(|letter| letter.is_control() || reorders(letter))
                {
                    Ok(())
                } else {
                    Err(EditError::Name)
                }
            }
        }
    }

    /// The name's line in a style file or a draft, after `prefix`.
    fn line(&self, prefix: &str) -> String {
        match self {
            Self::Builtin(builtin) => format!("{prefix}builtin {}\n", builtin.word()),
            Self::Own(name) => format!("{prefix}name {name}\n"),
        }
    }
}

/// Whether `letter` is one of Unicode's bidirectional formatting
/// characters -- the marks, embeddings, overrides and isolates of UAX #9
/// -- which would show a name in another order than it is written.
fn reorders(letter: char) -> bool {
    matches!(
        letter,
        '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// A style: its name and its adjustments.
#[derive(Debug, Clone, PartialEq)]
pub struct Style {
    /// Whose it is.
    pub name: Name,
    /// What it adjusts.
    pub adjustments: Adjustments,
}

impl Style {
    /// The style a person saves from an edit's own adjustments, under
    /// `name`: Copy Adjustments kept.
    #[must_use]
    pub fn own(name: &str, adjustments: &Adjustments) -> Self {
        Self {
            name: Name::Own(name.to_owned()),
            adjustments: adjustments.clone(),
        }
    }

    /// The style as the model renders it, or why not.
    ///
    /// # Errors
    ///
    /// [`EditError::Name`] for a name a person cannot be shown,
    /// [`EditError::Range`] for a number out of its range.
    pub fn check(&self) -> Result<(), EditError> {
        self.name.check()?;
        self.adjustments.check()
    }

    /// The style as the bytes of its file.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut text = format!("{HEADER}\n{}", self.name.line(""));
        notation::write(&mut text, "", &self.adjustments);
        text.into_bytes()
    }

    /// The lines of the style laid over a draft's edit, each after
    /// `prefix`, its name's first.
    pub(crate) fn write(&self, text: &mut String, prefix: &str) {
        text.push_str(&self.name.line(prefix));
        notation::write(text, prefix, &self.adjustments);
    }
}

/// A style laid over a photo's own adjustments at an intensity.
#[derive(Debug, Clone, PartialEq)]
pub struct Applied {
    /// The style.
    pub style: Style,
    /// How much of it, 0 (none) to 1 (all).
    pub intensity: f32,
}

impl Applied {
    /// The word the intensity is written with.
    pub const INTENSITY: &str = "intensity";

    /// The style at its whole intensity.
    #[must_use]
    pub fn whole(style: Style) -> Self {
        Self {
            style,
            intensity: 1.0,
        }
    }

    /// The style and its intensity as the model renders them, or why not.
    ///
    /// # Errors
    ///
    /// As [`Style::check`], and [`EditError::Range`] for an intensity
    /// outside 0 to 1.
    pub fn check(&self) -> Result<(), EditError> {
        if !(0.0..=1.0).contains(&self.intensity) {
            return Err(EditError::Range {
                word: Self::INTENSITY,
                value: self.intensity,
                start: 0.0,
                end: 1.0,
            });
        }
        self.style.check()
    }
}

/// What a line of a style says, as [`Reading`] gathers it.
#[derive(Debug, Default)]
pub(crate) struct Reading {
    /// The name, and the number of its line.
    name: Option<(usize, Name)>,
    adjustments: Adjustments,
    seen: BTreeSet<String>,
}

impl Reading {
    /// The line `word value`, number `line`, of a style: its name or one
    /// of its adjustments.
    ///
    /// # Errors
    ///
    /// [`Error::Repeated`] for a word said before or a second name, own
    /// or built-in, [`Error::Name`] for a name that is no built-in's word,
    /// and otherwise as [`notation::read`].
    pub(crate) fn line(&mut self, word: &str, value: &str, line: usize) -> Result<(), Error> {
        if !self.seen.insert(word.to_owned()) {
            return Err(Error::Repeated(line));
        }
        match word {
            "name" | "builtin" if self.name.is_some() => Err(Error::Repeated(line)),
            "name" => {
                self.name = Some((line, Name::Own(value.to_owned())));
                Ok(())
            }
            "builtin" => {
                let builtin = Builtin::named(value).ok_or(Error::Name(line))?;
                self.name = Some((line, Name::Builtin(builtin)));
                Ok(())
            }
            _ => notation::read(word, value, line, &mut self.adjustments),
        }
    }

    /// The style read, its name the first thing it must have.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] at `line` for a style without a name, and
    /// [`Error::Edit`] for one the model does not render.
    pub(crate) fn style(self, line: usize) -> Result<Style, Error> {
        let style = Style {
            name: self.name.ok_or(Error::Name(line))?.1,
            adjustments: self.adjustments,
        };
        style.check()?;
        Ok(style)
    }
}

/// The style `input` holds.
///
/// # Errors
///
/// The first thing that makes it no style: its length, its encoding, its
/// header, a line, a repeated word, a curve, a missing or bad name, a
/// number out of its range, or a built-in's name on adjustments other
/// than the built-in's -- a file cannot pass off another look as one that
/// ships ([`Error::Name`] at the name's line).
pub fn read(input: &[u8]) -> Result<Style, Error> {
    let lines = notation::lines(input, HEADER)?;
    let mut reading = Reading::default();
    let mut last = 1;
    for (line, word, value) in lines {
        reading.line(word, value, line)?;
        last = line;
    }
    let builtin = match reading.name {
        Some((line, Name::Builtin(builtin))) => Some((line, builtin)),
        _ => None,
    };
    let style = reading.style(last)?;
    match builtin {
        Some((line, builtin)) if style.adjustments != builtin.style().adjustments => {
            Err(Error::Name(line))
        }
        _ => Ok(style),
    }
}

#[cfg(test)]
mod tests {
    use super::{Applied, Builtin, HEADER, LONGEST_NAME, Name, Style, read};
    use crate::edit::{Adjustments, Edit, Error as EditError};
    use crate::notation::Error;

    #[test]
    fn every_builtin_style_is_one_the_model_renders_and_reads_back() {
        let mut words = Vec::new();
        for builtin in Builtin::ALL {
            let style = builtin.style();
            assert_eq!(style.check(), Ok(()), "{}", builtin.word());
            assert_ne!(style.adjustments, Adjustments::default());
            assert_eq!(read(&style.bytes()), Ok(style));
            assert_eq!(Builtin::named(builtin.word()), Some(builtin));
            words.push(builtin.word());
        }
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), Builtin::ALL.len());
        assert_eq!(Builtin::named("sepia"), None);
    }

    #[test]
    fn the_matte_and_vintage_curves_are_their_points() {
        for builtin in [Builtin::Matte, Builtin::Vintage] {
            assert_ne!(builtin.style().adjustments.curves.master.points().len(), 0);
        }
    }

    #[test]
    fn an_own_style_keeps_its_name_and_adjustments() {
        let mut adjustments = Adjustments::default();
        adjustments.light.exposure = 0.4;
        adjustments.auto = 0.5;
        let style = Style::own("Harbour at dusk", &adjustments);
        let bytes = style.bytes();
        let text = String::from_utf8(bytes.clone()).expect("text");
        assert_eq!(
            text,
            format!("{HEADER}\nname Harbour at dusk\nauto 0.5\nexposure 0.4\n")
        );
        assert_eq!(read(&bytes), Ok(style));
    }

    #[test]
    fn a_name_is_one_a_person_can_be_shown() {
        for bad in ["", " padded", "padded ", "line\nbreak", "tab\there"] {
            assert_eq!(
                Name::Own(bad.to_owned()).check(),
                Err(EditError::Name),
                "{bad:?}"
            );
        }
        let longest = "x".repeat(LONGEST_NAME);
        assert_eq!(Name::Own(longest.clone()).check(), Ok(()));
        assert_eq!(
            Name::Own(format!("{longest}x")).check(),
            Err(EditError::Name)
        );
        assert_eq!(Name::Own("Gr\u{fc}ne Stunde".to_owned()).check(), Ok(()));
        for reordered in ["\u{202e}gnp.elyts", "A\u{2066}B", "A\u{200f}"] {
            assert_eq!(
                Name::Own(reordered.to_owned()).check(),
                Err(EditError::Name),
                "{reordered:?}"
            );
        }
    }

    #[test]
    fn a_style_file_refuses_what_is_no_style() {
        let style = |text: &str| read(format!("{HEADER}\n{text}").as_bytes());
        assert_eq!(style("exposure 0.5\n"), Err(Error::Name(2)));
        assert_eq!(style(""), Err(Error::Name(1)));
        assert_eq!(style("builtin sepia\n"), Err(Error::Name(2)));
        assert_eq!(style("name A\nname B\n"), Err(Error::Repeated(3)));
        assert_eq!(style("name A\nbuiltin vivid\n"), Err(Error::Repeated(3)));
        assert_eq!(style("builtin vivid\nname A\n"), Err(Error::Repeated(3)));
        // A built-in's name on another look is refused at the name's line;
        // its own look, as written, is read.
        assert_eq!(style("exposure 1\nbuiltin vivid\n"), Err(Error::Name(3)));
        assert_eq!(style("builtin vivid\n"), Err(Error::Name(2)));
        let vivid = Builtin::Vivid.style();
        assert_eq!(read(&vivid.bytes()), Ok(vivid));
        assert_eq!(style("name A\nstraighten 2\n"), Err(Error::Line(3)));
        assert_eq!(style("name A\norientation 1\n"), Err(Error::Line(3)));
        assert_eq!(style("name  A\n"), Err(Error::Edit(EditError::Name)));
        assert!(matches!(
            style("name A\nexposure 9\n"),
            Err(Error::Edit(EditError::Range {
                word: "exposure",
                ..
            }))
        ));
        assert_eq!(read(b"atomos-image-viewer draft\n"), Err(Error::Header));
    }

    #[test]
    fn an_intensity_is_from_none_to_all() {
        let mut applied = Applied::whole(Builtin::Mono.style());
        assert_eq!(applied.check(), Ok(()));
        for bad in [-0.1, 1.1, f32::NAN] {
            applied.intensity = bad;
            assert!(matches!(
                applied.check(),
                Err(EditError::Range {
                    word: "intensity",
                    ..
                })
            ));
        }
        applied.intensity = 0.5;
        applied.style.name = Name::Own(String::new());
        assert_eq!(applied.check(), Err(EditError::Name));
    }

    #[test]
    fn a_style_moves_the_sliders_by_its_intensity_and_holds_them_to_their_ranges() {
        let mut edit = Edit::default();
        edit.adjustments.colour.saturation = 0.2;
        edit.adjustments.sharpening.radius = 2.5;
        let mut style = Builtin::Mono.style();
        style.adjustments.sharpening.radius = 3.0;
        style.adjustments.sharpening.amount = 0.5;
        edit.style = Some(Applied {
            style,
            intensity: 0.5,
        });
        let effective = edit.effective(None);
        assert!((effective.colour.saturation - (0.2 - 0.5)).abs() < 1e-6);
        assert!((effective.light.contrast - 0.05).abs() < 1e-6);
        // 2.5 + 0.5 * (3.0 - 1.0) = 3.5, held to the range's 3.
        assert!((effective.sharpening.radius - 3.0).abs() < f32::EPSILON);
        assert!((effective.sharpening.amount - 0.25).abs() < 1e-6);
        if let Some(applied) = &mut edit.style {
            applied.intensity = 0.0;
        }
        assert_eq!(edit.effective(None), edit.adjustments);
    }
}

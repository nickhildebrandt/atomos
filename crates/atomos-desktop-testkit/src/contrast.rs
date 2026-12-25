// SPDX-License-Identifier: Apache-2.0

//! The contrast of every reference picture, measured (Q-644; the rulebook's
//! R11.7): WCAG 2.2's contrast ratio of each text and each control a
//! picture shows, written down so that a shortfall is seen and decided --
//! a measurement, never a gate. R11.6 holds contrast by Adwaita's named
//! colours and a dark and a high-contrast reference picture of every
//! window; this says what those colours come to.
//!
//! In a run of the CI driver, a widget [`crate::picture::rendered`] draws
//! is noted with its regions, found in its accessibility tree: each label
//! that shows a text, and each control (`accessibility::CONTROLS`), with
//! its bounds and the style it is drawn in; outside a run nothing is
//! noted, as nothing is recorded. When the picture is held to its reference and is the same, the
//! reference picture is measured in those regions -- blessed, the picture
//! drawn, which becomes the reference -- and each region written as a row
//! of `contrast/<process>.tsv` in the directory a comparison keeps its
//! evidence in: in a run of the CI driver, the run's `atomos-pictures/`,
//! which a gate brings home; outside a run, nowhere.
//!
//! How a region is measured, from its opaque pixels alone:
//!
//! - its background is the colour most of them have;
//! - a text's colour, and a control's content -- its label or its icon --
//!   is the colour of [`INK`] pixels or more that contrasts most with the
//!   background: antialiasing blends a glyph's edge into the background,
//!   and the core of its stems has the colour it is drawn in; a stem
//!   narrower than a pixel never reaches it, so that a thin text measures
//!   lower than its colour, never higher;
//! - a control's boundary is its background against the colour most of the
//!   [`RING`] pixels around it have.
//!
//! A widget that is not sensitive is not measured: WCAG asks no contrast
//! of an inactive control, nor of its text.
//!
//! WCAG 2.2 asks 4.5:1 of text (1.4.3), 3:1 of large text -- 18 points, or
//! 14 points bold -- and 3:1 of what identifies a control against what is
//! next to it (1.4.11): its content against its own background, which is
//! the row's required ratio; its boundary against its surroundings is
//! written beside it, which 1.4.11 does not ask of a control its content
//! identifies.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;

use gtk::prelude::*;
use gtk::{gdk, glib};

use crate::accessibility;
use crate::colour::{self, MARK_CONTRAST, TEXT_CONTRAST};

/// How many pixels of one colour make a text's or a control's colour: a
/// stray pixel of another -- a focus ring's corner, a neighbour's shadow --
/// is none.
pub const INK: usize = 3;

/// How wide the ring around a control is that its boundary is measured
/// against, in pixels.
pub const RING: i32 = 2;

/// The smallest size of large text, in points (WCAG 2.2, "large scale").
const LARGE: f64 = 18.0;

/// The smallest size of large bold text, in points.
const LARGE_BOLD: f64 = 14.0;

/// The heading of a record.
const HEADING: &str = "reference\ttest\tstyle\tkind\twidget\ttext\tbounds\tforeground\tbackground\tratio\trequired\tsurrounding\tboundary\n";

/// What a region shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A label's text, `large` where WCAG counts it large.
    Text {
        /// Whether it is 18 points or larger, or 14 points bold.
        large: bool,
    },
    /// A control a person acts on.
    Control,
}

impl Kind {
    /// The ratio WCAG 2.2 asks of it.
    #[must_use]
    pub const fn required(self) -> f64 {
        match self {
            Self::Text { large: false } => TEXT_CONTRAST,
            Self::Text { large: true } | Self::Control => MARK_CONTRAST,
        }
    }

    /// Its word in a record.
    const fn word(self) -> &'static str {
        match self {
            Self::Text { large: false } => "text",
            Self::Text { large: true } => "large text",
            Self::Control => "control",
        }
    }
}

/// A region of a picture: what it shows, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    /// What it shows.
    pub kind: Kind,
    /// Its widget, by its type and identifier.
    pub widget: String,
    /// The text it shows; empty where it shows none.
    pub text: String,
    /// Its bounds in the picture: left, top, right and bottom, each a
    /// whole pixel, the right and bottom ones past it.
    pub bounds: [i32; 4],
}

/// A picture's pixels, in rows of red, green, blue and opacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pixels {
    /// Its width.
    pub width: i32,
    /// Its height.
    pub height: i32,
    /// Its pixels, four bytes each, row after row.
    pub bytes: Vec<u8>,
}

impl Pixels {
    /// The pixels of `texture`.
    #[must_use]
    pub fn of(texture: &gdk::Texture) -> Self {
        let mut downloader = gdk::TextureDownloader::new(texture);
        downloader.set_format(gdk::MemoryFormat::R8g8b8a8);
        let (bytes, stride) = downloader.download_bytes();
        let width = texture.width();
        let row = usize::try_from(width).unwrap_or_default() * 4;
        let bytes = bytes
            .chunks(stride.max(1))
            .flat_map(|line| line.get(..row).unwrap_or(line))
            .copied()
            .collect();
        Self {
            width,
            height: texture.height(),
            bytes,
        }
    }

    /// The colour at `x`, `y`, where it lies in the picture and is opaque.
    fn opaque(&self, x: i32, y: i32) -> Option<[u8; 3]> {
        if !(0..self.width).contains(&x) || !(0..self.height).contains(&y) {
            return None;
        }
        let at = (usize::try_from(y).ok()? * usize::try_from(self.width).ok()?
            + usize::try_from(x).ok()?)
            * 4;
        match self.bytes.get(at..at + 4)? {
            [red, green, blue, 255] => Some([*red, *green, *blue]),
            _ => None,
        }
    }

    /// How many opaque pixels of each colour lie within `bounds`, or with
    /// `ring` given, in the ring that wide around them.
    fn counted(&self, bounds: [i32; 4], ring: Option<i32>) -> HashMap<[u8; 3], usize> {
        let [left, top, right, bottom] = bounds;
        let reach = ring.unwrap_or(0);
        let mut counts = HashMap::new();
        for y in top - reach..bottom + reach {
            for x in left - reach..right + reach {
                let inside = (left..right).contains(&x) && (top..bottom).contains(&y);
                if inside == ring.is_none()
                    && let Some(colour) = self.opaque(x, y)
                {
                    *counts.entry(colour).or_insert(0) += 1;
                }
            }
        }
        counts
    }
}

/// A region measured.
#[derive(Debug, Clone, PartialEq)]
pub struct Measurement {
    /// Its colour, or its content's: the one [`INK`] pixels or more have
    /// that contrasts most with its background.
    pub foreground: [u8; 3],
    /// Its background: the colour most of its pixels have.
    pub background: [u8; 3],
    /// The contrast of the two.
    pub ratio: f64,
    /// A control's surroundings, the colour most of the ring around it
    /// has, and its background's contrast with them: its boundary's.
    pub boundary: Option<([u8; 3], f64)>,
}

/// `region` of `pixels` measured; none where it has no opaque pixel or
/// nothing drawn on its background.
#[must_use]
pub fn measured(pixels: &Pixels, region: &Region) -> Option<Measurement> {
    let counts = pixels.counted(region.bounds, None);
    let background = most(&counts)?;
    let channels = |colour: [u8; 3]| colour.map(f64::from);
    let ratio = |one, other| colour::contrast(channels(one), channels(other));
    let (foreground, contrast) = counts
        .iter()
        .filter(|(colour, count)| **colour != background && **count >= INK)
        .map(|(colour, _)| (*colour, ratio(*colour, background)))
        .max_by(|one, other| one.1.total_cmp(&other.1).then(other.0.cmp(&one.0)))?;
    let boundary = match region.kind {
        Kind::Control => most(&pixels.counted(region.bounds, Some(RING)))
            .map(|around| (around, ratio(background, around))),
        Kind::Text { .. } => None,
    };
    Some(Measurement {
        foreground,
        background,
        ratio: contrast,
        boundary,
    })
}

/// The colour most pixels of `counts` have; of two as many, the lower.
fn most(counts: &HashMap<[u8; 3], usize>) -> Option<[u8; 3]> {
    counts
        .iter()
        .max_by(|one, other| one.1.cmp(other.1).then(other.0.cmp(one.0)))
        .map(|(colour, _)| *colour)
}

/// The regions of what `root` draws, by its accessibility tree: each label
/// shown with a text, and each control, its bounds in `root`'s picture,
/// whose corner is the corner of `root`'s border.
#[must_use]
pub fn regions(root: &gtk::Widget) -> Vec<Region> {
    // A widget's coordinates begin at its content's corner, its picture at
    // its border's: the picture of a root with padding begins left of and
    // above the root's own origin, by the root's bounds in itself.
    let origin = root
        .compute_bounds(root)
        .map_or((0.0, 0.0), |bounds| (bounds.x(), bounds.y()));
    let mut found = Vec::new();
    accessibility::walk(root.upcast_ref(), 0, &mut |accessible, _| {
        found.extend(
            accessible
                .downcast_ref::<gtk::Widget>()
                .and_then(|widget| region(widget, root, origin)),
        );
    });
    found
}

/// `widget`'s region in the picture of `root`, whose border's corner lies
/// at `origin` in `root`: where it is a label with a text or a control.
fn region(widget: &gtk::Widget, root: &gtk::Widget, origin: (f32, f32)) -> Option<Region> {
    // An inactive control and its text are asked no contrast (WCAG 2.2,
    // 1.4.3's and 1.4.11's exceptions).
    if !widget.is_sensitive() {
        return None;
    }
    let label = widget.downcast_ref::<gtk::Label>();
    let kind = match label {
        Some(label) if label.text().is_empty() => return None,
        Some(label) => Kind::Text {
            large: large(label),
        },
        None if accessibility::CONTROLS.contains(&widget.accessible_role()) => Kind::Control,
        None => return None,
    };
    let bounds = widget.compute_bounds(root)?;
    let (left, top) = (bounds.x() - origin.0, bounds.y() - origin.1);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a widget's bounds lie far within an i32's range"
    )]
    let bounds = [
        left.floor() as i32,
        top.floor() as i32,
        (left + bounds.width()).ceil() as i32,
        (top + bounds.height()).ceil() as i32,
    ];
    Some(Region {
        kind,
        widget: crate::widgets::named(widget),
        text: label.map_or_default(|label| label.text().into()),
        bounds,
    })
}

/// Whether `label` is large text as WCAG 2.2 counts it, by the font its
/// style gives it ([`large_font`]). A label whose markup or attributes may
/// size or weigh its text otherwise is counted as not large: held to the
/// higher ratio, never to a lower one its text may not be entitled to.
fn large(label: &gtk::Label) -> bool {
    !label.uses_markup()
        && label.attributes().is_none()
        && label
            .pango_context()
            .font_description()
            .is_some_and(|font| large_font(&font))
}

/// Whether text in `font` is large as WCAG 2.2 counts it: 18 points or
/// more, or 14 points or more and bold. A size given in pixels is counted
/// at 96 to the inch, as CSS counts it.
fn large_font(font: &gtk::pango::FontDescription) -> bool {
    let size = f64::from(font.size()) / f64::from(gtk::pango::SCALE);
    let points = if font.is_size_absolute() {
        size * 0.75
    } else {
        size
    };
    let bold = font.weight() >= gtk::pango::Weight::Bold;
    points >= LARGE || (bold && points >= LARGE_BOLD)
}

/// The style a picture is drawn in: light or dark, and high contrast.
fn style() -> &'static str {
    let manager = adw::StyleManager::default();
    style_named(manager.is_dark(), manager.is_high_contrast())
}

/// The style's name in a record, `dark` and `high_contrast` or not.
const fn style_named(dark: bool, high_contrast: bool) -> &'static str {
    match (dark, high_contrast) {
        (false, false) => "light",
        (true, false) => "dark",
        (false, true) => "high contrast",
        (true, true) => "high contrast, dark",
    }
}

/// A picture rendered and its regions, until it is compared.
struct Noted {
    /// The picture.
    texture: glib::WeakRef<gdk::Texture>,
    /// Its regions.
    regions: Vec<Region>,
    /// The style it is drawn in.
    style: &'static str,
}

thread_local! {
    /// The pictures rendered on GTK's thread and not yet compared.
    static NOTED: RefCell<Vec<Noted>> = const { RefCell::new(Vec::new()) };
}

/// Notes `texture`, the picture of `widget`, with its regions and style;
/// a picture no longer held is forgotten.
pub(crate) fn noted(texture: &gdk::Texture, widget: &gtk::Widget) {
    let regions = regions(widget);
    NOTED.with_borrow_mut(|noted| {
        noted.retain(|picture| picture.texture.upgrade().is_some());
        noted.push(Noted {
            texture: texture.downgrade(),
            regions,
            style: style(),
        });
    });
}

/// Records the contrast of `picture` -- the reference `drawn` was held to
/// and found the same, or `drawn` itself, blessed -- in the regions noted
/// of `drawn`, as rows of `contrast/<process>.tsv` in `evidence`, named
/// by `reference` and `test`. A picture not rendered by
/// [`crate::picture::rendered`] is not measured. What cannot be written is said
/// on the standard error and fails nothing: the measurement is no gate.
pub(crate) fn recorded(
    drawn: &gdk::Texture,
    picture: &gdk::Texture,
    reference: &Path,
    test: &str,
    evidence: &Path,
) {
    let found = NOTED.with_borrow_mut(|noted| {
        let at = noted
            .iter()
            .position(|noted| noted.texture.upgrade().as_ref() == Some(drawn))?;
        Some(noted.swap_remove(at))
    });
    let Some(noted) = found else {
        return;
    };
    let pixels = Pixels::of(picture);
    let rows: String = noted
        .regions
        .iter()
        .filter_map(|region| {
            let measurement = measured(&pixels, region)?;
            Some(row(reference, test, noted.style, region, &measurement))
        })
        .collect();
    let directory = evidence.join("contrast");
    let path = directory.join(format!("{}.tsv", std::process::id()));
    let written = std::fs::create_dir_all(&directory).and_then(|()| {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let heading = if file.metadata()?.len() == 0 {
            HEADING
        } else {
            ""
        };
        file.write_all(format!("{heading}{rows}").as_bytes())
    });
    if let Err(error) = written {
        unrecorded(reference, &path, &error);
    }
}

/// Says on the standard error that the contrast of `reference` could not
/// be recorded in `path`, for `error`.
#[expect(
    clippy::print_stderr,
    reason = "a line of the test's own, in the log of the test that compared the picture, no tool's output (CONTRIBUTING.md, section 6b): the measurement is no gate, so a record that cannot be written is said and fails nothing"
)]
fn unrecorded(reference: &Path, path: &Path, error: &std::io::Error) {
    eprintln!(
        "the contrast of {} could not be recorded in {}: {}",
        reference.display(),
        path.display(),
        atomos_error::said(error)
    );
}

/// A row of the record, its line's end included, for `region` measured
/// so.
fn row(
    reference: &Path,
    test: &str,
    style: &str,
    region: &Region,
    measurement: &Measurement,
) -> String {
    let hex = |[red, green, blue]: [u8; 3]| format!("#{red:02x}{green:02x}{blue:02x}");
    let [left, top, right, bottom] = region.bounds;
    let (surrounding, boundary) = measurement.boundary.map_or_else(
        || ("-".to_owned(), "-".to_owned()),
        |(around, ratio)| (hex(around), format!("{ratio:.2}")),
    );
    let shown: String = region
        .text
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    format!(
        "{}\t{test}\t{style}\t{}\t{}\t{shown}\t{left},{top},{right},{bottom}\t{}\t{}\t{:.2}\t{:.1}\t{surrounding}\t{boundary}\n",
        reference.display(),
        region.kind.word(),
        region.widget,
        hex(measurement.foreground),
        hex(measurement.background),
        measurement.ratio,
        region.kind.required(),
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use gtk::pango;

    use super::{Kind, Measurement, Pixels, Region, large_font, measured, row, style_named};

    /// A picture `width` by `height` of `background`, with `marks` drawn
    /// on it, each a colour at a pixel.
    fn picture(
        width: i32,
        height: i32,
        background: [u8; 4],
        marks: &[([u8; 4], i32, i32)],
    ) -> Pixels {
        let mut bytes: Vec<u8> = std::iter::repeat_n(
            background,
            usize::try_from(width * height).unwrap_or_default(),
        )
        .flatten()
        .collect();
        for &(colour, x, y) in marks {
            let at = usize::try_from((y * width + x) * 4).unwrap_or_default();
            bytes[at..at + 4].copy_from_slice(&colour);
        }
        Pixels {
            width,
            height,
            bytes,
        }
    }

    fn region(kind: Kind, bounds: [i32; 4]) -> Region {
        Region {
            kind,
            widget: "GtkLabel".to_owned(),
            text: "Text".to_owned(),
            bounds,
        }
    }

    const WHITE: [u8; 4] = [255, 255, 255, 255];
    const BLACK: [u8; 4] = [0, 0, 0, 255];
    const GREY: [u8; 4] = [118, 118, 118, 255];

    /// Verifies: R11.7. Technique: partition. Oracle: specification.
    #[test]
    fn black_text_on_white_measures_21_to_1_and_a_grey_wcag_s_4_54() {
        let text = region(Kind::Text { large: false }, [0, 0, 10, 10]);
        let marks: Vec<_> = (0..4).map(|x| (BLACK, x, 5)).collect();
        let found = measured(&picture(10, 10, WHITE, &marks), &text)
            .unwrap_or_else(|| panic!("nothing measured"));
        assert_eq!((found.foreground, found.background), ([0; 3], [255; 3]));
        assert!((found.ratio - 21.0).abs() < 1e-9, "{}", found.ratio);
        assert_eq!(found.boundary, None);
        let marks: Vec<_> = (0..4).map(|x| (GREY, x, 5)).collect();
        let grey = measured(&picture(10, 10, WHITE, &marks), &text)
            .unwrap_or_else(|| panic!("nothing measured"));
        assert!((4.53..4.55).contains(&grey.ratio), "{}", grey.ratio);
    }

    /// Verifies: R11.7. Technique: boundary. Oracle: specification.
    #[test]
    fn a_colour_counts_from_three_pixels_and_transparent_ones_never() {
        let text = region(Kind::Text { large: false }, [0, 0, 10, 10]);
        // Two black pixels are a stray, three the text's colour.
        let two: Vec<_> = (0..2).map(|x| (BLACK, x, 5)).collect();
        assert_eq!(measured(&picture(10, 10, WHITE, &two), &text), None);
        let three: Vec<_> = (0..3).map(|x| (BLACK, x, 5)).collect();
        assert!(measured(&picture(10, 10, WHITE, &three), &text).is_some());
        // Nothing opaque, nothing measured; a region outside the picture
        // neither.
        assert_eq!(
            measured(&picture(10, 10, [0, 0, 0, 0], &three), &text),
            None
        );
        let outside = region(Kind::Text { large: false }, [20, 20, 30, 30]);
        assert_eq!(measured(&picture(10, 10, WHITE, &three), &outside), None);
        // The most contrasting of the colours with ink wins over the most
        // frequent one: an antialiased edge is grey, the stem black.
        let mut marks: Vec<_> = (0..6).map(|x| (GREY, x, 4)).collect();
        marks.extend((0..3).map(|x| (BLACK, x, 5)));
        let found = measured(&picture(10, 10, WHITE, &marks), &text)
            .unwrap_or_else(|| panic!("nothing measured"));
        assert_eq!(found.foreground, [0; 3]);
    }

    /// Verifies: R11.7. Technique: partition. Oracle: specification.
    #[test]
    fn a_control_s_boundary_is_its_background_against_the_ring_around_it() {
        // A grey button of 4 by 4 at 3,3 on white, black content inside.
        let mut marks = Vec::new();
        for y in 3..7 {
            for x in 3..7 {
                marks.push((if y == 5 && x < 6 { BLACK } else { GREY }, x, y));
            }
        }
        let control = region(Kind::Control, [3, 3, 7, 7]);
        let found = measured(&picture(10, 10, WHITE, &marks), &control)
            .unwrap_or_else(|| panic!("nothing measured"));
        assert_eq!(found.background, [118; 3]);
        assert_eq!(found.foreground, [0; 3]);
        let (around, ratio) = found.boundary.unwrap_or_else(|| panic!("no boundary"));
        assert_eq!(around, [255; 3]);
        assert!((4.53..4.55).contains(&ratio), "{ratio}");
        assert!(
            (ratio * found.ratio - 21.0).abs() < 0.05,
            "{ratio} {}",
            found.ratio
        );
    }

    /// Verifies: R11.7. Technique: boundary. Oracle: specification (WCAG
    /// 2.2, "large scale": 18 points, or 14 points bold; CSS's 96 pixels
    /// to 72 points).
    #[test]
    fn text_is_large_from_18_points_or_14_points_bold() {
        let font = |size: f64, absolute: bool, weight: pango::Weight| {
            let mut font = pango::FontDescription::new();
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a font's size in Pango's units is far within an i32's range"
            )]
            let units = (size * f64::from(pango::SCALE)).round() as i32;
            if absolute {
                font.set_absolute_size(f64::from(units));
            } else {
                font.set_size(units);
            }
            font.set_weight(weight);
            large_font(&font)
        };
        let rows = [
            (18.0, false, pango::Weight::Normal, true),
            (17.9, false, pango::Weight::Normal, false),
            (14.0, false, pango::Weight::Bold, true),
            (13.9, false, pango::Weight::Bold, false),
            (14.0, false, pango::Weight::Semibold, false),
            (14.0, false, pango::Weight::Heavy, true),
            // In pixels: 24 are 18 points, 18.67 are 14.
            (24.0, true, pango::Weight::Normal, true),
            (23.9, true, pango::Weight::Normal, false),
            (18.67, true, pango::Weight::Bold, true),
            (18.6, true, pango::Weight::Bold, false),
        ];
        for (size, absolute, weight, large) in rows {
            assert_eq!(
                font(size, absolute, weight),
                large,
                "{size} {absolute} {weight:?}"
            );
        }
    }

    /// Verifies: R11.7, R11.6. Technique: combinatorial. Oracle:
    /// specification.
    #[test]
    fn a_record_names_each_of_the_four_styles() {
        assert_eq!(
            [(false, false), (true, false), (false, true), (true, true)]
                .map(|(dark, high_contrast)| style_named(dark, high_contrast)),
            ["light", "dark", "high contrast", "high contrast, dark"]
        );
    }

    /// Verifies: R11.7. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_is_held_to_the_ratio_wcag_asks_of_it() {
        assert!((Kind::Text { large: false }.required() - 4.5).abs() < f64::EPSILON);
        assert!((Kind::Text { large: true }.required() - 3.0).abs() < f64::EPSILON);
        assert!((Kind::Control.required() - 3.0).abs() < f64::EPSILON);
    }

    /// Verifies: R11.7. Technique: partition. Oracle: specification.
    #[test]
    fn a_row_says_the_region_its_colours_and_both_ratios() {
        let text = Region {
            text: "Two\tlines\n".to_owned(),
            ..region(Kind::Text { large: true }, [1, 2, 3, 4])
        };
        let measurement = Measurement {
            foreground: [0, 0, 0],
            background: [255, 255, 255],
            ratio: 21.0,
            boundary: None,
        };
        let mut rows = row(
            Path::new("tests/golden/a/window.png"),
            "drawn",
            "dark",
            &text,
            &measurement,
        );
        let control = Region {
            text: String::new(),
            ..region(Kind::Control, [0, 0, 5, 5])
        };
        let measurement = Measurement {
            boundary: Some(([18, 52, 86], 1.5)),
            ..measurement
        };
        rows.push_str(&row(
            Path::new("window.png"),
            "drawn",
            "light",
            &control,
            &measurement,
        ));
        assert_eq!(
            rows,
            "tests/golden/a/window.png\tdrawn\tdark\tlarge text\tGtkLabel\tTwo lines \t1,2,3,4\t#000000\t#ffffff\t21.00\t3.0\t-\t-\n\
             window.png\tdrawn\tlight\tcontrol\tGtkLabel\t\t0,0,5,5\t#000000\t#ffffff\t21.00\t3.0\t#123456\t1.50\n"
        );
    }
}

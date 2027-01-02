// SPDX-License-Identifier: Apache-2.0

//! Text measured from the font it is drawn in.
//!
//! A drawing's every text is a [`Text`]: one line, in one [`Style`], whose
//! width is measured when it is made, from the advances of the face the
//! page embeds ([`atomos_font::Face`]), and cannot be set otherwise. A
//! layout reserves that width, the check judges it, and the browser draws
//! it, kerning and ligatures off as the [style sheet](crate::style) says,
//! so the three agree. A text a browser would not draw as wide as measured
//! is refused when it is made ([`Unmeasurable`]): a character the face
//! cannot draw (a browser would draw it in another font, of widths nobody
//! measured), a control character, a default-ignorable code point (drawn
//! as nothing), or a space SVG and HTML collapse.

use std::fmt;

use atomos_font::Face;

use crate::geometry::{Length, Point, Rectangle};

/// What a text is to its element, which sets its size and its face's
/// weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// A node's title, its first line: 12 pixels, bold.
    Title,
    /// A node's detail, a line below its title: 11 pixels.
    Detail,
    /// What a line or a bus says beside it: 11 pixels.
    Label,
    /// A cluster's title: 13 pixels, bold.
    Heading,
}

impl Role {
    /// Every role, in the order of the variants.
    pub const ALL: [Self; 4] = [Self::Title, Self::Detail, Self::Label, Self::Heading];

    /// The class the role's texts carry, which the style sheet sets them
    /// by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Detail => "detail",
            Self::Label => "label",
            Self::Heading => "heading",
        }
    }

    /// The size of its type, in steps of the grid: tenths of a CSS pixel
    /// ([`crate::geometry::STEPS_PER_PIXEL`] to the pixel).
    #[must_use]
    pub const fn size(self) -> i32 {
        match self {
            Self::Title => 120,
            Self::Detail | Self::Label => 110,
            Self::Heading => 130,
        }
    }

    /// Whether its prose is set bold.
    #[must_use]
    pub const fn bold(self) -> bool {
        matches!(self, Self::Title | Self::Heading)
    }
}

/// How a text is set: as prose, or as code -- a name, an address, a
/// command -- in the monospaced face.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Setting {
    /// Prose, in Liberation Sans.
    Prose,
    /// Code, in Liberation Mono, regular at every role.
    Code,
}

/// The style of a text: its role and its setting, which together name its
/// face and its size, the one table the measurement and the style sheet
/// both read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Style {
    /// Its role.
    pub role: Role,
    /// Its setting.
    pub setting: Setting,
}

impl Style {
    /// The style of `role` set as `setting`.
    #[must_use]
    pub const fn new(role: Role, setting: Setting) -> Self {
        Self { role, setting }
    }

    /// The face it is drawn in.
    #[must_use]
    pub const fn face(self) -> Face {
        match (self.setting, self.role.bold()) {
            (Setting::Code, _) => Face::MonoRegular,
            (Setting::Prose, true) => Face::SansBold,
            (Setting::Prose, false) => Face::SansRegular,
        }
    }

    /// How far its line box reaches above the baseline: the face's
    /// ascender at the role's size, up to the next step of the grid.
    #[must_use]
    pub fn ascent(self) -> Length {
        let metrics = self.face().metrics();
        scaled(
            u64::from(metrics.ascender().unsigned_abs()),
            self.role.size(),
            metrics.units_per_em(),
        )
    }

    /// How far its line box reaches below the baseline, likewise.
    #[must_use]
    pub fn descent(self) -> Length {
        let metrics = self.face().metrics();
        scaled(
            u64::from(metrics.descender().unsigned_abs()),
            self.role.size(),
            metrics.units_per_em(),
        )
    }

    /// The height of its line box, from its ascent to its descent: the
    /// distance from one line's baseline to the next in a block.
    #[must_use]
    pub fn line_height(self) -> Length {
        self.ascent() + self.descent()
    }

    /// The classes a text of the style carries: its role's word, and
    /// `code` for code.
    #[must_use]
    pub fn classes(self) -> String {
        match self.setting {
            Setting::Prose => self.role.word().to_owned(),
            Setting::Code => format!("{} code", self.role.word()),
        }
    }
}

/// `units` of a font of `units_per_em` set at `size` steps of the grid
/// (tenths of a pixel), in steps of the grid, rounded up: a box made of it
/// holds what is drawn.
fn scaled(units: u64, size: i32, units_per_em: u16) -> Length {
    let size = u64::try_from(size).unwrap_or(0);
    let steps = units
        .saturating_mul(size)
        .div_ceil(u64::from(units_per_em).max(1));
    Length::steps(i32::try_from(steps).unwrap_or(i32::MAX))
}

/// Where a text's baseline point lies along it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Anchor {
    /// At its start: the text runs to the right of the point.
    Start,
    /// At its middle.
    Middle,
}

/// Why a character of a text would not be drawn as wide as its face's
/// advance for it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unseen {
    /// The face maps no glyph to it: a browser would draw it in another
    /// font, of widths nobody measured.
    Undrawn,
    /// A control character -- a line break, a tab -- which a line of a
    /// drawing cannot hold.
    Control,
    /// A default-ignorable code point -- a soft hyphen, a zero-width
    /// space, a mark of bidirectional text -- which a browser draws as
    /// nothing, whatever the face's advance for it.
    Ignorable,
    /// A space at the text's start or end, or after another, which SVG and
    /// HTML collapse: drawn as no space, or as one.
    Collapsed,
}

impl fmt::Display for Unseen {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Undrawn => "which the face does not draw",
            Self::Control => "a control character, which a line cannot hold",
            Self::Ignorable => "a default-ignorable code point, which a browser draws as nothing",
            Self::Collapsed => {
                "a space at its start or end, or after another, which a browser collapses"
            }
        })
    }
}

atomos_error::error! {
    /// A text whose width a browser would not draw as measured: it holds a
    /// character the face maps no glyph to, a control character, a
    /// default-ignorable code point, or a space a browser collapses.
    #[error("the text {text:?} cannot be measured in {face:?}: it holds {character:?} (U+{code:04X}), {why}", code = u32::from(*character))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unmeasurable {
        /// The text.
        pub text: String,
        /// The face it was to be set in.
        pub face: Face,
        /// The first character that would not be drawn as measured.
        pub character: char,
        /// Why it would not.
        pub why: Unseen,
    }
}

/// One line of text, measured in its style's face.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text {
    content: String,
    style: Style,
    anchor: Anchor,
    baseline: Point,
    width: Length,
}

impl Text {
    /// `content` set in `style`, its baseline at `baseline`, anchored
    /// there by `anchor`, its width measured.
    ///
    /// # Errors
    ///
    /// [`Unmeasurable`] where `content` holds a character the style's face
    /// does not draw, a control character among them.
    pub fn new(
        content: &str,
        style: Style,
        anchor: Anchor,
        baseline: Point,
    ) -> Result<Self, Unmeasurable> {
        let width = width(content, style)?;
        Ok(Self {
            content: content.to_owned(),
            style,
            anchor,
            baseline,
            width,
        })
    }

    /// `content` set in `style` with the top left corner of its line box at
    /// `corner`.
    ///
    /// # Errors
    ///
    /// As [`Text::new`].
    pub fn at_corner(content: &str, style: Style, corner: Point) -> Result<Self, Unmeasurable> {
        Self::new(
            content,
            style,
            Anchor::Start,
            corner.moved(Length::ZERO, style.ascent()),
        )
    }

    /// What it says.
    #[must_use]
    pub fn content(&self) -> &str {
        &self.content
    }

    /// Its style.
    #[must_use]
    pub const fn style(&self) -> Style {
        self.style
    }

    /// Where along it its baseline point lies.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// Its baseline point.
    #[must_use]
    pub const fn baseline(&self) -> Point {
        self.baseline
    }

    /// Its width, as measured.
    #[must_use]
    pub const fn width(&self) -> Length {
        self.width
    }

    /// Its line box: from its start to its end, from the face's ascent
    /// above the baseline to its descent below. What the check judges.
    #[must_use]
    pub fn line_box(&self) -> Rectangle {
        let left = match self.anchor {
            Anchor::Start => self.baseline.x,
            Anchor::Middle => self.baseline.x - self.width.half(),
        };
        Rectangle::new(
            Point::new(left, self.baseline.y - self.style.ascent()),
            self.width,
            self.style.line_height(),
        )
    }

    /// It moved `dx` across and `dy` down.
    #[must_use]
    pub fn moved(&self, dx: Length, dy: Length) -> Self {
        Self {
            baseline: self.baseline.moved(dx, dy),
            ..self.clone()
        }
    }
}

impl fmt::Display for Text {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.content)
    }
}

/// The width of `content` set in `style`, up to the next step of the
/// grid, and even, so that a text anchored at its middle has its halves
/// on the grid.
///
/// # Errors
///
/// [`Unmeasurable`] as [`Text::new`].
pub fn width(content: &str, style: Style) -> Result<Length, Unmeasurable> {
    let face = style.face();
    let metrics = face.metrics();
    let refused = |(character, why)| Unmeasurable {
        text: content.to_owned(),
        face,
        character,
        why,
    };
    if let Some(unseen) = unseen(content) {
        return Err(refused(unseen));
    }
    let units = metrics
        .width(content)
        .map_err(|undrawn| refused((undrawn.character, Unseen::Undrawn)))?;
    let steps = scaled(units, style.role.size(), metrics.units_per_em());
    Ok(Length::steps(
        steps.in_steps().saturating_add(steps.in_steps() % 2),
    ))
}

/// The first character of `content` a browser would draw otherwise than
/// as its face's advance -- a control character, a default-ignorable code
/// point, a space it collapses -- and why; `None` where there is none.
fn unseen(content: &str) -> Option<(char, Unseen)> {
    let last = content.chars().count().saturating_sub(1);
    let mut before = None;
    content.chars().enumerate().find_map(|(index, character)| {
        let collapsed = character == ' ' && (index == 0 || index == last || before == Some(' '));
        before = Some(character);
        let why = if character.is_control() {
            Some(Unseen::Control)
        } else if atomos_matching::is_default_ignorable(character) {
            Some(Unseen::Ignorable)
        } else {
            collapsed.then_some(Unseen::Collapsed)
        };
        why.map(|why| (character, why))
    })
}

#[cfg(test)]
mod tests {
    use atomos_font::Face;

    use super::{Anchor, Role, Setting, Style, Text, Unmeasurable, Unseen, scaled, width};
    use crate::geometry::{Length, Point};

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn each_role_and_setting_names_its_face() {
        let face = |role, setting| Style::new(role, setting).face();
        assert_eq!(face(Role::Title, Setting::Prose), Face::SansBold);
        assert_eq!(face(Role::Heading, Setting::Prose), Face::SansBold);
        assert_eq!(face(Role::Detail, Setting::Prose), Face::SansRegular);
        assert_eq!(face(Role::Label, Setting::Prose), Face::SansRegular);
        for role in Role::ALL {
            assert_eq!(face(role, Setting::Code), Face::MonoRegular);
        }
        assert_eq!(
            Style::new(Role::Label, Setting::Code).classes(),
            "label code"
        );
        assert_eq!(
            Style::new(Role::Heading, Setting::Prose).classes(),
            "heading"
        );
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: boundary. Oracle: specification.
    #[test]
    fn a_scaled_length_is_rounded_up_to_the_grid() {
        // 2048 units at 12 px are 12 px; one unit more is a step more.
        assert_eq!(scaled(2048, 120, 2048), Length::whole(12));
        assert_eq!(scaled(2049, 120, 2048), Length::steps(121));
        assert_eq!(scaled(0, 120, 2048), Length::ZERO);
        assert_eq!(scaled(u64::MAX, 120, 2048), Length::steps(i32::MAX));
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_monospaced_text_is_six_tenths_of_an_em_a_character() {
        // Liberation Mono has Courier New's widths: 1229 of 2048 units,
        // 0.6 em, for every character; at 11 px eleven characters are
        // 72.61 px, up to the grid 72.7 and up to an even step 72.8.
        let style = Style::new(Role::Detail, Setting::Code);
        let measured = width("10.0.0.0/24", style).unwrap_or(Length::ZERO);
        assert_eq!(measured, Length::steps(728));
        // Ten are 66.01 px: 66.1, and 66.2 even.
        assert_eq!(width("10.0.0.0/8", style), Ok(Length::steps(662)));
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_character_the_face_cannot_draw_is_refused_by_name() {
        let style = Style::new(Role::Title, Setting::Prose);
        let refused = Text::new("Gateway \u{2603}", style, Anchor::Start, Point::default());
        assert_eq!(
            refused,
            Err(Unmeasurable {
                text: "Gateway \u{2603}".to_owned(),
                face: Face::SansBold,
                character: '\u{2603}',
                why: Unseen::Undrawn,
            })
        );
        let broken = Text::new("two\nlines", style, Anchor::Start, Point::default());
        assert!(matches!(
            broken,
            Err(Unmeasurable {
                character: '\n',
                ..
            })
        ));
        assert!(
            refused
                .err()
                .is_some_and(|refusal| atomos_error::said(&refusal).contains("U+2603"))
        );
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn what_a_browser_would_not_draw_as_measured_is_refused_and_why() {
        let style = Style::new(Role::Title, Setting::Prose);
        let why = |content: &str| {
            Text::new(content, style, Anchor::Middle, Point::default())
                .err()
                .map(|refusal| (refusal.character, refusal.why))
        };
        // Spaces a browser collapses: at the start, at the end, doubled.
        assert_eq!(why(" gw01"), Some((' ', Unseen::Collapsed)));
        assert_eq!(why("gw01 "), Some((' ', Unseen::Collapsed)));
        assert_eq!(why("gw01  Router"), Some((' ', Unseen::Collapsed)));
        assert_eq!(why(" "), Some((' ', Unseen::Collapsed)));
        // Characters drawn as nothing, though the face has an advance for
        // the soft hyphen.
        assert!(
            Face::SansBold
                .metrics()
                .advance('\u{AD}')
                .is_some_and(|advance| advance > 0)
        );
        assert_eq!(why("Bild\u{AD}schirm"), Some(('\u{AD}', Unseen::Ignorable)));
        assert_eq!(why("a\u{200B}b"), Some(('\u{200B}', Unseen::Ignorable)));
        assert_eq!(why("tab\there"), Some(('\t', Unseen::Control)));
        // A single space between words, and none at all, are drawn.
        assert_eq!(why("gw01 Router"), None);
        assert_eq!(why(""), None);
        let said = Text::new("gw01 ", style, Anchor::Middle, Point::default())
            .map_or_else(|refusal| atomos_error::said(&refusal), |_| String::new());
        assert!(said.ends_with("which a browser collapses"), "{said}");
        for (unseen, words) in [
            (Unseen::Undrawn, "which the face does not draw"),
            (
                Unseen::Control,
                "a control character, which a line cannot hold",
            ),
            (
                Unseen::Ignorable,
                "a default-ignorable code point, which a browser draws as nothing",
            ),
        ] {
            assert_eq!(unseen.to_string(), words);
        }
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_box_reaches_the_face_s_ascent_and_descent_around_the_baseline() {
        let style = Style::new(Role::Detail, Setting::Prose);
        let baseline = Point::new(Length::whole(100), Length::whole(50));
        let start = Text::new("gw01", style, Anchor::Start, baseline).unwrap_or_else(|refusal| {
            panic!("{}", atomos_error::said(&refusal));
        });
        let middle = Text::new("gw01", style, Anchor::Middle, baseline).unwrap_or_else(|refusal| {
            panic!("{}", atomos_error::said(&refusal));
        });
        // Liberation Sans: ascender 1854, descender -434 of 2048; at 11 px
        // 9.958 and 2.331, up to 10 and 2.4.
        assert_eq!(style.ascent(), Length::whole(10));
        assert_eq!(style.descent(), Length::steps(24));
        assert_eq!(start.line_box().top(), Length::whole(40));
        assert_eq!(start.line_box().left(), Length::whole(100));
        assert_eq!(
            middle.line_box().left() + middle.width().half(),
            Length::whole(100)
        );
        assert_eq!(start.line_box().height(), style.line_height());
        let corner = Text::at_corner("gw01", style, baseline)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(corner.line_box().corner(), baseline);
        assert_eq!(corner.to_string(), "gw01");
        let moved = start.moved(Length::whole(1), Length::whole(2));
        assert_eq!(
            moved.baseline(),
            Point::new(Length::whole(101), Length::whole(52))
        );
        assert_eq!(
            (moved.content(), moved.style(), moved.anchor()),
            ("gw01", style, Anchor::Start)
        );
    }
}

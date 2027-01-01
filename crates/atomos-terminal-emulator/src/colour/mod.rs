// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/color.hh, src/osc-colors.cc, src/osc-colors.hh,
// src/vtetypes.cc's vte::color::rgb::parse), by Christian Persch and the
// other authors VTE names, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 2 of the LGPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as
// docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/color.hh`, `src/osc-colors.cc`, `src/osc-colors.hh`,
//! `src/vtetypes.cc`; translated into Rust, a colour's name read in X.Org's
//! `rgb.txt` in place of Pango's table.
//!
//! Colours as control functions write them.
//!
//! VTE reads a colour in two ways, and this module keeps both:
//! - **A colour of the palette** -- OSC 4, 5 and 10 to 19, which set and
//!   query the 256 indexed colours and the special ones -- is read as
//!   VTE reads it through Pango's `pango_color_parse` ([`Rgb`]'s `FromStr`):
//!   `#` and three, six, nine or twelve hexadecimal digits, the same count
//!   for each component; `rgb:` and the components after it, separated by
//!   `/`, which VTE reads as the `#` form of their digits run together;
//!   or an X11 colour name. A query is answered as `rgb:rrrr/gggg/bbbb`
//!   ([`Rgb::report`]). Which colour of the palette a number of OSC 4 or
//!   OSC 5 names is [`OscColourIndex`].
//! - **A colour of a terminal property** (`vte.icon.color` and every
//!   property of type rgb or rgba) is read by VTE's own parser
//!   ([`parse_any`]): first as CSS writes a colour ([`parse_css_like`]),
//!   then as X11 does ([`parse_x11_like`]), into components between 0 and
//!   1 ([`Rgba`]), and written back as `#RRGGBB` or `#RRGGBBAA`
//!   ([`Rgba::hex`]).
//!
//! The colour names are those of X.Org's rgb.txt that are one word, in
//! lower case; VTE's own table is made the same way, and
//! Pango's, which VTE's palette reads names by, from the same file.

mod names;
mod parse;

use crate::cell::{BOLD_FOREGROUND, CURSOR_BACKGROUND, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND};
use crate::cell::{HIGHLIGHT_BACKGROUND, HIGHLIGHT_FOREGROUND};

pub use parse::{parse_any, parse_css_like, parse_x11_like};

/// A colour of four components between 0 and 1 (VTE's
/// `vte::color::rgba_base<float>`, as its GTK 4 build keeps a terminal
/// property's colour).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Rgba {
    /// Red, 0 to 1.
    pub red: f32,
    /// Green, 0 to 1.
    pub green: f32,
    /// Blue, 0 to 1.
    pub blue: f32,
    /// Opacity, 0 transparent to 1 opaque.
    pub alpha: f32,
}

impl Rgba {
    /// The colour packed in `value`, `bits` bits a component (4, 8, 12 or
    /// 16), red first, with an opacity last if `alpha`, and otherwise
    /// opaque; each component widened to 16 bits by repeating its bits, as
    /// X11 does (VTE's `from_bits`). A width outside 1 to 16 is taken as
    /// the nearest of them.
    #[must_use]
    pub fn from_bits(value: u64, bits: u32, alpha: bool) -> Self {
        let bits = bits.clamp(1, 16);
        let mask = (1_u64 << bits) - 1;
        let mut value = value;
        let mut a = (if alpha { value } else { mask } & mask) << (16 - bits);
        if alpha {
            value >>= bits;
        }
        let mut b = (value & mask) << (16 - bits);
        value >>= bits;
        let mut g = (value & mask) << (16 - bits);
        value >>= bits;
        let mut r = (value & mask) << (16 - bits);
        let mut width = bits;
        while width < 16 {
            r |= r >> width;
            g |= g >> width;
            b |= b >> width;
            a |= a >> width;
            width <<= 1;
        }
        Self {
            red: component(r),
            green: component(g),
            blue: component(b),
            alpha: component(a),
        }
    }

    /// The colour as `#RRGGBB`, or with its opacity `#RRGGBBAA`, in upper
    /// case (VTE's `to_string` of `color_output_format::HEX`).
    #[must_use]
    pub fn hex(self, alpha: bool) -> String {
        let (r, g, b, a) = (
            byte(self.red),
            byte(self.green),
            byte(self.blue),
            byte(self.alpha),
        );
        if alpha {
            format!("#{r:02X}{g:02X}{b:02X}{a:02X}")
        } else {
            format!("#{r:02X}{g:02X}{b:02X}")
        }
    }
}

/// A component of 16 bits as a float between 0 and 1.
fn component(value: u64) -> f32 {
    f32::from(u16::try_from(value).unwrap_or(u16::MAX)) / 65535.0
}

/// A component between 0 and 1 as 8 bits, truncated as VTE's `to_bits`
/// truncates it.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "VTE's to_bits truncates the component times 65535 to an integer; components are clamped to 0..=1 first"
)]
fn byte(value: f32) -> u16 {
    ((f64::from(value.clamp(0.0, 1.0)) * 65535.0) as u16) >> 8
}

/// A colour of 16 bits a component (VTE's `vte::color::rgb`, Pango's
/// `PangoColor`): a colour of the palette.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rgb {
    /// Red.
    pub red: u16,
    /// Green.
    pub green: u16,
    /// Blue.
    pub blue: u16,
}

impl Rgb {
    /// The colour `spec` writes, read as VTE reads the colour of OSC 4, 5
    /// and 10 to 19: an `rgb:` prefix, in any case, made `#` with the `/`
    /// after it dropped; then `#` and three, six, nine or twelve
    /// hexadecimal digits, a third for each component; or a colour name,
    /// in any case and with any spaces but trailing ones. `None` for
    /// anything else, an opacity among it.
    fn spec_colour(spec: &str) -> Option<Self> {
        let rewritten;
        let spec = match spec.get(..4) {
            Some(prefix) if prefix.eq_ignore_ascii_case("rgb:") => {
                rewritten = spec
                    .get(4..)
                    .unwrap_or_default()
                    .chars()
                    .filter(|&character| character != '/')
                    .fold(String::from("#"), |mut text, character| {
                        text.push(character);
                        text
                    });
                rewritten.as_str()
            }
            _ => spec,
        };
        let Some(digits) = spec.strip_prefix('#') else {
            let [red, green, blue] = parse::named(spec, false)?;
            return Some(Self {
                red: u16::from(red) * 0x101,
                green: u16::from(green) * 0x101,
                blue: u16::from(blue) * 0x101,
            });
        };
        if !matches!(digits.len(), 3 | 6 | 9 | 12)
            || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        let width = digits.len() / 3;
        let read = |at: usize| -> Option<u16> {
            let value = u16::from_str_radix(digits.get(at * width..(at + 1) * width)?, 16).ok()?;
            let mut bits = u32::try_from(width * 4).ok()?;
            let mut widened = value << (16 - bits);
            while bits < 16 {
                widened |= widened >> bits;
                bits *= 2;
            }
            Some(widened)
        };
        Some(Self {
            red: read(0)?,
            green: read(1)?,
            blue: read(2)?,
        })
    }

    /// The colour as a query of OSC 4, 5 or 10 to 19 is answered:
    /// `rgb:rrrr/gggg/bbbb`, four lower-case hexadecimal digits a component.
    #[must_use]
    pub fn report(self) -> String {
        format!("rgb:{:04x}/{:04x}/{:04x}", self.red, self.green, self.blue)
    }
}

impl std::str::FromStr for Rgb {
    type Err = Unreadable;

    /// The colour `spec` writes, as OSC 4, 5 and 10 to 19 write one.
    fn from_str(spec: &str) -> Result<Self, Unreadable> {
        Self::spec_colour(spec).ok_or(Unreadable)
    }
}

atomos_error::error! {
    /// A text that is no colour of OSC 4, 5 and 10 to 19.
    #[error(
        "no colour is written so: rgb: and its components, # and hexadecimal digits, or a colour's name are"
    )]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unreadable;
}

/// Which sequence a colour's number belongs to (VTE's
/// `OSCValuedColorSequenceKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OscColourSequence {
    /// OSC 4 and OSC 104: a colour of the 256, or past them OSC 5's.
    XtermColour,
    /// OSC 5 and OSC 105: a special colour.
    XtermSpecialColour,
}

/// A colour OSC 4, 5 and 10 to 19 set or query (VTE's `OSCColorIndex`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OscColourIndex {
    /// A colour of the palette, by its index: 0 to 255, or a special one
    /// ([`crate::cell::DEFAULT_FOREGROUND`] and those after it).
    Palette(u32),
    /// A special colour VTE knows and does not keep (OSC 5's underline,
    /// blink, reverse and italic): set never, queried as its fallback.
    Unimplemented,
}

impl OscColourIndex {
    /// The colour the number `value` of the sequence `sequence` names.
    #[must_use]
    pub fn from_sequence(sequence: OscColourSequence, value: i32) -> Option<Self> {
        match sequence {
            OscColourSequence::XtermColour => match u32::try_from(value) {
                Ok(index) if index < 256 => Some(Self::Palette(index)),
                // OSC 4 ; 256+n is OSC 5 ; n.
                _ => Self::special(value.checked_sub(256)?),
            },
            OscColourSequence::XtermSpecialColour => Self::special(value),
        }
    }

    /// The special colour `value` of OSC 5 names: 0 bold, 1 to 4
    /// underline, blink, reverse and italic, which VTE does not keep.
    const fn special(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Palette(BOLD_FOREGROUND)),
            1..=4 => Some(Self::Unimplemented),
            _ => None,
        }
    }

    /// The colour of the palette a query of this colour is answered with
    /// where the colour itself is not set (VTE's
    /// `fallback_palette_index`): the default foreground for a special
    /// colour not kept, for bold, the cursor's background and the
    /// highlight's background; the default background for the highlight's
    /// foreground.
    #[must_use]
    pub const fn fallback_palette_index(self) -> Option<u32> {
        match self {
            Self::Unimplemented => Some(DEFAULT_FOREGROUND),
            Self::Palette(BOLD_FOREGROUND | CURSOR_BACKGROUND | HIGHLIGHT_BACKGROUND) => {
                Some(DEFAULT_FOREGROUND)
            }
            Self::Palette(HIGHLIGHT_FOREGROUND) => Some(DEFAULT_BACKGROUND),
            Self::Palette(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{OscColourIndex, OscColourSequence, Rgb, Rgba};
    use crate::cell::{
        BOLD_FOREGROUND, CURSOR_BACKGROUND, CURSOR_FOREGROUND, DEFAULT_BACKGROUND,
        DEFAULT_FOREGROUND, HIGHLIGHT_BACKGROUND, HIGHLIGHT_FOREGROUND,
    };

    /// The colour `spec` writes, if any.
    fn rgb_of(spec: &str) -> Option<Rgb> {
        spec.parse().ok()
    }

    /// Verifies: REQ-TERMINAL-4. Technique: partition. Oracle: VTE 0.80.1's
    /// color.hh (`from_bits`).
    #[test]
    fn packed_components_are_widened_by_repeating_their_bits() {
        let colour = Rgba::from_bits(0x789, 4, false);
        assert_eq!(
            colour.red.to_bits(),
            (f32::from(0x7777_u16) / 65535.0).to_bits()
        );
        assert_eq!(
            colour.green.to_bits(),
            (f32::from(0x8888_u16) / 65535.0).to_bits()
        );
        assert_eq!(
            colour.blue.to_bits(),
            (f32::from(0x9999_u16) / 65535.0).to_bits()
        );
        assert_eq!(colour.alpha.to_bits(), 1.0_f32.to_bits());
        let colour = Rgba::from_bits(0x1234_5678, 8, true);
        assert_eq!(colour.hex(true), "#12345678");
        let colour = Rgba::from_bits(0x7_899a_bbcd, 12, false);
        assert_eq!(
            colour.red.to_bits(),
            (f32::from(0x7897_u16) / 65535.0).to_bits()
        );
        // 0x8000 of 0xffff as a float, times 65535, lies just below 0x8000:
        // VTE's truncation writes it 0x7f, as this does.
        let colour = Rgba::from_bits(0xffff_0000_8000, 16, false);
        assert_eq!(colour.hex(false), "#FF007F");
    }

    /// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
    /// color-test.cc (`test_color_to_string`).
    #[test]
    fn a_colour_is_written_back_as_vte_writes_it() {
        for (text, alpha) in [
            ("#000000", false),
            ("#00000000", true),
            ("#123456", false),
            ("#12345678", true),
            ("#ffffff", false),
            ("#ffffffff", true),
        ] {
            let colour = super::parse_css_like(text).expect("the colour reads");
            assert!(colour.hex(alpha).eq_ignore_ascii_case(text), "{text}");
        }
        let outside = Rgba {
            red: 2.0,
            green: -1.0,
            blue: 0.5,
            alpha: 1.0,
        };
        assert_eq!(outside.hex(false), "#FF007F");
    }

    /// Verifies: REQ-TERMINAL-3. Technique: partition, boundary. Oracle: VTE
    /// 0.80.1's vtetypes.cc (`vte::color::rgb::parse`) and Pango's
    /// `pango_color_parse`.
    #[test]
    fn a_palette_colour_reads_as_pango_reads_it() {
        let rgb = |red, green, blue| Some(Rgb { red, green, blue });
        assert_eq!(rgb_of("#789"), rgb(0x7777, 0x8888, 0x9999));
        assert_eq!(rgb_of("#78899a"), rgb(0x7878, 0x8989, 0x9a9a));
        assert_eq!(rgb_of("#7899abbcd"), rgb(0x7897, 0x9ab9, 0xbcdb));
        assert_eq!(rgb_of("#789a9abcbcde"), rgb(0x789a, 0x9abc, 0xbcde));
        assert_eq!(rgb_of("rgb:7/8/9"), rgb(0x7777, 0x8888, 0x9999));
        assert_eq!(rgb_of("RGB:ff/00/80"), rgb(0xffff, 0, 0x8080));
        assert_eq!(rgb_of("rgb:ffff/0000/8080"), rgb(0xffff, 0, 0x8080));
        // VTE runs the components together: unequal widths split anew.
        assert_eq!(rgb_of("rgb:1/22/333"), rgb(0x1212, 0x2323, 0x3333));
        assert_eq!(rgb_of("red"), rgb(0xffff, 0, 0));
        assert_eq!(rgb_of("Alice Blue"), rgb(0xf0f0, 0xf8f8, 0xffff));
        assert_eq!(rgb_of(" red"), rgb(0xffff, 0, 0));
        for nothing in [
            "",
            "#",
            "#12",
            "#1234",
            "#12345678",
            "#1234567890123456",
            "#12g",
            "rgb:",
            "rgb:1/2",
            "red ",
            "nosuchcolour",
            "\u{e9}",
            "#\u{e9}\u{e9}",
            "#\u{e9}a",
        ] {
            assert_eq!(rgb_of(nothing), None, "{nothing:?}");
        }
    }

    /// Verifies: REQ-TERMINAL-3. Technique: partition. Oracle: VTE 0.80.1's
    /// vteseq.cc (`set_color_index`'s reply).
    #[test]
    fn a_query_is_answered_with_sixteen_bits_a_component_in_lower_case() {
        let colour = Rgb {
            red: 0xabcd,
            green: 0x0001,
            blue: 0xff00,
        };
        assert_eq!(colour.report(), "rgb:abcd/0001/ff00");
        assert_eq!(rgb_of(&colour.report()), Some(colour));
    }

    /// Verifies: REQ-TERMINAL-3. Technique: decision-table. Oracle: VTE
    /// 0.80.1's osc-colors.cc.
    #[test]
    fn the_numbers_of_osc_4_and_osc_5_name_their_colours() {
        use OscColourSequence::{XtermColour, XtermSpecialColour};
        assert_eq!(
            OscColourIndex::from_sequence(XtermColour, 0),
            Some(OscColourIndex::Palette(0))
        );
        assert_eq!(
            OscColourIndex::from_sequence(XtermColour, 255),
            Some(OscColourIndex::Palette(255))
        );
        assert_eq!(
            OscColourIndex::from_sequence(XtermColour, 256),
            Some(OscColourIndex::Palette(BOLD_FOREGROUND))
        );
        for value in 257..=260 {
            assert_eq!(
                OscColourIndex::from_sequence(XtermColour, value),
                Some(OscColourIndex::Unimplemented)
            );
        }
        for value in [261, -1, i32::MIN, i32::MAX] {
            assert_eq!(OscColourIndex::from_sequence(XtermColour, value), None);
        }
        assert_eq!(
            OscColourIndex::from_sequence(XtermSpecialColour, 0),
            Some(OscColourIndex::Palette(BOLD_FOREGROUND))
        );
        assert_eq!(
            OscColourIndex::from_sequence(XtermSpecialColour, 4),
            Some(OscColourIndex::Unimplemented)
        );
        assert_eq!(OscColourIndex::from_sequence(XtermSpecialColour, 5), None);
        assert_eq!(OscColourIndex::from_sequence(XtermSpecialColour, -1), None);
    }

    /// Verifies: REQ-TERMINAL-3. Technique: decision-table. Oracle: VTE
    /// 0.80.1's osc-colors.cc (`fallback_palette_index`).
    #[test]
    fn a_colour_not_set_is_answered_by_its_fallback() {
        let fallback = |index| OscColourIndex::fallback_palette_index(index);
        assert_eq!(
            fallback(OscColourIndex::Unimplemented),
            Some(DEFAULT_FOREGROUND)
        );
        for index in [BOLD_FOREGROUND, CURSOR_BACKGROUND, HIGHLIGHT_BACKGROUND] {
            assert_eq!(
                fallback(OscColourIndex::Palette(index)),
                Some(DEFAULT_FOREGROUND)
            );
        }
        assert_eq!(
            fallback(OscColourIndex::Palette(HIGHLIGHT_FOREGROUND)),
            Some(DEFAULT_BACKGROUND)
        );
        for index in [0, 255, DEFAULT_FOREGROUND, CURSOR_FOREGROUND] {
            assert_eq!(fallback(OscColourIndex::Palette(index)), None);
        }
    }
}

// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! The terminal's answer to the Shell's query of its background colour
//! (`OSC 11 ; ? ST`, doc_src/terminal-compatibility.rst), read in the forms
//! terminals answer in: X11's colour strings -- `rgb:r/g/b` of one to four
//! hexadecimal digits a channel, scaled, and the older `#rgb` of one to
//! four digits, the most significant bits (Xlib, "Color Strings",
//! `XParseColor`) -- and xterm's `rgba:r/g/b/a`, `rgb:` with an alpha
//! channel, which Xlib does not read (terminal-compatibility.rst names it
//! a valid answer) -- and its perceived lightness,
//! CIE 1976 L*, from which the Shell tells a dark theme from a light one
//! (`fish_terminal_color_theme`). A module of its own: the Shell's one
//! reader of a colour a terminal says.

use std::fmt;

/// A colour the terminal says, each channel of 16 bits; an alpha it gives
/// is not kept (terminal-compatibility.rst: it would need the colour behind
/// to mean anything).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BackgroundColour {
    /// The red channel.
    red: u16,
    /// The green channel.
    green: u16,
    /// The blue channel.
    blue: u16,
}

/// Why an answer is no colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    /// It starts with none of `rgb:`, `rgba:` and `#`.
    Form,
    /// It has too few or too many channels for its form.
    Channels,
    /// A channel is empty, longer than four digits, or holds what is no
    /// hexadecimal digit.
    Channel,
}

impl Error {
    /// Why the answer is no colour, in words; the error has no cause under
    /// it.
    #[must_use]
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Error::Form => "the colour starts with none of rgb:, rgba: and #",
            Error::Channels => "the colour has too few or too many channels",
            Error::Channel => "a channel of the colour is no run of one to four hexadecimal digits",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

/// The value of a channel's one to four hexadecimal digits, and how many.
fn digits(channel: &[u8]) -> Result<(u32, u32), Error> {
    if !(1..=4).contains(&channel.len()) {
        return Err(Error::Channel);
    }
    let (mut value, mut count) = (0, 0);
    for &digit in channel {
        value = value * 16 + char::from(digit).to_digit(16).ok_or(Error::Channel)?;
        count += 1;
    }
    Ok((value, count))
}

/// A channel of the `rgb:` forms: its digits scaled to 16 bits, `h` of 4
/// bits to `hhhh` of 16.
fn scaled(channel: &[u8]) -> Result<u16, Error> {
    let (value, count) = digits(channel)?;
    let largest = 16_u32.pow(count) - 1;
    // value <= largest, so the quotient is at most 0xffff.
    Ok(u16::try_from(0xffff * value / largest).unwrap_or(u16::MAX))
}

/// A channel of the `#` form: its digits the most significant bits.
fn shifted(channel: &[u8]) -> Result<u16, Error> {
    let (value, count) = digits(channel)?;
    Ok(u16::try_from(value << (4 * (4 - count))).unwrap_or(u16::MAX))
}

/// How a channel's digits are read.
type ChannelReader = fn(&[u8]) -> Result<u16, Error>;

/// Reads the colour of an answer, without its `OSC 11 ;` and its ending.
pub(crate) fn read(answer: &[u8]) -> Result<BackgroundColour, Error> {
    let (channels, channel_count, channel_of): (Vec<&[u8]>, usize, ChannelReader) =
        if let Some(rest) = answer.strip_prefix(b"rgb:") {
            (rest.split(|&byte| byte == b'/').collect(), 3, scaled)
        } else if let Some(rest) = answer.strip_prefix(b"rgba:") {
            (rest.split(|&byte| byte == b'/').collect(), 4, scaled)
        } else if let Some(rest) = answer.strip_prefix(b"#") {
            // Three channels of equal length, up to four digits each.
            let length = rest.len() / 3;
            if rest.len() % 3 != 0 || length == 0 {
                return Err(Error::Channels);
            }
            (rest.chunks(length).collect(), 3, shifted)
        } else {
            return Err(Error::Form);
        };
    if channels.len() != channel_count {
        return Err(Error::Channels);
    }
    let colour = BackgroundColour {
        red: channel_of(channels[0])?,
        green: channel_of(channels[1])?,
        blue: channel_of(channels[2])?,
    };
    // An alpha is read, so that a malformed one refuses the answer, and
    // dropped.
    if let Some(alpha) = channels.get(3) {
        channel_of(alpha)?;
    }
    Ok(colour)
}

/// A channel of sRGB made linear (IEC 61966-2-1:1999, the inverse of its
/// transfer function).
fn linear(channel: u16) -> f32 {
    let value = f32::from(channel) / f32::from(u16::MAX);
    if value <= 0.040_45 {
        value / 12.92
    } else {
        ((value + 0.055) / 1.055).powf(2.4)
    }
}

impl BackgroundColour {
    /// The colour of these channels.
    #[cfg(test)]
    pub(crate) const fn new(red: u16, green: u16, blue: u16) -> Self {
        Self { red, green, blue }
    }

    /// The colour's perceived lightness, CIE 1976 L* over 100: 0 black, 1
    /// white, 0.5 the perceptual middle grey. Its relative luminance is
    /// sRGB's (ITU-R BT.709 primaries, D65); L* is CIE 15:2004's, the
    /// linear part below (6/29)^3.
    #[must_use]
    pub(crate) fn perceived_lightness(self) -> f32 {
        let luminance =
            0.2126 * linear(self.red) + 0.7152 * linear(self.green) + 0.0722 * linear(self.blue);
        let lightness = if luminance <= 216.0 / 24_389.0 {
            luminance * (24_389.0 / 27.0)
        } else {
            luminance.cbrt() * 116.0 - 16.0
        };
        lightness / 100.0
    }
}

#[cfg(test)]
mod tests {
    use crate::input::colour::{BackgroundColour, Error, read};

    /// Verifies: REQ-SHELL-129. Technique: syntax. Oracle: specification.
    #[test]
    fn each_form_of_a_colour_string_is_read_scaled_or_shifted() {
        for (answer, colour) in [
            ("rgb:ffff/ffff/ffff", (0xffff, 0xffff, 0xffff)),
            ("rgb:0000/8000/ffff", (0, 0x8000, 0xffff)),
            // One digit of 4 bits scaled: f is 0xffff, 8 is 8/15 of it.
            ("rgb:f/8/0", (0xffff, 0x8888, 0)),
            ("rgb:ff/80/00", (0xffff, 0x8080, 0)),
            ("rgb:fff/800/000", (0xffff, 0x8007, 0)),
            ("rgb:F/e/D", (0xffff, 0xeeee, 0xdddd)),
            ("rgba:0000/0000/4443/cccc", (0, 0, 0x4443)),
            // The older form: the most significant bits, #3a7 = #3000a0007000.
            ("#3a7", (0x3000, 0xa000, 0x7000)),
            ("#1a2b3c", (0x1a00, 0x2b00, 0x3c00)),
            ("#123456789", (0x1230, 0x4560, 0x7890)),
            ("#111122223333", (0x1111, 0x2222, 0x3333)),
        ] {
            let (red, green, blue) = colour;
            assert_eq!(
                read(answer.as_bytes()),
                Ok(BackgroundColour::new(red, green, blue)),
                "{answer}"
            );
        }
    }

    /// Verifies: REQ-SHELL-129. Technique: syntax. Oracle: specification.
    #[test]
    fn a_colour_string_out_of_its_grammar_is_refused_saying_why() {
        for (answer, why) in [
            ("", Error::Form),
            ("hsl:0/0/0", Error::Form),
            ("rgb:0/0", Error::Channels),
            ("rgb:0/0/0/0", Error::Channels),
            ("rgba:0/0/0", Error::Channels),
            ("rgb:0//0", Error::Channel),
            ("rgb:0/12345/0", Error::Channel),
            ("rgb:0/+f/0", Error::Channel),
            ("rgb:g/0/0", Error::Channel),
            ("rgb:0/0/x", Error::Channel),
            ("rgba:0/0/0/z", Error::Channel),
            ("#", Error::Channels),
            ("#12", Error::Channels),
            ("#1234567890123", Error::Channels),
            ("#12345678901234567", Error::Channels),
            ("#12g", Error::Channel),
            ("#11111222223333", Error::Channels),
            ("#111112222233333", Error::Channel),
        ] {
            assert_eq!(read(answer.as_bytes()), Err(why), "{answer}");
        }
        assert_eq!(
            Error::Channel.to_string(),
            "a channel of the colour is no run of one to four hexadecimal digits"
        );
        assert_eq!(
            Error::Form.to_string(),
            "the colour starts with none of rgb:, rgba: and #"
        );
        assert_eq!(
            Error::Channels.to_string(),
            "the colour has too few or too many channels"
        );
    }

    /// Verifies: REQ-SHELL-129. Technique: boundary. Oracle: specification.
    #[test]
    fn lightness_is_cie_l_star_over_a_hundred() {
        // CIE L* of sRGB: black 0, white 100, the primaries 53.24, 87.73
        // and 32.30, `#777777` 50.03 and `#767676` 49.64 either side of the
        // middle, `#010101` in the linear part, 0.27.
        for (colour, lightness) in [
            ((0, 0, 0), 0.0),
            ((0xffff, 0xffff, 0xffff), 1.0),
            ((0xffff, 0, 0), 0.5323),
            ((0, 0xffff, 0), 0.8774),
            ((0, 0, 0xffff), 0.3230),
            ((0x7777, 0x7777, 0x7777), 0.5003),
            ((0x7676, 0x7676, 0x7676), 0.4964),
            ((0x0101, 0x0101, 0x0101), 0.0027),
        ] {
            let (red, green, blue) = colour;
            let measured = BackgroundColour::new(red, green, blue).perceived_lightness();
            assert!(
                (measured - lightness).abs() < 0.0005,
                "{colour:x?}: {measured}"
            );
        }
        assert!(BackgroundColour::new(0x7777, 0x7777, 0x7777).perceived_lightness() >= 0.5);
        assert!(BackgroundColour::new(0x7676, 0x7676, 0x7676).perceived_lightness() < 0.5);
    }
}

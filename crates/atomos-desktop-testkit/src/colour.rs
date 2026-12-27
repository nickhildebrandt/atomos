// SPDX-License-Identifier: Apache-2.0

//! The label colours as a test measures them (the rulebook's R23.16):
//! libadwaita's accent colour each of the desktop's [`Accent`]s is, whose
//! sRGB bytes are the palette's ([`Accent::srgb`]), and its
//! standalone form in the light or the dark style, which the kit's
//! stylesheet draws a title and a swatch in; the colour drawn at a
//! widget's centre; and the contrast of two colours, WCAG 2.2's. The kit's
//! own tests hold every colour to libadwaita's against its backgrounds, the
//! shell's against the fills of its top bar.

use atomos_palette::Accent;
use gtk::prelude::*;

use crate::picture;

/// The contrast WCAG 2.2 asks of text of normal size (1.4.3, AA).
pub const TEXT_CONTRAST: f64 = 4.5;

/// The contrast WCAG 2.2 asks of a graphical object such as a swatch
/// (1.4.11, AA).
pub const MARK_CONTRAST: f64 = 3.0;

/// libadwaita's accent colour an accent is, whose CSS variable
/// `--accent-<word>` the kit's stylesheet draws it by.
#[must_use]
pub const fn libadwaita(accent: Accent) -> adw::AccentColor {
    match accent {
        Accent::Blue => adw::AccentColor::Blue,
        Accent::Teal => adw::AccentColor::Teal,
        Accent::Green => adw::AccentColor::Green,
        Accent::Yellow => adw::AccentColor::Yellow,
        Accent::Orange => adw::AccentColor::Orange,
        Accent::Red => adw::AccentColor::Red,
        Accent::Pink => adw::AccentColor::Pink,
        Accent::Purple => adw::AccentColor::Purple,
        Accent::Slate => adw::AccentColor::Slate,
    }
}

/// libadwaita's standalone form of `colour` in the dark style or the
/// light one, in channels of 255: what the kit draws a title and a swatch
/// in.
#[must_use]
pub fn standalone(colour: Accent, dark: bool) -> [f64; 3] {
    channels(&libadwaita(colour).to_standalone_rgba(dark))
}

/// A colour's channels of 255, as a screen shows them: GTK's CSS keeps a
/// colour that Oklab put beyond sRGB's gamut as it is (a channel below 0
/// or above 1), which is drawn clipped to the gamut, as libadwaita clips
/// its own.
#[must_use]
pub fn channels(colour: &gtk::gdk::RGBA) -> [f64; 3] {
    [colour.red(), colour.green(), colour.blue()]
        .map(|channel| f64::from(channel.clamp(0.0, 1.0)) * 255.0)
}

/// The relative luminance of a colour given in channels of 255 (WCAG 2.2,
/// "relative luminance").
fn luminance(colour: [f64; 3]) -> f64 {
    let [red, green, blue] = colour.map(|channel| {
        let channel = channel / 255.0;
        if channel <= 0.040_45 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

/// The contrast ratio of two colours given in channels of 255 (WCAG 2.2,
/// "contrast ratio"): from 1 for two alike to 21 for black and white.
#[must_use]
pub fn contrast(one: [f64; 3], other: [f64; 3]) -> f64 {
    let (one, other) = (luminance(one), luminance(other));
    (one.max(other) + 0.05) / (one.min(other) + 0.05)
}

/// The colour drawn at the centre of `widget`, in channels of 255, and its
/// opacity of 255.
///
/// # Errors
///
/// [`picture::Error`] where the widget could not be rendered.
pub fn centre(widget: &impl IsA<gtk::Widget>) -> Result<([f64; 3], u8), picture::Error> {
    let drawn = picture::rendered(widget)?;
    let mut downloader = gtk::gdk::TextureDownloader::new(&drawn);
    downloader.set_format(gtk::gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    let at = usize::try_from(drawn.height() / 2).unwrap_or_default() * stride
        + usize::try_from(drawn.width() / 2).unwrap_or_default() * 4;
    let [red, green, blue, alpha] = [0, 1, 2, 3].map(|channel| bytes[at + channel]);
    Ok(([red, green, blue].map(f64::from), alpha))
}

#[cfg(test)]
mod tests {
    use atomos_palette::Accent;

    use super::{channels, contrast, libadwaita};

    /// Verifies: R23.16.
    #[test]
    fn every_accent_is_libadwaita_s_accent_colour_of_its_word() {
        use gtk::glib::prelude::*;

        // libadwaita names each accent colour by its enumeration's nick,
        // the word its CSS variable `--accent-<word>` carries.
        for accent in Accent::ALL {
            let value = libadwaita(accent).to_value();
            let nick = gtk::glib::EnumValue::from_value(&value).map_or_else(
                || panic!("{accent:?}: no accent colour of libadwaita's"),
                |(_, named)| named.nick().to_owned(),
            );
            assert_eq!(nick, accent.word(), "{accent:?}");
        }
    }

    /// Verifies: R23.16.
    #[test]
    fn black_and_white_are_21_to_1_and_a_colour_with_itself_1_to_1() {
        let (black, white) = ([0.0; 3], [255.0; 3]);
        assert!((contrast(black, white) - 21.0).abs() < 1e-9);
        assert!((contrast(white, black) - 21.0).abs() < 1e-9);
        assert!((contrast([128.0, 64.0, 32.0], [128.0, 64.0, 32.0]) - 1.0).abs() < 1e-12);
        // WCAG's worked value: #767676 on white is 4.54:1, the darkest grey
        // that passes for text.
        let grey = contrast([118.0; 3], white);
        assert!((4.53..4.55).contains(&grey), "{grey}");
    }

    #[test]
    fn a_channel_beyond_the_gamut_is_clipped_to_it() {
        let rgba = gtk::gdk::RGBA::new(1.2, 0.5, -0.1, 1.0);
        assert_eq!(channels(&rgba), [255.0, 127.5, 0.0]);
    }
}

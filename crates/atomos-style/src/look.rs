// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `libadwaita`: `base.css`, `defaults-light.css`, `defaults-dark.css`; their values read
//! and typed, no line translated.
//!
//! The look: every value of it, in this one file. The values are
//! libadwaita 1.7.6's, as its stylesheet states them (`base.css`,
//! `defaults-light.css` and `defaults-dark.css`) and as the measurement
//! 0425 recorded them, and its accent colours as libadwaita computes them
//! (`adw_accent_color_to_rgba`, `adw_accent_color_to_standalone_rgba`).
//! A differential test holds each one to an extract of that record
//! checked in beside the tests (`tests/fixtures/libadwaita/`).
//!
//! A fork that wants another look edits this file, and this file alone,
//! and blesses its pictures again; atomos's own look stays libadwaita's
//! (D-20261226-1638). Nothing here computes a colour: a standalone colour
//! is written as libadwaita's computation gives it, and the test computes
//! it again from its background to hold it. The durations and curves of
//! the transitions are `atomos-motion`'s, named here, never written.

use atomos_motion::Curve;
use atomos_palette::{Accent, Swatch};

use crate::appearance::Scheme;
use crate::colour::{Colour, Tone};
use crate::layer::{Layer, Opacity};
use crate::metric::{Radius, Shadow, ShadowLayer, Spacing};
use crate::transition::{Timing, Transition};
use crate::typography::{Family, Font, TypeStyle};

/// The accent in use: libadwaita's default, blue. It is the look's, fixed
/// when atomos is built, never a setting (D-20261223-0742).
const ACCENT: Accent = Accent::DEFAULT;

/// White, opaque.
const WHITE: Colour = Colour::opaque([0xff, 0xff, 0xff]);

/// libadwaita's light text: a blue-black at 80 % (`rgb(0 0 6 / 80%)`).
const INK: Colour = Colour::translucent([0, 0, 6], 800);

/// libadwaita's shades: the blue-black at a share (`rgb(0 0 6 / 7%)`).
const fn shade(thousandths: u16) -> Colour {
    Colour::translucent([0, 0, 6], thousandths)
}

/// One of the GNOME palette's colours.
const fn swatch(swatch: Swatch) -> Colour {
    Colour::opaque(swatch.srgb())
}

/// A colour of its bytes, opaque.
const fn rgb(red: u8, green: u8, blue: u8) -> Colour {
    Colour::opaque([red, green, blue])
}

/// The colour of `of` in `scheme`.
pub(crate) const fn tone(of: Tone, scheme: Scheme) -> Colour {
    let dark = matches!(scheme, Scheme::Dark);
    let (light, night) = match of {
        Tone::AccentBackground => return Colour::opaque(ACCENT.srgb()),
        Tone::AccentForeground
        | Tone::DestructiveForeground
        | Tone::SuccessForeground
        | Tone::ErrorForeground => return WHITE,
        Tone::Accent => return accent_standalone(ACCENT, dark),
        Tone::AccentBackgroundOf(accent) => return Colour::opaque(accent.srgb()),
        Tone::AccentOf(accent) => return accent_standalone(accent, dark),
        Tone::DestructiveBackground | Tone::ErrorBackground => {
            (swatch(Swatch::Red3), swatch(Swatch::Red4))
        }
        Tone::Destructive | Tone::Error => (rgb(195, 0, 0), rgb(255, 147, 140)),
        Tone::SuccessBackground => (swatch(Swatch::Green4), swatch(Swatch::Green5)),
        Tone::Success => (rgb(0, 124, 61), rgb(120, 233, 171)),
        Tone::WarningBackground => (swatch(Swatch::Yellow5), rgb(0xcd, 0x93, 0x09)),
        Tone::WarningForeground => return Colour::translucent([0, 0, 0], 800),
        Tone::Warning => (rgb(144, 84, 0), rgb(255, 194, 82)),
        Tone::WindowBackground | Tone::HeaderBarBackdrop => {
            (rgb(0xfa, 0xfa, 0xfb), rgb(0x22, 0x22, 0x26))
        }
        Tone::WindowForeground
        | Tone::ViewForeground
        | Tone::HeaderBarForeground
        | Tone::HeaderBarBorder
        | Tone::SidebarForeground
        | Tone::SecondarySidebarForeground
        | Tone::CardForeground
        | Tone::DialogForeground
        | Tone::PopoverForeground
        | Tone::ThumbnailForeground
        | Tone::ActiveToggleForeground
        | Tone::OverviewForeground => (INK, WHITE),
        Tone::ViewBackground => (WHITE, rgb(0x1d, 0x1d, 0x20)),
        Tone::HeaderBarBackground => (WHITE, rgb(0x2e, 0x2e, 0x32)),
        Tone::HeaderBarShade => (shade(120), shade(360)),
        Tone::HeaderBarDarkerShade => (shade(120), Colour::translucent([0, 0, 12], 900)),
        Tone::SidebarBackground => (rgb(0xeb, 0xeb, 0xed), rgb(0x2e, 0x2e, 0x32)),
        Tone::SidebarBackdrop => (rgb(0xf2, 0xf2, 0xf4), rgb(0x28, 0x28, 0x2c)),
        Tone::SidebarBorder | Tone::SecondarySidebarBorder | Tone::CardShade => {
            (shade(70), shade(360))
        }
        Tone::SidebarShade | Tone::SecondarySidebarShade | Tone::PopoverShade | Tone::Shade => {
            (shade(70), shade(250))
        }
        Tone::SecondarySidebarBackground | Tone::OverviewBackground => {
            (rgb(0xf3, 0xf3, 0xf5), rgb(0x28, 0x28, 0x2c))
        }
        Tone::SecondarySidebarBackdrop => (rgb(0xf6, 0xf6, 0xfa), rgb(0x25, 0x25, 0x29)),
        Tone::CardBackground => (WHITE, Colour::translucent([0xff, 0xff, 0xff], 80)),
        Tone::DialogBackground => (rgb(0xfa, 0xfa, 0xfb), rgb(0x36, 0x36, 0x3a)),
        Tone::PopoverBackground => (WHITE, rgb(0x36, 0x36, 0x3a)),
        Tone::ThumbnailBackground => (WHITE, rgb(0x39, 0x39, 0x3d)),
        Tone::ScrollbarOutline => (WHITE, Colour::translucent([0, 0, 12], 950)),
        Tone::ActiveToggleBackground => (WHITE, Colour::translucent([0xff, 0xff, 0xff], 200)),
        Tone::Banner => return rgb(0x7d, 0x7d, 0x83),
    };
    if dark { night } else { light }
}

/// An accent standing alone in the dark scheme or the light one, as
/// libadwaita computes it: its Oklab lightness held to 0.5 at most in the
/// light scheme and to 0.85 at least in the dark one, a channel beyond
/// sRGB's gamut clipped.
const fn accent_standalone(accent: Accent, dark: bool) -> Colour {
    let (light, night) = match accent {
        Accent::Blue => ([4, 97, 190], [129, 208, 255]),
        Accent::Teal => ([0, 113, 132], [123, 223, 244]),
        Accent::Green => ([21, 119, 46], [141, 230, 152]),
        Accent::Yellow => ([144, 83, 0], [255, 192, 87]),
        Accent::Orange => ([182, 34, 0], [255, 156, 91]),
        Accent::Red => ([192, 0, 35], [255, 136, 140]),
        Accent::Pink => ([162, 50, 108], [255, 160, 216]),
        Accent::Purple => ([137, 57, 164], [251, 167, 255]),
        Accent::Slate => ([82, 102, 120], [187, 209, 229]),
    };
    Colour::opaque(if dark { night } else { light })
}

/// An opacity's share of the whole, in thousandths. The dimmed one is the
/// desktop's pulse's, the one place it is said (decision 0257).
pub(crate) const fn opacity(opacity: Opacity) -> u16 {
    match opacity {
        Opacity::Dim => thousandths(atomos_motion::DIM),
        Opacity::Disabled => 500,
        Opacity::Border => 150,
    }
}

/// `fraction` of the whole in thousandths, the nearest.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a fraction from 0 to 1 is from 0 to 1,000 thousandths, which a u16 holds"
)]
const fn thousandths(fraction: f64) -> u16 {
    (fraction * 1000.0 + 0.5) as u16
}

/// A state layer's share of its colour, in thousandths.
pub(crate) const fn layer(layer: Layer) -> u16 {
    match layer {
        Layer::ControlHovered => 70,
        Layer::ControlPressed => 160,
        Layer::ControlChecked => 100,
        Layer::ControlCheckedHovered => 130,
        Layer::ControlCheckedPressed => 190,
        Layer::RowHovered => 40,
        Layer::RowPressed => 80,
        Layer::Selected => 250,
        Layer::SelectedHovered => 320,
        Layer::SelectedPressed => 390,
    }
}

/// The tone a state layer is of; none for the element's own foreground.
pub(crate) const fn layer_tone(layer: Layer) -> Option<Tone> {
    match layer {
        Layer::Selected | Layer::SelectedHovered | Layer::SelectedPressed => {
            Some(Tone::AccentBackground)
        }
        Layer::ControlHovered
        | Layer::ControlPressed
        | Layer::ControlChecked
        | Layer::ControlCheckedHovered
        | Layer::ControlCheckedPressed
        | Layer::RowHovered
        | Layer::RowPressed => None,
    }
}

/// A spacing's length in logical pixels: the look's own grid, as
/// libadwaita has no spacing to take.
pub(crate) const fn spacing(spacing: Spacing) -> i16 {
    match spacing {
        Spacing::ExtraSmall => 3,
        Spacing::Small => 6,
        Spacing::Medium => 12,
        Spacing::Large => 24,
    }
}

/// A radius in logical pixels; none for a pill's, as round as its box.
pub(crate) const fn radius(radius: Radius) -> Option<i16> {
    match radius {
        Radius::Small => Some(6),
        Radius::Control => Some(9),
        Radius::Card => Some(12),
        Radius::Window => Some(15),
        Radius::Alert => Some(18),
        Radius::Pill => None,
    }
}

/// The focus ring's tone.
pub(crate) const FOCUS_RING_TONE: Tone = Tone::Accent;

/// The share of its tone the focus ring is drawn at, in thousandths.
pub(crate) const FOCUS_RING_THOUSANDTHS: u16 = 500;

/// The focus ring's width in logical pixels.
pub(crate) const FOCUS_RING_WIDTH: i16 = 2;

/// How far outside its control's edge the focus ring lies.
pub(crate) const FOCUS_RING_OFFSET: i16 = -2;

/// A shadow's layers.
pub(crate) const fn shadow(shadow: Shadow) -> &'static [ShadowLayer] {
    match shadow {
        Shadow::Card => &CARD,
        Shadow::Popover => &POPOVER,
        Shadow::Window => &WINDOW,
        Shadow::Toast => &TOAST,
    }
}

/// A card's shadow.
const CARD: [ShadowLayer; 3] = [
    ShadowLayer::new([0, 0], 0, 1, shade(30)),
    ShadowLayer::new([0, 1], 3, 1, shade(70)),
    ShadowLayer::new([0, 2], 6, 2, shade(30)),
];

/// A popover's shadow.
const POPOVER: [ShadowLayer; 2] = [
    ShadowLayer::new([0, 1], 5, 1, Colour::translucent([0, 0, 0], 90)),
    ShadowLayer::new([0, 2], 14, 3, Colour::translucent([0, 0, 0], 50)),
];

/// A focused window's shadow.
const WINDOW: [ShadowLayer; 5] = [
    ShadowLayer::new([0, 1], 3, 3, Colour::translucent([0, 0, 0], 0)),
    ShadowLayer::new([0, 2], 8, 2, Colour::translucent([0, 0, 0], 130)),
    ShadowLayer::new([0, 3], 20, 10, Colour::translucent([0, 0, 0], 90)),
    ShadowLayer::new([0, 6], 32, 16, Colour::translucent([0, 0, 0], 40)),
    ShadowLayer::new([0, 0], 0, 1, Colour::translucent([0, 0, 0], 5)),
];

/// A toast's shadow.
const TOAST: [ShadowLayer; 2] = [
    ShadowLayer::new([0, 1], 3, 1, shade(70)),
    ShadowLayer::new([0, 2], 6, 2, shade(30)),
];

/// A transition's timing: the desktop's one duration along its kind's
/// curve (decision 0257), and no time under reduced motion.
pub(crate) const fn transition(transition: Transition, reduced_motion: bool) -> Timing {
    let curve = match transition {
        Transition::Fade => Curve::Fade,
        Transition::Move => Curve::Move,
    };
    let milliseconds = if reduced_motion {
        0
    } else {
        atomos_motion::MILLISECONDS
    };
    Timing::new(milliseconds, curve)
}

/// The font a text style asks.
pub(crate) const fn font(style: TypeStyle) -> Font {
    let (weight, size) = match style {
        TypeStyle::Title1 => (Some(800), Some(181)),
        TypeStyle::Title2 => (Some(800), Some(136)),
        TypeStyle::Title3 => (Some(700), Some(136)),
        TypeStyle::Title4 => (Some(700), Some(118)),
        TypeStyle::Heading => (Some(700), None),
        TypeStyle::CaptionHeading => (Some(700), Some(82)),
        TypeStyle::Caption => (Some(400), Some(82)),
        TypeStyle::Body => (Some(400), None),
        TypeStyle::Monospace => {
            return Font::new(None, None, Family::Monospace, false);
        }
        TypeStyle::Numeric => return Font::new(None, None, Family::Interface, true),
    };
    Font::new(weight, size, Family::Interface, false)
}

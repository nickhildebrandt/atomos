// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The colours of the look: [`Tone`], the token a component names, and
//! [`Colour`], what a tone resolves to in a scheme -- sRGB's encoded red,
//! green and blue, a byte each, and an opacity in thousandths, straight
//! (not premultiplied), as libadwaita's stylesheet writes a colour
//! (`rgb(0 0 6 / 80%)`). Only the look's module makes a colour; nothing
//! outside this crate can.

use atomos_palette::Accent;

use crate::appearance::{Aspect, Aspects, Scheme};
use crate::look;

/// A share from nothing to the whole, in thousandths: an opacity, as
/// libadwaita writes it in percent (`55%`) or, once, in a half percent
/// (`0.5%`, the outline of a window's shadow).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Share(u16);

impl Share {
    /// The whole: fully opaque.
    pub const WHOLE: Self = Self(1000);

    /// `thousandths` of the whole, at most the whole.
    pub(crate) const fn thousandths_of(thousandths: u16) -> Self {
        if thousandths > 1000 {
            Self::WHOLE
        } else {
            Self(thousandths)
        }
    }

    /// The share in thousandths, from 0 to 1,000.
    #[must_use]
    pub const fn thousandths(self) -> u16 {
        self.0
    }

    /// The share as a byte, from 0 to 255, the nearest: an alpha as the
    /// scene holds it.
    #[must_use]
    pub fn byte(self) -> u8 {
        // At most (1000 * 255 + 500) / 1000 = 255: a share is never more
        // than the whole, so the byte always holds it.
        u8::try_from((u32::from(self.0) * 255 + 500) / 1000).unwrap_or(u8::MAX)
    }
}

/// A resolved colour: sRGB's encoded channels, a byte each, and its
/// opacity, straight. It has no public constructor: a colour comes from a
/// [`Tone`] resolved in a scheme ([`crate::Resolver::tone`]) or from
/// another token of the look, so that no program writes a colour of its
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Colour {
    red: u8,
    green: u8,
    blue: u8,
    opacity: Share,
}

impl Colour {
    /// The opaque colour of `channels`.
    pub(crate) const fn opaque(channels: [u8; 3]) -> Self {
        Self::translucent(channels, 1000)
    }

    /// `channels` at `thousandths` of the whole.
    pub(crate) const fn translucent(channels: [u8; 3], thousandths: u16) -> Self {
        let [red, green, blue] = channels;
        Self {
            red,
            green,
            blue,
            opacity: Share::thousandths_of(thousandths),
        }
    }

    /// Its red, sRGB's encoded value.
    #[must_use]
    pub const fn red(self) -> u8 {
        self.red
    }

    /// Its green, sRGB's encoded value.
    #[must_use]
    pub const fn green(self) -> u8 {
        self.green
    }

    /// Its blue, sRGB's encoded value.
    #[must_use]
    pub const fn blue(self) -> u8 {
        self.blue
    }

    /// Its opacity: [`Share::WHOLE`] covers, nought lets everything
    /// through.
    #[must_use]
    pub const fn opacity(self) -> Share {
        self.opacity
    }
}

/// A colour of the look by its part, as libadwaita names it in its
/// stylesheet (`--window-bg-color` is [`Tone::WindowBackground`]): a
/// surface's background and foreground, the shades and borders that part
/// surfaces, the accent and the signal colours. A tone resolves to a
/// [`Colour`] in a scheme; most differ between the light and the dark
/// one, a few are the same in both ([`Tone::reads`]).
///
/// libadwaita writes a background `-bg-color`, a foreground `-fg-color`,
/// and a colour that stands alone on a surface -- text or an icon in the
/// accent or a signal colour -- without a suffix (`--accent-color`): its
/// background's colour with its Oklab lightness held to 0.5 at most in the
/// light scheme and 0.85 at least in the dark one (`--standalone-color-oklab`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tone {
    /// The accent in use as a background: a suggested button, a selection,
    /// a switch that is on (`--accent-bg-color`).
    AccentBackground,
    /// What is written on the accent (`--accent-fg-color`).
    AccentForeground,
    /// The accent in use standing alone: a link, an accented label, the
    /// focus ring (`--accent-color`).
    Accent,
    /// One of the nine accents as a background, whatever accent is in
    /// use (`--accent-<word>`).
    AccentBackgroundOf(Accent),
    /// One of the nine accents standing alone: the colour of a label a
    /// person gives an item (decision 0267, R23.16), as libadwaita
    /// computes it (`adw_accent_color_to_standalone_rgba`).
    AccentOf(Accent),
    /// A destructive action's background (`--destructive-bg-color`).
    DestructiveBackground,
    /// What is written on it (`--destructive-fg-color`).
    DestructiveForeground,
    /// A destructive action standing alone (`--destructive-color`).
    Destructive,
    /// Success as a background (`--success-bg-color`).
    SuccessBackground,
    /// What is written on it (`--success-fg-color`).
    SuccessForeground,
    /// Success standing alone (`--success-color`).
    Success,
    /// A warning as a background (`--warning-bg-color`).
    WarningBackground,
    /// What is written on it (`--warning-fg-color`).
    WarningForeground,
    /// A warning standing alone (`--warning-color`).
    Warning,
    /// An error as a background (`--error-bg-color`).
    ErrorBackground,
    /// What is written on it (`--error-fg-color`).
    ErrorForeground,
    /// An error standing alone (`--error-color`).
    Error,
    /// A window's background (`--window-bg-color`).
    WindowBackground,
    /// A window's text (`--window-fg-color`).
    WindowForeground,
    /// A view's background: a list, a text view, a grid
    /// (`--view-bg-color`).
    ViewBackground,
    /// A view's text (`--view-fg-color`).
    ViewForeground,
    /// A header bar's background (`--headerbar-bg-color`).
    HeaderBarBackground,
    /// A header bar's text (`--headerbar-fg-color`).
    HeaderBarForeground,
    /// A header bar's border (`--headerbar-border-color`).
    HeaderBarBorder,
    /// A header bar's background in a window that is not focused
    /// (`--headerbar-backdrop-color`).
    HeaderBarBackdrop,
    /// The shade beneath a header bar (`--headerbar-shade-color`).
    HeaderBarShade,
    /// The darker shade beneath a header bar where the content below is a
    /// view (`--headerbar-darker-shade-color`).
    HeaderBarDarkerShade,
    /// A sidebar's background (`--sidebar-bg-color`).
    SidebarBackground,
    /// A sidebar's text (`--sidebar-fg-color`).
    SidebarForeground,
    /// A sidebar's background in a window that is not focused
    /// (`--sidebar-backdrop-color`).
    SidebarBackdrop,
    /// The border between a sidebar and the content
    /// (`--sidebar-border-color`).
    SidebarBorder,
    /// The shade a sidebar casts (`--sidebar-shade-color`).
    SidebarShade,
    /// A second sidebar's background, of a three-pane layout
    /// (`--secondary-sidebar-bg-color`).
    SecondarySidebarBackground,
    /// A second sidebar's text (`--secondary-sidebar-fg-color`).
    SecondarySidebarForeground,
    /// A second sidebar's background in a window that is not focused
    /// (`--secondary-sidebar-backdrop-color`).
    SecondarySidebarBackdrop,
    /// A second sidebar's border (`--secondary-sidebar-border-color`).
    SecondarySidebarBorder,
    /// The shade a second sidebar casts
    /// (`--secondary-sidebar-shade-color`).
    SecondarySidebarShade,
    /// A card's background: a card, a boxed list (`--card-bg-color`).
    CardBackground,
    /// A card's text (`--card-fg-color`).
    CardForeground,
    /// A card's shade (`--card-shade-color`).
    CardShade,
    /// A dialog's background (`--dialog-bg-color`).
    DialogBackground,
    /// A dialog's text (`--dialog-fg-color`).
    DialogForeground,
    /// A popover's background (`--popover-bg-color`).
    PopoverBackground,
    /// A popover's text (`--popover-fg-color`).
    PopoverForeground,
    /// A popover's shade (`--popover-shade-color`).
    PopoverShade,
    /// A thumbnail's background: a tab's in the tab overview
    /// (`--thumbnail-bg-color`).
    ThumbnailBackground,
    /// A thumbnail's text (`--thumbnail-fg-color`).
    ThumbnailForeground,
    /// The shade an edge casts: a pane, a scrolled view's undershoot
    /// (`--shade-color`).
    Shade,
    /// The outline of a scroll bar's slider, which keeps it seen over
    /// content of its own colour (`--scrollbar-outline-color`).
    ScrollbarOutline,
    /// The background of the toggle a toggle group has chosen
    /// (`--active-toggle-bg-color`).
    ActiveToggleBackground,
    /// Its text (`--active-toggle-fg-color`).
    ActiveToggleForeground,
    /// The tab overview's background (`--overview-bg-color`).
    OverviewBackground,
    /// The tab overview's text (`--overview-fg-color`).
    OverviewForeground,
    /// A banner's colour, mixed into the surface it lies on
    /// (`--banner-color`).
    Banner,
}

impl Tone {
    /// What of the appearance the tone reads: the scheme where its colour
    /// in the light scheme is not its colour in the dark one, nothing
    /// where they are the same. A change of the appearance re-resolves
    /// only a tone that reads what changed.
    #[must_use]
    pub fn reads(self) -> Aspects {
        if look::tone(self, Scheme::Light) == look::tone(self, Scheme::Dark) {
            Aspects::NONE
        } else {
            Aspects::of(Aspect::Scheme)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Colour, Share};

    /// Verifies: M22.505. Technique: boundary. Oracle: specification (the
    /// nearest byte of a share; none above the whole).
    #[test]
    fn a_share_becomes_the_nearest_byte_and_never_more_than_the_whole() {
        assert_eq!(Share::thousandths_of(0).byte(), 0);
        assert_eq!(Share::thousandths_of(1000).byte(), 255);
        // 80 % of 255 is 204 exactly; 7 % is 17.85, the nearest 18; 0.5 %
        // is 1.275, the nearest 1.
        assert_eq!(Share::thousandths_of(800).byte(), 204);
        assert_eq!(Share::thousandths_of(70).byte(), 18);
        assert_eq!(Share::thousandths_of(5).byte(), 1);
        assert_eq!(Share::thousandths_of(1001), Share::WHOLE);
        assert_eq!(Share::thousandths_of(u16::MAX).thousandths(), 1000);
    }

    /// Verifies: M22.505. Technique: partition. Oracle: specification (a
    /// colour straight, opaque or not).
    #[test]
    fn a_colour_keeps_its_channels_and_its_opacity_straight() {
        let colour = Colour::translucent([0, 0, 6], 800);
        assert_eq!(
            (colour.red(), colour.green(), colour.blue()),
            (0, 0, 6),
            "straight: not multiplied by the opacity"
        );
        assert_eq!(colour.opacity().thousandths(), 800);
        assert_eq!(Colour::opaque([1, 2, 3]).opacity(), Share::WHOLE);
    }
}

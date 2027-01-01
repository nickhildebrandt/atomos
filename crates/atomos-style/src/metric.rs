// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The look's measures: [`Spacing`], [`Radius`], the [`FocusRing`] and the
//! [`Shadow`]s, each a token whose length is the look's ([`Length`], which
//! nothing outside this crate makes).

use crate::colour::{Colour, Share, Tone};
use crate::look;

/// A length of the look in logical pixels, as libadwaita writes `px`; a
/// negative one lies inward (a focus ring drawn inside its control). It
/// has no public constructor: a length comes from a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Length(i16);

impl Length {
    /// `pixels` logical pixels.
    pub(crate) const fn pixels_of(pixels: i16) -> Self {
        Self(pixels)
    }

    /// The length in logical pixels.
    #[must_use]
    pub const fn pixels(self) -> i16 {
        self.0
    }
}

/// The space between and around elements: the look's own grid, not a value
/// of libadwaita's, which states no spacing as a variable. Its steps are
/// the lengths libadwaita's widget rules space by most (six pixels above
/// all in its `padding`, `margin` and `border-spacing`), each twice the
/// last: 3, 6, 12 and 24 pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Spacing {
    /// 3 px: a toggle group's padding around its toggles.
    ExtraSmall,
    /// 6 px: between the children of a box, a toolbar's spacing, a menu's
    /// margin.
    Small,
    /// 12 px: a row's or a card's padding.
    Medium,
    /// 24 px: a page's margin, a status page's spacing, a dialog's
    /// padding.
    Large,
}

impl Spacing {
    /// Its length.
    #[must_use]
    pub const fn length(self) -> Length {
        Length::pixels_of(look::spacing(self))
    }
}

/// How round a corner is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rounding {
    /// A quarter circle of this radius.
    Radius(Length),
    /// As round as the box allows: half its shorter side, a pill's or a
    /// circle's end (libadwaita's `9999px`).
    Full,
}

/// The radius of a corner, by what it rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Radius {
    /// 6 px: a check box, a key cap.
    Small,
    /// 9 px: a button, an entry, a menu's item, a toggle group.
    Control,
    /// 12 px: a card, a boxed list, a frame.
    Card,
    /// 15 px: a window, a popover, a floating sheet
    /// (`--window-radius`).
    Window,
    /// 18 px: an alert dialog.
    Alert,
    /// A pill or a circle: a pill button, a circular button, an avatar.
    Pill,
}

impl Radius {
    /// Its rounding.
    #[must_use]
    pub const fn rounding(self) -> Rounding {
        match look::radius(self) {
            Some(pixels) => Rounding::Radius(Length::pixels_of(pixels)),
            None => Rounding::Full,
        }
    }
}

/// The ring a control that has the keyboard's focus is drawn with: the
/// accent standing alone at half its opacity, as an outline of a width,
/// set off from the control's edge (inward where the offset is negative).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FocusRing;

impl FocusRing {
    /// The tone its colour is of.
    #[must_use]
    pub const fn tone() -> Tone {
        look::FOCUS_RING_TONE
    }

    /// The share of that tone's opacity it is drawn at.
    #[must_use]
    pub const fn share() -> Share {
        Share::thousandths_of(look::FOCUS_RING_THOUSANDTHS)
    }

    /// Its width.
    #[must_use]
    pub const fn width() -> Length {
        Length::pixels_of(look::FOCUS_RING_WIDTH)
    }

    /// How far outside the control's edge it lies; negative inside.
    #[must_use]
    pub const fn offset() -> Length {
        Length::pixels_of(look::FOCUS_RING_OFFSET)
    }
}

/// One layer of a shadow: its offset, its blur and spread, and its colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShadowLayer {
    x: Length,
    y: Length,
    blur: Length,
    spread: Length,
    colour: Colour,
}

impl ShadowLayer {
    /// The layer `x` and `y` off its box, blurred by `blur`, grown by
    /// `spread`, in `colour`.
    pub(crate) const fn new(offset: [i16; 2], blur: i16, spread: i16, colour: Colour) -> Self {
        Self {
            x: Length::pixels_of(offset[0]),
            y: Length::pixels_of(offset[1]),
            blur: Length::pixels_of(blur),
            spread: Length::pixels_of(spread),
            colour,
        }
    }

    /// How far right of its box it lies.
    #[must_use]
    pub const fn x(self) -> Length {
        self.x
    }

    /// How far below its box it lies.
    #[must_use]
    pub const fn y(self) -> Length {
        self.y
    }

    /// Its blur's radius.
    #[must_use]
    pub const fn blur(self) -> Length {
        self.blur
    }

    /// How much larger than its box it is.
    #[must_use]
    pub const fn spread(self) -> Length {
        self.spread
    }

    /// Its colour.
    #[must_use]
    pub const fn colour(self) -> Colour {
        self.colour
    }
}

/// A shadow, by what casts it: the same in the light and the dark scheme,
/// as libadwaita writes each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shadow {
    /// A card's and a boxed list's.
    Card,
    /// A popover's.
    Popover,
    /// A window's, drawn by its client: focused.
    Window,
    /// A toast's.
    Toast,
}

impl Shadow {
    /// Its layers, the first drawn last, as CSS lists a `box-shadow`.
    #[must_use]
    pub const fn layers(self) -> &'static [ShadowLayer] {
        look::shadow(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{FocusRing, Length, Radius, Rounding, Shadow, ShadowLayer, Spacing};
    use crate::{Colour, Tone};

    /// Verifies: M22.505. Technique: partition. Oracle: specification (a
    /// layer keeps its offset, blur, spread and colour as the look states
    /// them, an offset upward among them).
    #[test]
    fn a_shadow_layer_keeps_its_offset_blur_spread_and_colour() {
        let colour = Colour::translucent([0, 0, 6], 70);
        let layer = ShadowLayer::new([1, -2], 3, 4, colour);
        assert_eq!(
            [layer.x(), layer.y(), layer.blur(), layer.spread()].map(Length::pixels),
            [1, -2, 3, 4]
        );
        assert_eq!(layer.colour(), colour);
    }

    /// Verifies: M22.505. Technique: exhaustive. Oracle: specification
    /// (libadwaita's radii, each smaller than the next, the pill full).
    #[test]
    fn the_radii_grow_from_a_check_box_to_an_alert_and_a_pill_is_full() {
        let roundings: Vec<Rounding> = [
            Radius::Small,
            Radius::Control,
            Radius::Card,
            Radius::Window,
            Radius::Alert,
            Radius::Pill,
        ]
        .into_iter()
        .map(Radius::rounding)
        .collect();
        let radius = |pixels| Rounding::Radius(Length::pixels_of(pixels));
        assert_eq!(
            roundings,
            [
                radius(6),
                radius(9),
                radius(12),
                radius(15),
                radius(18),
                Rounding::Full
            ]
        );
    }

    /// Every spacing, in order. The match names each, so a spacing added
    /// and not listed is no build.
    const SPACINGS: [Spacing; 4] = [
        Spacing::ExtraSmall,
        Spacing::Small,
        Spacing::Medium,
        Spacing::Large,
    ];

    /// The place of `spacing` in [`SPACINGS`].
    const fn step(spacing: Spacing) -> u32 {
        match spacing {
            Spacing::ExtraSmall => 0,
            Spacing::Small => 1,
            Spacing::Medium => 2,
            Spacing::Large => 3,
        }
    }

    /// Verifies: M22.505. Technique: exhaustive. Oracle: specification (the
    /// look's own grid, a departure from libadwaita, which has none: four
    /// steps, three pixels and each step twice the last).
    #[test]
    fn the_spacings_double_from_three_to_twenty_four_pixels() {
        let lengths: Vec<i16> = SPACINGS
            .into_iter()
            .map(|spacing| spacing.length().pixels())
            .collect();
        assert_eq!(lengths, [3, 6, 12, 24]);
        for spacing in SPACINGS {
            assert_eq!(spacing.length().pixels(), 3 << step(spacing), "{spacing:?}");
        }
    }

    /// Verifies: M22.505. Technique: partition. Oracle: specification (a
    /// flat button's focus ring: the accent at half, 2 px, 2 px inward).
    #[test]
    fn the_focus_ring_is_the_accent_at_half_two_pixels_wide_inside() {
        assert_eq!(FocusRing::tone(), Tone::Accent);
        assert_eq!(FocusRing::share().thousandths(), 500);
        assert_eq!(FocusRing::width(), Length::pixels_of(2));
        assert_eq!(FocusRing::offset().pixels(), -2);
    }

    /// Verifies: M22.505. Technique: partition. Oracle: specification (a
    /// card's shadow: a hairline and two soft layers, libadwaita's).
    #[test]
    fn a_card_s_shadow_is_a_hairline_and_two_soft_layers() {
        let layers = Shadow::Card.layers();
        let measures: Vec<[i16; 4]> = layers
            .iter()
            .map(|layer| {
                [
                    layer.x().pixels(),
                    layer.y().pixels(),
                    layer.blur().pixels(),
                    layer.spread().pixels(),
                ]
            })
            .collect();
        assert_eq!(measures, [[0, 0, 0, 1], [0, 1, 3, 1], [0, 2, 6, 2]]);
        let opacities: Vec<u16> = layers
            .iter()
            .map(|layer| layer.colour().opacity().thousandths())
            .collect();
        assert_eq!(opacities, [30, 70, 30]);
        for shadow in [Shadow::Popover, Shadow::Window, Shadow::Toast] {
            assert!(!shadow.layers().is_empty(), "{shadow:?}");
        }
    }
}

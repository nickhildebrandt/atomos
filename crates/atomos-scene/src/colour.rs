// SPDX-License-Identifier: Apache-2.0

//! A colour as the scene holds it: sRGB's encoded values, eight bits each,
//! with its alpha premultiplied.

use crate::Fault;

/// A colour in sRGB with premultiplied alpha: each of red, green and blue
/// already multiplied by the alpha, so that none is above it. It is what
/// the graphics card blends with ("source over" is then one
/// multiplication and one addition), and what GSK hands its shaders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Colour {
    red: u8,
    green: u8,
    blue: u8,
    alpha: u8,
}

impl Colour {
    /// Nothing: no light and no cover.
    pub const TRANSPARENT: Self = Self::straight(0, 0, 0, 0);

    /// The colour of the straight, unpremultiplied `red`, `green` and
    /// `blue` at `alpha`, as a style writes it (`rgba(0 0 6 / 8%)`), each
    /// channel multiplied by the alpha and rounded to the nearest.
    #[must_use]
    pub const fn straight(red: u8, green: u8, blue: u8, alpha: u8) -> Self {
        Self {
            red: premultiply(red, alpha),
            green: premultiply(green, alpha),
            blue: premultiply(blue, alpha),
            alpha,
        }
    }

    /// The colour whose channels are already premultiplied by `alpha`.
    ///
    /// # Errors
    ///
    /// [`Fault::NotPremultiplied`] where a channel is above the alpha,
    /// which no premultiplied colour is.
    pub const fn premultiplied(red: u8, green: u8, blue: u8, alpha: u8) -> Result<Self, Fault> {
        if red > alpha || green > alpha || blue > alpha {
            return Err(Fault::NotPremultiplied);
        }
        Ok(Self {
            red,
            green,
            blue,
            alpha,
        })
    }

    /// Its red, premultiplied.
    #[must_use]
    pub const fn red(self) -> u8 {
        self.red
    }

    /// Its green, premultiplied.
    #[must_use]
    pub const fn green(self) -> u8 {
        self.green
    }

    /// Its blue, premultiplied.
    #[must_use]
    pub const fn blue(self) -> u8 {
        self.blue
    }

    /// Its alpha: 255 covers, nought lets everything through.
    #[must_use]
    pub const fn alpha(self) -> u8 {
        self.alpha
    }
}

/// `channel` times `alpha` over 255, the nearest whole number.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a product of two bytes over 255 is at most 255"
)]
const fn premultiply(channel: u8, alpha: u8) -> u8 {
    ((channel as u32 * alpha as u32 + 127) / 255) as u8
}

#[cfg(test)]
mod tests {
    use super::Colour;
    use crate::Fault;

    /// Verifies: REQ-SCENE-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_straight_colour_is_premultiplied_to_the_nearest() {
        let opaque = Colour::straight(0x35, 0x84, 0xe4, 255);
        assert_eq!(
            (opaque.red(), opaque.green(), opaque.blue(), opaque.alpha()),
            (0x35, 0x84, 0xe4, 255)
        );
        // Adwaita's shade, rgba(0, 0, 6, 0.07): 6 times 18 over 255 is
        // 0.42, which rounds to nought; 255 times 18 is 18.
        let shade = Colour::straight(0, 0, 6, 18);
        assert_eq!((shade.blue(), shade.alpha()), (0, 18));
        let half = Colour::straight(255, 128, 1, 128);
        assert_eq!((half.red(), half.green(), half.blue()), (128, 64, 1));
        assert_eq!(Colour::TRANSPARENT, Colour::default());
    }

    /// Verifies: REQ-SCENE-4. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_premultiplied_colour_holds_no_channel_above_its_alpha() {
        let at_alpha = Colour::premultiplied(10, 10, 10, 10).expect("each at the alpha");
        assert_eq!(at_alpha, Colour::straight(255, 255, 255, 10));
        assert_eq!(
            Colour::premultiplied(11, 0, 0, 10),
            Err(Fault::NotPremultiplied)
        );
        assert_eq!(
            Colour::premultiplied(0, 11, 0, 10),
            Err(Fault::NotPremultiplied)
        );
        assert_eq!(
            Colour::premultiplied(0, 0, 11, 10),
            Err(Fault::NotPremultiplied)
        );
    }
}

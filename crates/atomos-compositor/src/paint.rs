// SPDX-License-Identifier: GPL-3.0-or-later

//! One frame of the desktop as the scene's elements: every window's
//! surfaces bottom to top, the popups, and the pointer's image last --
//! what Mutter's stage paints, with its cursor drawn by the GPU -- over the
//! background. What of them a frame draws is the scene's to find
//! ([`crate::scene`]): only what changed since the frame its buffer holds,
//! and nothing hidden under an opaque window. Effects and shadows come with
//! the shell (`docs/desktop/ports/compositor.md`).

use atomos_graphics::{Colour, Rect, Size};
use atomos_wayland::geometry::{Logical, Point, Rectangle};

use crate::desktop::Desktop;
use crate::scene::{Content, Element};

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background.
pub const BACKGROUND: Colour = Colour {
    red: 36.0 / 255.0,
    green: 31.0 / 255.0,
    blue: 49.0 / 255.0,
    alpha: 1.0,
};

/// The elements of `area` of `desktop`'s logical space on an output of
/// `size` -- whose top left corner `area`'s is -- bottom to top.
#[must_use]
pub fn elements(desktop: &Desktop, size: Size, area: Rectangle<Logical>) -> Vec<Element<'_>> {
    let whole = Rect::of(size);
    let origin = area.location;
    let mut elements: Vec<Element<'_>> = desktop
        .visible(area)
        .map(|(texture, place, shown)| Element {
            content: Content::Texture {
                texture,
                source: Rect::of(texture.size()),
            },
            destination: rect(place, origin),
            clip: rect(shown, origin),
            alpha: 1.0,
        })
        .collect();
    if let Some((texture, place)) = desktop.cursor() {
        elements.push(Element {
            content: Content::Texture {
                texture,
                source: Rect::of(texture.size()),
            },
            destination: rect(place, origin),
            clip: whole,
            alpha: 1.0,
        });
    }
    elements
}

/// A logical rectangle in the pixels of the output whose top left corner
/// is `origin`, at scale 1.
fn rect(place: Rectangle<Logical>, origin: Point<Logical>) -> Rect {
    Rect {
        x: place.location.x.saturating_sub(origin.x),
        y: place.location.y.saturating_sub(origin.y),
        width: u32::try_from(place.size.width).unwrap_or_default(),
        height: u32::try_from(place.size.height).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::rect;

    #[test]
    fn a_place_becomes_the_same_rectangle_of_pixels() {
        let place = Rectangle::new(Point::new(-3, 4), Size::new(10, 20));
        let drawn = rect(place, Point::default());
        assert_eq!(
            (drawn.x, drawn.y, drawn.width, drawn.height),
            (-3, 4, 10, 20)
        );
        let negative = rect(
            Rectangle::new(Point::new(0, 0), Size::new(-1, 5)),
            Point::default(),
        );
        assert_eq!(negative.width, 0);
    }

    #[test]
    fn a_place_on_a_second_output_is_drawn_from_that_output_s_corner() {
        let place = Rectangle::new(Point::new(1930, 15), Size::new(10, 20));
        let drawn = rect(place, Point::new(1920, 0));
        assert_eq!((drawn.x, drawn.y), (10, 15));
    }
}

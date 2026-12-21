// SPDX-License-Identifier: GPL-3.0-or-later

//! One frame of the desktop as the scene's elements: every window's
//! surfaces bottom to top, the popups, the overview's colours, the place a
//! dragged window would go and a capture's flash, and the pointer's image
//! last -- what Mutter's stage paints, with its cursor drawn by the GPU --
//! over the background. What of them a frame draws is the scene's to find
//! ([`crate::scene`]): only what changed since the frame its buffer holds,
//! and nothing hidden under an opaque window. A capture draws the same
//! elements but the flash, whole ([`crate::capture`]). Effects and shadows
//! come with the shell (`docs/desktop/ports/compositor.md`).

use atomos_graphics::{Colour, Rect, Size};
use atomos_wayland::geometry::{Logical, Rectangle};

use crate::desktop::{Desktop, Drawn};
use crate::scene::{Content, Element};

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background.
pub const BACKGROUND: Colour = Colour {
    red: 36.0 / 255.0,
    green: 31.0 / 255.0,
    blue: 49.0 / 255.0,
    alpha: 1.0,
};

/// `desktop`'s elements on an output of `size`, bottom to top: its
/// windows, a capture's flash over them where one shows, and the pointer.
#[must_use]
pub fn elements(desktop: &Desktop, size: Size) -> Vec<Element<'_>> {
    let mut elements = windows(desktop, size);
    if let Some((area, colour)) = desktop.flash() {
        elements.push(fill(area, colour, Rect::of(size)));
    }
    elements.extend(cursor(desktop, size));
    elements
}

/// The elements of every window's surfaces of `desktop` on an output of
/// `size`, bottom to top, with the overview's colours and the place a
/// dragged window would go: what a frame shows but the pointer and the
/// compositor's own indicators, and what a capture takes
/// ([`crate::capture`]).
#[must_use]
pub fn windows(desktop: &Desktop, size: Size) -> Vec<Element<'_>> {
    let whole = Rect::of(size);
    desktop
        .visible()
        .map(|drawn| match drawn {
            Drawn::Texture {
                texture,
                source,
                place,
                shown,
            } => Element {
                content: Content::Texture { texture, source },
                destination: rect(place),
                clip: rect(shown),
                alpha: 1.0,
            },
            Drawn::Fill {
                rect: place,
                colour,
            } => fill(rect(place), colour, whole),
        })
        .collect()
}

/// The element of the pointer's image of `desktop`, where it shows one, on
/// an output of `size`.
#[must_use]
pub fn cursor(desktop: &Desktop, size: Size) -> Option<Element<'_>> {
    let (texture, place) = desktop.cursor()?;
    Some(Element {
        content: Content::Texture {
            texture,
            source: Rect::of(texture.size()),
        },
        destination: rect(place),
        clip: Rect::of(size),
        alpha: 1.0,
    })
}

/// `colour` filling `destination`, shown inside `clip`.
const fn fill<'a>(destination: Rect, colour: Colour, clip: Rect) -> Element<'a> {
    Element {
        content: Content::Fill(colour),
        destination,
        clip,
        alpha: 1.0,
    }
}

/// A logical rectangle in the output's pixels, at scale 1.
fn rect(place: Rectangle<Logical>) -> Rect {
    Rect {
        x: place.location.x,
        y: place.location.y,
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
        let drawn = rect(place);
        assert_eq!(
            (drawn.x, drawn.y, drawn.width, drawn.height),
            (-3, 4, 10, 20)
        );
        let negative = rect(Rectangle::new(Point::new(0, 0), Size::new(-1, 5)));
        assert_eq!(negative.width, 0);
    }
}

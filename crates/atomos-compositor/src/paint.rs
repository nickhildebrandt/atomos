// SPDX-License-Identifier: GPL-3.0-or-later

//! One frame of the desktop as the scene's elements: every window's
//! surfaces bottom to top, the popups, the overview's colours, borders and
//! close buttons, the place a dragged window would go and a capture's
//! flash, and the pointer's image last -- what Mutter's stage paints, with
//! its cursor drawn by the GPU where no cursor plane shows it -- over the
//! background. What of them a frame draws is the scene's to find
//! ([`crate::scene`]): only what changed since the frame its buffer holds,
//! and nothing hidden under an opaque window. A capture draws the same
//! elements but the flash, whole ([`crate::capture`]). Over all of it, where
//! it covers anything, the handover frame (decision 0269): black, and the
//! firmware's logo where the firmware drew it, each at the share it covers,
//! so that the frame and the content cross-fade. Effects and shadows come
//! with the shell (`docs/desktop/ports/compositor.md`).

use atomos_graphics::{Colour, Rect, Size};
use atomos_wayland::geometry::{Logical, Point, Rectangle};

use crate::desktop::handover::Cover;
use crate::desktop::{Desktop, Drawn, translucent};
use crate::scene::region::intersection;
use crate::scene::{Content, Element, Opaque};

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background
/// ([`atomos_palette::BACKGROUND`]).
pub const BACKGROUND: Colour = Colour::opaque(atomos_palette::BACKGROUND);

/// The elements of `area` of `desktop`'s logical space on an output of
/// `size` -- whose top left corner `area`'s is -- bottom to top: its
/// windows, a capture's flash over them where one shows, the pointer where
/// the screen's cursor planes do not show it, and the handover frame over
/// all of it where it covers anything.
#[must_use]
pub fn elements(desktop: &Desktop, size: Size, area: Rectangle<Logical>) -> Vec<Element<'_>> {
    let mut elements = windows(desktop, size, area);
    if let Some((flashed, colour)) = desktop.flash() {
        elements.push(fill(
            shifted(flashed, area.location),
            colour,
            Rect::of(size),
        ));
    }
    if !desktop.is_cursor_on_planes() {
        elements.extend(cursor(desktop, size, area));
    }
    if let Some(cover) = desktop.handover_frame() {
        elements.extend(handover(&cover, size, area.location));
    }
    elements
}

/// The black of the handover frame.
pub const HANDOVER_BLACK: Colour = Colour {
    red: 0.0,
    green: 0.0,
    blue: 0.0,
    alpha: 1.0,
};

/// The elements of `cover` on the output of `size` whose top left corner
/// is `origin` in the logical space: black at the share it covers
/// everywhere but where the logo goes, and the logo, where it is on this
/// output, at the same share. Each pixel is the content and the handover
/// frame mixed once, never darkened twice: nothing black is drawn under the
/// logo. Covering all, the black is opaque, and what it hides is not drawn.
fn handover<'a>(cover: &Cover<'a>, size: Size, origin: Point<Logical>) -> Vec<Element<'a>> {
    let whole = Rect::of(size);
    let black = translucent(HANDOVER_BLACK, cover.coverage);
    let logo = cover.logo.and_then(|(texture, place)| {
        let place = rect(place, origin);
        intersection(place, whole).map(|_| (texture, place))
    });
    let bands = logo.map_or_else(|| vec![whole], |(_, place)| around(whole, place));
    let mut elements: Vec<Element<'a>> = bands
        .into_iter()
        .map(|band| fill(band, black, whole))
        .collect();
    if let Some((texture, place)) = logo {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a share between 0 and 1, a channel's precision is enough"
        )]
        let alpha = cover.coverage.clamp(0.0, 1.0) as f32;
        elements.push(Element {
            content: Content::Texture {
                texture,
                source: Rect::of(texture.size()),
            },
            destination: place,
            clip: whole,
            alpha,
            opaque: Opaque::NONE,
        });
    }
    elements
}

/// The parts of `whole` outside `inner`: the bands above and below it, and
/// those beside it, none empty -- what of `whole` the logo leaves.
fn around(whole: Rect, inner: Rect) -> Vec<Rect> {
    let (end_x, end_y) = (width(whole), height(whole));
    let (top, bottom) = (
        inner.y.clamp(0, end_y),
        inner.y.saturating_add(height(inner)).clamp(0, end_y),
    );
    let (left, right) = (
        inner.x.clamp(0, end_x),
        inner.x.saturating_add(width(inner)).clamp(0, end_x),
    );
    let band = |x: i32, y: i32, to_x: i32, to_y: i32| Rect {
        x,
        y,
        width: u32::try_from(to_x - x).unwrap_or_default(),
        height: u32::try_from(to_y - y).unwrap_or_default(),
    };
    [
        band(0, 0, end_x, top),
        band(0, bottom, end_x, end_y),
        band(0, top, left, bottom),
        band(right, top, end_x, bottom),
    ]
    .into_iter()
    .filter(|band| band.width > 0 && band.height > 0)
    .collect()
}

/// A rectangle's width, as a coordinate.
fn width(rect: Rect) -> i32 {
    i32::try_from(rect.width).unwrap_or(i32::MAX)
}

/// A rectangle's height, as a coordinate.
fn height(rect: Rect) -> i32 {
    i32::try_from(rect.height).unwrap_or(i32::MAX)
}

/// The elements of every window's surfaces of `desktop` on `area` of its
/// logical space, an output of `size`, bottom to top, with the overview's
/// colours and the place a dragged window would go: what a frame shows but
/// the pointer and the compositor's own indicators, and what a capture
/// takes ([`crate::capture`]).
#[must_use]
pub fn windows(desktop: &Desktop, size: Size, area: Rectangle<Logical>) -> Vec<Element<'_>> {
    desktop
        .visible(area)
        .map(|drawn| element(&drawn, size, area.location))
        .collect()
}

/// `drawn`, of the logical space, as the element of the output of `size`
/// whose top left corner is `origin`.
#[must_use]
pub fn element<'a>(drawn: &Drawn<'a>, size: Size, origin: Point<Logical>) -> Element<'a> {
    match *drawn {
        Drawn::Texture {
            texture,
            source,
            place,
            shown,
            alpha,
            opaque,
            ..
        } => Element {
            content: Content::Texture { texture, source },
            destination: rect(place, origin),
            clip: rect(shown, origin),
            alpha,
            opaque,
        },
        Drawn::Fill {
            rect: place,
            colour,
        } => fill(rect(place, origin), colour, Rect::of(size)),
    }
}

/// The element of the pointer's image of `desktop`, where it shows one, on
/// `area` of its logical space, an output of `size`.
#[must_use]
pub fn cursor(desktop: &Desktop, size: Size, area: Rectangle<Logical>) -> Option<Element<'_>> {
    let (texture, place) = desktop.cursor()?;
    Some(Element {
        content: Content::Texture {
            texture,
            source: Rect::of(texture.size()),
        },
        destination: rect(place, area.location),
        clip: Rect::of(size),
        alpha: 1.0,
        opaque: Opaque::NONE,
    })
}

/// `colour` filling `destination`, shown inside `clip`.
const fn fill<'a>(destination: Rect, colour: Colour, clip: Rect) -> Element<'a> {
    Element {
        content: Content::Fill(colour),
        destination,
        clip,
        alpha: 1.0,
        opaque: Opaque::NONE,
    }
}

/// A rectangle of the logical space's pixels -- a capture's, whose
/// picture's corner is the space's -- in the pixels of the output whose
/// top left corner is `origin`.
const fn shifted(rect: Rect, origin: Point<Logical>) -> Rect {
    Rect {
        x: rect.x.saturating_sub(origin.x),
        y: rect.y.saturating_sub(origin.y),
        ..rect
    }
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
    use atomos_graphics::Rect;
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{around, rect, shifted};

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

    #[test]
    fn a_flash_of_the_space_is_drawn_from_each_output_s_corner() {
        let flashed = Rect {
            x: 1930,
            y: 15,
            width: 40,
            height: 30,
        };
        let on_second = shifted(flashed, Point::new(1920, 0));
        assert_eq!(
            (on_second.x, on_second.y, on_second.width, on_second.height),
            (10, 15, 40, 30)
        );
        let on_primary = shifted(flashed, Point::default());
        assert_eq!((on_primary.x, on_primary.y), (1930, 15));
    }

    fn sides(rect: &Rect) -> (i32, i32, u32, u32) {
        (rect.x, rect.y, rect.width, rect.height)
    }

    #[test]
    fn around_a_logo_four_bands_cover_the_rest_of_the_output_once() {
        let whole = Rect {
            x: 0,
            y: 0,
            width: 100,
            height: 50,
        };
        let logo = Rect {
            x: 40,
            y: 20,
            width: 10,
            height: 5,
        };
        let bands: Vec<_> = around(whole, logo).iter().map(sides).collect();
        assert_eq!(
            bands,
            [
                (0, 0, 100, 20),
                (0, 25, 100, 25),
                (0, 20, 40, 5),
                (50, 20, 50, 5)
            ]
        );
        let area: u32 = bands.iter().map(|(_, _, w, h)| w * h).sum();
        assert_eq!(area + 10 * 5, 100 * 50, "every pixel once, the logo's none");
        // A logo against the corner leaves two bands, none empty.
        let corner = Rect {
            x: 0,
            y: 0,
            width: 10,
            height: 5,
        };
        let bands: Vec<_> = around(whole, corner).iter().map(sides).collect();
        assert_eq!(bands, [(0, 5, 100, 45), (10, 0, 90, 5)]);
        // One that reaches past the output's edge leaves the rest of it.
        let past = Rect {
            x: 95,
            y: 45,
            width: 10,
            height: 10,
        };
        let bands: Vec<_> = around(whole, past).iter().map(sides).collect();
        assert_eq!(bands, [(0, 0, 100, 45), (0, 45, 95, 5)]);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! One frame of the desktop drawn: the background, then every window's
//! surfaces bottom to top, the popups, the overview's colours and the place
//! a dragged window would go, and the pointer's image -- what Mutter's
//! stage paint does, with its cursor drawn by the GPU, before its effects,
//! shadows and damage tracking (`docs/desktop/ports/compositor.md`) --, and
//! over all of it the handover frame, where it covers anything (decision
//! 0269): black, and the firmware's logo where the firmware drew it, each
//! at the share it covers, so that the frame and the content cross-fade.

use atomos_graphics::{Colour, Frame, Rect, Size};
use atomos_wayland::geometry::{Logical, Rectangle};

use crate::desktop::handover::Cover;
use crate::desktop::{Desktop, Drawn, translucent};

/// What shows where no window is, until the shell draws a background:
/// `#241f31`, the darkest colour of GNOME's default background.
pub const BACKGROUND: Colour = Colour {
    red: 36.0 / 255.0,
    green: 31.0 / 255.0,
    blue: 49.0 / 255.0,
    alpha: 1.0,
};

/// Draws `desktop` on `frame`, an output of `size`, all of it.
pub fn paint(desktop: &Desktop, frame: &mut Frame<'_>, size: Size) {
    let whole = [Rect::of(size)];
    frame.clear(BACKGROUND, &whole);
    for drawn in desktop.visible() {
        match drawn {
            Drawn::Texture {
                texture,
                source,
                place,
                shown,
            } => frame.draw(texture, source, rect(place), 1.0, &[rect(shown)]),
            Drawn::Fill {
                rect: place,
                colour,
            } => frame.fill(rect(place), colour, &whole),
        }
    }
    if let Some((texture, place)) = desktop.cursor() {
        frame.draw(texture, Rect::of(texture.size()), rect(place), 1.0, &whole);
    }
    if let Some(cover) = desktop.handover_frame() {
        paint_cover(&cover, frame, size);
    }
}

/// The black of the handover frame.
pub const HANDOVER_BLACK: Colour = Colour {
    red: 0.0,
    green: 0.0,
    blue: 0.0,
    alpha: 1.0,
};

/// Draws `cover` over what `frame` holds, on an output of `size`: black at
/// the share it covers everywhere but where the logo goes, and the logo, at
/// the same share. Each pixel is the content and the handover frame mixed
/// once, never darkened twice: the logo is opaque, and nothing black is
/// drawn under it.
fn paint_cover(cover: &Cover<'_>, frame: &mut Frame<'_>, size: Size) {
    let black = translucent(HANDOVER_BLACK, cover.coverage);
    let whole = Rect::of(size);
    let Some((texture, place)) = cover.logo else {
        frame.fill(whole, black, &[whole]);
        return;
    };
    let logo = rect(place);
    frame.fill(whole, black, &around(whole, logo));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a share between 0 and 1, a channel's precision is enough"
    )]
    let alpha = cover.coverage.clamp(0.0, 1.0) as f32;
    frame.draw(texture, Rect::of(texture.size()), logo, alpha, &[logo]);
}

/// The parts of `whole` outside `inner`, which lies within it: the bands
/// above and below it, and those beside it, none empty.
fn around(whole: Rect, inner: Rect) -> Vec<Rect> {
    let (top, bottom) = (inner.y, inner.y.saturating_add(height(inner)));
    let (left, right) = (inner.x, inner.x.saturating_add(width(inner)));
    let (end_x, end_y) = (width(whole), height(whole));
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
    use atomos_graphics::Rect;
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{around, rect};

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
    }
}

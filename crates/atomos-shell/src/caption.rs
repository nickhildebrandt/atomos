// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/windowPreview.js`,
//! `data/theme/gnome-shell-sass/widgets/_window-picker.scss`,
//! `data/theme/gnome-shell-sass/_common.scss`; ported to Rust, drawn once by GSK into pictures
//! the compositor shows with the window.
//!
//! A window's caption in the overview, drawn for the compositor: its
//! application's icon and its title, each a picture the compositor shows
//! with the window at every frame of its motion (`atomos_desktop_shell_v1`'s
//! `set_caption`), as gnome-shell's `WindowPreview` (`js/ui/windowPreview.js`)
//! carries its `_icon` and `_title` as children of the
//! window it previews.
//!
//! The pictures are drawn here once for each window, and again only where
//! its title, its application or the display's scale changes: the
//! compositor moves and fades them, and never asks for one again.
//!
//! - The icon is the application's, [`ICON_SIZE`] logical pixels square
//!   (`ICON_SIZE`), with the shadow of gnome-shell's `.icon-dropshadow`
//!   (`widgets/_window-picker.scss`, `icon-shadow: 0 1px 2px
//!   rgba(0, 0, 0, 0.4)`).
//! - The title is gnome-shell's `.window-caption` (`%tooltip`,
//!   `_window-picker.scss:28-30`, `_common.scss:225-232`): the text in the
//!   desktop's font, white on black at 0.9, a border of white at 0.1,
//!   round ends, 6 pixels above and below the text and 12 beside it; one
//!   line, cut with an ellipsis at the width it may take.
//!
//! Each is drawn at the display's scale, so that it is sharp at 125, 150
//! and 200 %, by GSK's Cairo renderer, which needs no surface of its own.

use gtk::prelude::*;
use gtk::{gdk, graphene, gsk, pango};

use crate::connection::Picture;

/// The side of a caption's icon, in logical pixels (`windowPreview.js`,
/// `ICON_SIZE`).
pub const ICON_SIZE: i32 = 64;

/// The space above and below the title's text, in logical pixels.
pub const TITLE_PADDING_BLOCK: i32 = 6;

/// The space beside the title's text, in logical pixels.
pub const TITLE_PADDING_INLINE: i32 = 12;

/// The width of the title's border, in logical pixels.
const TITLE_BORDER: i32 = 1;

/// The title's background: black at 0.9.
const TITLE_BACKGROUND: gdk::RGBA = gdk::RGBA::new(0.0, 0.0, 0.0, 0.9);

/// The title's border: white at 0.1.
const TITLE_EDGE: gdk::RGBA = gdk::RGBA::new(1.0, 1.0, 1.0, 0.1);

/// The title's text: white.
const TITLE_TEXT: gdk::RGBA = gdk::RGBA::WHITE;

/// The icon's shadow: black at 0.4, a pixel down, blurred by 2.
const ICON_SHADOW: gdk::RGBA = gdk::RGBA::new(0.0, 0.0, 0.0, 0.4);

/// The picture of `icon`, as the application's icon is drawn under its
/// window, at `scale` pixels to the logical pixel on `display`; none where
/// the renderer cannot be started.
#[must_use]
pub fn icon(display: &gdk::Display, icon: &gio::Icon, scale: f64) -> Option<Picture> {
    let theme = gtk::IconTheme::for_display(display);
    let paintable = theme.lookup_by_gicon(
        icon,
        ICON_SIZE,
        whole_scale(scale),
        gtk::TextDirection::None,
        gtk::IconLookupFlags::empty(),
    );
    let side = f64::from(ICON_SIZE);
    let snapshot = gtk::Snapshot::new();
    snapshot.scale(narrow(scale), narrow(scale));
    snapshot.push_shadow(&[gsk::Shadow::new(ICON_SHADOW, 0.0, 1.0, 2.0)]);
    paintable.snapshot(&snapshot, side, side);
    snapshot.pop();
    rendered(display, &snapshot, (ICON_SIZE, ICON_SIZE), scale)
}

/// The picture of the title `text`, as the overview shows it under its
/// window's icon: laid out by `context` -- the desktop's font --, at most
/// `widest` logical pixels wide with its padding and border, at `scale` on
/// `display`; none for an empty title, or where the renderer cannot be
/// started.
#[must_use]
pub fn title(
    display: &gdk::Display,
    context: &pango::Context,
    text: &str,
    widest: i32,
    scale: f64,
) -> Option<Picture> {
    if text.is_empty() {
        return None;
    }
    let around = 2 * (TITLE_PADDING_INLINE + TITLE_BORDER);
    let layout = pango::Layout::new(context);
    layout.set_text(text);
    layout.set_single_paragraph_mode(true);
    layout.set_ellipsize(pango::EllipsizeMode::End);
    layout.set_width(
        widest
            .saturating_sub(around)
            .max(1)
            .saturating_mul(pango::SCALE),
    );
    let (text_width, text_height) = layout.pixel_size();
    let size = (
        text_width.saturating_add(around),
        text_height.saturating_add(2 * (TITLE_PADDING_BLOCK + TITLE_BORDER)),
    );
    let (width, height) = (float(size.0), float(size.1));
    let bounds = graphene::Rect::new(0.0, 0.0, width, height);
    let pill = gsk::RoundedRect::from_rect(bounds, height / 2.0);
    let snapshot = gtk::Snapshot::new();
    snapshot.scale(narrow(scale), narrow(scale));
    snapshot.push_rounded_clip(&pill);
    snapshot.append_color(&TITLE_BACKGROUND, &bounds);
    snapshot.pop();
    let edge = float(TITLE_BORDER);
    snapshot.append_border(&pill, &[edge; 4], &[TITLE_EDGE; 4]);
    snapshot.translate(&graphene::Point::new(
        float(TITLE_PADDING_INLINE + TITLE_BORDER),
        float(TITLE_PADDING_BLOCK + TITLE_BORDER),
    ));
    snapshot.append_layout(&layout, &TITLE_TEXT);
    rendered(display, &snapshot, size, scale)
}

/// The picture `snapshot` drew, of `logical`'s size seen and `scale` times
/// it in pixels, rounded up; none where the renderer cannot be started or
/// nothing was drawn.
fn rendered(
    display: &gdk::Display,
    snapshot: &gtk::Snapshot,
    logical: (i32, i32),
    scale: f64,
) -> Option<Picture> {
    let node = snapshot.clone().to_node()?;
    let width = pixels(logical.0, scale);
    let height = pixels(logical.1, scale);
    let renderer = gsk::CairoRenderer::new();
    renderer.realize_for_display(display).ok()?;
    let viewport = graphene::Rect::new(0.0, 0.0, float(width), float(height));
    let texture = renderer.render_texture(&node, Some(&viewport));
    renderer.unrealize();
    let mut downloader = gdk::TextureDownloader::new(&texture);
    downloader.set_format(gdk::MemoryFormat::B8g8r8a8Premultiplied);
    let (bytes, stride) = downloader.download_bytes();
    let row = usize::try_from(width).ok()?.checked_mul(4)?;
    let mut packed = Vec::with_capacity(row.checked_mul(usize::try_from(height).ok()?)?);
    for line in bytes.chunks(stride).take(usize::try_from(height).ok()?) {
        packed.extend_from_slice(line.get(..row)?);
    }
    Some(Picture {
        width,
        height,
        logical,
        pixels: packed,
    })
}

/// The pixels `logical` logical pixels take at `scale`, rounded up.
fn pixels(logical: i32, scale: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a caption's size at a display's scale is far within i32"
    )]
    let pixels = (f64::from(logical) * scale).ceil() as i32;
    pixels.max(1)
}

/// The whole scale an icon theme is asked for at `scale`: the next whole
/// one, so that its picture is never scaled up.
fn whole_scale(scale: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a display's scale is a small number"
    )]
    let whole = scale.ceil() as i32;
    whole.max(1)
}

/// `value` as GSK takes it.
fn float(value: i32) -> f32 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a caption's size is far below the 2^24 an f32 holds exactly"
    )]
    let float = value as f32;
    float
}

/// `scale` as GSK takes it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a display's scale is a small number, exact in f32"
)]
const fn narrow(scale: f64) -> f32 {
    scale as f32
}

#[cfg(test)]
mod tests {
    use super::{pixels, whole_scale};

    #[test]
    fn a_picture_is_its_logical_size_at_the_scale_rounded_up_and_never_nothing() {
        // Boundary values of the scales a display has: 100, 125, 150, 200 %.
        assert_eq!(pixels(64, 1.0), 64);
        assert_eq!(pixels(64, 1.25), 80);
        assert_eq!(pixels(25, 1.5), 38);
        assert_eq!(pixels(64, 2.0), 128);
        assert_eq!(pixels(0, 2.0), 1);
        assert_eq!(whole_scale(1.0), 1);
        assert_eq!(whole_scale(1.25), 2);
        assert_eq!(whole_scale(0.5), 1);
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A widget's rendering, held to its reference picture.
//!
//! A window is [`presented`] and waited for until it has drawn a frame; a
//! widget in it is [`rendered`] as GTK draws it -- its paintable's
//! snapshot, rendered by GTK's Cairo renderer into a texture -- and the
//! texture's pixels, straight RGBA ([`pixels`]), [`compare`]d with a PNG
//! file of the target's `tests/golden/<id>/` by the workspace's one
//! comparison of pictures, [`atomos_testkit::golden::picture`], on its one
//! compare-or-bless (§5d rule 32), blessed only by `ATOMOS_BLESS=1`, which
//! writes every picture that differs from its reference beyond the
//! tolerance, or has none, and leaves one within it: a picture is held to
//! the capture it was blessed from. A comparison that fails keeps the
//! picture, its reference and where they differ in the CI driver's run,
//! as that comparison keeps them ([`picture::Kept`]).
//!
//! Two pictures are the same when no channel of any pixel differs by more
//! than [`TOLERANCE`]: the display's fonts are pinned and unhinted and the
//! renderer draws in software, so a picture is the same run after run on
//! one machine; the tolerance admits the last bit of antialiasing a
//! processor's SIMD unit rounds differently, and nothing a person sees.

use std::path::Path;
use std::time::Duration;

use atomos_png::picture::Pixels;
use atomos_testkit::golden::Mode;
use atomos_testkit::golden::picture::{self, Keeping, Png};
use atomos_testkit::timeout::Timeout;
use gtk::prelude::*;
use gtk::{gdk, glib, graphene, gsk};

use crate::wait;

/// The largest difference of a channel two pictures may have and still be
/// the same picture.
pub const TOLERANCE: u8 = 8;

/// What went wrong drawing or comparing a picture.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The window did not settle in time: the frames it drew by then, and
    /// where the last two differed first, so that what kept
    /// changing is named.
    #[error(
        "the window did not settle within {bound:?}: {frames} frames drawn{}",
        .difference.as_ref().map_or_else(String::new, |at| format!(", the last two differing first at {at}"))
    )]
    Undrawn {
        /// The bound.
        bound: Duration,
        /// The frames drawn.
        frames: u32,
        /// Where the last two frames drawn differed first.
        difference: Option<String>,
    },
    /// No frame drew the widget in time.
    #[error("no frame drew the widget within {0:?}")]
    Unpainted(Duration),
    /// The dialog did not open in time: it never took the focus.
    #[error("the dialog did not open within {0:?}: it never took the focus")]
    Unopened(Duration),
    /// The widget drew nothing: it is hidden, has no size, or is drawn as
    /// part of another -- a dialog, by its window.
    #[error(
        "the widget drew nothing of its own: it is hidden, has no size, or is drawn by another (a dialog by its window)"
    )]
    Empty,
    /// The renderer could not be started.
    #[error("GTK's Cairo renderer could not be started")]
    Renderer(#[source] glib::Error),
    /// GTK chose no renderer for the widget's surface.
    #[error("GTK chose no renderer for the widget's surface")]
    Unchosen,
    /// The view could not be recorded as a reference of the look.
    #[error("the view could not be recorded as a reference of the look")]
    Reference(#[source] crate::reference::Error),
    /// The widget's picture does not hold to its reference, or could not
    /// be held to it.
    #[error(transparent)]
    Compared(#[from] picture::Error),
}

/// Presents a window and returns once it has settled: drawn, and drawn
/// the same again. A frame lays out what the one before showed -- a
/// dialog's content is drawn in the frame after the dialog -- so the
/// window is drawn until two frames in a row draw the same. Before each
/// frame is compared, what the main loop has ready runs: a frame is due at
/// GDK's redraw priority, above an idle's, so on a loaded machine frames
/// came back to back while an idle a layout had queued still waited, and
/// two equal frames were taken for a settled window with a change still to
/// come. The Text Editor sets its view's overscroll from each new size in
/// such an idle: its bottom margin was 12 when the window was taken as
/// settled, and 415 one turn of the main loop later (measurements 0154 and
/// 0170).
///
/// # Errors
///
/// When the window does not settle within [`Timeout::Answer`].
pub fn presented(window: &impl IsA<gtk::Window>) -> Result<(), Error> {
    presented_within(window, Timeout::Answer.duration())
}

/// [`presented`], within `bound`.
///
/// # Errors
///
/// When the window does not settle within `bound`.
pub fn presented_within(window: &impl IsA<gtk::Window>, bound: Duration) -> Result<(), Error> {
    let window = window.as_ref();
    window.present();
    // A window presented is realized, and has its frame clock.
    window.frame_clock().ok_or(Error::Undrawn {
        bound,
        frames: 0,
        difference: None,
    })?;
    let context = glib::MainContext::default();
    let limit = wait::Bound::on(&context, bound);
    let mut previous = None;
    let mut frames = 0_u32;
    let mut difference = None;
    while !limit.is_out() && painted(window, &context, &limit) {
        frames = frames.saturating_add(1);
        // What the frame left ready -- an idle a layout queued -- is run
        // before the frame is compared; a window that never stops being
        // ready is drained until the bound, and fails by it.
        wait::ran_out(&context, &limit);
        let drawn = gtk::WidgetPaintable::new(Some(window));
        let snapshot = gtk::Snapshot::new();
        drawn.snapshot(
            &snapshot,
            f64::from(window.width()),
            f64::from(window.height()),
        );
        let now = snapshot.to_node().map(|node| node.serialize());
        if now.is_some() && now == previous {
            return Ok(());
        }
        difference = Some(differing(previous.as_deref(), now.as_deref()));
        previous = now;
    }
    Err(Error::Undrawn {
        bound,
        frames,
        difference: difference.filter(|_| frames > 1),
    })
}

/// Where two frames' render nodes, serialized, differ first: the line's
/// number and the line as each drew it, each cut to 160 bytes; a frame that
/// drew nothing said as such.
fn differing(before: Option<&[u8]>, after: Option<&[u8]>) -> String {
    const SHOWN: usize = 160;
    let (Some(before), Some(after)) = (before, after) else {
        return format!(
            "what was drawn: {} frame, then {} frame",
            if before.is_some() { "a" } else { "no" },
            if after.is_some() { "a" } else { "no" }
        );
    };
    let shown = |line: Option<&[u8]>| {
        line.map_or_else(
            || "(no line)".to_owned(),
            |line| String::from_utf8_lossy(&line[..line.len().min(SHOWN)]).into_owned(),
        )
    };
    let (mut before, mut after) = (
        before.split(|byte| *byte == b'\n'),
        after.split(|byte| *byte == b'\n'),
    );
    let mut number = 1_usize;
    loop {
        match (before.next(), after.next()) {
            (None, None) => return "no line: the frames are equal".to_owned(),
            (one, other) if one != other => {
                return format!("line {number}: {:?}, then {:?}", shown(one), shown(other));
            }
            _ => number += 1,
        }
    }
}

/// Draws `window` again and runs `context` until its clock has painted the
/// frame, or `limit` is out; whether it painted.
pub(crate) fn painted(
    window: &gtk::Window,
    context: &glib::MainContext,
    limit: &wait::Bound,
) -> bool {
    wait::next_frame(window).heard_on(context, limit) == wait::Waited::Held
}

/// Returns once `dialog`, presented, has opened: once it holds the focus of
/// its window. An `AdwDialog` opens its sheet and takes the focus on the
/// second frame after it is mapped (libadwaita 1.7, `adw-dialog.c`, the
/// tick callback its map installs), and is only then laid out as a person
/// meets it; frames are nothing the main loop falling quiet waits for. A
/// change in between meets a dialog not yet open: the System Monitor's
/// preferences, put into the smallest window in that gap, opened as a
/// bottom sheet that passed the focus through a spin row's text, which
/// selects itself on focus, and were drawn so in 10 of 36 runs
/// (measurement 0201).
///
/// # Errors
///
/// When the dialog has not taken the focus within [`Timeout::Answer`].
pub fn dialog_opened(dialog: &impl IsA<adw::Dialog>) -> Result<(), Error> {
    dialog_opened_within(dialog, Timeout::Answer.duration())
}

/// [`dialog_opened`], within `bound`.
///
/// # Errors
///
/// When the dialog has not taken the focus within `bound`.
pub fn dialog_opened_within(dialog: &impl IsA<adw::Dialog>, bound: Duration) -> Result<(), Error> {
    let dialog: &gtk::Widget = dialog.as_ref().upcast_ref();
    let holds = || {
        dialog
            .root()
            .and_downcast::<gtk::Window>()
            .and_then(|window| GtkWindowExt::focus(&window))
            .is_some_and(|focus| focus == *dialog || focus.is_ancestor(dialog))
    };
    let context = glib::MainContext::default();
    let limit = wait::Bound::on(&context, bound);
    match wait::held(&context, &limit, holds) {
        wait::Waited::Held => Ok(()),
        wait::Waited::Late | wait::Waited::Out => Err(Error::Unopened(bound)),
    }
}

/// The widget as GTK draws it now, at the size it was drawn: the widget is
/// drawn again, and the main loop runs until a frame has drawn it. So it
/// must not be called from a frame clock's callback, whose frame cannot
/// end before it returns.
///
/// GTK keeps a widget's picture as the render node of the frame that drew
/// it last, and drops that node, the widget's and every ancestor's, as
/// soon as anything in it queues a draw. A picture taken between frames
/// was therefore nothing whenever the main loop had run a source that
/// queued one since the last frame: the Text Editor's windows, "the widget
/// drew nothing of its own" on a loaded machine, after its view's
/// overscroll was set in an idle (measurement 0170). A widget's paintable
/// is told of each picture a frame draws, and keeps it until the next.
///
/// # Errors
///
/// When the widget draws nothing, no frame draws it within
/// [`Timeout::Answer`], or the renderer cannot be started.
pub fn rendered(widget: &impl IsA<gtk::Widget>) -> Result<gdk::Texture, Error> {
    rendered_within(widget, Timeout::Answer.duration())
}

/// [`rendered`], within `bound`.
///
/// # Errors
///
/// When the widget draws nothing, no frame draws it within `bound`, or the
/// renderer cannot be started.
pub fn rendered_within(
    widget: &impl IsA<gtk::Widget>,
    bound: Duration,
) -> Result<gdk::Texture, Error> {
    rendered_scaled_within(widget, 1.0, Renderer::Cairo, bound)
}

/// Which of GSK's renderers draws a picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renderer {
    /// The Cairo renderer: drawn on the processor, the same on every
    /// machine, which the goldens are drawn by.
    Cairo,
    /// The GL renderer: GSK's GPU renderer over OpenGL, which draws what
    /// its Vulkan renderer draws -- one renderer over two interfaces since
    /// GTK 4.14 -- and what a person's display shows; a defect of the GPU's
    /// drawing alone shows here and not under Cairo.
    Gl,
}

/// [`rendered`] by `renderer`, at `scale` device pixels to each of the
/// widget's logical pixels -- 1.25, 1.5 or 2 as a display scaled so draws
/// it -- its picture `scale` times its size, rounded up to whole pixels.
///
/// # Errors
///
/// As [`rendered`]'s.
pub fn rendered_scaled(
    widget: &impl IsA<gtk::Widget>,
    scale: f32,
    renderer: Renderer,
) -> Result<gdk::Texture, Error> {
    rendered_scaled_within(widget, scale, renderer, Timeout::Answer.duration())
}

/// [`rendered_scaled`], within `bound`.
fn rendered_scaled_within(
    widget: &impl IsA<gtk::Widget>,
    scale: f32,
    renderer: Renderer,
    bound: Duration,
) -> Result<gdk::Texture, Error> {
    let widget = widget.as_ref();
    let drawn = drawn(widget, bound)?;
    let (width, height) = (drawn.intrinsic_width(), drawn.intrinsic_height());
    // A record of the look's references draws the widget as the session
    // does: at its display's scale -- one to one on the tests' display, two
    // to one on a session's at scale two -- by the renderer GTK chooses for
    // its surface (crate::reference).
    let recorded = crate::reference::Capture::asked()
        .map_err(Error::Reference)?
        .is_some();
    #[expect(
        clippy::cast_precision_loss,
        reason = "a display's scale is a small whole number, which an f32 holds exactly"
    )]
    let scale = if recorded {
        widget.scale_factor() as f32
    } else {
        scale
    };
    let snapshot = gtk::Snapshot::new();
    snapshot.scale(scale, scale);
    drawn.snapshot(&snapshot, f64::from(width), f64::from(height));
    let node = snapshot.to_node().ok_or(Error::Empty)?;
    let renderer = if recorded {
        surface_renderer(widget)?
    } else {
        realised(widget, renderer)?
    };
    #[expect(
        clippy::cast_precision_loss,
        reason = "a widget's size is far below the 2^24 an f32 holds exactly"
    )]
    let viewport = graphene::Rect::new(
        0.0,
        0.0,
        (width as f32 * scale).ceil(),
        (height as f32 * scale).ceil(),
    );
    let texture = renderer.render_texture(&node, Some(&viewport));
    crate::reference::drawn(widget, &texture, &renderer);
    renderer.unrealize();
    Ok(texture)
}

/// The renderer GTK chooses for `widget`'s surface, as the session's apps
/// draw, on a GPU or on Mesa's software rasteriser
/// (`crate::reference::Renderer`): a record of the look's references draws
/// by it.
fn surface_renderer(widget: &gtk::Widget) -> Result<gsk::Renderer, Error> {
    widget
        .native()
        .and_then(|native| native.surface())
        .and_then(|surface| gsk::Renderer::for_surface(&surface))
        .ok_or(Error::Unchosen)
}

/// `renderer`, realised for `widget`'s display.
fn realised(widget: &gtk::Widget, renderer: Renderer) -> Result<gsk::Renderer, Error> {
    let renderer: gsk::Renderer = match renderer {
        Renderer::Cairo => gsk::CairoRenderer::new().upcast(),
        Renderer::Gl => gsk::GLRenderer::new().upcast(),
    };
    renderer
        .realize_for_display(&widget.display())
        .map_err(Error::Renderer)?;
    Ok(renderer)
}

/// Draws `widget` again and runs the main loop until a frame has drawn it,
/// within `bound`: a paintable holding the picture that frame drew.
fn drawn(widget: &gtk::Widget, bound: Duration) -> Result<gtk::WidgetPaintable, Error> {
    // A widget not mapped is drawn in no frame.
    if !widget.is_mapped() {
        return Err(Error::Empty);
    }
    // The frame that draws the widget hands its picture to the widget's
    // paintables, which then invalidate their contents: an after-paint
    // alone would not tell whether the frame drew the widget's surface.
    let paintable = gtk::WidgetPaintable::new(Some(widget));
    let mut told = wait::Awaited::armed(paintable.upcast_ref(), "invalidate-contents");
    widget.queue_draw();
    let context = glib::MainContext::default();
    let limit = wait::Bound::on(&context, bound);
    match told.heard_on(&context, &limit) {
        wait::Waited::Held => Ok(paintable),
        wait::Waited::Late | wait::Waited::Out => Err(Error::Unpainted(bound)),
    }
}

/// Holds a picture -- its pixels, straight RGBA ([`pixels`]) -- to its
/// reference, a PNG file, by the one comparison of pictures
/// ([`picture::held_to`]): the same pixels, or alike where the two are of
/// one size and no channel of a pixel differs by more than [`TOLERANCE`];
/// or, with `ATOMOS_BLESS=1`, writes it as the reference where it differs
/// beyond [`TOLERANCE`] or has none, and leaves one it is alike. The
/// pictures of a comparison that fails are kept as [`compare_keeping`]
/// keeps them, in `atomos-pictures/` of the CI driver's run directory,
/// which [`atomos_testkit::driver_run::VARIABLE`] names
/// ([`picture::evidence`]), and outside a run not at all. A run that
/// records the look's references records the picture instead, and judges
/// nothing ([`crate::reference`]).
///
/// # Errors
///
/// When the pictures differ, there is no reference or it is no PNG
/// picture, and the run does not bless; when the reference cannot be read,
/// or, blessing, written.
pub fn compare(drawn: &gdk::Texture, reference: &Path) -> Result<(), Error> {
    compared(
        Mode::asked(),
        drawn,
        reference,
        &Keeping::in_the_run(crate::harness::running()),
    )
}

/// [`compare`], keeping the pictures of a comparison that fails in
/// `evidence`, in a directory of the process's own, its id -- a test the
/// `flakes` stage runs again keeps each failure -- and in it the test's,
/// its name -- the harness's ([`crate::harness`]), whose tests share GTK's
/// one thread, else the thread's, as libtest names a test's
/// ([`Keeping::in_the_run`]) -- below the reference's path from its
/// package's parent: a window test runs in its package's directory, so the
/// reference `tests/golden/dark/document.png` of `atomos-document-scanner`
/// is kept by its test `a_page_is_drawn` as
/// `<id>/a_page_is_drawn/atomos-document-scanner/tests/golden/dark/document.drawn.png`
/// there; within [`picture::RUN_BOUND`], and beyond it counted.
///
/// # Errors
///
/// As [`compare`].
pub fn compare_keeping(
    drawn: &gdk::Texture,
    reference: &Path,
    evidence: &Path,
) -> Result<(), Error> {
    let keeping = Keeping {
        evidence: Some(evidence.to_owned()),
        ..Keeping::in_the_run(crate::harness::running())
    };
    compared(Mode::asked(), drawn, reference, &keeping)
}

/// [`compare`] in `mode` -- the run's, as [`Mode::asked`] reads it, or the
/// one a test of this module names -- keeping as `keeping` says.
fn compared(
    mode: Mode,
    drawn: &gdk::Texture,
    reference: &Path,
    keeping: &Keeping,
) -> Result<(), Error> {
    // A run that records the look's references judges nothing: the view is
    // recorded as the session draws it.
    if crate::reference::picture(drawn, reference).map_err(Error::Reference)? {
        return Ok(());
    }
    picture::held_in(mode, &pixels(drawn), reference, &Png, TOLERANCE, keeping)?;
    Ok(())
}

/// How two pictures differ at [`TOLERANCE`], as the one comparison of
/// pictures finds it ([`picture::difference`]), or nothing when they differ
/// in size.
///
/// ```
/// use gtk::prelude::*;
/// use gtk::{gdk, glib};
///
/// let texture = |rgba: &'static [u8]| -> gdk::Texture {
///     let bytes = glib::Bytes::from_static(rgba);
///     gdk::MemoryTexture::new(1, 1, gdk::MemoryFormat::R8g8b8a8, &bytes, 4).upcast()
/// };
/// let found = atomos_desktop_testkit::picture::difference(
///     &texture(&[0, 0, 0, 255]),
///     &texture(&[0, 0, 9, 255]),
/// );
/// assert_eq!(found.map(|found| (found.pixels, found.largest)), Some((1, 9)));
/// ```
#[must_use]
pub fn difference(one: &gdk::Texture, other: &gdk::Texture) -> Option<picture::Difference> {
    picture::difference(&pixels(one), &pixels(other), TOLERANCE)
}

/// A picture's pixels as the one comparison of pictures holds them:
/// straight RGBA, eight bits a channel, row after row -- as GDK downloads
/// them, each row's padding left out.
///
/// ```
/// use gtk::prelude::*;
/// use gtk::{gdk, glib};
///
/// // One pixel a row, each row padded to eight bytes.
/// let bytes = glib::Bytes::from_static(&[1, 2, 3, 255, 0, 0, 0, 0, 4, 5, 6, 255, 0, 0, 0, 0]);
/// let texture = gdk::MemoryTexture::new(1, 2, gdk::MemoryFormat::R8g8b8a8, &bytes, 8);
/// let pixels = atomos_desktop_testkit::picture::pixels(texture.upcast_ref());
/// assert_eq!(pixels.rgba, [1, 2, 3, 255, 4, 5, 6, 255]);
/// ```
#[must_use]
pub fn pixels(texture: &gdk::Texture) -> Pixels {
    let mut downloader = gdk::TextureDownloader::new(texture);
    downloader.set_format(gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    // A texture's sides are positive: GDK refuses one of no pixel.
    let side = |side: i32| u32::try_from(side).unwrap_or(0);
    let (width, height) = (side(texture.width()), side(texture.height()));
    let row = usize::try_from(width).unwrap_or(0) * 4;
    Pixels {
        width,
        height,
        rgba: bytes
            .chunks(stride.max(1))
            .flat_map(|line| line.get(..row).unwrap_or(line))
            .copied()
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_testkit::golden::Mode;
    use atomos_testkit::golden::picture::{self, Keeping, Kept};
    use gtk::prelude::*;
    use gtk::{gdk, glib};

    use super::Error;

    /// A texture two pixels high of `pixels` each row, each opaque, its rows
    /// `padding` bytes longer than its pixels.
    fn rows(pixels: &[[u8; 3]], padding: usize) -> gdk::Texture {
        let stride = pixels.len() * 4 + padding;
        let mut bytes = Vec::with_capacity(stride * 2);
        for _ in 0..2 {
            bytes.extend(
                pixels
                    .iter()
                    .flat_map(|&[red, green, blue]| [red, green, blue, u8::MAX]),
            );
            bytes.extend(std::iter::repeat_n(0xee, padding));
        }
        gdk::MemoryTexture::new(
            i32::try_from(pixels.len()).expect("a width"),
            2,
            gdk::MemoryFormat::R8g8b8a8,
            &glib::Bytes::from_owned(bytes),
            stride,
        )
        .upcast()
    }

    /// Technique: partition. Oracle: specification.
    #[test]
    fn two_frames_unlike_are_said_by_the_first_line_they_differ_at() {
        assert_eq!(
            super::differing(
                Some(b"color {\n  bounds: 0 0 1 1;\n}"),
                Some(b"color {\n  bounds: 0 0 2 1;\n}")
            ),
            r#"line 2: "  bounds: 0 0 1 1;", then "  bounds: 0 0 2 1;""#
        );
        // A frame with a line more, and one that drew nothing.
        assert_eq!(
            super::differing(Some(b"a"), Some(b"a\nb")),
            r#"line 2: "(no line)", then "b""#
        );
        assert_eq!(
            super::differing(None, Some(b"a")),
            "what was drawn: no frame, then a frame"
        );
        assert_eq!(
            super::differing(Some(b"a"), None),
            "what was drawn: a frame, then no frame"
        );
        assert_eq!(
            super::differing(Some(b"a"), Some(b"a")),
            "no line: the frames are equal"
        );
        // A long line is cut.
        let long = vec![b'x'; 400];
        assert_eq!(
            super::differing(Some(&long), Some(b"y")),
            format!("line 1: {:?}, then \"y\"", "x".repeat(160))
        );
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    ///
    /// A texture's pixels are its rows, straight RGBA, whatever padding its
    /// memory had.
    #[test]
    fn a_texture_s_pixels_are_its_rows_without_their_padding() {
        let drawn = super::pixels(&rows(&[[36, 31, 49], [255, 255, 255]], 24));
        assert_eq!((drawn.width, drawn.height), (2, 2));
        assert_eq!(drawn.rgba, [36, 31, 49, 255, 255, 255, 255, 255].repeat(2));
    }

    /// Verifies: REQ-CI-796. Technique: partition. Oracle: specification.
    ///
    /// A widget's picture is held by the one comparison at the window
    /// tests' tolerance: one a step off holds, one beyond it fails, said
    /// as the comparison says it and kept where it was asked to keep --
    /// in the mode the test names, whatever the run blesses; blessing, the
    /// one beyond it is written.
    #[test]
    fn a_texture_is_held_at_the_window_tests_tolerance_and_kept_where_asked() {
        let directory = tempfile::tempdir().expect("a directory");
        let reference = directory.path().join("label.png");
        let evidence = directory.path().join("atomos-pictures");
        let keeping = Keeping {
            evidence: Some(evidence.clone()),
            test: "a_label".to_owned(),
        };
        let drawn = rows(&[[36, 31, 49], [255, 255, 255]], 0);
        std::fs::write(
            &reference,
            atomos_png::picture::encoded(&super::pixels(&drawn)).expect("encoded"),
        )
        .expect("written");
        super::compared(Mode::Compare, &drawn, &reference, &keeping).expect("the same");
        let near = rows(&[[36, 31, 49 + super::TOLERANCE], [255, 255, 255]], 0);
        super::compared(Mode::Compare, &near, &reference, &keeping).expect("within the tolerance");
        let beyond = rows(&[[36, 31, 50 + super::TOLERANCE], [255, 255, 255]], 0);
        let refused = super::compared(Mode::Compare, &beyond, &reference, &keeping)
            .expect_err("beyond the tolerance");
        let Error::Compared(picture::Error::Differs {
            pixels: 2,
            kept: Kept::At(kept),
            ..
        }) = &refused
        else {
            panic!("{}", atomos_error::said(&refused));
        };
        assert!(kept.starts_with(&evidence), "{}", kept.display());
        assert!(
            kept.ends_with(Path::new("label.drawn.png")),
            "{}",
            kept.display()
        );
        super::compared(Mode::Bless, &beyond, &reference, &keeping).expect("blessed");
        super::compared(Mode::Compare, &beyond, &reference, &keeping).expect("written as it");
    }
}

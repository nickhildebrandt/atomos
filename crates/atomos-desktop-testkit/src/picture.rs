// SPDX-License-Identifier: Apache-2.0

//! A widget's rendering, held to its reference picture.
//!
//! A window is [`presented`] and waited for until it has drawn a frame; a
//! widget in it is [`rendered`] as GTK draws it -- its paintable's
//! snapshot, rendered by GTK's Cairo renderer into a texture -- and the
//! texture, as GDK writes it as a PNG file, [`compare`]d with a PNG file of
//! the target's `tests/golden/<id>/` by the workspace's one
//! compare-or-bless, [`atomos_testkit::golden`] (§5d rule 32), blessed only
//! by `ATOMOS_BLESS=1`, which writes every picture that differs from its
//! reference beyond the tolerance, or has none, and leaves one within it:
//! a picture is held to the capture it was blessed from.
//!
//! Two pictures are the same when no channel of any pixel differs by more
//! than [`TOLERANCE`]: the display's fonts are pinned and unhinted and the
//! renderer draws in software, so a picture is the same run after run on
//! one machine; the tolerance admits the last bit of antialiasing a
//! processor's SIMD unit rounds differently, and nothing a person sees.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_testkit::golden::{self, Judged, REMEDY};
use atomos_testkit::timeout::Timeout;
use gtk::prelude::*;
use gtk::{gdk, glib, graphene, gsk};

use crate::wait;

/// The largest difference of a channel two pictures may have and still be
/// the same picture.
pub const TOLERANCE: u8 = 8;

atomos_error::error! {
    /// What went wrong drawing or comparing a picture.
    #[derive(Debug)]
    pub enum Error {
        /// The window did not settle in time: the frames it drew by then, and
        /// where the last two differed first, so that what kept
        /// changing is named.
        #[error(
            "the window did not settle within {bound:?}: {frames} frames drawn{}",
            difference.as_ref().map_or_else(String::new, |at| format!(", the last two differing first at {at}"))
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
        /// There is no reference, and the run does not bless; the reference
        /// could not be read, or, blessing, written.
        #[error(transparent)]
        Golden(golden::Error),
        /// GDK cannot read the reference as a picture.
        #[error("GDK cannot read the reference {path} as a picture; {REMEDY}", path = path.display())]
        Undecodable {
            /// The reference.
            path: PathBuf,
            /// Why.
            #[source]
            source: glib::Error,
        },
        /// The pictures differ in size.
        #[error("the widget is {drawn:?} and its reference {path} is {reference:?}; {REMEDY}", path = path.display())]
        Size {
            /// The reference.
            path: PathBuf,
            /// The rendering's width and height.
            drawn: (i32, i32),
            /// The reference's width and height.
            reference: (i32, i32),
            /// Where the pictures are kept.
            #[source]
            kept: Kept,
        },
        /// The pictures differ.
        #[error(
            "the widget differs from {path} in {pixels} pixel(s) within {region}, by up to {largest} \
             in a channel; {REMEDY}", path = path.display()
        )]
        Differs {
            /// The reference.
            path: PathBuf,
            /// How many pixels differ by more than the tolerance.
            pixels: usize,
            /// The largest difference of a channel.
            largest: u8,
            /// Where they differ, and how the first pixel that differs does:
            /// boxed, as the error passes through every comparison's result.
            region: Box<Region>,
            /// Where the pictures are kept.
            #[source]
            kept: Kept,
        },
    }
}

atomos_error::error! {
    /// Where the pictures of a comparison that failed are kept: the picture
    /// drawn, a copy of its reference, and -- of one size -- where they
    /// differ, side by side as `<name>.drawn.png`, `<name>.reference.png` and
    /// `<name>.difference.png` (Playwright's actual, expected and diff). A
    /// picture that differs only under a gate's load is read after the fact
    /// from what was kept, or not at all.
    ///
    /// It is the comparison's error's source, said after it, and its own
    /// source is why the pictures could not be kept.
    #[derive(Debug)]
    pub enum Kept {
        /// The picture drawn, at this path, the others beside it.
        #[error(
            "the picture drawn is kept at {}, beside its reference and, of one size, where they differ", .0.display()
        )]
        At(PathBuf),
        /// Not kept: they could not be written.
        #[error("the pictures could not be kept")]
        Not(#[source] Unwritten),
        /// Not kept: the run holds the pictures of as many failed comparisons,
        /// or as many bytes, as it keeps ([`RUN_BOUND`]); this one is counted
        /// beyond them, by a line of `list`.
        #[error(
            "the pictures are not kept: a run keeps those of its first {} failed comparisons, \
             {} MiB at most, and holds {kept} in {} KiB; {beyond} comparison(s) beyond that so far, \
             each a line of {}",
            RUN_BOUND.comparisons,
            RUN_BOUND.bytes >> 20,
            bytes >> 10,
            list.display()
        )]
        Beyond {
            /// How many comparisons' pictures the run holds.
            kept: usize,
            /// How many bytes they are.
            bytes: u64,
            /// How many comparisons were counted beyond the bound, this one
            /// among them.
            beyond: usize,
            /// The list that names each.
            list: PathBuf,
        },
        /// Not kept: the comparison ran outside a run of the CI driver.
        #[error(
            "the pictures are not kept outside a run of the CI driver: set ATOMOS_CI_RUN to a \
             directory to keep them there"
        )]
        Unasked,
    }
}

atomos_error::error! {
    /// Why a picture of a comparison that failed could not be kept.
    #[derive(Debug)]
    pub enum Unwritten {
        /// Its directory could not be made.
        #[error("its directory could not be made")]
        Directory(#[source] std::io::Error),
        /// GDK could not write it.
        #[error("GDK could not write it as a PNG file")]
        Png(#[source] glib::BoolError),
        /// Its reference could not be copied beside it.
        #[error("its reference could not be copied beside it")]
        Copy(#[source] std::io::Error),
        /// Beyond the run's bound, it could not be counted in the list.
        #[error("it is beyond the run's bound, and could not be counted in its list")]
        Counted(#[source] std::io::Error),
    }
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

/// The directory, in the run's, the pictures of the comparisons that
/// failed are kept in.
const PICTURES: &str = "atomos-pictures";

/// How much of the pictures of failed comparisons one run keeps: a whole
/// window target fails at once where its theme or fonts change, and a gate
/// brings the run's directory home -- the first ones are kept, enough to
/// see what changed, and the rest counted and named, each a line of
/// `atomos-pictures/beyond-the-bound.txt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// The most comparisons whose pictures a run keeps.
    pub comparisons: usize,
    /// The most bytes of pictures a run keeps; the comparison that passes
    /// it is still kept whole.
    pub bytes: u64,
}

/// A run's bound: 40 comparisons -- a window's three pictures are some
/// tens of KiB each -- and 64 MiB.
pub const RUN_BOUND: Bound = Bound {
    comparisons: 40,
    bytes: 64 << 20,
};

/// The list, in the run's pictures, of the comparisons counted beyond the
/// bound: a line each, the process, the test and the reference.
const BEYOND: &str = "beyond-the-bound.txt";

/// Where the pictures of the comparisons that fail are kept ([`Kept`]):
/// in the CI driver's run, whose directory a gate brings home with its
/// evidence; outside a run, nowhere.
fn evidence() -> Option<PathBuf> {
    atomos_testkit::driver_run::directory().map(|directory| directory.join(PICTURES))
}

/// Holds a picture -- the PNG file GDK writes of it -- to its reference, a
/// PNG file: the same bytes, or alike where the two are of one size and no
/// channel of a pixel differs by more than [`TOLERANCE`]; or, with
/// `ATOMOS_BLESS=1`, writes it as the reference where it differs beyond
/// [`TOLERANCE`] or has none, and leaves one it is alike, as
/// [`atomos_testkit::golden::compared`] does. The
/// pictures of a comparison that fails are kept as [`compare_keeping`]
/// keeps them, in `atomos-pictures/` of the CI driver's run directory,
/// which [`atomos_testkit::driver_run::VARIABLE`] names, and outside a run
/// not at all.
///
/// # Errors
///
/// When the pictures differ, there is no reference or GDK cannot read it
/// as a picture, and the run does not bless; when the reference cannot be
/// read, or, blessing, written.
pub fn compare(drawn: &gdk::Texture, reference: &Path) -> Result<(), Error> {
    compared(drawn, reference, evidence().as_deref())
}

/// [`compare`], keeping the pictures of a comparison that fails in
/// `evidence`, in a directory of the process's own, its id -- a test the
/// `flakes` stage runs again keeps each failure -- and in it the test's,
/// its name -- the tests of a window target share a process, and two
/// against one reference keep each its own -- below the reference's path
/// from its package's parent: a window test runs in its package's
/// directory, so the reference `tests/golden/dark/document.png` of
/// `atomos-document-scanner` is kept by its test `a_page_is_drawn` as
/// `<id>/a_page_is_drawn/atomos-document-scanner/tests/golden/dark/document.drawn.png`
/// there; within [`RUN_BOUND`], and beyond it counted.
///
/// # Errors
///
/// As [`compare`].
pub fn compare_keeping(
    drawn: &gdk::Texture,
    reference: &Path,
    evidence: &Path,
) -> Result<(), Error> {
    compared(drawn, reference, Some(evidence))
}

/// [`compare_keeping`] in `evidence`, or keeping nothing without one.
fn compared(drawn: &gdk::Texture, reference: &Path, evidence: Option<&Path>) -> Result<(), Error> {
    // A run that records the look's references judges nothing: the view is
    // recorded as the session draws it.
    if crate::reference::picture(drawn, reference).map_err(Error::Reference)? {
        return Ok(());
    }
    let png = drawn.save_to_png_bytes();
    // What the judgement found where the two are not alike, for a failure
    // to say and keep.
    let mut unlike = None;
    let held = golden::compared(golden::Mode::asked(), reference, &png, |bytes| {
        let (said, found) = judged(drawn, bytes);
        unlike = found;
        Some(said)
    });
    match (held, unlike) {
        (Ok(_), _) => Ok(()),
        (Err(golden::Error::Differs { .. }), Some(unlike)) => {
            Err(failed(drawn, reference, evidence, unlike))
        }
        (Err(error), _) => Err(Error::Golden(error)),
    }
}

/// How a picture drawn is unlike its reference.
enum Unlike {
    /// GDK cannot read the reference as a picture.
    Undecodable(glib::Error),
    /// The reference, of another size.
    Size(gdk::Texture),
    /// The reference, from which the picture differs beyond the tolerance,
    /// and how.
    Differs {
        /// The reference.
        expected: gdk::Texture,
        /// How many pixels differ by more than the tolerance.
        pixels: usize,
        /// The largest difference of a channel.
        largest: u8,
        /// Where they differ.
        region: Region,
    },
}

/// How `drawn` is to `golden`, its reference's bytes, which are not the
/// bytes GDK writes of it: alike where the two are of one size and no
/// channel of a pixel differs by more than [`TOLERANCE`] -- the same pixels
/// written otherwise among them --, as [`atomos_testkit::golden`] judges;
/// and where they are not alike, how, for a failure to say and keep.
#[expect(
    clippy::disallowed_methods,
    reason = "a reference picture of the repository's, which this kit wrote when it was blessed"
)]
fn judged(drawn: &gdk::Texture, golden: &[u8]) -> (Judged, Option<Unlike>) {
    let expected = match gdk::Texture::from_bytes(&glib::Bytes::from(golden)) {
        Ok(expected) => expected,
        Err(error) => {
            return (
                Judged::Differs(format!(
                    "GDK cannot read the reference as a picture: {}",
                    atomos_error::said(&error)
                )),
                Some(Unlike::Undecodable(error)),
            );
        }
    };
    let Some(difference) = difference(drawn, &expected) else {
        return (
            Judged::Differs(format!(
                "the widget is {:?} and its reference {:?}",
                (drawn.width(), drawn.height()),
                (expected.width(), expected.height())
            )),
            Some(Unlike::Size(expected)),
        );
    };
    match difference.region {
        None if difference.largest == 0 => (
            Judged::Alike("the same pixels, written otherwise".to_owned()),
            None,
        ),
        None => (
            Judged::Alike(format!(
                "no channel of a pixel differs by more than {TOLERANCE}; by up to {}",
                difference.largest
            )),
            None,
        ),
        Some(region) => (
            Judged::Differs(format!(
                "{} pixel(s) differ within {region}, by up to {} in a channel",
                difference.pixels, difference.largest
            )),
            Some(Unlike::Differs {
                expected,
                pixels: difference.pixels,
                largest: difference.largest,
                region,
            }),
        ),
    }
}

/// The failure of a comparison of `drawn` with `reference`, which it is
/// `unlike`; its pictures kept in `evidence` where there is one and GDK
/// read the reference.
fn failed(
    drawn: &gdk::Texture,
    reference: &Path,
    evidence: Option<&Path>,
    unlike: Unlike,
) -> Error {
    let keep = |difference: Option<&gdk::Texture>| {
        evidence.map_or(Kept::Unasked, |evidence| {
            let current = std::env::current_dir().ok();
            let place = kept_place(
                evidence,
                std::process::id(),
                &test_name(),
                reference,
                current.as_deref(),
            );
            within(RUN_BOUND, evidence, &place, || {
                kept(drawn, reference, difference, &place)
            })
        })
    };
    let path = reference.to_owned();
    match unlike {
        Unlike::Undecodable(source) => Error::Undecodable { path, source },
        Unlike::Size(expected) => Error::Size {
            path,
            drawn: (drawn.width(), drawn.height()),
            reference: (expected.width(), expected.height()),
            kept: keep(None),
        },
        Unlike::Differs {
            expected,
            pixels,
            largest,
            region,
        } => Error::Differs {
            path,
            pixels,
            largest,
            region: Box::new(region),
            kept: keep(marked(drawn, &expected).as_ref()),
        },
    }
}

/// The name of the test that compares: the harness's ([`crate::harness`]),
/// whose tests share GTK's one thread, else the thread's, as libtest names
/// a test's, else `unnamed`.
fn test_name() -> String {
    crate::harness::running()
        .map(str::to_owned)
        .or_else(|| {
            std::thread::current()
                .name()
                .filter(|name| *name != "main")
                .map(str::to_owned)
        })
        .map_or_else(|| "unnamed".to_owned(), |name| name.replace('/', "_"))
}

/// Where a comparison's pictures are kept in `evidence`: the process's
/// directory, `process`, the test's, `test`, and the reference's
/// [`kept_name`].
fn kept_place(
    evidence: &Path,
    process: u32,
    test: &str,
    reference: &Path,
    current: Option<&Path>,
) -> PathBuf {
    evidence
        .join(process.to_string())
        .join(test)
        .join(kept_name(reference, current))
}

/// What `keep` keeps at `place`, where the run's pictures in `evidence`
/// are within `bound`; else nothing, the comparison counted beyond it by
/// a line of [`BEYOND`]. Processes that keep at once may each pass the
/// bound by one comparison: the bound is the gate's, not a lock.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's log or fixture appended: no state of a machine (§5d rule 52)"
)]
fn within(bound: Bound, evidence: &Path, place: &Path, keep: impl FnOnce() -> Kept) -> Kept {
    let (kept, bytes) = held(evidence);
    if kept < bound.comparisons && bytes < bound.bytes {
        return keep();
    }
    let list = evidence.join(BEYOND);
    let named = place.strip_prefix(evidence).unwrap_or(place);
    let counted = std::fs::create_dir_all(evidence).and_then(|()| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&list)?
            .write_all(format!("{}\n", named.display()).as_bytes())
    });
    match counted {
        Ok(()) => Kept::Beyond {
            kept,
            bytes,
            beyond: std::fs::read_to_string(&list).map_or(0, |listed| listed.lines().count()),
            list,
        },
        Err(error) => Kept::Not(Unwritten::Counted(error)),
    }
}

/// How many comparisons' pictures `evidence` holds -- a picture drawn each
/// -- and how many bytes all its pictures are; nothing where it is none.
fn held(evidence: &Path) -> (usize, u64) {
    let mut held = (0, 0);
    let mut directories = vec![evidence.to_owned()];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            // An entry whose kind cannot be read is held as no directory.
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                directories.push(entry.path());
            } else if entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "png")
            {
                held.1 += entry.metadata().map_or(0, |metadata| metadata.len());
                if entry.file_name().to_string_lossy().ends_with(".drawn.png") {
                    held.0 += 1;
                }
            }
        }
    }
    held
}

/// The name a comparison's pictures are kept by: `reference`'s path below
/// the parent of `current`, the directory the test runs in -- its
/// package's -- or, outside it, its whole path; only its names, never the
/// root or a `..`.
fn kept_name(reference: &Path, current: Option<&Path>) -> PathBuf {
    let within = current
        .and_then(Path::parent)
        .and_then(|above| reference.strip_prefix(above).ok());
    within
        .unwrap_or(reference)
        .components()
        .filter(|component| matches!(component, std::path::Component::Normal(_)))
        .collect()
}

/// Keeps `drawn`, a copy of `reference` and, where there is one, the
/// `difference`, named after `place`.
fn kept(
    drawn: &gdk::Texture,
    reference: &Path,
    difference: Option<&gdk::Texture>,
    place: &Path,
) -> Kept {
    let named = |kind: &str| place.with_extension(format!("{kind}.png"));
    let written = || {
        // A name has a parent: the evidence's directory joined to it.
        let directory = place.parent().unwrap_or_else(|| Path::new(""));
        std::fs::create_dir_all(directory).map_err(Unwritten::Directory)?;
        drawn.save_to_png(named("drawn")).map_err(Unwritten::Png)?;
        std::fs::copy(reference, named("reference")).map_err(Unwritten::Copy)?;
        if let Some(difference) = difference {
            difference
                .save_to_png(named("difference"))
                .map_err(Unwritten::Png)?;
        }
        Ok(named("drawn"))
    };
    written().map_or_else(Kept::Not, Kept::At)
}

/// How two pictures of one size differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Difference {
    /// How many pixels differ by more than the tolerance in a channel.
    pub pixels: usize,
    /// The largest difference of a channel.
    pub largest: u8,
    /// Where the pixels that differ by more than the tolerance are; none
    /// where no pixel does.
    pub region: Option<Region>,
}

/// Where two pictures differ: the smallest rectangle that holds every
/// pixel that differs by more than the tolerance, and the first of them
/// in reading order as each picture has it -- so that a failure says
/// what was drawn instead, not only that something was: a page drawn
/// blank where the reference holds its picture, a dialog not yet there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// The leftmost column that differs.
    pub left: u32,
    /// The topmost row that differs.
    pub top: u32,
    /// The rightmost column that differs.
    pub right: u32,
    /// The lowest row that differs.
    pub bottom: u32,
    /// The first pixel that differs, its column and row.
    pub first: (u32, u32),
    /// That pixel as drawn, straight RGBA.
    pub drawn: [u8; 4],
    /// That pixel in the reference, straight RGBA.
    pub reference: [u8; 4],
}

impl std::fmt::Display for Region {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let colour = |[red, green, blue, alpha]: [u8; 4]| {
            format!("#{red:02x}{green:02x}{blue:02x}{alpha:02x}")
        };
        write!(
            formatter,
            "columns {} to {} and rows {} to {}, the first at ({}, {}) drawn {} where the \
             reference has {}",
            self.left,
            self.right,
            self.top,
            self.bottom,
            self.first.0,
            self.first.1,
            colour(self.drawn),
            colour(self.reference)
        )
    }
}

/// How two pictures differ, or nothing when they differ in size.
#[must_use]
pub fn difference(one: &gdk::Texture, other: &gdk::Texture) -> Option<Difference> {
    let mut difference = Difference::default();
    paired(one, other, |(x, y), left, right| {
        let largest = largest(left, right);
        difference.largest = difference.largest.max(largest);
        if largest > TOLERANCE {
            difference.pixels += 1;
            difference.region = Some(difference.region.map_or(
                Region {
                    left: x,
                    top: y,
                    right: x,
                    bottom: y,
                    first: (x, y),
                    drawn: left,
                    reference: right,
                },
                |region| Region {
                    left: region.left.min(x),
                    right: region.right.max(x),
                    bottom: y,
                    ..region
                },
            ));
        }
    })?;
    Some(difference)
}

/// Where `drawn` differs from `reference`, as a picture of their size, or
/// nothing when they differ in size: each pixel that differs by more than
/// [`TOLERANCE`] red, each other the reference's, pale grey.
fn marked(drawn: &gdk::Texture, reference: &gdk::Texture) -> Option<gdk::Texture> {
    let mut marks = Vec::new();
    paired(drawn, reference, |_, drawn, reference| {
        if largest(drawn, reference) > TOLERANCE {
            marks.extend_from_slice(&[u8::MAX, 0, 0, u8::MAX]);
        } else {
            let [red, green, blue, _] = reference.map(u32::from);
            // Rec. 601 luma, lightened three quarters of the way to white.
            let luma = (red * 299 + green * 587 + blue * 114) / 1000;
            let pale = u8::try_from(255 - (255 - luma) / 4).unwrap_or(u8::MAX);
            marks.extend_from_slice(&[pale, pale, pale, u8::MAX]);
        }
    })?;
    let stride = usize::try_from(drawn.width()).ok()? * 4;
    Some(
        gdk::MemoryTexture::new(
            drawn.width(),
            drawn.height(),
            gdk::MemoryFormat::R8g8b8a8,
            &glib::Bytes::from_owned(marks),
            stride,
        )
        .upcast(),
    )
}

/// The largest difference of a channel of two pixels.
fn largest(one: [u8; 4], other: [u8; 4]) -> u8 {
    one.iter()
        .zip(other)
        .map(|(one, other)| one.abs_diff(other))
        .max()
        .unwrap_or(0)
}

/// Calls `each` with every place -- its column and row --, the pixel of
/// `one` there and the pixel of `other` there, row by row, as straight RGBA
/// bytes; nothing when the pictures differ in size.
fn paired(
    one: &gdk::Texture,
    other: &gdk::Texture,
    mut each: impl FnMut((u32, u32), [u8; 4], [u8; 4]),
) -> Option<()> {
    if (one.width(), one.height()) != (other.width(), other.height()) {
        return None;
    }
    let row = usize::try_from(one.width()).ok()? * 4;
    let (one, one_stride) = pixels(one);
    let (other, other_stride) = pixels(other);
    for (y, (left, right)) in (0_u32..).zip(one.chunks(one_stride).zip(other.chunks(other_stride)))
    {
        let (left, right) = (
            left[..row].as_chunks::<4>().0,
            right[..row].as_chunks::<4>().0,
        );
        for (x, (left, right)) in (0_u32..).zip(left.iter().zip(right)) {
            each((x, y), *left, *right);
        }
    }
    Some(())
}

/// A picture's pixels as straight RGBA bytes, and the length of a row.
fn pixels(texture: &gdk::Texture) -> (glib::Bytes, usize) {
    let mut downloader = gdk::TextureDownloader::new(texture);
    downloader.set_format(gdk::MemoryFormat::R8g8b8a8);
    downloader.download_bytes()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_testkit::golden::Judged;
    use gtk::prelude::*;
    use gtk::{gdk, glib};

    use super::{
        BEYOND, Bound, Error, Kept, Region, Unwritten, held, kept_name, kept_place, test_name,
        within,
    };

    /// A texture one pixel high of `pixels`, each opaque.
    fn row(pixels: &[[u8; 3]]) -> gdk::Texture {
        let bytes: Vec<u8> = pixels
            .iter()
            .flat_map(|&[red, green, blue]| [red, green, blue, u8::MAX])
            .collect();
        gdk::MemoryTexture::new(
            i32::try_from(pixels.len()).expect("a width"),
            1,
            gdk::MemoryFormat::R8g8b8a8,
            &glib::Bytes::from_owned(bytes),
            pixels.len() * 4,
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
    #[test]
    fn a_reference_is_alike_within_the_tolerance_and_one_gdk_cannot_read_is_said() {
        let drawn = row(&[[36, 31, 49], [255, 255, 255]]);
        let (same, unlike) = super::judged(&drawn, &drawn.save_to_png_bytes());
        assert_eq!(
            same,
            Judged::Alike("the same pixels, written otherwise".to_owned())
        );
        assert!(unlike.is_none());
        let near = row(&[[36, 31, 50], [255, 255, 255]]);
        let (alike, unlike) = super::judged(&drawn, &near.save_to_png_bytes());
        assert_eq!(
            alike,
            Judged::Alike(format!(
                "no channel of a pixel differs by more than {}; by up to 1",
                super::TOLERANCE
            ))
        );
        assert!(unlike.is_none());
        let (refused, unlike) = super::judged(&drawn, b"no picture");
        assert!(
            matches!(&refused, Judged::Differs(what)
                if what.starts_with("GDK cannot read the reference as a picture: ")),
            "{refused:?}"
        );
        let failure = super::failed(
            &drawn,
            Path::new("reference.png"),
            None,
            unlike.expect("how it is unlike"),
        );
        assert!(
            matches!(&failure, super::Error::Undecodable { path, .. }
                if path == Path::new("reference.png")),
            "{}",
            atomos_error::said(&failure)
        );
    }

    /// A comparison kept at `place`, as [`super::kept`] keeps one: its
    /// picture drawn, `bytes` long.
    fn keeping(place: &Path, bytes: usize) -> Kept {
        let drawn = place.with_extension("drawn.png");
        std::fs::create_dir_all(drawn.parent().expect("a parent")).expect("its directory");
        std::fs::write(&drawn, vec![0; bytes]).expect("written");
        Kept::At(drawn)
    }

    /// Roadmap M0.254, as the coordinator widened it on 2026-12-24.
    /// Technique: partition.
    #[test]
    fn two_tests_against_one_reference_keep_each_its_own() {
        // A window target's tests share a process: each keeps under its
        // name, so neither overwrites the other's pictures.
        let reference = Path::new("/w/crates/atomos-alpha/tests/golden/label.png");
        let current = Some(Path::new("/w/crates/atomos-alpha"));
        let one = kept_place(Path::new("/run/p"), 7, "a_label", reference, current);
        let other = kept_place(Path::new("/run/p"), 7, "a_label_again", reference, current);
        assert_eq!(
            one,
            PathBuf::from("/run/p/7/a_label/atomos-alpha/tests/golden/label.png")
        );
        assert_ne!(one, other);
    }

    /// Roadmap M0.254, as the coordinator widened it on 2026-12-24.
    /// Technique: boundary.
    #[test]
    fn a_run_keeps_its_first_comparisons_and_counts_and_says_the_rest() {
        let run = atomos_testkit::shallow::directory("pictures").expect("a directory");
        let evidence = run.path().join("atomos-pictures");
        let bound = Bound {
            comparisons: 2,
            bytes: 1 << 20,
        };
        let place = |test: &str| evidence.join("7").join(test).join("label.png");
        for test in ["first", "second"] {
            let kept = within(bound, &evidence, &place(test), || keeping(&place(test), 10));
            assert!(matches!(kept, Kept::At(_)), "{kept:?}");
        }
        for (test, beyond) in [("third", 1), ("fourth", 2)] {
            let kept = within(bound, &evidence, &place(test), || keeping(&place(test), 10));
            // Matched whole, so that no arm of the test is one it never runs.
            assert!(
                matches!(
                    &kept,
                    Kept::Beyond { kept: 2, bytes: 20, beyond: counted, list }
                        if *counted == beyond && *list == evidence.join(BEYOND)
                ),
                "{kept:?}"
            );
            let said = atomos_error::said(&kept);
            assert!(
                said.contains("a run keeps those of its first 40 failed comparisons")
                    && said.contains(&format!("{beyond} comparison(s) beyond that so far")),
                "{said}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(evidence.join(BEYOND)).expect("the list"),
            "7/third/label.png\n7/fourth/label.png\n"
        );
        assert!(!place("third").with_extension("drawn.png").exists());
        assert_eq!(held(&evidence), (2, 20));
    }

    /// Roadmap M0.254, as the coordinator widened it on 2026-12-24.
    /// Technique: boundary.
    #[test]
    fn a_run_s_bytes_bound_keeps_the_comparison_that_reaches_it_whole() {
        let run = atomos_testkit::shallow::directory("pictures").expect("a directory");
        let evidence = run.path().join("atomos-pictures");
        let bound = Bound {
            comparisons: 100,
            bytes: 16,
        };
        let place = |test: &str| evidence.join("7").join(test).join("label.png");
        // 10 bytes held, under 16: kept whole, to 20; then none.
        for (test, is_kept) in [("first", true), ("second", true), ("third", false)] {
            let kept = within(bound, &evidence, &place(test), || keeping(&place(test), 10));
            assert_eq!(matches!(kept, Kept::At(_)), is_kept, "{test}: {kept:?}");
        }
        assert_eq!(held(&evidence), (2, 20));
        // Where nothing is held -- no directory at all -- nothing counts.
        assert_eq!(held(&run.path().join("none")), (0, 0));
    }

    /// Roadmap M0.254, as the coordinator widened it on 2026-12-24: a
    /// comparison outside the harness is kept by its thread's name, as
    /// libtest names a test's thread, its `/` made a `_` so that it stays
    /// one directory; by none, `unnamed`, where the thread has no name or
    /// is the process's `main`. Technique: partition. Oracle: the names the
    /// threads were given.
    #[test]
    fn a_comparison_outside_the_harness_is_kept_by_its_thread_s_name() {
        let named = |name: Option<&str>| {
            let builder = std::thread::Builder::new();
            let builder = match name {
                Some(name) => builder.name(name.to_owned()),
                None => builder,
            };
            builder
                .spawn(test_name)
                .expect("a thread")
                .join()
                .expect("its name")
        };
        assert_eq!(named(Some("window::a_label")), "window::a_label");
        assert_eq!(named(Some("a/b")), "a_b");
        assert_eq!(named(Some("main")), "unnamed");
        assert_eq!(named(None), "unnamed");
    }

    /// Roadmap M0.254, as the coordinator widened it on 2026-12-24: a
    /// comparison beyond the bound whose line cannot be written is said so,
    /// never kept nor counted as if it were. Technique: error guessing -- the
    /// run's directory a file. Oracle: the error the kernel gives.
    #[test]
    fn a_comparison_beyond_the_bound_that_cannot_be_counted_says_so() {
        let run = atomos_testkit::shallow::directory("pictures").expect("a directory");
        let file = run.path().join("a-file");
        std::fs::write(&file, b"").expect("written");
        let evidence = file.join("atomos-pictures");
        let none = Bound {
            comparisons: 0,
            bytes: 0,
        };
        let place = evidence.join("7").join("first").join("label.png");
        // Beyond the bound what keeps is never asked: were it, the kept
        // would be its `Unasked`.
        let kept = within(none, &evidence, &place, || Kept::Unasked);
        assert!(
            matches!(
                &kept,
                Kept::Not(Unwritten::Counted(error))
                    if error.kind() == std::io::ErrorKind::NotADirectory
            ),
            "{kept:?}"
        );
        assert!(
            atomos_error::said(&kept)
                .contains("it is beyond the run's bound, and could not be counted in its list"),
            "{}",
            atomos_error::said(&kept)
        );
    }

    #[test]
    fn a_reference_is_kept_by_its_path_from_its_package_s_parent() {
        assert_eq!(
            kept_name(
                Path::new("/w/crates/atomos-alpha/tests/golden/dark/document.png"),
                Some(Path::new("/w/crates/atomos-alpha")),
            ),
            PathBuf::from("atomos-alpha/tests/golden/dark/document.png")
        );
    }

    #[test]
    fn a_reference_elsewhere_is_kept_by_its_names_alone() {
        assert_eq!(
            kept_name(
                Path::new("/elsewhere/../golden/label.png"),
                Some(Path::new("/w/crates/atomos-alpha")),
            ),
            PathBuf::from("elsewhere/golden/label.png")
        );
        assert_eq!(
            kept_name(Path::new("tests/golden/label.png"), None),
            PathBuf::from("tests/golden/label.png")
        );
    }

    #[test]
    fn a_region_says_where_the_pictures_differ_and_how_its_first_pixel_does() {
        let region = Region {
            left: 3,
            top: 7,
            right: 410,
            bottom: 599,
            first: (12, 7),
            drawn: [0xff, 0xff, 0xff, 0xff],
            reference: [0x1c, 0x71, 0xd8, 0xff],
        };
        assert_eq!(
            region.to_string(),
            "columns 3 to 410 and rows 7 to 599, the first at (12, 7) drawn #ffffffff where the \
             reference has #1c71d8ff"
        );
    }

    /// A window that kept changing names where its last two frames
    /// differed first. Oracle: the words a test's failure says.
    #[test]
    fn a_window_that_did_not_settle_names_where_it_kept_changing() {
        let undrawn = Error::Undrawn {
            bound: std::time::Duration::ZERO,
            frames: 3,
            difference: Some("(12, 40)".to_owned()),
        };
        assert_eq!(
            undrawn.to_string(),
            "the window did not settle within 0ns: 3 frames drawn, the last two differing first \
             at (12, 40)"
        );
    }
}

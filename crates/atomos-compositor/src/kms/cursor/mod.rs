// SPDX-License-Identifier: GPL-3.0-or-later

//! The pointer on each head's cursor plane (desktop-quality FL-8, roadmap
//! M22.9): its image drawn once into a buffer of the first size the planes
//! recommend that it fits (`SIZE_HINTS`, Linux 6.8; the device's
//! `DRM_CAP_CURSOR_WIDTH` and `_HEIGHT` where a plane recommends none),
//! and each move an
//! atomic commit of the plane alone -- its corner -- outside any frame's
//! drawing, as Mutter, `KWin` and wlroots move theirs. A move is committed
//! at the latest point before the blank that latches it, or carried by the
//! head's frame where one is ready before that blank ([`plan`]); the
//! session's frames draw no pointer meanwhile, and a move damages nothing.
//! Where the device refuses the plane -- at its test, with a move, or with
//! a frame, which is then shown without it --, the pointer is drawn into
//! the frames again.
//!
//! The size is the power's as much as the picture's: on the test laptop
//! a plane of i915's 256x256 kept the idle package out of its deepest
//! state and cost 267 to 277 mW against one of 64x64 or none
//! (measurement 0391). An image that outgrows the size, at a larger scale
//! or a larger pointer, gets buffers of the next size the planes take, made
//! and tested while the old one is shown and shown by the plane's next
//! commit, set whole in one commit, so that the pointer never leaves the
//! screen; the old buffers go once that commit is taken.
//!
//! The planes are used where every head has one that scans ARGB8888; a
//! plane carries the head's own pixels: the image drawn for its head's
//! scale as that head's frames would draw it ([`crate::paint::cursor_on`]),
//! one image a scale, kept and made anew only where the pointer's image
//! changed. A head whose image is larger than its plane draws the pointer
//! into its frames, sharp at its scale, never stretched onto the plane,
//! while every other head keeps its plane; a head without a plane, or a
//! device that refused one, has every head draw it into its frames, every
//! plane off. The journal says which, once it changes. A head's plane is prepared when its
//! mode is set: its buffers made, and its showing tested (`TEST_ONLY`), so
//! that the first move costs no more than the others. A virtual GPU lists
//! its cursor plane only to a client that sets the plane's hotspot
//! (`DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT`, Linux 6.8), by which its host
//! draws its own pointer: it is set with every new image on a plane that
//! has `HOTSPOT_X` and `HOTSPOT_Y`.
//!
//! A plane's buffers hold the pointer's images -- a client's cursor surface
//! among them -- so they go as the frames' buffers go (decision 0293): as
//! the session leaves the front, with every framebuffer it made, and as the
//! screen locks, when new ones are made at once. The plane keeps where the
//! pointer is wanted, and the next commit -- the frame drawn locked, or the
//! first frame once the session is back in front -- shows it there in the
//! new buffers.
//!
//! What a commit sets and when is [`plan`]'s, pure and tested there; this
//! module holds the device's requests and the buffers, made through the
//! screen's card ([`super::Card`]). What it does with each of the card's
//! answers -- a plane refused at its test, a move or a frame refused, a
//! buffer that cannot be had or written, an image too large for the plane
//! or that cannot be drawn, the session away -- its own tests hold on a
//! card of theirs; that a real plane moves the pointer, only a machine
//! whose GPU has one shows: the desktop machine on a virtio GPU, whose
//! acceptance test moves the pointer over it, and the laptop, measured by
//! the hardware harness's `pointer-latency` and `touchpad-latency` claims
//! (decision 0263); on QEMU's standard VGA, bochs-drm's, it finds no
//! plane.

pub mod plan;

use atomos_display_scale::Scale;
use atomos_graphics::{Colour, CursorBuffer, Offscreen, Rect, Size};
use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::compositor::{
    COMPOSITOR_POINTER_PLANES, COMPOSITOR_POINTER_PLANES_GIVEN_UP,
};
use atomos_syscall::drm::{Buffer, Capability, Commit, CrtcId, FramebufferId};
use atomos_wayland::geometry::{Logical, Point, Rectangle};

use super::plan::{Assignment, Object, goes_next};
use super::{Card, Error, Kms, framebuffer_of_imported, refusal, refused};
use crate::desktop::Desktop;
use crate::frame_clock::interval_of;
use crate::paint::{self, CursorOn, View};
use crate::session;
use crate::time::now_us;
use plan::{Image, Shown, State, Step};

/// `DRM_FORMAT_ARGB8888`, the format a cursor plane blends.
pub const ARGB8888: u32 = u32::from_le_bytes(*b"AR24");

/// The size of a cursor buffer where the device names none: the kernel's
/// own default for `DRM_CAP_CURSOR_WIDTH`.
pub const DEFAULT_SIZE: u32 = 64;

/// The pointer's image and its pixels, ARGB8888 at the plane's size.
#[derive(Debug)]
struct Drawn {
    image: Image,
    pixels: Vec<u8>,
}

/// The device's side of the pointer: its plane's size, the images drawn for
/// it, and the moves measured from their input to their latch.
#[derive(Debug)]
pub(super) struct Pointer {
    /// The size of every head's cursor buffers: of [`Pointer::sizes`], the
    /// first the image fits ([`plan::size_for`]).
    size: Size,
    /// The sizes the heads' planes all take, in their order of preference:
    /// the sizes every plane recommends (`SIZE_HINTS`), or the device's
    /// where one recommends none.
    sizes: Vec<(u32, u32)>,
    /// The device's size of a cursor plane (`DRM_CAP_CURSOR_WIDTH` and
    /// `_HEIGHT`), the one size where a plane recommends none.
    device: (u32, u32),
    /// The sizes of the images last placed on the heads' planes, which the
    /// buffers made at a mode set are sized for: none before the first.
    images: Vec<atomos_wayland::geometry::Size<Logical>>,
    /// The smaller size the buffers are to take once the images have
    /// fitted it long enough ([`plan::resized`]).
    shrink: Option<plan::Shrink>,
    /// The images the heads' planes are to show, drawn: one for each scale
    /// a head shows the pointer at, in that head's pixels, made anew only
    /// where the pointer's image changed.
    drawn: Vec<(Scale, Drawn)>,
    /// Where the image is drawn before it is read back.
    offscreen: Option<Offscreen>,
    /// Whether the device refused a cursor plane, and the pointer is drawn
    /// into the frames for the rest of the session.
    given_up: bool,
    /// Each move shown: from its input to its commit, and to the screen, in
    /// microseconds.
    measured: Vec<(i64, i64)>,
    /// Where the journal was last told the pointer is shown.
    shows: Option<Shows>,
}

/// What a head's plane is to show of the pointer's image.
#[derive(Debug, Clone, Copy)]
enum Planned<'a> {
    /// Nothing: the pointer shows no image.
    Nothing,
    /// Its image as the head shows it ([`paint::cursor_on`]): drawn for
    /// the plane, which it fits.
    Fits(CursorOn<'a>),
    /// Nothing: its image, of this width and height, is larger than the
    /// plane, and the head's frames draw it.
    TooLarge(i32, i32),
}

/// What the plane of the head showing `view` is to show of `desktop`'s
/// pointer, a plane of `plane` pixels: its image as the head's frames
/// would draw it, at the view's scale -- the image the plane draws as soon
/// as there is one, the theme's at the session's start, before the
/// pointer first moves, so that a move only commits.
fn planned<'a>(desktop: &'a Desktop, view: &View, plane: (u32, u32)) -> Planned<'a> {
    let Some(shown) = desktop.cursor_image(view.scale) else {
        return Planned::Nothing;
    };
    let on = paint::cursor_on(shown, desktop.pointer_position(), view);
    let size = rectangle(on.destination).size;
    if plan::fits(size, plane) {
        Planned::Fits(on)
    } else {
        Planned::TooLarge(size.width, size.height)
    }
}

/// `rect`, of a head's pixels, as the plan's rectangles take it: at scale
/// 1, a pixel a unit ([`plan::placed`]).
fn rectangle(rect: Rect) -> Rectangle<Logical> {
    let length = |side: u32| i32::try_from(side).unwrap_or(i32::MAX);
    Rectangle::new(
        Point::new(rect.x, rect.y),
        atomos_wayland::geometry::Size::new(length(rect.width), length(rect.height)),
    )
}

/// Where the pointer is shown, as the journal is told once it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shows {
    /// On every head's cursor plane, in buffers of this width and height.
    OnPlanes(u32, u32),
    /// In the frames: a head has no cursor plane that scans ARGB8888.
    NoPlane,
    /// In the frames while its image, of this width and height, is larger
    /// than a plane.
    TooLarge(i32, i32),
}

impl Pointer {
    /// The largest of the sizes the planes take, by its pixels: an image
    /// larger than it is drawn into the frames.
    fn largest(&self) -> (u32, u32) {
        self.sizes
            .iter()
            .copied()
            .max_by_key(|&(width, height)| u64::from(width) * u64::from(height))
            .unwrap_or(self.device)
    }

    /// The buffers made `size` from now on: each image drawn kept, in its
    /// top left corner of a picture of the new size ([`plan::reframed`]),
    /// so that a plane shows it in new buffers with no frame drawn; the
    /// picture an image is drawn in made anew at the size.
    fn resize(&mut self, (width, height): (u32, u32)) {
        let from = (self.size.width, self.size.height);
        for (_, drawn) in &mut self.drawn {
            drawn.pixels = plan::reframed(&drawn.pixels, from, (width, height));
        }
        self.size = Size { width, height };
        self.offscreen = None;
    }

    /// The image drawn for a head of `scale`, where one is.
    fn drawn_at(&self, scale: Scale) -> Option<&Drawn> {
        self.drawn
            .iter()
            .find(|(drawn_at, _)| *drawn_at == scale)
            .map(|(_, drawn)| drawn)
    }

    /// The pointer of a device whose cursor planes are `width` by
    /// `height`, none drawn yet: its buffers of that size until the planes
    /// recommend others ([`Kms::prepare_cursors`]).
    pub(super) fn new(width: u32, height: u32) -> Self {
        Self {
            size: Size { width, height },
            sizes: vec![(width, height)],
            device: (width, height),
            images: Vec::new(),
            shrink: None,
            drawn: Vec::new(),
            offscreen: None,
            given_up: false,
            measured: Vec::new(),
            shows: None,
        }
    }
}

/// The size a cursor plane of the device `card` takes.
pub(super) fn plane_size(card: &impl Card) -> (u32, u32) {
    let side = |capability| {
        card.get_capability(capability)
            .ok()
            .and_then(|value| u32::try_from(value).ok())
            .filter(|&value| value > 0)
            .unwrap_or(DEFAULT_SIZE)
    };
    (
        side(Capability::CursorWidth),
        side(Capability::CursorHeight),
    )
}

/// A head's cursor plane on the card `C` and what it shows.
#[derive(Debug)]
pub(super) struct Plane<C: Card> {
    /// The plane, by its place in the device's list.
    index: usize,
    /// Its two buffers, made when its head is set ([`Kms::prepare_cursors`]),
    /// each with its framebuffer.
    buffers: Vec<(CursorBuffer<C::Cursors>, FramebufferId)>,
    /// The buffers of another size it may still show, each with its
    /// framebuffer: removed once a commit of the plane in its new buffers
    /// was taken, or as the plane lets go of its buffers.
    retired: Vec<(CursorBuffer<C::Cursors>, FramebufferId)>,
    /// The sizes it recommends, in its order of preference (`SIZE_HINTS`):
    /// none where it names none.
    hints: Vec<(u32, u32)>,
    /// The device's open the framebuffers were made on, which removes them
    /// when the plane goes.
    card: Option<C>,
    /// Whether it takes the image's hotspot: a virtual GPU's plane has
    /// `HOTSPOT_X` and `HOTSPOT_Y`.
    hotspot: bool,
    /// What it shows and is to show ([`plan::State`]).
    state: State,
    /// The scale of its head's view: which of the pointer's images it
    /// shows ([`Pointer::drawn_at`]).
    scale: Scale,
}

impl<C: Card> Plane<C> {
    /// The cursor plane at `index` of the device's list, off, taking the
    /// image's hotspot where `hotspot`, recommending the sizes `hints`.
    const fn new(index: usize, hotspot: bool, hints: Vec<(u32, u32)>) -> Self {
        Self {
            index,
            buffers: Vec::new(),
            retired: Vec::new(),
            hints,
            card: None,
            hotspot,
            state: State::new(),
            scale: Scale::ONE,
        }
    }

    /// Whether a commit of the plane alone waits for its latch.
    pub(super) const fn is_flipping(&self) -> bool {
        self.state.flipping().is_some()
    }

    /// The image `drawn` as the plane can show it: none where its buffers
    /// are not made.
    fn image(&self, drawn: Option<&Drawn>) -> Option<Image> {
        drawn
            .filter(|_| self.buffers.len() == 2)
            .map(|drawn| drawn.image)
    }

    /// What the plane is to show next: off where the pointer is not on it,
    /// the image `drawn` in the buffer that holds it -- written first where
    /// neither does -- at its place otherwise.
    fn target(&mut self, drawn: Option<&Drawn>) -> Result<Shown, Error> {
        let image = self.image(drawn);
        let (shown, write) = self.state.target(image);
        if let (Some(buffer), Some(drawn)) = (write, drawn) {
            self.buffers[buffer].0.write(&drawn.pixels)?;
            self.state.hold(buffer, drawn.image);
        }
        Ok(shown)
    }

    /// The properties that take the plane, on the CRTC at `crtc`, from
    /// `from` to `to`, showing `pointer`'s image.
    fn assignments(
        &self,
        crtc: usize,
        pointer: &Pointer,
        from: Shown,
        to: Shown,
    ) -> Vec<Assignment> {
        let framebuffers = [0, 1].map(|index| {
            self.buffers
                .get(index)
                .map_or(0, |(_, framebuffer)| framebuffer.value())
        });
        let size = pointer.size;
        let hotspot = pointer
            .drawn_at(self.scale)
            .filter(|_| self.hotspot)
            .map(|drawn| drawn.image.hotspot);
        // Buffers of another size are shown by setting the plane whole --
        // its framebuffer, source and size together --, in one commit; a
        // plane that still shows an old one is turned off as any other.
        let from = if self.retired.is_empty() || to == Shown::Off {
            from
        } else {
            Shown::Off
        };
        plan::assignments(
            self.index,
            crtc,
            from,
            to,
            framebuffers,
            (size.width, size.height),
            hotspot,
        )
    }

    /// Its buffers let go of: their framebuffers removed from the device --
    /// the one on the screen too, which turns the plane off -- and the
    /// buffers, which held the pointer's images, with them; where the
    /// pointer is wanted on it is kept, so that it shows there again in new
    /// buffers once they are made ([`Kms::prepare_cursors`]). Failing to
    /// remove a framebuffer leaks it until the device is closed.
    fn let_go(&mut self) {
        self.remove_retired();
        self.remove_buffers();
        self.card = None;
        self.state.let_go();
    }

    /// Its buffers removed, their framebuffers with them: none of them may
    /// be on the screen any more. Failing to remove one leaks it until the
    /// device is closed.
    fn remove_buffers(&mut self) {
        if let Some(card) = &self.card {
            for (_, framebuffer) in &self.buffers {
                let _removed = card.remove_framebuffer(*framebuffer);
            }
        }
        self.buffers.clear();
    }

    /// The buffers of another size let go of, their framebuffers removed:
    /// none of them is on the screen any more. Failing to remove one leaks
    /// it until the device is closed.
    fn remove_retired(&mut self) {
        if let Some(card) = &self.card {
            for (_, framebuffer) in &self.retired {
                let _removed = card.remove_framebuffer(*framebuffer);
            }
        }
        self.retired.clear();
    }

    /// It was committed as `shown` by the commit numbered `number` at
    /// `now_us` ([`State::commit`]): the buffers of another size it showed
    /// before are on the screen no more -- the kernel holds the one being
    /// scanned out until the commit's flip -- and are let go of.
    fn commit(&mut self, shown: Shown, number: u64, now_us: i64) {
        self.state.commit(shown, number, now_us);
        self.remove_retired();
    }
}

/// A plane no longer used -- its head gone, or given another plane -- lets
/// go of its buffers ([`Plane::let_go`]); a head gone is dropped once the
/// configuration without it is set.
impl<C: Card> Drop for Plane<C> {
    fn drop(&mut self) {
        self.let_go();
    }
}

impl super::Objects {
    /// The cursor plane `plane` of a head, where it scans ARGB8888.
    pub(super) fn cursor_plane<C: Card>(&self, plane: Option<usize>) -> Option<Plane<C>> {
        plane
            .filter(|&plane| self.argb.get(plane) == Some(&true))
            .map(|plane| {
                let names = self.properties.get(&Object::Plane(plane));
                let has = |name| names.is_some_and(|names| names.contains_key(name));
                let hints = self.size_hints.get(plane).cloned().unwrap_or_default();
                Plane::new(plane, has("HOTSPOT_X") && has("HOTSPOT_Y"), hints)
            })
    }
}

impl<C: Card, S: super::Surface> Kms<C, S> {
    /// Puts the pointer's image of `desktop` on the cursor planes of the
    /// heads showing `views`, moved by an input at `input_us` where one
    /// moved it: for each head, whether its plane shows it, so that its
    /// frames do not draw it. Each head's plane shows the image at its own
    /// scale, as its frames would draw it ([`paint::cursor_on`]); a head
    /// whose image is larger than the plane draws it into its frames, the
    /// others keep their planes.
    pub(super) fn place_cursor(
        &mut self,
        desktop: &mut Desktop,
        views: &[View],
        input_us: Option<i64>,
    ) -> Vec<bool> {
        let usable = !self.pointer.given_up
            && !self.heads.is_empty()
            && self.heads.iter().all(|running| running.cursor.is_some());
        let mut on = vec![false; self.heads.len()];
        if usable {
            // A new image is read as a frame reads it; a move reads none.
            if desktop.take_cursor_image_changed() {
                desktop.upload_cursor(&mut self.renderer);
            }
            on = self.place_images(desktop, views, input_us);
        }
        if !on.iter().any(|&shown| shown) {
            for head in 0..self.heads.len() {
                let scale = views.get(head).map_or(Scale::ONE, |view| view.scale);
                self.place_on(head, scale, None, input_us);
            }
        }
        on
    }

    /// [`Kms::place_cursor`] on planes the pointer can use: each head's
    /// image planned, the journal told where it shows, then each drawn
    /// where it changed and placed. Every head drawn into the frames once
    /// an image cannot be drawn, which gives the planes up.
    fn place_images(
        &mut self,
        desktop: &Desktop,
        views: &[View],
        input_us: Option<i64>,
    ) -> Vec<bool> {
        // The size the images need, of those the planes take: buffers of
        // another are made, and shown with the next commit of each plane.
        let largest = self.pointer.largest();
        let images: Vec<atomos_wayland::geometry::Size<Logical>> = views
            .iter()
            .take(self.heads.len())
            .filter_map(|view| match planned(desktop, view, largest) {
                Planned::Fits(on) => Some(rectangle(on.destination).size),
                Planned::TooLarge(across, down) => {
                    Some(atomos_wayland::geometry::Size::<Logical>::new(across, down))
                }
                Planned::Nothing => None,
            })
            .collect();
        self.pointer.images = images;
        if self
            .resize_when_due(crate::time::now_us().unwrap_or(0))
            .is_err()
        {
            return vec![false; self.heads.len()];
        }
        let size = self.pointer.size;
        let planned: Vec<Planned> = views
            .iter()
            .take(self.heads.len())
            .map(|view| planned(desktop, view, (size.width, size.height)))
            .collect();
        let too_large = planned.iter().find_map(|plan| match plan {
            Planned::TooLarge(across, down) => Some(Shows::TooLarge(*across, *down)),
            _ => None,
        });
        if planned.iter().any(|plan| !matches!(plan, Planned::Nothing)) {
            self.tell(too_large.unwrap_or(Shows::OnPlanes(size.width, size.height)));
        }
        let mut on = vec![false; self.heads.len()];
        for (head, (view, plan)) in views.iter().zip(planned).enumerate() {
            match plan {
                Planned::Nothing => {
                    on[head] = true;
                    self.place_on(head, view.scale, None, input_us);
                }
                Planned::TooLarge(..) => self.place_on(head, view.scale, None, input_us),
                Planned::Fits(shown) => {
                    if self.draw_cursor(&shown, view.scale).is_err() {
                        return vec![false; self.heads.len()];
                    }
                    on[head] = true;
                    // Placed once a pointer was used, where it lies on the
                    // head; its plane is off otherwise.
                    let head_area = Rectangle::new(
                        Point::new(0, 0),
                        atomos_wayland::geometry::Size::new(
                            i32::try_from(view.size.width).unwrap_or(i32::MAX),
                            i32::try_from(view.size.height).unwrap_or(i32::MAX),
                        ),
                    );
                    let wanted = desktop
                        .cursor(view.scale)
                        .and_then(|_| plan::placed(rectangle(shown.destination), head_area));
                    self.place_on(head, view.scale, wanted, input_us);
                }
            }
        }
        // Only the images of the scales a head shows are kept.
        let scales: Vec<Scale> = views.iter().map(|view| view.scale).collect();
        self.pointer
            .drawn
            .retain(|(scale, _)| scales.contains(scale));
        on
    }

    /// The plane of the head at `head`, of a view at `scale`, to show the
    /// pointer at `wanted` -- its corner in the head's pixels -- or nothing.
    fn place_on(
        &mut self,
        head: usize,
        scale: Scale,
        wanted: Option<(i32, i32)>,
        input_us: Option<i64>,
    ) {
        if let Some(cursor) = self
            .heads
            .get_mut(head)
            .and_then(|running| running.cursor.as_mut())
        {
            cursor.scale = scale;
            cursor.state.place(wanted, input_us);
        }
    }

    /// The pointer's image `shown` drawn for the planes of heads of
    /// `scale`, where it changed since it was last drawn at that scale:
    /// refused where it could not be drawn, which gives the planes up.
    fn draw_cursor(&mut self, shown: &CursorOn<'_>, scale: Scale) -> Result<(), ()> {
        let destination = shown.destination;
        let texture = shown.texture;
        let image = Image {
            texture: texture.identity(),
            revision: texture.revision(),
            size: (destination.width, destination.height),
            hotspot: shown.hotspot,
        };
        if self.pointer.drawn_at(scale).map(|drawn| drawn.image) == Some(image) {
            return Ok(());
        }
        let size = self.pointer.size;
        let offscreen = match self.pointer.offscreen.take() {
            Some(offscreen) => offscreen,
            None => self.renderer.offscreen(size).map_err(|error| {
                self.give_up_cursor("its image cannot be drawn", &error);
            })?,
        };
        let mut offscreen = offscreen;
        let read = self.renderer.frame(&mut offscreen).and_then(|mut frame| {
            let whole = [Rect::of(size)];
            frame.clear(Colour::TRANSPARENT, &whole);
            frame.draw(
                texture,
                Rect::of(texture.size()),
                Rect {
                    x: 0,
                    y: 0,
                    width: destination.width,
                    height: destination.height,
                },
                1.0,
                &whole,
            );
            let pixels = frame.read()?;
            frame.finish()?;
            Ok(pixels)
        });
        self.pointer.offscreen = Some(offscreen);
        let pixels = read.map_err(|error| {
            self.give_up_cursor("its image cannot be drawn", &error);
        })?;
        let drawn = Drawn {
            image,
            pixels: plan::argb_of_rgba(pixels),
        };
        match self
            .pointer
            .drawn
            .iter_mut()
            .find(|(drawn_at, _)| *drawn_at == scale)
        {
            Some((_, kept)) => *kept = drawn,
            None => self.pointer.drawn.push((scale, drawn)),
        }
        Ok(())
    }

    /// The planes' buffers made the size the pointer's images need at
    /// `now_us` ([`plan::resized`]): larger at once, smaller once they
    /// have fitted it for [`plan::SHRINK_AFTER_US`], which waits till then;
    /// off the device, nothing, the next mode set sizing them. Refused
    /// where the new buffers cannot be had, which gives the planes up.
    fn resize_when_due(&mut self, now_us: i64) -> Result<(), ()> {
        if self.standing != super::Standing::Set {
            // The heads' next mode set sizes them ([`Kms::prepare_cursors`]).
            self.pointer.shrink = None;
            return Ok(());
        }
        let pointer = &self.pointer;
        let (size, shrink) = plan::resized(
            &pointer.sizes,
            &pointer.images,
            (pointer.size.width, pointer.size.height),
            pointer.shrink,
            now_us,
        );
        self.pointer.shrink = shrink;
        size.map_or(Ok(()), |size| self.resize_cursors(size))
    }

    /// Every head's cursor plane given buffers of `size` for the pointer,
    /// tested shown ([`Kms::fit_buffers`]); each shows its old buffer
    /// until its next commit sets it whole in a new one, so that the
    /// pointer is on the screen throughout. Refused where a plane's cannot
    /// be had or the device refuses them, which gives the planes up; a plane
    /// refused for want of DRM's master lets its buffers go instead, until
    /// the session is back in front.
    fn resize_cursors(&mut self, size: (u32, u32)) -> Result<(), ()> {
        self.pointer.resize(size);
        for head in 0..self.heads.len() {
            let crtc = self.heads[head].plan.crtc;
            // Every head has a plane here: the pointer is placed on the
            // planes, and so sized, only where each has one.
            let (cursor, made) = self.heads[head]
                .cursor
                .take()
                .map(|mut cursor| {
                    let made = self.fit_buffers(&mut cursor, crtc);
                    if matches!(made, Err(session::Error::Away)) {
                        // The device is another session's now: the plane's
                        // buffers are made and tested again with the heads'
                        // next mode set.
                        cursor.let_go();
                    }
                    (cursor, made)
                })
                .unzip();
            self.heads[head].cursor = cursor;
            match made {
                None | Some(Ok(()) | Err(session::Error::Away)) => {}
                Some(Err(error)) => {
                    self.give_up_cursor("its buffers of another size cannot be had", &error);
                    return Err(());
                }
            }
        }
        if matches!(self.pointer.shows, Some(Shows::OnPlanes(..))) {
            self.tell(Shows::OnPlanes(size.0, size.1));
        }
        Ok(())
    }

    /// `cursor`, the plane of the CRTC at `crtc` carried out of its head,
    /// given two buffers of the pointer's size and its showing them tested
    /// (`TEST_ONLY`); the buffers it may still show kept until a commit
    /// shows a new one, those it never showed removed at once. A plane
    /// whose buffers are not made yet is left to its head's mode set
    /// ([`Kms::prepare_cursors`]).
    ///
    /// # Errors
    ///
    /// [`session::Error::Away`] where the test is refused for want of
    /// DRM's master; the failure otherwise.
    fn fit_buffers(&self, cursor: &mut Plane<C>, crtc: usize) -> Result<(), session::Error> {
        if cursor.buffers.is_empty() {
            return Ok(());
        }
        let on_screen = cursor.state.committed() != Shown::Off;
        if on_screen && cursor.retired.is_empty() {
            cursor.retired = std::mem::take(&mut cursor.buffers);
        } else {
            // Not on the screen: off, or made for a size before and never
            // shown, while the ones before them still are.
            cursor.remove_buffers();
        }
        cursor.state.forget_images();
        for _ in 0..2 {
            let buffer = self
                .card
                .cursor_buffer(&self.renderer, self.pointer.size)
                .map_err(Error::from)?;
            let framebuffer = cursor_framebuffer(&self.card, &buffer)?;
            // Held at once, so that a later failure removes it.
            cursor.buffers.push((buffer, framebuffer));
        }
        let shown = Shown::On {
            buffer: 0,
            x: 0,
            y: 0,
        };
        let set = cursor.assignments(crtc, &self.pointer, Shown::Off, shown);
        let test = self.request(&set, &[])?;
        self.card
            .atomic_commit(&test, Commit::Test)
            .map_err(|source| refusal("show the pointer on a cursor plane", source))
    }

    /// The journal told where the pointer is shown, `shows`, where that
    /// changed: a line once, not one a move.
    fn tell(&mut self, shows: Shows) {
        if self.pointer.shows == Some(shows) {
            return;
        }
        self.pointer.shows = Some(shows);
        let line = match shows {
            Shows::OnPlanes(width, height) => format!(
                "the pointer is shown on the heads' cursor planes, in buffers of {width}x{height}"
            ),
            Shows::NoPlane => {
                let lacking: Vec<&str> = self
                    .heads
                    .iter()
                    .filter(|running| running.cursor.is_none())
                    .map(|running| running.head.name.as_str())
                    .collect();
                format!(
                    "the pointer is drawn into the frames: {} has no cursor plane that scans \
                     ARGB8888",
                    lacking.join(", ")
                )
            }
            Shows::TooLarge(across, down) => {
                let (width, height) = self.pointer.largest();
                format!(
                    "the pointer is drawn into the frames while its image of {across}x{down} is \
                     larger than the cursor planes' {width}x{height}"
                )
            }
        };
        let said = Deferred::new(Priority::Info, &COMPOSITOR_POINTER_PLANES, line);
        self.said.push(said);
    }

    /// The planes given up for the rest of the session, `what` failed
    /// with `error`, which is said the first time: the pointer is drawn
    /// into the frames, and each plane is turned off with its head's next
    /// commit, none waiting for a point before the latch.
    #[track_caller]
    pub(super) fn give_up_cursor(&mut self, what: &str, error: &dyn std::error::Error) {
        for running in &mut self.heads {
            if let Some(cursor) = &mut running.cursor {
                cursor.state.give_up();
            }
        }
        if std::mem::replace(&mut self.pointer.given_up, true) {
            return;
        }
        self.said.push(Deferred::new(
            Priority::Warning,
            &COMPOSITOR_POINTER_PLANES_GIVEN_UP,
            format!(
                "the pointer is drawn into the frames, not on the cursor plane: {what}: {}",
                atomos_error::said(error)
            ),
        ));
    }

    /// [`Kms::give_up_cursor`], with `cursor`, carried out of its head
    /// for a commit, given up too.
    #[track_caller]
    fn give_up_carried(
        &mut self,
        cursor: &mut Plane<C>,
        what: &str,
        error: &dyn std::error::Error,
    ) {
        cursor.state.give_up();
        self.give_up_cursor(what, error);
    }

    /// The properties that take `cursor`, the cursor plane of the head at
    /// `head` carried out of it for a commit, to what it is to show, and
    /// that: none where nothing changed. Where its buffer cannot be
    /// written, the planes are given up and this one turned off.
    fn cursor_update(
        &mut self,
        head: usize,
        cursor: &mut Plane<C>,
    ) -> (Vec<Assignment>, Option<Shown>) {
        let committed = cursor.state.committed();
        let target = match cursor.target(self.pointer.drawn_at(cursor.scale)) {
            Ok(target) => target,
            Err(error) => {
                self.give_up_carried(cursor, "its buffer cannot be written", &error);
                Shown::Off
            }
        };
        if target == committed {
            return (Vec::new(), None);
        }
        let crtc = self.heads[head].plan.crtc;
        (
            cursor.assignments(crtc, &self.pointer, committed, target),
            Some(target),
        )
    }

    /// Commits the frame `flip` of the head at `head` as the commit numbered
    /// `number`, carrying its cursor plane where that is to change -- one
    /// commit for both ([`plan::commit_carrying`]). A plane the device
    /// refuses with the frame, and only then, is given up, the frame
    /// committed without it; a move is counted as committed only where its
    /// plane went with the commit. The plane is carried out of its head
    /// through the device's call and put back after it, whatever came of
    /// it, so that it is looked up once.
    ///
    /// # Errors
    ///
    /// The frame's refusal.
    pub(super) fn commit_with_cursor(
        &mut self,
        head: usize,
        number: u64,
        flip: &[Assignment],
    ) -> Result<(), session::Error> {
        let Some(mut cursor) = self.heads[head].cursor.take() else {
            return self.commit_frame(flip, number);
        };
        let committed = self.commit_carrying(head, &mut cursor, number, flip);
        self.heads[head].cursor = Some(cursor);
        committed
    }

    /// [`Kms::commit_with_cursor`] of a head whose plane `cursor` is
    /// carried out of it.
    fn commit_carrying(
        &mut self,
        head: usize,
        cursor: &mut Plane<C>,
        number: u64,
        flip: &[Assignment],
    ) -> Result<(), session::Error> {
        let (plane, pointer) = self.cursor_update(head, cursor);
        let carried = plan::commit_carrying(
            |set| self.commit_frame(set, number),
            &plane,
            flip,
            |error| matches!(error, session::Error::Away),
        )?;
        match (carried, pointer) {
            (plan::Carried::Taken, Some(shown)) => cursor.commit(shown, number, now_us()?),
            (plan::Carried::Taken, None) => {}
            (plan::Carried::WithoutPlane(error), _) => {
                self.give_up_carried(cursor, "the device refused it with a frame", &error);
            }
        }
        Ok(())
    }

    /// Prepares every head's cursor plane after a mode set, before the
    /// pointer first moves: its two buffers and their framebuffers made,
    /// the plane shown on its CRTC tested (`TEST_ONLY`), and the picture
    /// its image is drawn into, so that a move costs a commit and nothing
    /// more -- made at the first move, they kept it from two blanks on
    /// the laptop (inputlatency's trace, 2026-12-22). Where any of it
    /// fails, the planes are given up, which is said.
    pub(super) fn prepare_cursors(&mut self) {
        for running in &mut self.heads {
            // A head keeps its plane where its plan names the same one; the
            // mode set turned it off.
            let planned = running.plan.cursor;
            if running.cursor.as_ref().map(|cursor| cursor.index) != planned {
                running.cursor = self.objects.cursor_plane(planned);
            }
            if let Some(cursor) = &mut running.cursor {
                // The mode set turned the plane off: no buffer is shown.
                cursor.remove_retired();
                cursor.state.set_off();
            }
        }
        if self.pointer.given_up {
            return;
        }
        self.pointer.sizes = plan::sizes_of(
            self.heads
                .iter()
                .filter_map(|running| running.cursor.as_ref())
                .map(|cursor| cursor.hints.as_slice()),
            self.pointer.device,
        );
        // Sized for the images last placed; the first size before any.
        self.pointer.shrink = None;
        if let Some(size) = plan::size_for(&self.pointer.sizes, &self.pointer.images)
            && size != (self.pointer.size.width, self.pointer.size.height)
        {
            self.pointer.resize(size);
        }
        if self.heads.iter().any(|running| running.cursor.is_none()) {
            self.tell(Shows::NoPlane);
        }
        if self.heads.iter().all(|running| running.cursor.is_none()) {
            return;
        }
        let size = self.pointer.size;
        if self.pointer.offscreen.is_none() {
            match self.renderer.offscreen(size) {
                Ok(offscreen) => self.pointer.offscreen = Some(offscreen),
                Err(error) => {
                    self.give_up_cursor("its image cannot be drawn", &error);
                    return;
                }
            }
        }
        for head in 0..self.heads.len() {
            let running = &mut self.heads[head];
            let crtc = running.plan.crtc;
            let Some(cursor) = running.cursor.as_mut() else {
                continue;
            };
            if cursor.buffers.len() == 2 {
                if cursor
                    .buffers
                    .iter()
                    .all(|(buffer, _)| buffer.size() == size)
                {
                    continue;
                }
                // Of another size, and off since the mode set.
                cursor.let_go();
            }
            let shared = self.card.try_clone().map_err(|source| Error::Device {
                what: "share its open with a cursor plane",
                source,
            });
            let made = shared.and_then(|card| {
                cursor.card = Some(card);
                for _ in 0..2 {
                    let buffer = self.card.cursor_buffer(&self.renderer, size)?;
                    let framebuffer = cursor_framebuffer(&self.card, &buffer)?;
                    // Held at once, so that a later failure removes it.
                    cursor.buffers.push((buffer, framebuffer));
                }
                Ok(())
            });
            if let Err(error) = made {
                self.give_up_cursor("its buffers cannot be had", &error);
                return;
            }
            let shown = Shown::On {
                buffer: 0,
                x: 0,
                y: 0,
            };
            let set = cursor.assignments(crtc, &self.pointer, Shown::Off, shown);
            let taken = self.request(&set, &[]).and_then(|test| {
                self.card
                    .atomic_commit(&test, Commit::Test)
                    .map_err(refused("show the pointer on a cursor plane"))
            });
            if let Err(error) = taken {
                self.give_up_cursor("the device refused it", &error);
                return;
            }
        }
    }

    /// Every head's cursor plane lets go of its buffers ([`Plane::let_go`],
    /// decision 0293, rules 3 and 4): they are made anew the next time the
    /// planes are prepared ([`Kms::prepare_cursors`]), and the pointer shows
    /// where it is wanted with the commit after.
    pub(super) fn let_go_of_cursors(&mut self) {
        for cursor in self
            .heads
            .iter_mut()
            .filter_map(|running| running.cursor.as_mut())
        {
            cursor.let_go();
        }
    }

    /// The commit numbered `number` latched at `time_us` on the head at
    /// `head`: a move it carried measured, a commit of the plane alone no
    /// longer waited for, and a move that came meanwhile given its point
    /// before the next latch.
    pub(super) fn cursor_latched(&mut self, head: usize, number: u64, time_us: i64) {
        let running = &self.heads[head];
        let refresh = (
            interval_of(running.head.refresh_millihertz),
            running.head.vblank_duration_us,
        );
        let Some(cursor) = self.heads[head].cursor.as_mut() else {
            return;
        };
        let image = cursor.image(self.pointer.drawn_at(cursor.scale));
        let now = now_us().unwrap_or(time_us);
        if let Some(measured) = cursor.state.latched(number, time_us, now, image, refresh) {
            self.pointer.measured.push(measured);
        }
    }

    /// The commit numbered `number` latched at `time_us`, where it was a
    /// commit of a cursor plane alone: whose head, or none.
    pub(super) fn cursor_flip(&mut self, number: u64, time_us: i64) -> Option<usize> {
        let head = self.heads.iter().position(|running| {
            running
                .cursor
                .as_ref()
                .is_some_and(|cursor| cursor.state.flipping() == Some(number))
        })?;
        self.cursor_latched(head, number, time_us);
        Some(head)
    }

    /// The earliest time a cursor plane is to be committed alone, where a
    /// move waits for its point before the latch.
    pub(super) fn cursor_deadline(&self) -> Option<i64> {
        if self.standing != super::Standing::Set {
            // Nothing is committed until the heads are set again.
            return None;
        }
        let shrink = self
            .pointer
            .shrink
            .filter(|_| !self.pointer.given_up)
            .map(|shrink| shrink.due_us());
        self.heads
            .iter()
            .filter(|running| running.flipping.is_none())
            .filter_map(|running| running.cursor.as_ref())
            .filter_map(|cursor| cursor.state.due())
            .chain(shrink)
            .min()
    }

    /// Commits the cursor planes whose moves' time has come at `now_us`,
    /// each alone; a plane whose move has its point before the latch ahead
    /// is given it, and one whose head's next frame is ready at
    /// `frames` before the latch -- or whose frame held for its blank goes
    /// at the next latch ([`super::plan::goes_next`]) -- is left to it
    /// ([`plan::State::step`]). Whether the planes still show the pointer.
    ///
    /// # Errors
    ///
    /// [`session::Error::Away`] when the device is another session's now.
    pub(super) fn commit_cursors(
        &mut self,
        now_us: i64,
        frames: &[Option<i64>],
    ) -> Result<bool, session::Error> {
        if self.standing != super::Standing::Set {
            return Ok(!self.pointer.given_up);
        }
        // A smaller size the images have fitted long enough: its buffers
        // shown by the commits below. Refused, it gives the planes up
        // ([`Kms::give_up_cursor`]), which the answer says.
        if self.pointer.shrink.is_some() && !self.pointer.given_up {
            let _given_up = self.resize_when_due(now_us);
        }
        for head in 0..self.heads.len() {
            // Carried out of its head through the device's call, and put
            // back whatever came of it, as with a frame.
            let Some(mut cursor) = self.heads[head].cursor.take() else {
                continue;
            };
            // A frame held for its blank whose latch is the next goes
            // before it, drawn already: the move goes with it. One held
            // for a later blank goes at its point, after the next latch.
            let interval_us = interval_of(self.heads[head].head.refresh_millihertz);
            let frame_us = match &self.heads[head].held {
                Some(held) if goes_next(held.latch_us, now_us, interval_us) => Some(now_us),
                Some(held) => Some(held.at_us),
                None => frames.get(head).copied().flatten(),
            };
            let moved = self.commit_cursor_alone(head, &mut cursor, now_us, frame_us);
            self.heads[head].cursor = Some(cursor);
            moved?;
        }
        Ok(!self.pointer.given_up)
    }

    /// [`Kms::commit_cursors`] of the head at `head`, whose plane `cursor`
    /// is carried out of it and whose next frame is ready at `frame_us`.
    fn commit_cursor_alone(
        &mut self,
        head: usize,
        cursor: &mut Plane<C>,
        now_us: i64,
        frame_us: Option<i64>,
    ) -> Result<(), session::Error> {
        let running = &self.heads[head];
        let busy = running.flipping.is_some();
        let crtc = self.objects.crtcs.get(running.plan.crtc).copied();
        let refresh = (
            interval_of(running.head.refresh_millihertz),
            running.head.vblank_duration_us,
        );
        let card = &self.card;
        let image = cursor.image(self.pointer.drawn_at(cursor.scale));
        let point = || crtc.and_then(|crtc| blank_point(card, crtc, now_us, refresh));
        if cursor.state.step(now_us, image, busy, frame_us, point) != Step::Commit {
            return Ok(());
        }
        let (set, target) = self.cursor_update(head, cursor);
        let Some(target) = target else {
            return Ok(());
        };
        self.numbered += 1;
        let number = self.numbered;
        let committed = self
            .request(&set, &[])
            .map_err(session::Error::from)
            .and_then(|request| {
                self.card
                    .atomic_commit(&request, Commit::Flip(number))
                    .map_err(|source| refusal("move the pointer", source))
            });
        match committed {
            Ok(()) => {
                cursor.commit(target, number, crate::time::now_us()?);
                cursor.state.flip(number);
            }
            Err(session::Error::Away) => return Err(session::Error::Away),
            Err(error) => self.give_up_carried(cursor, "the device refused a move", &error),
        }
        Ok(())
    }

    /// The moves shown since the last call, each from its input to its
    /// commit and to the screen, in microseconds.
    pub(super) fn take_cursor_measures(&mut self) -> Vec<(i64, i64)> {
        std::mem::take(&mut self.pointer.measured)
    }
}

/// The point before the latch after `now_us` at which the cursor plane on
/// the CRTC `crtc` of the device `card`, refreshing every `interval_us`
/// with blanks of `vblank_us` (`refresh`), is committed alone, from the
/// CRTC's last blank ([`plan::deadline`]): none where that point has
/// passed, or the CRTC cannot say its blank, and the plane is committed at
/// once.
fn blank_point(card: &impl Card, crtc: CrtcId, now_us: i64, refresh: (i64, i64)) -> Option<i64> {
    let blank = card.crtc_sequence(crtc).ok().filter(|blank| blank.active)?;
    let (interval_us, vblank_us) = refresh;
    plan::deadline(now_us, blank.time_ns / 1_000, interval_us, vblank_us)
}

/// A KMS framebuffer of the cursor buffer `buffer`: ARGB8888, linear, of
/// its own size and stride.
fn cursor_framebuffer<C: Card>(
    card: &C,
    buffer: &CursorBuffer<C::Cursors>,
) -> Result<FramebufferId, Error> {
    let imported = if buffer.is_on_render_node() {
        let shared = buffer.share()?;
        Some(
            card.import_buffer(&shared)
                .map_err(refused("import a buffer"))?,
        )
    } else {
        None
    };
    let size = buffer.size();
    framebuffer_of_imported(
        card,
        imported,
        Buffer {
            handle: buffer.handle(),
            width: size.width,
            height: size.height,
            format: ARGB8888,
            pitch: buffer.stride(),
        },
    )
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_journal::message::compositor::{
        COMPOSITOR_POINTER_PLANES, COMPOSITOR_POINTER_PLANES_GIVEN_UP,
    };
    use atomos_syscall::drm::{AtomicRequest, Blank, Commit, FramebufferId};
    use atomos_syscall_process::Errno;

    use super::plan::{self, Shown};
    use super::{Plane, Pointer, plane_size};
    use crate::desktop::Desktop;
    use crate::frame_clock::interval_of;
    use crate::kms::plan::flip;
    use crate::kms::tests::card::{
        HEAD, Screen, Script, Scripted, desktop, frame_pixel, plane_id, property, screen, set,
        views, views_at,
    };
    use crate::kms::{Scanout, Standing};
    use crate::paint::{self, View};
    use crate::session;
    use crate::time::now_us;

    /// What a test tells the card to refuse.
    type Telling = fn(&mut Script);

    /// The pointer's image as a frame draws it, RGBA: opaque red.
    const RED: [u8; 4] = [0xff, 0, 0, 0xff];

    /// Where the pointer points on the first head, and the pixel of a
    /// frame under it: its image of 8x8, hotspot (1, 2), lies from (9, 18).
    const POINTED: (i32, i32) = (10, 20);

    /// The first warning of a given up plane: every one begins so.
    const GIVEN_UP: &str = "the pointer is drawn into the frames, not on the cursor plane: ";

    /// The plane properties that show buffer `framebuffer` of the first
    /// head's plane -- on CRTC 40, the second head's on 41 where `second`
    /// -- with its corner at `x`, `y`, the image's hotspot with it where
    /// `hotspot`, as a plane that was off is turned on.
    fn shown(
        framebuffer: u64,
        (x, y): (u64, u64),
        hotspot: bool,
        second: bool,
    ) -> Vec<(&'static str, u64)> {
        let mut set = vec![("FB_ID", framebuffer)];
        if hotspot {
            set.extend([("HOTSPOT_X", 1), ("HOTSPOT_Y", 2)]);
        }
        set.extend([
            ("CRTC_ID", 40 + u64::from(second)),
            ("SRC_X", 0),
            ("SRC_Y", 0),
            ("SRC_W", 64 << 16),
            ("SRC_H", 64 << 16),
            ("CRTC_W", 64),
            ("CRTC_H", 64),
            ("CRTC_X", x),
            ("CRTC_Y", y),
        ]);
        set
    }

    /// The request that sets, for each plane by its place in the card's
    /// list, its properties, in order.
    fn request(planes: &[(usize, &[(&str, u64)])]) -> AtomicRequest {
        let mut request = AtomicRequest::new();
        for &(plane, set) in planes {
            for &(name, value) in set {
                request.set(plane_id(plane), property(name), value);
            }
        }
        request
    }

    /// The pointer of `desktop` put on `kms`'s planes as the session puts
    /// it, moved by an input `input_us`, and the desktop told whether the
    /// planes show it, so that the frames draw it or not.
    fn place(kms: &mut Screen, desktop: &mut Desktop, input_us: Option<i64>) -> bool {
        let views = views();
        let on = kms.place_cursor(desktop, &views, input_us);
        desktop.set_cursor_on_planes(
            views
                .iter()
                .zip(&on)
                .filter(|(_, on)| **on)
                .map(|(view, _)| view.origin)
                .collect(),
        );
        on.iter().all(|&on| on)
    }

    /// The entries the screen said: each one's priority, the name of its
    /// message and its text.
    fn said(kms: &Screen) -> Vec<(Priority, &'static str, String)> {
        kms.said
            .iter()
            .map(|line| (line.priority, line.identity.name, line.text.clone()))
            .collect()
    }

    /// How each commit the card was asked was made.
    fn commits(script: &std::rc::Rc<std::cell::RefCell<Script>>) -> Vec<Commit> {
        script
            .borrow()
            .commits
            .iter()
            .map(|(commit, _)| *commit)
            .collect()
    }

    /// The clock now, in microseconds.
    fn now() -> i64 {
        now_us().expect("the clock")
    }

    /// A screen of two heads with cursor planes, set, and a desktop whose
    /// pointer of 8x8 points at [`POINTED`]: placed on the planes.
    fn pointed() -> (
        Screen,
        std::rc::Rc<std::cell::RefCell<Script>>,
        (atomos_wayland_server::Display<Desktop>, Desktop),
    ) {
        let (mut kms, script) = screen([true, true]);
        set(&mut kms);
        let (display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(place(&mut kms, &mut desktop, Some(now() - 1_000)));
        (kms, script, (display, desktop))
    }

    /// Technique: boundary values of the card's answer. Oracle: the
    /// plane's size is the card's, and the kernel's default of 64 where it
    /// names none, nought, or one past a buffer's.
    #[test]
    fn a_cursor_plane_is_the_size_the_card_names_or_64_where_it_names_none() {
        let card = Scripted::default();
        assert_eq!(plane_size(&card), (64, 64), "named none");
        card.0.borrow_mut().cursor_size = Some((256, 128));
        assert_eq!(plane_size(&card), (256, 128));
        card.0.borrow_mut().cursor_size = Some((0, 1 << 40));
        assert_eq!(plane_size(&card), (64, 64), "nought, and past a u32");
    }

    /// Technique: a scenario of the planes' life. Oracle: a mode set
    /// makes each plane's two buffers and tests it shown; the pointer's
    /// image is written into the first buffer, the move is a commit of the
    /// plane alone -- buffer, hotspot and corner -- that waits for its
    /// flip, and is measured at its latch; the frame draws no pointer, and
    /// the planes are said once.
    #[test]
    fn a_move_is_a_commit_of_its_plane_alone_and_no_frame_draws_the_pointer() {
        let (mut kms, script, (_display, mut desktop)) = pointed();
        {
            let script = script.borrow();
            assert_eq!(script.framebuffers.len(), 4, "two buffers a plane");
            for (made, buffer) in script.framebuffers.iter().enumerate() {
                assert_eq!(buffer.handle, u32::try_from(made).unwrap_or_default() + 1);
                assert_eq!((buffer.width, buffer.height, buffer.pitch), (64, 64, 256));
                assert_eq!(buffer.format, u32::from_le_bytes(*b"AR24"));
            }
            let tested = shown(101, (0, 0), false, false);
            assert_eq!(
                script.commits,
                [
                    (Commit::Test, request(&[(1, &tested)])),
                    (
                        Commit::Test,
                        request(&[(3, &shown(103, (0, 0), false, true))])
                    ),
                ]
            );
        }
        let moved = now();
        assert!(kms.commit_cursors(moved, &[None, None]).expect("committed"));
        let commit = script.borrow().commits[2].clone();
        let on = shown(101, (9, 18), true, false);
        assert_eq!(commit, (Commit::Flip(3), request(&[(1, &on)])));
        assert_eq!(commits(&script).len(), 3, "the second head shows none");
        let written = script.borrow().written.clone();
        let (_, image) = written
            .iter()
            .find(|(handle, _)| *handle == 1)
            .expect("the first buffer written");
        assert_eq!(image[..4], [0, 0, 0xff, 0xff], "red, in memory BGRA");
        assert_eq!(image[7 * 4..8 * 4], [0, 0, 0xff, 0xff], "its eighth pixel");
        assert_eq!(image[8 * 4..9 * 4], [0, 0, 0, 0], "transparent past it");
        let plane = |kms: &Screen| kms.heads[0].cursor.as_ref().is_some_and(Plane::is_flipping);
        assert!(plane(&kms), "the move waits for its flip");
        assert_eq!(kms.cursor_deadline(), None, "nothing waits for a point");
        assert_ne!(
            frame_pixel(&mut kms, &mut desktop, 0, POINTED),
            Some(RED),
            "the frame draws no pointer"
        );
        assert_eq!(kms.cursor_flip(99, moved), None, "no plane's commit");
        assert_eq!(kms.cursor_flip(3, moved + 16_000), Some(0));
        assert!(!plane(&kms));
        let measured = kms.take_cursor_measures();
        assert_eq!(measured.len(), 1);
        assert!(measured[0].1 >= 17_000, "from the input to the latch");
        assert_eq!(kms.take_cursor_measures(), []);
        // The image is the same: a second move draws none, and the planes
        // are not said again.
        desktop.place_pointer(1, 12.0, 20.0);
        assert!(place(&mut kms, &mut desktop, None));
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        let corner = script.borrow().commits[3].clone();
        let moved_alone = [("CRTC_X", 11), ("CRTC_Y", 18)];
        assert_eq!(corner, (Commit::Flip(4), request(&[(1, &moved_alone)])));
        assert_eq!(
            said(&kms),
            [(
                Priority::Info,
                COMPOSITOR_POINTER_PLANES.name,
                String::from(
                    "the pointer is shown on the heads' cursor planes, in buffers of 64x64"
                )
            )]
        );
    }

    /// Verifies: R22.29. Technique: a scenario of a screen left alone, the
    /// pointer shown on its plane (the laptop's idle-lit claim, roadmap
    /// M22.419). Oracle: once the pointer's move latched and each head drew
    /// its frame, with the CRTC's blank known -- so that a move would wait
    /// for its point before the latch --, an input that leaves the pointer
    /// where it is, placed again, the planes asked to commit and each head
    /// to draw, commits nothing to the card, writes no cursor buffer, draws
    /// no frame, arms no deadline and measures no move: at rest the KMS
    /// side asks nothing of the display. Three rounds, as the first left
    /// nothing pending that a later one could find.
    #[test]
    fn a_still_pointer_on_its_plane_and_an_unchanged_screen_commit_nothing() {
        let (mut kms, script, (_display, mut desktop)) = pointed();
        let moved = now();
        assert!(kms.commit_cursors(moved, &[None, None]).expect("committed"));
        assert_eq!(kms.cursor_flip(3, moved + 16_000), Some(0));
        assert_eq!(kms.take_cursor_measures().len(), 1, "the move, measured");
        for head in 0..2 {
            assert!(
                frame_pixel(&mut kms, &mut desktop, head, (0, 0)).is_some(),
                "head {head}'s first frame"
            );
        }
        script.borrow_mut().blank = Some(Blank {
            sequence: 1,
            time_ns: (now() - 4_000) * 1_000,
            active: true,
        });
        let before = script.borrow().commits.len();
        assert_eq!(before, 3, "the mode set's two tests and the move");
        let writes = script.borrow().writes;
        for _ in 0..3 {
            assert!(
                place(&mut kms, &mut desktop, Some(now())),
                "still on the planes"
            );
            assert!(kms.commit_cursors(now(), &[None, None]).expect("asked"));
            assert_eq!(kms.cursor_deadline(), None, "no point waited for");
            for head in 0..2 {
                assert_eq!(
                    frame_pixel(&mut kms, &mut desktop, head, (0, 0)),
                    None,
                    "head {head} draws nothing"
                );
            }
        }
        assert_eq!(script.borrow().commits.len(), before, "nothing committed");
        assert_eq!(script.borrow().writes, writes, "no buffer written");
        assert_eq!(kms.take_cursor_measures(), [], "no move measured");
    }

    /// Technique: a state transition by the CRTC's blank. Oracle: a move
    /// whose head's last blank is known waits for its point before the
    /// next latch -- the screen's deadline --, and is committed there;
    /// off the device, nothing waits.
    #[test]
    fn a_move_waits_for_its_point_before_the_latch_and_is_committed_there() {
        let (mut kms, script, _desktop) = pointed();
        let now = now();
        let blank_us = now - 4_000;
        script.borrow_mut().blank = Some(Blank {
            sequence: 1,
            time_ns: blank_us * 1_000,
            active: true,
        });
        let point = plan::deadline(now, blank_us, interval_of(60_000), 500).expect("ahead");
        assert!(kms.commit_cursors(now, &[None, None]).expect("waiting"));
        assert_eq!(commits(&script).len(), 2, "only the tests of the mode set");
        assert_eq!(kms.cursor_deadline(), Some(point));
        kms.standing = Standing::Unset;
        assert_eq!(
            kms.cursor_deadline(),
            None,
            "nothing is committed off the device"
        );
        kms.standing = Standing::Set;
        assert!(kms.commit_cursors(point, &[None, None]).expect("committed"));
        assert_eq!(commits(&script)[2], Commit::Flip(3));
    }

    /// Technique: a state transition by the next frame. Oracle: a move a
    /// frame ready before the latch is to carry is left to it, and goes
    /// with it in one commit -- the plane's properties and the frame's --,
    /// measured at that commit's latch; nothing is left to commit alone.
    #[test]
    fn a_move_carried_by_a_frame_goes_with_it_and_is_measured_at_its_latch() {
        let (mut kms, script, _desktop) = pointed();
        let now = now();
        assert!(kms.commit_cursors(now, &[Some(now), None]).expect("left"));
        assert_eq!(commits(&script).len(), 2, "left to the frame");
        kms.commit_with_cursor(0, 7, &flip(0, 0))
            .expect("the frame committed");
        let on = shown(101, (9, 18), true, false);
        let carried = script.borrow().commits[2].clone();
        assert_eq!(
            carried,
            (Commit::Flip(7), request(&[(1, &on), (0, &[("FB_ID", 0)])]))
        );
        kms.cursor_latched(0, 7, now + 16_000);
        assert_eq!(kms.take_cursor_measures().len(), 1);
        assert!(kms.commit_cursors(now, &[None, None]).expect("idle"));
        kms.commit_with_cursor(0, 8, &flip(0, 0))
            .expect("the next frame");
        let alone = script.borrow().commits[3].clone();
        assert_eq!(alone, (Commit::Flip(8), request(&[(0, &[("FB_ID", 0)])])));
    }

    /// Technique: a state transition by a frame held for its blank.
    /// Oracle: a move is not left to the frame the session says is ready
    /// where the head holds one for a later blank, which goes at its
    /// point: it is committed alone; the frame held waits for the plane's
    /// flip, the screen's deadline passing it over meanwhile, and is
    /// committed at its point after it, the plane unchanged.
    #[test]
    fn a_frame_held_for_its_blank_leaves_a_move_alone_and_waits_for_its_flip() {
        let (mut kms, script, _desktop) = pointed();
        let now = now();
        let interval = interval_of(60_000);
        let frame = Scanout {
            _buffer: (),
            framebuffer: FramebufferId::new(900),
            fences: None,
        };
        kms.hold_or_commit(0, frame, Some(now + 4 * interval), interval, now)
            .expect("held");
        let at = kms.heads[0].held.as_ref().map(|held| held.at_us);
        let at = at.expect("held");
        assert!(kms.commit_cursors(now, &[Some(now), None]).expect("alone"));
        assert_eq!(commits(&script)[2..], [Commit::Flip(3)], "the move alone");
        assert_eq!(kms.held_deadline(), None, "the plane's flip wakes first");
        kms.commit_held(0, at).expect("waiting");
        assert_eq!(commits(&script).len(), 3, "one commit at a blank");
        assert_eq!(kms.cursor_flip(3, now + interval), Some(0));
        assert_eq!(kms.held_deadline(), Some(at));
        kms.commit_held(0, at).expect("committed");
        let committed = script.borrow().commits[3].clone();
        assert_eq!(
            committed,
            (Commit::Flip(4), request(&[(0, &[("FB_ID", 900)])]))
        );
    }

    /// Technique: a state transition by the clock and the plane's flip.
    /// Oracle: the screen's commit deadline is the earlier of a move's
    /// point and a frame held's; none while the plane's commit flips, its
    /// event waking the session; then the frame's.
    #[test]
    fn the_screen_s_commit_deadline_is_the_earlier_of_a_move_s_point_and_a_frame_held() {
        let (mut kms, script, _desktop) = pointed();
        let now = now();
        let interval = interval_of(60_000);
        let blank_us = now - 4_000;
        script.borrow_mut().blank = Some(Blank {
            sequence: 1,
            time_ns: blank_us * 1_000,
            active: true,
        });
        assert!(kms.commit_cursors(now, &[None, None]).expect("waiting"));
        let point = kms.cursor_deadline().expect("the move's point");
        let frame = Scanout {
            _buffer: (),
            framebuffer: FramebufferId::new(900),
            fences: None,
        };
        kms.hold_or_commit(0, frame, Some(blank_us + 3 * interval), interval, now)
            .expect("held");
        let at = kms.heads[0].held.as_ref().map(|held| held.at_us);
        let at = at.expect("held");
        assert!(point < at);
        assert_eq!(kms.commit_deadline(), Some(point), "the move's first");
        assert!(kms.commit_cursors(point, &[None, None]).expect("committed"));
        assert_eq!(kms.commit_deadline(), None, "the plane's flip wakes first");
        assert_eq!(kms.cursor_flip(3, point + 3_000), Some(0));
        assert_eq!(kms.commit_deadline(), Some(at), "then the frame's");
    }

    /// Technique: a state transition by the clock, the session's loop
    /// waking late. Oracle: a move whose point before the next latch was
    /// given, asked again past that latch -- the next one now the latch of
    /// the frame its head holds -- is left to that frame and goes with it
    /// at its point, in one commit: committed alone, it would be taken at
    /// the frame's latch and hold the frame a refresh.
    #[test]
    fn a_move_asked_late_goes_with_the_frame_held_for_the_next_latch() {
        let (mut kms, script, _desktop) = pointed();
        let now = now();
        let interval = interval_of(60_000);
        let blank_us = now - 4_000;
        script.borrow_mut().blank = Some(Blank {
            sequence: 1,
            time_ns: blank_us * 1_000,
            active: true,
        });
        assert!(kms.commit_cursors(now, &[None, None]).expect("waiting"));
        let point = kms.cursor_deadline().expect("the move's point");
        let frame = Scanout {
            _buffer: (),
            framebuffer: FramebufferId::new(900),
            fences: None,
        };
        let presentation = blank_us + 2 * interval;
        kms.hold_or_commit(0, frame, Some(presentation), interval, now)
            .expect("held");
        let at = kms.heads[0].held.as_ref().map(|held| held.at_us);
        let at = at.expect("held");
        let late = point + plan::EVASION_US + 1_000;
        assert!(late < at, "before the frame's point");
        assert!(kms.commit_cursors(late, &[None, None]).expect("left"));
        assert_eq!(commits(&script).len(), 2, "nothing alone");
        assert_eq!(kms.cursor_deadline(), None, "nothing waits for a point");
        kms.commit_held(0, at).expect("committed");
        let on = shown(101, (9, 18), true, false);
        let carried = script.borrow().commits[2].clone();
        assert_eq!(
            carried,
            (
                Commit::Flip(3),
                request(&[(1, &on), (0, &[("FB_ID", 900)])])
            )
        );
    }

    /// Technique: a fault injected at the frame's commit. Oracle: a frame
    /// the device refuses with the plane is committed again without it and
    /// shown; the planes are given up, said once, and the next frame draws
    /// the pointer.
    #[test]
    fn a_frame_refused_with_the_plane_is_shown_without_it_and_the_frames_draw_the_pointer() {
        let (mut kms, script, (_display, mut desktop)) = pointed();
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        kms.commit_with_cursor(0, 7, &flip(0, 0))
            .expect("the frame shown without the plane");
        let alone = script.borrow().commits[3].clone();
        assert_eq!(alone, (Commit::Flip(7), request(&[(0, &[("FB_ID", 0)])])));
        let warned = format!(
            "{GIVEN_UP}the device refused it with a frame: the DRM device refused to flip a \
             page: Invalid argument (os error 22)"
        );
        assert_eq!(
            said(&kms).get(1),
            Some(&(
                Priority::Warning,
                COMPOSITOR_POINTER_PLANES_GIVEN_UP.name,
                warned
            ))
        );
        assert!(!place(&mut kms, &mut desktop, None));
        assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, POINTED), Some(RED));
        assert!(!kms.commit_cursors(now(), &[None, None]).expect("given up"));
        assert_eq!(commits(&script).len(), 4, "nothing more committed");
        assert_eq!(said(&kms).len(), 2, "said once");
    }

    /// Technique: a fault injected at a move's commit. Oracle: a move the
    /// device refuses gives every plane up, said once; nothing more is
    /// committed alone, and the frames draw the pointer.
    #[test]
    fn a_move_the_device_refuses_gives_the_planes_up_and_the_frames_draw_the_pointer() {
        let (mut kms, script, (_display, mut desktop)) = pointed();
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        assert!(!kms.commit_cursors(now(), &[None, None]).expect("given up"));
        let warned = format!(
            "{GIVEN_UP}the device refused a move: the DRM device refused to move the pointer: \
             Invalid argument (os error 22)"
        );
        assert_eq!(
            said(&kms).get(1),
            Some(&(
                Priority::Warning,
                COMPOSITOR_POINTER_PLANES_GIVEN_UP.name,
                warned
            ))
        );
        assert!(!place(&mut kms, &mut desktop, None));
        assert!(!kms.commit_cursors(now(), &[None, None]).expect("given up"));
        assert_eq!(commits(&script).len(), 3, "the move refused, nothing after");
        assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, POINTED), Some(RED));
        // A mode set does not take them up again.
        set(&mut kms);
        assert_eq!(commits(&script).len(), 3);
        assert_eq!(said(&kms).len(), 2, "said once");
    }

    /// Technique: a state transition after a fault. Oracle: a plane given
    /// up while it shows the pointer is turned off -- its framebuffer and
    /// CRTC nought -- by its head's next frame, in that frame's commit;
    /// where the device refuses that too, the frame is shown alone, the
    /// planes given up as they were, said once, and the next frame turns
    /// the plane off.
    #[test]
    fn a_plane_given_up_while_on_is_turned_off_by_its_head_s_next_frame() {
        let (mut kms, script, (_display, mut desktop)) = pointed();
        assert!(kms.commit_cursors(now(), &[None, None]).expect("moved"));
        assert_eq!(kms.cursor_flip(3, now()), Some(0));
        desktop.place_pointer(1, 30.0, 20.0);
        assert!(place(&mut kms, &mut desktop, None));
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        assert!(!kms.commit_cursors(now(), &[None, None]).expect("given up"));
        let off = [("FB_ID", 0), ("CRTC_ID", 0)];
        let frame = [("FB_ID", 0)];
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        kms.commit_with_cursor(0, 9, &flip(0, 0))
            .expect("the frame alone");
        let refused = script.borrow().commits[4..].to_vec();
        assert_eq!(
            refused,
            [
                (Commit::Flip(9), request(&[(1, &off), (0, &frame)])),
                (Commit::Flip(9), request(&[(0, &frame)])),
            ]
        );
        assert_eq!(said(&kms).len(), 2, "the planes, and their giving up once");
        kms.commit_with_cursor(0, 10, &flip(0, 0))
            .expect("the frame");
        let turned_off = script.borrow().commits[6].clone();
        assert_eq!(
            turned_off,
            (Commit::Flip(10), request(&[(1, &off), (0, &frame)]))
        );
        kms.commit_with_cursor(0, 11, &flip(0, 0))
            .expect("the next frame");
        let alone = script.borrow().commits[7].clone();
        assert_eq!(alone, (Commit::Flip(11), request(&[(0, &frame)])));
    }

    /// Technique: a fault injected at the mode set's test. Oracle: a plane
    /// the device refuses to show gives the planes up, said with the
    /// refusal; the frames draw the pointer.
    #[test]
    fn the_device_refusing_a_plane_at_its_test_gives_the_planes_up() {
        let (mut kms, script) = screen([true, true]);
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        set(&mut kms);
        assert_eq!(
            commits(&script),
            [Commit::Test],
            "the second head not tried"
        );
        let warned = format!(
            "{GIVEN_UP}the device refused it: the DRM device refused to show the pointer on a \
             cursor plane: Invalid argument (os error 22)"
        );
        assert_eq!(
            said(&kms).first(),
            Some(&(
                Priority::Warning,
                COMPOSITOR_POINTER_PLANES_GIVEN_UP.name,
                warned
            ))
        );
        let (_display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(!place(&mut kms, &mut desktop, None));
        assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, POINTED), Some(RED));
    }

    /// Technique: a fault injected at each of the calls that make a
    /// plane's buffers. Oracle: a second open, a buffer, its framebuffer or
    /// a render node's import refused gives the planes up, said with why,
    /// and nothing is tested.
    #[test]
    fn buffers_that_cannot_be_had_give_the_planes_up() {
        let refused: [(Telling, &str); 4] = [
            (
                |script| script.no_second_open = true,
                "the DRM device refused to share its open with a cursor plane: Too many open \
                 files (os error 24)",
            ),
            (
                |script| script.no_buffer = Some(Errno::NOMEM),
                "a cursor buffer of 64x64 could not be made or written: Cannot allocate memory \
                 (os error 12)",
            ),
            (
                |script| script.no_framebuffer = Some((0, Errno::INVAL)),
                "the DRM device refused to make a framebuffer: Invalid argument (os error 22)",
            ),
            (
                |script| {
                    script.render_node = true;
                    script.no_import = Some(Errno::INVAL);
                },
                "the DRM device refused to import a buffer: Invalid argument (os error 22)",
            ),
        ];
        for (tell, why) in refused {
            let (mut kms, script) = screen([true, true]);
            tell(&mut script.borrow_mut());
            set(&mut kms);
            let warned = format!("{GIVEN_UP}its buffers cannot be had: {why}");
            assert_eq!(
                said(&kms),
                [(
                    Priority::Warning,
                    COMPOSITOR_POINTER_PLANES_GIVEN_UP.name,
                    warned
                )]
            );
            assert_eq!(commits(&script), [], "nothing tested");
            assert_eq!(script.borrow().framebuffers.len(), 0);
        }
    }

    /// Technique: a fault injected at the buffer's mapping. Oracle: a
    /// buffer that cannot be written gives the planes up; the plane, off,
    /// stays off and nothing is committed.
    #[test]
    fn a_buffer_that_cannot_be_written_gives_the_planes_up_and_commits_nothing() {
        let (mut kms, script, (_display, mut desktop)) = pointed();
        script.borrow_mut().no_mapping = Some(Errno::IO);
        assert!(!kms.commit_cursors(now(), &[None, None]).expect("given up"));
        assert_eq!(commits(&script).len(), 2, "no move committed");
        let warned = format!(
            "{GIVEN_UP}its buffer cannot be written: a cursor buffer of 64x64 could not be made \
             or written: Input/output error (os error 5)"
        );
        assert_eq!(
            said(&kms).get(1),
            Some(&(
                Priority::Warning,
                COMPOSITOR_POINTER_PLANES_GIVEN_UP.name,
                warned
            ))
        );
        assert!(!place(&mut kms, &mut desktop, None));
        assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, POINTED), Some(RED));
    }

    /// Technique: boundary values of the image against the plane. Oracle:
    /// an image larger than the plane is drawn into the frames, said once
    /// with both sizes; the planes are not given up for it.
    #[test]
    fn an_image_larger_than_the_plane_is_drawn_into_the_frames_and_said_once() {
        let (mut kms, script) = screen([true, true]);
        kms.pointer = Pointer::new(16, 16);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(24));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(!place(&mut kms, &mut desktop, None));
        desktop.place_pointer(1, 12.0, 20.0);
        assert!(!place(&mut kms, &mut desktop, None));
        let larger = "the pointer is drawn into the frames while its image of 24x24 is larger \
                      than the cursor planes' 16x16";
        assert_eq!(
            said(&kms),
            [(
                Priority::Info,
                COMPOSITOR_POINTER_PLANES.name,
                String::from(larger)
            )]
        );
        assert!(!kms.pointer.given_up);
        assert!(
            kms.commit_cursors(now(), &[None, None])
                .expect("nothing to commit")
        );
        assert_eq!(commits(&script).len(), 2);
        assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, (13, 20)), Some(RED));
    }

    /// Technique: a fault of the renderer: a picture larger than it can
    /// draw. Oracle: the image that cannot be drawn gives the planes up,
    /// at the mode set where the planes are prepared, or at the first
    /// placing where none was set yet.
    #[test]
    fn an_image_that_cannot_be_drawn_gives_the_planes_up() {
        let beyond = 1 << 20;
        let why = format!(
            "{GIVEN_UP}its image cannot be drawn: the size {beyond}x{beyond} is larger than GL's "
        );
        let (mut kms, _script) = screen([true, true]);
        kms.pointer = Pointer::new(beyond, beyond);
        set(&mut kms);
        let said_set = said(&kms);
        assert_eq!(said_set.len(), 1);
        assert_eq!(said_set[0].1, COMPOSITOR_POINTER_PLANES_GIVEN_UP.name);
        assert!(said_set[0].2.starts_with(&why), "{said_set:?}");
        let (mut unset, script) = screen([true, true]);
        unset.pointer = Pointer::new(beyond, beyond);
        let (_display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(!place(&mut unset, &mut desktop, None));
        let said_placed = said(&unset);
        assert_eq!(said_placed.len(), 2, "the planes, then their giving up");
        assert_eq!(said_placed[1].0, Priority::Warning);
        assert_eq!(said_placed[1].1, COMPOSITOR_POINTER_PLANES_GIVEN_UP.name);
        assert!(said_placed[1].2.starts_with(&why), "{said_placed:?}");
        assert_eq!(commits(&script), []);
    }

    /// Technique: a fault of the renderer: a frame that fails. Oracle: an
    /// image whose drawing fails -- its texture another renderer's -- is
    /// not read back, and gives the planes up.
    #[test]
    fn an_image_whose_frame_fails_is_not_read_back_and_gives_the_planes_up() {
        let (mut kms, _script) = screen([true, true]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(8));
        let other = atomos_graphics::Display::surfaceless().expect("a display");
        let mut other = atomos_graphics::Renderer::new(&other).expect("another renderer");
        desktop.upload_cursor(&mut other);
        assert!(desktop.take_cursor_image_changed());
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(!place(&mut kms, &mut desktop, None));
        let said = said(&kms);
        assert_eq!(
            (said[1].0, said[1].1),
            (Priority::Warning, COMPOSITOR_POINTER_PLANES_GIVEN_UP.name)
        );
        assert!(
            said[1]
                .2
                .starts_with(&format!("{GIVEN_UP}its image cannot be drawn: ")),
            "{said:?}"
        );
        assert_eq!(
            kms.pointer.drawn.first().map(|(_, drawn)| drawn.image),
            None
        );
    }

    /// Technique: a fault the session leaves the front by. Oracle: a move
    /// or a frame the device refuses for want of DRM's master ends the
    /// commits as the session's being away, the planes kept, nothing
    /// said; a frame is not committed again without the plane. Away from
    /// the front, nothing is committed nor waited for.
    #[test]
    fn a_refusal_for_want_of_drm_s_master_is_the_session_away_and_keeps_the_planes() {
        let (mut kms, script, _desktop) = pointed();
        script.borrow_mut().answers.push_back(Err(Errno::ACCESS));
        assert!(matches!(
            kms.commit_cursors(now(), &[None, None]),
            Err(session::Error::Away)
        ));
        script.borrow_mut().answers.push_back(Err(Errno::PERM));
        assert!(matches!(
            kms.commit_with_cursor(0, 7, &flip(0, 0)),
            Err(session::Error::Away)
        ));
        assert_eq!(commits(&script).len(), 4, "the frame not tried alone");
        assert!(!kms.pointer.given_up);
        assert_eq!(said(&kms).len(), 1, "only the planes said");
        kms.standing = Standing::Away;
        assert!(kms.commit_cursors(now(), &[None, None]).expect("away"));
        assert_eq!(kms.cursor_deadline(), None);
        assert_eq!(commits(&script).len(), 4);
        kms.standing = Standing::Set;
        assert!(kms.commit_cursors(now(), &[None, None]).expect("back"));
        assert_eq!(
            commits(&script)[4],
            Commit::Flip(4),
            "the refused move had 3"
        );
    }

    /// Technique: equivalence partitioning of the heads' planes. Oracle:
    /// where a head has no cursor plane, that is said once, naming it, the
    /// planes of the others are prepared, and the pointer is drawn into
    /// every frame; its frames are committed alone, and its flips measure
    /// nothing. Where no head has one, nothing is prepared.
    #[test]
    fn a_head_without_a_cursor_plane_has_the_pointer_drawn_into_every_frame() {
        let (mut kms, script) = screen([true, false]);
        set(&mut kms);
        set(&mut kms);
        let lacking = "the pointer is drawn into the frames: Virtual-2 has no cursor plane that \
                       scans ARGB8888";
        assert_eq!(
            said(&kms),
            [(
                Priority::Info,
                COMPOSITOR_POINTER_PLANES.name,
                String::from(lacking)
            )]
        );
        assert_eq!(
            script.borrow().framebuffers.len(),
            2,
            "the first head's alone"
        );
        assert_eq!(commits(&script), [Commit::Test], "prepared once");
        let (_display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(!place(&mut kms, &mut desktop, None));
        assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, POINTED), Some(RED));
        assert!(
            kms.commit_cursors(now(), &[None, None])
                .expect("nothing to commit")
        );
        kms.commit_with_cursor(1, 5, &flip(1, 2))
            .expect("the frame alone");
        let frame = script.borrow().commits[1].clone();
        assert_eq!(frame, (Commit::Flip(5), request(&[(2, &[("FB_ID", 0)])])));
        kms.cursor_latched(1, 5, now());
        assert_eq!(kms.take_cursor_measures(), []);
        let (mut none, script) = screen([false, false]);
        set(&mut none);
        let lacking = "the pointer is drawn into the frames: Virtual-1, Virtual-2 has no cursor \
                       plane that scans ARGB8888";
        assert_eq!(
            said(&none),
            [(
                Priority::Info,
                COMPOSITOR_POINTER_PLANES.name,
                String::from(lacking)
            )]
        );
        assert_eq!(script.borrow().framebuffers.len(), 0);
        assert!(
            none.pointer.offscreen.is_none(),
            "nothing drawn for a plane"
        );
    }

    /// Technique: a fault injected at the mode set's test, on a screen
    /// whose first head has no cursor plane. Oracle: the planes are given
    /// up past the head without one -- said with the refusal, after the
    /// line that names that head --, the frames draw the pointer, and no
    /// mode set after tests a plane again.
    #[test]
    fn a_head_without_a_cursor_plane_is_passed_over_as_the_planes_are_given_up() {
        let (mut kms, script) = screen([false, true]);
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        set(&mut kms);
        let tested = shown(101, (0, 0), false, true);
        assert_eq!(
            script.borrow().commits,
            [(Commit::Test, request(&[(3, &tested)]))],
            "the second head's plane alone"
        );
        let lacking = "the pointer is drawn into the frames: Virtual-1 has no cursor plane that \
                       scans ARGB8888";
        let warned = format!(
            "{GIVEN_UP}the device refused it: the DRM device refused to show the pointer on a \
             cursor plane: Invalid argument (os error 22)"
        );
        assert_eq!(
            said(&kms),
            [
                (
                    Priority::Info,
                    COMPOSITOR_POINTER_PLANES.name,
                    String::from(lacking)
                ),
                (
                    Priority::Warning,
                    COMPOSITOR_POINTER_PLANES_GIVEN_UP.name,
                    warned
                )
            ]
        );
        assert!(kms.pointer.given_up);
        assert!(kms.heads[0].cursor.is_none(), "none made for the first");
        let (_display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(!place(&mut kms, &mut desktop, None));
        assert_eq!(frame_pixel(&mut kms, &mut desktop, 0, POINTED), Some(RED));
        set(&mut kms);
        assert_eq!(commits(&script).len(), 1, "given up for the session");
        assert_eq!(said(&kms).len(), 2, "said once");
    }

    /// Technique: a state transition by the heads' new plan, as a hot
    /// plug's configuration keeps a head with the plan it makes now.
    /// Oracle: a head planned with another cursor plane lets the one it
    /// held go -- its framebuffers removed -- and has the new one prepared
    /// at the mode set: two new buffers, its showing tested on the head's
    /// CRTC; a head planned with none lets its plane go and is said to
    /// have none, while a head whose plane is the same keeps it, untested.
    #[test]
    fn a_head_planned_with_another_cursor_plane_lets_the_old_go_and_prepares_the_new() {
        let (mut kms, script) = screen([true, true]);
        set(&mut kms);
        kms.heads[0].plan.cursor = Some(3);
        kms.heads[1].plan.cursor = Some(1);
        set(&mut kms);
        let planes = |kms: &Screen| {
            kms.heads
                .iter()
                .map(|running| running.cursor.as_ref().map(|cursor| cursor.index))
                .collect::<Vec<_>>()
        };
        let removed = |script: &std::rc::Rc<std::cell::RefCell<Script>>| {
            script
                .borrow()
                .removed
                .iter()
                .map(|id| id.value())
                .collect::<Vec<u64>>()
        };
        assert_eq!(planes(&kms), [Some(3), Some(1)]);
        assert_eq!(removed(&script), [101, 102, 103, 104], "the planes held");
        assert_eq!(script.borrow().framebuffers.len(), 8, "two new a plane");
        let first = shown(105, (0, 0), false, false);
        let second = shown(107, (0, 0), false, true);
        assert_eq!(
            script.borrow().commits[2..],
            [
                (Commit::Test, request(&[(3, &first)])),
                (Commit::Test, request(&[(1, &second)])),
            ]
        );
        kms.heads[1].plan.cursor = None;
        set(&mut kms);
        assert_eq!(planes(&kms), [Some(3), None]);
        assert_eq!(removed(&script), [101, 102, 103, 104, 107, 108]);
        assert_eq!(commits(&script).len(), 4, "the plane kept is not tested");
        let lacking = "the pointer is drawn into the frames: Virtual-2 has no cursor plane that \
                       scans ARGB8888";
        assert_eq!(
            said(&kms),
            [(
                Priority::Info,
                COMPOSITOR_POINTER_PLANES.name,
                String::from(lacking)
            )]
        );
    }

    /// Technique: a state transition by a frame's latch. Oracle: a frame
    /// that carried no move measures nothing at its latch; a move that
    /// came while it waited for it is given its point before the next
    /// latch -- the screen's deadline --, committed there, and measured at
    /// the latch of its own commit.
    #[test]
    fn a_frame_that_carried_no_move_measures_nothing_at_its_latch() {
        let (mut kms, script, (_display, mut desktop)) = pointed();
        assert!(kms.commit_cursors(now(), &[None, None]).expect("moved"));
        assert_eq!(kms.cursor_flip(3, now()), Some(0));
        assert_eq!(kms.take_cursor_measures().len(), 1, "the first move");
        kms.commit_with_cursor(0, 7, &flip(0, 0))
            .expect("a frame alone");
        let frame = script.borrow().commits[3].clone();
        assert_eq!(frame, (Commit::Flip(7), request(&[(0, &[("FB_ID", 0)])])));
        desktop.place_pointer(1, 30.0, 20.0);
        assert!(place(&mut kms, &mut desktop, Some(now())));
        let latched = now();
        kms.cursor_latched(0, 7, latched);
        let after = now();
        assert_eq!(kms.take_cursor_measures(), [], "the frame carried none");
        let next = plan::latch_after(after, latched, interval_of(60_000), 500);
        let due = kms.cursor_deadline().expect("the move given its point");
        assert!(
            (latched..next).contains(&due),
            "{latched} <= {due} < {next}"
        );
        assert!(kms.commit_cursors(due, &[None, None]).expect("committed"));
        let moved = script.borrow().commits[4].clone();
        let corner = [("CRTC_X", 29), ("CRTC_Y", 18)];
        assert_eq!(moved, (Commit::Flip(4), request(&[(1, &corner)])));
        assert_eq!(kms.cursor_flip(4, due + 1_000), Some(0));
        assert_eq!(kms.take_cursor_measures().len(), 1, "at its own latch");
    }

    /// Oracle: a pointer with no image -- no theme's, none set -- puts
    /// nothing on the planes, which stay off, and nothing is committed.
    #[test]
    fn a_pointer_without_an_image_puts_nothing_on_the_planes() {
        let (mut kms, script) = screen([true, true]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(None);
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(place(&mut kms, &mut desktop, None));
        assert!(kms.commit_cursors(now(), &[None, None]).expect("nothing"));
        assert_eq!(commits(&script).len(), 2);
        assert_eq!(said(&kms), []);
        let target = kms.heads[0]
            .cursor
            .as_ref()
            .map(|cursor| cursor.state.committed());
        assert_eq!(target, Some(Shown::Off));
    }

    /// Technique: the render node's branch of a framebuffer's making.
    /// Oracle: a buffer on a render node is shared, imported by the card's
    /// open, made a framebuffer of the handle the import gave -- not GBM's
    /// own -- and that handle given back once the framebuffer holds it.
    #[test]
    fn a_render_node_s_buffer_is_imported_and_its_handle_given_back() {
        let (mut kms, script) = screen([true, true]);
        script.borrow_mut().render_node = true;
        set(&mut kms);
        let script = script.borrow();
        assert_eq!(script.imported, [501, 502, 503, 504]);
        let framed: Vec<u32> = script
            .framebuffers
            .iter()
            .map(|buffer| buffer.handle)
            .collect();
        assert_eq!(framed, script.imported);
        assert_eq!(script.closed, script.imported);
    }

    /// Technique: a fault injected at a plane's second framebuffer.
    /// Oracle: the first buffer's framebuffer, made before the refusal, is
    /// held by the plane and removed with it -- none is left on the card
    /// --, and the planes are given up.
    #[test]
    fn a_framebuffer_refused_after_the_first_leaves_the_first_to_be_removed() {
        let (mut kms, script) = screen([true, true]);
        script.borrow_mut().no_framebuffer = Some((1, Errno::INVAL));
        set(&mut kms);
        assert_eq!(script.borrow().framebuffers.len(), 1, "the first made");
        assert_eq!(said(&kms)[0].1, COMPOSITOR_POINTER_PLANES_GIVEN_UP.name);
        assert_eq!(script.borrow().removed, [], "held by the plane");
        kms.let_go_of_cursors();
        let removed: Vec<u64> = script
            .borrow()
            .removed
            .iter()
            .map(|id| id.value())
            .collect();
        assert_eq!(removed, [101], "removed as the plane lets go");
    }

    /// Technique: a fault injected after a render node's import. Oracle:
    /// a framebuffer refused of a buffer imported from a render node gives
    /// the imported handle back all the same, and the planes up.
    #[test]
    fn a_framebuffer_refused_of_an_imported_buffer_gives_its_handle_back() {
        let (mut kms, script) = screen([true, true]);
        {
            let mut script = script.borrow_mut();
            script.render_node = true;
            script.no_framebuffer = Some((0, Errno::INVAL));
        }
        set(&mut kms);
        assert_eq!(said(&kms)[0].1, COMPOSITOR_POINTER_PLANES_GIVEN_UP.name);
        let script = script.borrow();
        assert_eq!(script.imported, [501]);
        assert_eq!(script.closed, [501], "the imported handle given back");
    }

    /// The scale of `value` 120ths.
    fn scale(value: u32) -> atomos_display_scale::Scale {
        atomos_display_scale::Scale::from_120ths(value).expect("a scale")
    }

    /// A length of the tests' theme image, made for the cursor's 24
    /// logical pixels, on a head of `value` 120ths.
    fn at(pixels: u32, value: u32) -> u32 {
        crate::cursor::scaled(pixels, crate::cursor::SIZE, scale(value))
    }

    /// Two heads side by side, the first at `first` 120ths and the second
    /// at `second`, each of the tests' size.
    fn two_scales(first: u32, second: u32) -> [View; 2] {
        let left = views_at(scale(first))[0];
        let width = views_at(scale(first))[1].origin.x;
        [
            left,
            View {
                origin: atomos_wayland::geometry::Point::new(width, 0),
                scale: scale(second),
                size: HEAD,
            },
        ]
    }

    /// Requirement: the coordinator's design of 2026-12-24, point 1 -- a
    /// cursor plane carries physical pixels, the image made for the head
    /// the pointer is on at that head's scale, its hotspot scaled with it;
    /// another scale makes the image anew, once, kept per scale.
    /// Technique: partition by scale, 1, 1.5 and 2, both heads at one
    /// scale and at two. Oracle: the theme's image brought to 24 logical
    /// pixels at the scale ([`crate::cursor::scaled`]), and the pointer's
    /// pixel at the scale, floored.
    #[test]
    fn each_head_s_plane_carries_the_image_drawn_for_its_own_scale() {
        for value in [120, 180, 240] {
            let (mut kms, _script) = screen([true, true]);
            set(&mut kms);
            let (_display, mut desktop) = desktop(Some(8));
            desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
            let views = views_at(scale(value));
            assert_eq!(kms.place_cursor(&mut desktop, &views, None), [true, true]);
            let drawn = kms
                .pointer
                .drawn_at(scale(value))
                .expect("drawn at the scale");
            assert_eq!(drawn.image.size, (at(8, value), at(8, value)), "at {value}");
            let hotspot = (at(1, value), at(2, value));
            let hotspot = (
                i32::try_from(hotspot.0).expect("a hotspot"),
                i32::try_from(hotspot.1).expect("a hotspot"),
            );
            assert_eq!(drawn.image.hotspot, hotspot, "at {value}");
            assert_eq!(kms.pointer.drawn.len(), 1, "one image for one scale");
            // Its corner: the pointer's pixel at the scale less the hotspot.
            let pixel = |logical: i32| {
                i32::try_from(i64::from(logical) * i64::from(value) / 120).expect("a pixel")
            };
            let on = paint::cursor_on(
                desktop.cursor(scale(value)).expect("shown"),
                desktop.pointer_position(),
                &views[0],
            );
            assert_eq!(
                (on.destination.x, on.destination.y),
                (pixel(POINTED.0) - hotspot.0, pixel(POINTED.1) - hotspot.1),
                "at {value}"
            );
        }
        // Two heads of two scales: an image each, kept as the pointer
        // moves -- a move draws neither anew.
        let (mut kms, _script) = screen([true, true]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        let views = two_scales(120, 240);
        assert_eq!(kms.place_cursor(&mut desktop, &views, None), [true, true]);
        let images: Vec<_> = kms
            .pointer
            .drawn
            .iter()
            .map(|(scale, drawn)| (*scale, drawn.image))
            .collect();
        assert_eq!(images.len(), 2, "{images:?}");
        assert_eq!(
            kms.pointer
                .drawn_at(scale(240))
                .map(|drawn| drawn.image.size),
            Some((16, 16))
        );
        desktop.place_pointer(0, f64::from(POINTED.0 + 3), f64::from(POINTED.1));
        assert_eq!(kms.place_cursor(&mut desktop, &views, None), [true, true]);
        let kept: Vec<_> = kms
            .pointer
            .drawn
            .iter()
            .map(|(scale, drawn)| (*scale, drawn.image))
            .collect();
        assert_eq!(kept, images, "a move makes no image anew");
    }

    /// Requirement: the coordinator's design of 2026-12-24, point 1 -- the
    /// image kept for a scale is made anew where the pointer's image
    /// changed: the pointer takes another shape at a scale drawn already,
    /// and the planes are written the new image, never the old one.
    /// Technique: state transition -- the theme's 8x8 image drawn at scale
    /// 1, then a 6x6 one at the same scale (another desktop's, as a client's
    /// cursor surface would bring another texture). Oracle: the image kept
    /// for the scale is the new one, alone, and the pixels read back for
    /// the planes are its 36 opaque ones, not the old image's 64.
    #[test]
    fn another_image_at_a_kept_scale_is_drawn_anew_in_place_of_the_old() {
        let opaque = |kms: &Screen| {
            let drawn = kms
                .pointer
                .drawn_at(scale(120))
                .expect("drawn at the scale");
            drawn
                .pixels
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|pixel| pixel[3] == 0xff)
                .count()
        };
        let (mut kms, _script) = screen([true, true]);
        set(&mut kms);
        let views = views_at(scale(120));
        let (_display, mut first) = desktop(Some(8));
        first.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert_eq!(kms.place_cursor(&mut first, &views, None), [true, true]);
        assert_eq!(opaque(&kms), 64, "the first image's pixels");
        let (_other, mut second) = desktop(Some(6));
        second.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert_eq!(kms.place_cursor(&mut second, &views, None), [true, true]);
        let drawn = kms
            .pointer
            .drawn_at(scale(120))
            .expect("drawn at the scale");
        assert_eq!(drawn.image.size, (6, 6), "the new image's size");
        assert_eq!(kms.pointer.drawn.len(), 1, "one image for one scale");
        assert_eq!(opaque(&kms), 36, "the new image's pixels, not the old's");
    }

    /// Requirement: the coordinator's design of 2026-12-24, point 2 -- an
    /// image larger than a head's plane is drawn into that head's frames,
    /// sharp at its scale, never stretched onto the plane; another head
    /// keeps its plane. Technique: boundary values of a 12x12 plane against
    /// the 8x8 image at scales 1 (8), 1.5 (12, the bound) and 2 (16).
    /// Oracle: whether each head's plane shows the pointer, the journal's
    /// line, and the frame's own element of the pointer at its scale.
    #[test]
    fn a_head_whose_image_outgrows_its_plane_draws_the_pointer_and_the_other_keeps_its_plane() {
        for (value, fits) in [(120, true), (180, true), (240, false)] {
            let (mut kms, _script) = screen([true, true]);
            kms.pointer = Pointer::new(12, 12);
            set(&mut kms);
            let (_display, mut desktop) = desktop(Some(8));
            desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
            let views = views_at(scale(value));
            assert_eq!(
                kms.place_cursor(&mut desktop, &views, None),
                [fits, fits],
                "at {value}"
            );
        }
        let (mut kms, _script) = screen([true, true]);
        kms.pointer = Pointer::new(12, 12);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        let views = two_scales(180, 240);
        let on = kms.place_cursor(&mut desktop, &views, None);
        assert_eq!(on, [true, false]);
        desktop.set_cursor_on_planes(vec![views[0].origin]);
        assert!(desktop.is_cursor_on_plane_of(views[0].origin));
        assert!(!desktop.is_cursor_on_plane_of(views[1].origin));
        assert!(
            said(&kms).iter().any(
                |(_, message, line)| *message == COMPOSITOR_POINTER_PLANES.name
                    && line.ends_with("larger than the cursor planes' 12x12")
            ),
            "{:?}",
            said(&kms)
        );
        // The second head draws it into its frames at its own scale, 16
        // pixels of 8 logical ones: as sharp as the frames draw anything.
        let drawn = paint::cursor(&desktop, &views[1]).expect("the pointer in the frames");
        assert_eq!(
            (drawn.destination.width, drawn.destination.height),
            (16, 16)
        );
        // No plane holds an image of the scale it cannot show.
        assert!(kms.pointer.drawn_at(scale(240)).is_none());
    }

    /// The screen of [`screen`] whose cursor planes each recommend `hints`
    /// (`SIZE_HINTS`), as i915 lists them: the planes made again with them.
    fn hinted(hints: &[(u32, u32)]) -> (Screen, std::rc::Rc<std::cell::RefCell<Script>>) {
        let (mut kms, script) = screen([true, true]);
        kms.objects.size_hints = vec![hints.to_vec(); 4];
        for running in &mut kms.heads {
            running.cursor = kms.objects.cursor_plane(running.plan.cursor);
        }
        (kms, script)
    }

    /// The sizes of the framebuffers made of the pointer's buffers, in the
    /// order they were made.
    fn made(script: &std::rc::Rc<std::cell::RefCell<Script>>) -> Vec<(u32, u32)> {
        script
            .borrow()
            .framebuffers
            .iter()
            .map(|buffer| (buffer.width, buffer.height))
            .collect()
    }

    /// Requirement: the kernel's `SIZE_HINTS` (Linux 6.8), the first size
    /// the image fits being the one to take (roadmap M22.419). Technique: partition of the planes'
    /// recommendations -- i915's 64, 128 and 256 against an image of 8.
    /// Oracle: the buffers are made, tested and shown at 64, the plane set
    /// whole at that size, and the journal says it.
    #[test]
    fn the_planes_buffers_are_the_first_size_they_recommend_that_the_image_fits() {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128), (256, 256)]);
        script.borrow_mut().cursor_size = Some((256, 256));
        kms.pointer = Pointer::new(256, 256);
        set(&mut kms);
        assert_eq!(made(&script), [(64, 64); 4], "two buffers a plane, of 64");
        let (_display, mut desktop) = desktop(Some(8));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert!(place(&mut kms, &mut desktop, Some(now() - 1_000)));
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        let on = shown(101, (9, 18), true, false);
        assert_eq!(
            script.borrow().commits[2],
            (Commit::Flip(3), request(&[(1, &on)])),
            "SRC_W, SRC_H, CRTC_W and CRTC_H of 64"
        );
        assert_eq!(
            said(&kms),
            [(
                Priority::Info,
                COMPOSITOR_POINTER_PLANES.name,
                String::from(
                    "the pointer is shown on the heads' cursor planes, in buffers of 64x64"
                )
            )]
        );
    }

    /// The framebuffers removed, by their IDs.
    fn removed(script: &std::rc::Rc<std::cell::RefCell<Script>>) -> Vec<u64> {
        script
            .borrow()
            .removed
            .iter()
            .map(|id| id.value())
            .collect()
    }

    /// The properties that set the first head's plane -- the second's on
    /// CRTC 41 where `second` -- whole in framebuffer `framebuffer` of
    /// `side` pixels, with the hotspot `hotspot`, its corner at `corner`.
    fn whole(
        framebuffer: u64,
        side: u64,
        second: bool,
        hotspot: (u64, u64),
        corner: (u64, u64),
    ) -> Vec<(&'static str, u64)> {
        vec![
            ("FB_ID", framebuffer),
            ("HOTSPOT_X", hotspot.0),
            ("HOTSPOT_Y", hotspot.1),
            ("CRTC_ID", 40 + u64::from(second)),
            ("SRC_X", 0),
            ("SRC_Y", 0),
            ("SRC_W", side << 16),
            ("SRC_H", side << 16),
            ("CRTC_W", side),
            ("CRTC_H", side),
            ("CRTC_X", corner.0),
            ("CRTC_Y", corner.1),
        ]
    }

    /// What [`grown`] gives: the screen, its card's script, the views of
    /// scale 1, and the desktop with the display it serves.
    type Grown = (
        Screen,
        std::rc::Rc<std::cell::RefCell<Script>>,
        [View; 2],
        (atomos_wayland_server::Display<Desktop>, Desktop),
    );

    /// A screen whose planes recommend i915's sizes, its pointer -- the
    /// theme's 48 pixels at [`POINTED`] -- shown on the first head's plane
    /// at scale 1 in buffers of 64, latched, and then placed at scale 2,
    /// 96 pixels, which reach the second head too.
    fn grown() -> Grown {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128), (256, 256)]);
        set(&mut kms);
        let (display, mut desktop) = desktop(Some(48));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        let one = views_at(scale(120));
        assert_eq!(
            kms.place_cursor(&mut desktop, &one, Some(now())),
            [true, true]
        );
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        assert_eq!(kms.cursor_flip(3, now()), Some(0));
        assert_eq!(made(&script), [(64, 64); 4]);
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(240)), Some(now())),
            [true, true],
            "on the planes while they are made larger"
        );
        (kms, script, one, (display, desktop))
    }

    /// Requirement: as above, and the coordinator's condition of
    /// 2026-12-25: a change of the planes' size neither flickers nor
    /// leaves the pointer to the frames for a frame. Technique: a state
    /// transition by the head's scale -- an image of 48 at scale 1 (48,
    /// in 64), then at 2 (96, in 128). Oracle: buffers of the new size are
    /// made and tested while the old one is shown, the off plane's old
    /// ones removed at once; the next commit sets the plane whole in a new
    /// buffer -- framebuffer, source and size in one commit, none turning
    /// it off --, after which the shown plane's old ones are removed; the
    /// journal says each size once.
    #[test]
    fn a_pointer_that_outgrows_its_buffers_moves_into_larger_ones_in_one_commit() {
        let (mut kms, script, _one, _desktop) = grown();
        assert_eq!(made(&script)[4..], [(128, 128); 4], "two of 128 a plane");
        assert_eq!(
            removed(&script),
            [103, 104],
            "the shown ones kept, the off plane's not"
        );
        // Tested with the image drawn at scale 1 kept, its hotspot (1, 2).
        let tested = script.borrow().commits[3..].to_vec();
        assert_eq!(
            tested,
            [
                (
                    Commit::Test,
                    request(&[(1, &whole(105, 128, false, (1, 2), (0, 0)))])
                ),
                (
                    Commit::Test,
                    request(&[(3, &whole(107, 128, true, (1, 2), (0, 0)))])
                ),
            ]
        );
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        // The hotspot (2, 4) at scale 2, from the point at (20, 40).
        let corner = [2 * POINTED.0 - 2, 2 * POINTED.1 - 4]
            .map(|side| u64::try_from(side).unwrap_or_default());
        assert_eq!(
            script.borrow().commits[5],
            (
                Commit::Flip(4),
                request(&[(1, &whole(106, 128, false, (2, 4), corner.into()))])
            ),
            "one commit, the plane set whole in the buffer not shown"
        );
        assert_eq!(
            removed(&script),
            [103, 104, 101, 102],
            "the first plane's old buffers, once the commit was taken"
        );
        let lines: Vec<String> = said(&kms).into_iter().map(|(_, _, line)| line).collect();
        assert_eq!(
            lines,
            [64, 128].map(|side| format!(
                "the pointer is shown on the heads' cursor planes, in buffers of {side}x{side}"
            ))
        );
    }

    /// Requirement: as above. Technique: a state transition over time, the
    /// image of 48 back at scale 1. Oracle: the buffers stay of 128 until
    /// the smaller size has held for its time -- the screen's deadline,
    /// not a microsecond before --, then are made 64 and shown by one
    /// commit that sets the plane whole, the image kept from before; the
    /// off plane's old buffers removed at once, the shown plane's once
    /// taken; nothing waits after it, and the journal says the size.
    #[test]
    fn buffers_larger_than_the_pointer_needs_shrink_once_the_smaller_size_held() {
        let (mut kms, script, one, (_display, mut desktop)) = grown();
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        assert_eq!(kms.cursor_flip(4, now()), Some(0));
        assert_eq!(kms.cursor_flip(5, now()), Some(1), "the second head's");
        assert_eq!(kms.place_cursor(&mut desktop, &one, None), [true, true]);
        assert!(
            kms.commit_cursors(now(), &[None, None])
                .expect("moved back")
        );
        assert_eq!(made(&script).len(), 8, "a smaller size waits");
        assert_eq!(kms.cursor_flip(6, now()), Some(0));
        assert_eq!(kms.cursor_flip(7, now()), Some(1), "turned off");
        let due = kms.cursor_deadline().expect("the shrink's time");
        assert!(due > now(), "ahead");
        let commits = script.borrow().commits.len();
        assert!(kms.commit_cursors(due - 1, &[None, None]).expect("waiting"));
        assert_eq!(made(&script).len(), 8, "not before its time");
        assert_eq!(script.borrow().commits.len(), commits);
        assert!(kms.commit_cursors(due, &[None, None]).expect("shrunk"));
        assert_eq!(made(&script)[8..], [(64, 64); 4], "back to 64, at its time");
        assert_eq!(
            script.borrow().commits.last().cloned(),
            Some((
                Commit::Flip(8),
                request(&[(1, &shown(110, (9, 18), true, false))])
            )),
            "set whole at 64 in the buffer the old one's place did not show"
        );
        assert_eq!(
            removed(&script),
            [103, 104, 101, 102, 107, 108, 105, 106],
            "the off plane's at once, the shown plane's once taken"
        );
        assert_eq!(kms.cursor_deadline(), None, "nothing waits after it");
        assert_eq!(
            said(&kms).last().map(|(_, _, line)| line.as_str()),
            Some("the pointer is shown on the heads' cursor planes, in buffers of 64x64")
        );
    }

    /// Technique: a fault of the device at the new size. Oracle: buffers
    /// of the new size the device refuses give the planes up -- the
    /// pointer is drawn into the frames, said once.
    #[test]
    fn buffers_of_a_new_size_the_device_refuses_give_the_planes_up() {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128)]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(48));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(120)), None),
            [true, true]
        );
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(240)), None),
            [false, false]
        );
        assert!(kms.pointer.given_up);
        let warned = said(&kms);
        assert_eq!(warned.len(), 2, "{warned:?}");
        assert_eq!(warned[1].1, COMPOSITOR_POINTER_PLANES_GIVEN_UP.name);
        assert!(
            warned[1].2.starts_with(&format!(
                "{GIVEN_UP}its buffers of another size cannot be had: "
            )),
            "{warned:?}"
        );
    }

    /// Technique: a fault of the device at the new size: DRM's master taken
    /// by logind before the session heard of it. Oracle: the planes are not
    /// given up, the refused plane lets its new buffers go -- made and
    /// tested again by the heads' next mode set, at the size the image
    /// needs -- and no warning is said.
    #[test]
    fn a_new_size_refused_for_want_of_drm_s_master_keeps_the_planes() {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128)]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(48));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        let two = views_at(scale(240));
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(120)), None),
            [true, true]
        );
        script.borrow_mut().answers.push_back(Err(Errno::ACCESS));
        assert_eq!(kms.place_cursor(&mut desktop, &two, None), [true, true]);
        assert!(!kms.pointer.given_up);
        assert!(
            kms.heads[0]
                .cursor
                .as_ref()
                .is_some_and(|c| c.buffers.is_empty())
        );
        let lines: Vec<String> = said(&kms).into_iter().map(|(_, _, line)| line).collect();
        assert_eq!(
            lines,
            [64, 128].map(|side| format!(
                "the pointer is shown on the heads' cursor planes, in buffers of {side}x{side}"
            )),
            "no warning: the size the next mode set makes"
        );
        set(&mut kms);
        assert_eq!(made(&script)[8..], [(128, 128); 2], "made again, of 128");
    }

    /// Technique: a state transition after a refusal for want of DRM's
    /// master -- the image of 48 at scale 2 (96, in 128) refused on the
    /// first plane, then at 3 (144, in 256). Oracle: the plane let go is
    /// not made again by the second size -- the heads' next mode set makes
    /// it, at the size the image needs --, the other plane is.
    #[test]
    fn a_plane_let_go_for_want_of_drm_s_master_waits_for_the_mode_set() {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128), (256, 256)]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(48));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(120)), None),
            [true, true]
        );
        script.borrow_mut().answers.push_back(Err(Errno::ACCESS));
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(240)), None),
            [true, true]
        );
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(360)), None),
            [true, true]
        );
        assert!(!kms.pointer.given_up);
        assert_eq!(
            made(&script)[8..],
            [(256, 256); 2],
            "the second plane's alone"
        );
        assert!(
            kms.heads[0]
                .cursor
                .as_ref()
                .is_some_and(|cursor| cursor.buffers.is_empty())
        );
        set(&mut kms);
        assert_eq!(made(&script)[10..], [(256, 256); 2], "the first's, of 256");
    }

    /// Technique: a state transition through an image no plane takes, on
    /// planes of at most 128 -- the image of 48 at scale 1 (in 64), at 4
    /// (192, larger than 128, the largest scale a monitor is shown at),
    /// then at 2 (96). Oracle: the image too large leaves the buffers their
    /// size and is drawn into the frames; the one of 96 makes them 128 and
    /// shows the pointer on the planes again; the journal says each once.
    #[test]
    fn an_image_too_large_for_the_planes_leaves_their_size_to_the_next() {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128)]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(48));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(120)), None),
            [true, true]
        );
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(480)), None),
            [false, false]
        );
        assert_eq!(made(&script), [(64, 64); 4], "kept for none it takes");
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(240)), None),
            [true, true]
        );
        assert_eq!(made(&script)[4..], [(128, 128); 4]);
        let lines: Vec<String> = said(&kms).into_iter().map(|(_, _, line)| line).collect();
        let on = |side: u32| {
            format!("the pointer is shown on the heads' cursor planes, in buffers of {side}x{side}")
        };
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!((&lines[0], &lines[2]), (&on(64), &on(128)));
        assert!(
            lines[1].starts_with("the pointer is drawn into the frames while its image of ")
                && lines[1].ends_with("larger than the cursor planes' 128x128"),
            "{lines:?}"
        );
    }

    /// Technique: a state transition off the device -- the image of 48 at
    /// scale 2 (96) placed while the session is away, then the heads' mode
    /// set. Oracle: nothing is made off the device; the mode set lets the
    /// buffers of 64 go and makes them anew at 128.
    #[test]
    fn a_size_needed_while_away_is_made_by_the_mode_set() {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128)]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(48));
        desktop.place_pointer(0, f64::from(POINTED.0), f64::from(POINTED.1));
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(120)), None),
            [true, true]
        );
        kms.standing = Standing::Away;
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(240)), None),
            [false, false],
            "larger than the buffers it has"
        );
        assert_eq!(made(&script), [(64, 64); 4], "none made off the device");
        set(&mut kms);
        assert_eq!(made(&script)[4..], [(128, 128); 4]);
        assert_eq!(removed(&script), [101, 102, 103, 104]);
        assert!(!kms.pointer.given_up);
    }

    /// Technique: a fault of the device at the smaller size, once it is
    /// due. Oracle: the planes are given up at the shrink's time -- the
    /// commit says the pointer is not on them, and the warning is said.
    #[test]
    fn a_smaller_size_the_device_refuses_gives_the_planes_up_at_its_time() {
        let (mut kms, script, one, (_display, mut desktop)) = grown();
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        assert_eq!(kms.cursor_flip(4, now()), Some(0));
        assert_eq!(kms.cursor_flip(5, now()), Some(1), "the second head's");
        assert_eq!(kms.place_cursor(&mut desktop, &one, None), [true, true]);
        assert!(
            kms.commit_cursors(now(), &[None, None])
                .expect("moved back")
        );
        assert_eq!(kms.cursor_flip(6, now()), Some(0));
        assert_eq!(kms.cursor_flip(7, now()), Some(1), "turned off");
        let due = kms.cursor_deadline().expect("the shrink's time");
        script.borrow_mut().answers.push_back(Err(Errno::INVAL));
        assert!(!kms.commit_cursors(due, &[None, None]).expect("given up"));
        assert!(kms.pointer.given_up);
        assert!(
            said(&kms).last().is_some_and(|(_, message, line)| *message
                == COMPOSITOR_POINTER_PLANES_GIVEN_UP.name
                && line.starts_with(&format!(
                    "{GIVEN_UP}its buffers of another size cannot be had: "
                ))),
            "{:?}",
            said(&kms)
        );
    }

    /// Technique: a state transition between a size change and its
    /// commit: the pointer leaves both heads. Oracle: the plane that still
    /// shows its old buffer is turned off by a commit that says so --
    /// framebuffer and CRTC nought, never an empty commit, which the kernel
    /// refuses --, and only then are its old buffers removed.
    #[test]
    fn a_plane_turned_off_before_its_new_buffers_show_is_turned_off_whole() {
        let (mut kms, script, _one, (_display, mut desktop)) = grown();
        desktop.place_pointer(0, 100.0, 20.0);
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(240)), None),
            [true, true]
        );
        let before = script.borrow().commits.len();
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        let commits = script.borrow().commits[before..].to_vec();
        assert_eq!(
            commits,
            [(
                Commit::Flip(4),
                request(&[(1, &[("FB_ID", 0), ("CRTC_ID", 0)])])
            )]
        );
        assert!(!kms.pointer.given_up);
        assert_eq!(removed(&script), [103, 104, 101, 102]);
    }

    /// Technique: two size changes before a commit shows either -- the
    /// image of 48 at scale 2 (96, in 128), then at 3 (144, in 256), the
    /// pointer at the head's corner. Oracle: the buffers of the first,
    /// never shown, are removed at the second, as an off plane's are;
    /// those still shown stay until the commit, which sets the plane whole
    /// at the second size.
    #[test]
    fn a_second_size_before_the_first_shows_removes_the_first_s_buffers() {
        let (mut kms, script, _one, (_display, mut desktop)) = grown();
        desktop.place_pointer(0, 1.0, 2.0);
        assert_eq!(
            kms.place_cursor(&mut desktop, &views_at(scale(360)), None),
            [true, true]
        );
        assert_eq!(made(&script)[8..], [(256, 256); 4]);
        assert_eq!(removed(&script), [103, 104, 105, 106, 107, 108]);
        assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
        let hotspot = (u64::from(at(1, 360)), u64::from(at(2, 360)));
        // The mode set's two tests, the move, each size's two tests, then
        // the first head's commit.
        assert_eq!(
            script.borrow().commits[7],
            (
                Commit::Flip(4),
                request(&[(1, &whole(110, 256, false, hotspot, (0, 0)))])
            )
        );
        assert_eq!(
            removed(&script),
            [103, 104, 105, 106, 107, 108, 101, 102],
            "the first plane's shown ones, once taken"
        );
    }

    /// Requirement: the coordinator's condition of 2026-12-25 -- a pointer
    /// whose image changes size with every frame, by its animation or on
    /// purpose, costs a bounded number of buffers and is always shown.
    /// Technique: a scenario of an image alternating between 48 and 192
    /// pixels (48 at the scales 1 and 4, as a client's alternating images
    /// would reach the planes), 51 times, each a frame apart.
    /// Oracle: the buffers grow to 256 once, at the first 192, and stay
    /// while the sizes alternate, every placing showing the pointer on the
    /// planes; once 48 holds, they shrink to 64 once, at its time.
    #[test]
    fn a_pointer_alternating_in_size_grows_once_and_shrinks_once_it_holds() {
        let (mut kms, script) = hinted(&[(64, 64), (128, 128), (256, 256)]);
        set(&mut kms);
        let (_display, mut desktop) = desktop(Some(48));
        desktop.place_pointer(0, 1.0, 2.0);
        let small = views_at(scale(120));
        let large = views_at(scale(480));
        for round in 0..51 {
            let views = if round % 2 == 0 { &small } else { &large };
            assert_eq!(
                kms.place_cursor(&mut desktop, views, Some(now())),
                [true, true],
                "round {round}: on the planes"
            );
            assert!(kms.commit_cursors(now(), &[None, None]).expect("committed"));
            if let Some(number) = kms.heads[0]
                .cursor
                .as_ref()
                .and_then(|cursor| cursor.state.flipping())
            {
                assert_eq!(kms.cursor_flip(number, now()), Some(0));
            }
        }
        assert_eq!(made(&script), [[(64, 64); 4], [(256, 256); 4]].concat());
        let due = kms.cursor_deadline().expect("the 48's shrink waits");
        assert!(kms.commit_cursors(due, &[None, None]).expect("shrunk"));
        assert_eq!(
            made(&script),
            [[(64, 64); 4], [(256, 256); 4], [(64, 64); 4]].concat(),
            "buffers made three times, of two sizes, in fifty-one changes"
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The pointer on each head's cursor plane (desktop-quality FL-8, roadmap
//! M22.9): its image drawn once into a buffer of the plane's size
//! (`DRM_CAP_CURSOR_WIDTH`, `DRM_CAP_CURSOR_HEIGHT`), and each move an
//! atomic commit of the plane alone -- its corner -- outside any frame's
//! drawing, as Mutter, `KWin` and wlroots move theirs. A move is committed
//! at the latest point before the blank that latches it, or carried by the
//! head's frame where one is ready before that blank ([`plan`]); the
//! session's frames draw no pointer meanwhile, and a move damages nothing.
//! Where the device refuses the plane -- at its test, with a move, or with
//! a frame, which is then shown without it --, the pointer is drawn into
//! the frames again.
//!
//! The plane is used where every head has one that scans ARGB8888 and the
//! image fits it; otherwise -- or once the device refused the plane -- the
//! pointer is drawn into the frames as before, every plane off, and the
//! journal says which, once it changes. A head's plane is prepared when its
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
//! module holds the device's requests and the buffers, which only a
//! machine whose GPU has a cursor plane runs: the desktop machine on a
//! virtio GPU, whose acceptance test moves the pointer over it, and the
//! laptop, measured by the hardware harness's `pointer-latency` and
//! `touchpad-latency` claims (decision 0263); on QEMU's standard VGA,
//! bochs-drm's, it finds no plane (`ci/coverage-machines.tsv`).

pub mod plan;

use atomos_graphics::{Colour, CursorBuffer, Offscreen, Rect, Size};
use atomos_journal::Priority;
use atomos_syscall::drm::{self, Buffer, Commit, CrtcId, FramebufferId};
use atomos_wayland::geometry::{Logical, Rectangle};

use super::plan::{Assignment, Object};
use super::{Error, Kms, framebuffer_of_imported, refusal, refused};
use crate::desktop::Desktop;
use crate::frame_clock::interval_of;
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

/// The device's side of the pointer: its plane's size, the image drawn for
/// it, and the moves measured from their input to their latch.
#[derive(Debug)]
pub(super) struct Pointer {
    /// The size of every head's cursor buffers.
    size: Size,
    /// The image the heads' planes are to show, drawn.
    drawn: Option<Drawn>,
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

/// Where the pointer is shown, as the journal is told once it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shows {
    /// On every head's cursor plane.
    OnPlanes,
    /// In the frames: a head has no cursor plane that scans ARGB8888.
    NoPlane,
    /// In the frames while its image, of this width and height, is larger
    /// than a plane.
    TooLarge(i32, i32),
}

impl Pointer {
    /// The pointer of a device whose cursor buffers are `width` by
    /// `height`, none drawn yet.
    pub(super) const fn new(width: u32, height: u32) -> Self {
        Self {
            size: Size { width, height },
            drawn: None,
            offscreen: None,
            given_up: false,
            measured: Vec::new(),
            shows: None,
        }
    }
}

/// The size a cursor plane of the device `card` takes.
pub(super) fn plane_size(card: &std::fs::File) -> (u32, u32) {
    let side = |capability| {
        drm::get_capability(card, capability)
            .ok()
            .and_then(|value| u32::try_from(value).ok())
            .filter(|&value| value > 0)
            .unwrap_or(DEFAULT_SIZE)
    };
    (
        side(drm::Capability::CursorWidth),
        side(drm::Capability::CursorHeight),
    )
}

/// A head's cursor plane and what it shows.
#[derive(Debug)]
pub(super) struct Plane {
    /// The plane, by its place in the device's list.
    index: usize,
    /// Its two buffers, made when its head is set ([`Kms::prepare_cursors`]),
    /// each with its framebuffer.
    buffers: Vec<(CursorBuffer, FramebufferId)>,
    /// The device's open the framebuffers were made on, which removes them
    /// when the plane goes.
    card: Option<std::fs::File>,
    /// Whether it takes the image's hotspot: a virtual GPU's plane has
    /// `HOTSPOT_X` and `HOTSPOT_Y`.
    hotspot: bool,
    /// What it shows and is to show ([`plan::State`]).
    state: State,
}

impl Plane {
    /// The cursor plane at `index` of the device's list, off, taking the
    /// image's hotspot where `hotspot`.
    const fn new(index: usize, hotspot: bool) -> Self {
        Self {
            index,
            buffers: Vec::new(),
            card: None,
            hotspot,
            state: State::new(),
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

    /// Its buffers let go of: their framebuffers removed from the device --
    /// the one on the screen too, which turns the plane off -- and the
    /// buffers, which held the pointer's images, with them; where the
    /// pointer is wanted on it is kept, so that it shows there again in new
    /// buffers once they are made ([`Kms::prepare_cursors`]). Failing to
    /// remove a framebuffer leaks it until the device is closed.
    fn let_go(&mut self) {
        if let Some(card) = self.card.take() {
            for (_, framebuffer) in &self.buffers {
                let _removed = drm::remove_framebuffer(&card, *framebuffer);
            }
        }
        self.buffers.clear();
        self.state.let_go();
    }
}

/// A plane no longer used -- its head gone, or given another plane -- lets
/// go of its buffers ([`Plane::let_go`]); a head gone is dropped once the
/// configuration without it is set.
impl Drop for Plane {
    fn drop(&mut self) {
        self.let_go();
    }
}

impl super::Objects {
    /// The cursor plane `plane` of a head, where it scans ARGB8888.
    pub(super) fn cursor_plane(&self, plane: Option<usize>) -> Option<Plane> {
        plane
            .filter(|&plane| self.argb.get(plane) == Some(&true))
            .map(|plane| {
                let names = self.properties.get(&Object::Plane(plane));
                let has = |name| names.is_some_and(|names| names.contains_key(name));
                Plane::new(plane, has("HOTSPOT_X") && has("HOTSPOT_Y"))
            })
    }
}

impl Kms {
    /// Puts the pointer's image of `desktop` on the cursor planes of the
    /// heads showing `areas`, moved by an input at `input_us` where one
    /// moved it: whether the planes show it, so that no frame draws it.
    pub(super) fn place_cursor(
        &mut self,
        desktop: &mut Desktop,
        areas: &[Rectangle<Logical>],
        input_us: Option<i64>,
    ) -> bool {
        let usable = !self.pointer.given_up
            && !self.heads.is_empty()
            && self.heads.iter().all(|running| running.cursor.is_some());
        let placed = if usable {
            // A new image is read as a frame reads it; a move reads none.
            if desktop.take_cursor_image_changed() {
                desktop.upload_cursor(&mut self.renderer);
            }
            self.draw_cursor(desktop)
        } else {
            Err(())
        };
        let carried = placed.is_ok();
        let place = placed.unwrap_or(None);
        for (running, area) in self.heads.iter_mut().zip(areas) {
            let Some(cursor) = &mut running.cursor else {
                continue;
            };
            let wanted = place.and_then(|cursor_place| plan::placed(cursor_place, *area));
            cursor.state.place(wanted, input_us);
        }
        carried
    }

    /// The image of `desktop`'s pointer drawn for the planes where it
    /// changed, and its place: none where it shows none, or no pointer was
    /// used yet; refused where it does not fit a plane, or could not be
    /// drawn, which gives the planes up.
    fn draw_cursor(&mut self, desktop: &Desktop) -> Result<Option<Rectangle<Logical>>, ()> {
        // The image is drawn as soon as there is one -- the theme's at the
        // session's start, before the pointer first moves -- so that a
        // move only commits.
        let Some((texture, image_size, hotspot)) = desktop.cursor_image() else {
            return Ok(None);
        };
        let place = desktop.cursor().map(|(_, place)| place);
        let size = self.pointer.size;
        if !plan::fits(image_size, (size.width, size.height)) {
            self.tell(Shows::TooLarge(image_size.width, image_size.height));
            return Err(());
        }
        self.tell(Shows::OnPlanes);
        let drawn_size = (
            u32::try_from(image_size.width).unwrap_or_default(),
            u32::try_from(image_size.height).unwrap_or_default(),
        );
        let image = Image {
            texture: texture.identity(),
            revision: texture.revision(),
            size: drawn_size,
            hotspot: (hotspot.x, hotspot.y),
        };
        if self.pointer.drawn.as_ref().map(|drawn| drawn.image) == Some(image) {
            return Ok(place);
        }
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
                    width: drawn_size.0,
                    height: drawn_size.1,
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
        self.pointer.drawn = Some(Drawn {
            image,
            pixels: plan::argb_of_rgba(pixels),
        });
        Ok(place)
    }

    /// The journal told where the pointer is shown, `shows`, where that
    /// changed: a line once, not one a move.
    fn tell(&mut self, shows: Shows) {
        if self.pointer.shows == Some(shows) {
            return;
        }
        self.pointer.shows = Some(shows);
        let Size { width, height } = self.pointer.size;
        let line = match shows {
            Shows::OnPlanes => format!(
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
            Shows::TooLarge(across, down) => format!(
                "the pointer is drawn into the frames while its image of {across}x{down} is \
                 larger than the cursor planes' {width}x{height}"
            ),
        };
        self.said.push((Priority::Info, line));
    }

    /// The planes given up for the rest of the session, `what` failed
    /// with `error`, which is said the first time: the pointer is drawn
    /// into the frames, and each plane is turned off with its head's next
    /// commit, none waiting for a point before the latch.
    pub(super) fn give_up_cursor(&mut self, what: &str, error: &dyn std::error::Error) {
        for running in &mut self.heads {
            if let Some(cursor) = &mut running.cursor {
                cursor.state.give_up();
            }
        }
        if std::mem::replace(&mut self.pointer.given_up, true) {
            return;
        }
        self.said.push((
            Priority::Warning,
            format!(
                "the pointer is drawn into the frames, not on the cursor plane: {what}: {}",
                atomos_error::said(error)
            ),
        ));
    }

    /// What the cursor plane of the head at `head` is to show next: off
    /// where the pointer is not on it, the image in the buffer that holds
    /// it -- written first where neither does -- at its place otherwise.
    fn cursor_target(&mut self, head: usize) -> Result<Shown, Error> {
        let drawn = self.pointer.drawn.as_ref();
        let Some(cursor) = self.heads[head].cursor.as_mut() else {
            return Ok(Shown::Off);
        };
        let image = cursor.image(drawn);
        let (shown, write) = cursor.state.target(image);
        if let (Some(buffer), Some(drawn)) = (write, drawn) {
            cursor.buffers[buffer].0.write(&drawn.pixels)?;
            cursor.state.hold(buffer, drawn.image);
        }
        Ok(shown)
    }

    /// The properties that take the cursor plane of the head at `head` to
    /// what it is to show, and that: none where it has no plane or nothing
    /// changed. Where its buffer cannot be written, the planes are given
    /// up and this one turned off.
    pub(super) fn cursor_update(&mut self, head: usize) -> (Vec<Assignment>, Option<Shown>) {
        let Some(committed) = self.heads[head]
            .cursor
            .as_ref()
            .map(|cursor| cursor.state.committed())
        else {
            return (Vec::new(), None);
        };
        let target = self.cursor_target(head).unwrap_or_else(|error| {
            self.give_up_cursor("its buffer cannot be written", &error);
            Shown::Off
        });
        if target == committed {
            return (Vec::new(), None);
        }
        (
            self.cursor_assignments(head, committed, target),
            Some(target),
        )
    }

    /// Commits the frame `flip` of the head at `head` as the commit numbered
    /// `number`, carrying its cursor plane where that is to change -- one
    /// commit for both ([`plan::commit_carrying`]). A plane the device
    /// refuses with the frame, and only then, is given up, the frame
    /// committed without it; a move is counted as committed only where its
    /// plane went with the commit.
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
        let (plane, pointer) = self.cursor_update(head);
        let carried = plan::commit_carrying(
            |set| self.commit_frame(set, number),
            &plane,
            flip,
            |error| matches!(error, session::Error::Away),
        )?;
        match (carried, pointer) {
            (plan::Carried::Taken, Some(shown)) => {
                self.cursor_committed(head, shown, number, now_us()?);
            }
            (plan::Carried::Taken, None) => {}
            (plan::Carried::WithoutPlane(error), _) => {
                self.give_up_cursor("the device refused it with a frame", &error);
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
                cursor.state.set_off();
            }
        }
        if self.pointer.given_up {
            return;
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
            let Some(cursor) = self.heads[head].cursor.as_mut() else {
                continue;
            };
            if cursor.buffers.len() == 2 {
                continue;
            }
            let shared = self.card.try_clone().map_err(|source| Error::Device {
                what: "share its open with a cursor plane",
                source,
            });
            let made = shared.and_then(|card| {
                cursor.card = Some(card);
                for _ in 0..2 {
                    let buffer = CursorBuffer::new(&self.renderer, size)?;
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
            let set = self.cursor_assignments(head, Shown::Off, shown);
            let taken = self.request(&set, &[]).and_then(|test| {
                drm::atomic_commit(&self.card, &test, Commit::Test)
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

    /// The properties that take the cursor plane of the head at `head`
    /// from `from` to `to`.
    fn cursor_assignments(&self, head: usize, from: Shown, to: Shown) -> Vec<Assignment> {
        let running = &self.heads[head];
        let Some(cursor) = &running.cursor else {
            return Vec::new();
        };
        let framebuffers = [0, 1].map(|index| {
            cursor
                .buffers
                .get(index)
                .map_or(0, |(_, framebuffer)| framebuffer.value())
        });
        let size = self.pointer.size;
        let hotspot = self
            .pointer
            .drawn
            .as_ref()
            .filter(|_| cursor.hotspot)
            .map(|drawn| drawn.image.hotspot);
        plan::assignments(
            cursor.index,
            running.plan.crtc,
            from,
            to,
            framebuffers,
            (size.width, size.height),
            hotspot,
        )
    }

    /// The cursor plane of the head at `head` committed as `shown` by the
    /// commit numbered `number` at `now_us`: the move it carries, measured
    /// at its latch.
    pub(super) fn cursor_committed(&mut self, head: usize, shown: Shown, number: u64, now_us: i64) {
        if let Some(cursor) = &mut self.heads[head].cursor {
            cursor.state.commit(shown, number, now_us);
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
        let drawn = self.pointer.drawn.as_ref();
        let Some(cursor) = self.heads[head].cursor.as_mut() else {
            return;
        };
        let image = cursor.image(drawn);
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
        self.heads
            .iter()
            .filter(|running| running.flipping.is_none())
            .filter_map(|running| running.cursor.as_ref())
            .filter_map(|cursor| cursor.state.due())
            .min()
    }

    /// Commits the cursor planes whose moves' time has come at `now_us`,
    /// each alone; a plane whose move has its point before the latch ahead
    /// is given it, and one whose head's next frame is ready at
    /// `frames` before the latch is left to it ([`plan::State::step`]).
    /// Whether the planes still show the pointer.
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
        for head in 0..self.heads.len() {
            let running = &self.heads[head];
            let busy = running.flipping.is_some();
            let crtc = self.objects.crtcs.get(running.plan.crtc).copied();
            let refresh = (
                interval_of(running.head.refresh_millihertz),
                running.head.vblank_duration_us,
            );
            let frame_us = frames.get(head).copied().flatten();
            let card = &self.card;
            let drawn = self.pointer.drawn.as_ref();
            let Some(cursor) = self.heads[head].cursor.as_mut() else {
                continue;
            };
            let image = cursor.image(drawn);
            let point = || crtc.and_then(|crtc| blank_point(card, crtc, now_us, refresh));
            if cursor.state.step(now_us, image, busy, frame_us, point) != Step::Commit {
                continue;
            }
            let (set, target) = self.cursor_update(head);
            let Some(target) = target else {
                continue;
            };
            self.numbered += 1;
            let number = self.numbered;
            let committed = self
                .request(&set, &[])
                .map_err(session::Error::from)
                .and_then(|request| {
                    drm::atomic_commit(&self.card, &request, Commit::Flip(number))
                        .map_err(|source| refusal("move the pointer", source))
                });
            match committed {
                Ok(()) => {
                    self.cursor_committed(head, target, number, crate::time::now_us()?);
                    if let Some(cursor) = &mut self.heads[head].cursor {
                        cursor.state.flip(number);
                    }
                }
                Err(session::Error::Away) => return Err(session::Error::Away),
                Err(error) => self.give_up_cursor("the device refused a move", &error),
            }
        }
        Ok(!self.pointer.given_up)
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
fn blank_point(
    card: &std::fs::File,
    crtc: CrtcId,
    now_us: i64,
    refresh: (i64, i64),
) -> Option<i64> {
    let blank = drm::crtc_sequence(card, crtc)
        .ok()
        .filter(|blank| blank.active)?;
    let (interval_us, vblank_us) = refresh;
    plan::deadline(now_us, blank.time_ns / 1_000, interval_us, vblank_us)
}

/// A KMS framebuffer of the cursor buffer `buffer`: ARGB8888, linear, of
/// its own size and stride.
fn cursor_framebuffer(card: &std::fs::File, buffer: &CursorBuffer) -> Result<FramebufferId, Error> {
    let imported = if buffer.is_on_render_node() {
        let shared = buffer.share()?;
        Some(drm::import_buffer(card, &shared).map_err(refused("import a buffer"))?)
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

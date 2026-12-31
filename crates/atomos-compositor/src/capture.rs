// SPDX-License-Identifier: GPL-3.0-or-later

//! A capture of the desktop (roadmap M22.10, decision 0219): the picture
//! drawn anew into a framebuffer of its own and read back, and the flash
//! that shows the person a picture was taken (rulebook R22.37: every
//! capture shows its indicator).
//!
//! **Drawn anew, not read from the screen.** The picture is the desktop's
//! elements drawn whole, as the frame check draws them
//! ([`crate::scene::draw_whole`]), into an offscreen framebuffer of the
//! area's size at the highest scale of the outputs it is on, as
//! gnome-shell's picture is (`clutter_stage_get_capture_final_size`): the
//! area is asked in the logical space, and a picture of a scaled output
//! has every pixel the output shows. Only the area is drawn: the
//! framebuffer is the picture's, never the whole screen's at the highest
//! scale, which beside a dense panel would pass what a GPU can draw into.
//! The scanout buffer is not read, so a capture neither
//! waits for a page flip nor holds one, the pointer is in the picture only
//! where the caller asks for it, and what a capture must leave out is left
//! out of its paint alone, never out of what the person sees.
//!
//! **What a capture leaves out** (roadmap M22.83, rulebook R22.37, decision
//! 0297): every surface of a role left out of captures
//! ([`ShellRole::is_left_out_of_captures`]) -- the lock screen, the login
//! screen, the protected dialog's question and its badge, and the clipboard
//! history -- with its subsurfaces and popups, a cursor surface or a drag's
//! icon of such a client, and what is drawn for its window, its dimming
//! and, in the overview, its close button and its caption; and every
//! surface its client marked protected (`atomos_protected_surface_v1`,
//! roadmap M22.491: a password field revealed, the design of the user
//! interface library, section 2.3) with its subsurfaces, and what is drawn
//! for its window where it is a window's own
//! ([`protected_surface::is_protected`]). Each is not drawn, and what lies
//! beneath it shows in its place: the dimmed desktop beneath the question,
//! the top bar's region beneath the badge, a protected field's window
//! beneath the field. The pointer is left out while it is the compositor's
//! own -- a question shown, the session locked --, for where it points then
//! is the person's alone. One predicate ([`leaves_out`]) read by one
//! function ([`elements`]), which every capture draws by: by construction,
//! never a check of each capture's own. Left out means drawn as what lies
//! beneath, the row's own form, and not as a solid fill in the surface's
//! shape: the picture is what the person would see were the surface not
//! there, no shape of it is drawn that nobody saw, and nothing says that
//! something was hidden there. It is the one form for every cause of
//! leaving out: a surface its client marks protected is left out the same
//! way -- a protected subsurface shows its parent's pixels, and where
//! nothing is beneath, the background (the coordinator, 2026-12-27; the
//! user interface library's design, section 2.3, notes it). Every frame
//! draws a surface from its own buffer, its shadow and the outside of its
//! rounded corners included, whether it shows, moves or fades: none of it
//! is in any frame a capture draws. Neither the flash nor the handover
//! frame is among the elements; the login passage's baton, a trusted
//! surface too (decision 0294 point 4), is not built yet, and the block
//! that builds it (roadmap M22.16) keeps it out of [`elements`] and tests
//! that it is.
//!
//! **Refused while the session is locked or a question shows.** A capture
//! asked then is refused, and says why ([`admitted`]): never blurred, and
//! never put off until later (R22.36, M22.83). One taken before the session
//! locked hands on no picture once it has, whether or not it was unlocked
//! since, wherever the picture is handed on ([`released`], by the count of
//! the session's locks, [`Desktop::locks`]): its taker is told the session
//! locked, and nothing of the session leaves after the lock (the security
//! list's L13).
//!
//! **The flash is the compositor's, and not the caller's to skip.**
//! gnome-shell's `Flashspot` (`js/ui/screenshot.js`, main): the area taken
//! covered in white, faded out to nothing as the desktop fades what goes
//! -- over its one duration, 200 ms, on its fade's curve, libadwaita's
//! `ease` (`atomos_motion`, decision 0257), where gnome-shell's takes
//! 500 ms and its `EASE_OUT_QUAD`. gnome-shell flashes only where its caller asks
//! (`flash`); here every capture flashes, so no program takes a picture
//! the person is not shown. The flash's opacity is a pure function of the
//! time the frame will be presented, as every animation of the compositor
//! is (roadmap M22.6), counted from the first frame that draws it, as the
//! overview counts its move (both are `desktop::transition`'s): a first
//! frame that comes late still shows the flash from its start, white, and
//! where the display says it was presented late, the frame after it moves
//! on by a refresh, that lateness counted out. Captures are spaced by the flash: the
//! next is refused until the last one's flash has ended, so that each is
//! shown on its own and a caller that asks in a loop does not hold the
//! compositor's thread from its frames: gnome-shell has one capture of a
//! sender at a time and no spacing.
//!
//! **The read back never waits for the GPU on the compositor's thread**
//! (roadmap M22.81): the picture is drawn, its copy into GL's memory and a
//! fence behind it sent to the GPU, and the compositor goes on with its
//! frames; a thread of the renderer's read backs waits for the fence, and
//! once the GPU is done the loop hears it, maps the copy -- which then
//! waits for nothing -- and the caller is answered
//! ([`atomos_graphics::Readbacks`]). gnome-shell's `shell_screenshot` and
//! Mutter's screen cast in shared memory read back on the compositor's
//! thread, holding every client's frame for as long as the GPU takes.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::sync::{Arc, Mutex, PoisonError, mpsc};

use atomos_event_loop::Ping;
use atomos_graphics::{Colour, Readbacks, Rect, Renderer, Size, Ticket};
use atomos_motion::Curve;
use atomos_syscall::event::{EventfdFlags, eventfd};
use atomos_wayland::access;
use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland::protected_surface;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource as _;

use crate::desktop::{Desktop, FrameTime, Transition};
use crate::paint::{self, View};
use crate::scene::{self, Element};

/// How long a capture's flash lasts, in microseconds: the desktop's one
/// duration. The next capture waits as long.
pub const FLASH_US: i64 = atomos_motion::MICROSECONDS;

/// The fewest pixels a cast's pictures may hold whatever the outputs: a 4K
/// UHD screen's, 3840 by 2160. A cast may hold as many as the largest
/// output shows where that is more (decision 0219).
pub const LEAST_PIXEL_BUDGET: u64 = 3_840 * 2_160;

/// Why a capture was not taken.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The session is not in front of its seat: the screen is another
    /// session's, and so is what it shows.
    #[error("the session is not in front of its seat")]
    Away,
    /// The session is locked: the screen is the lock screen's.
    #[error("the session is locked")]
    Locked,
    /// The session locked since the capture was taken: nothing of the
    /// session is handed on after a lock, whether or not it was unlocked
    /// since.
    #[error("the session locked since the capture was taken")]
    LockedSince,
    /// A question of the protected dialog is shown.
    #[error("a question of the protected dialog is shown")]
    Prompting,
    /// The area asked for is empty, or not wholly on the screen.
    #[error(
        "the area of {}x{} at ({}, {}) is not wholly on the screen of {}x{}",
        area.size.width,
        area.size.height,
        area.location.x,
        area.location.y,
        screen.size.width,
        screen.size.height
    )]
    Outside {
        /// The area asked for, in the logical space.
        area: Rectangle<Logical>,
        /// The screen's area of the logical space.
        screen: Rectangle<Logical>,
    },
    /// The last capture's flash is still to show, or shows.
    #[error("a capture was taken {since_us} microseconds ago and its flash still shows")]
    TooSoon {
        /// How long ago the last capture was taken.
        since_us: i64,
    },
    /// What a cast was to show shows nothing: its window gone or never
    /// shown, its output gone, or its area empty.
    #[error("the window, output or area to cast shows nothing")]
    Unshown,
    /// The window, output or area to cast is wider or higher than a
    /// stream carries.
    #[error(
        "the window, output or area to cast is {width}x{height} pixels, more than the {most} a side a stream carries"
    )]
    Oversized {
        /// Its width, in pixels.
        width: i32,
        /// Its height, in pixels.
        height: i32,
        /// The most a side.
        most: u32,
    },
    /// The window, output or area to cast holds more pixels than a cast's
    /// pictures may: the largest output's, at the least
    /// [`LEAST_PIXEL_BUDGET`].
    #[error(
        "the window, output or area to cast is {width}x{height} pixels, more than the {most} pixels a cast's picture holds"
    )]
    TooManyPixels {
        /// Its width, in pixels.
        width: i32,
        /// Its height, in pixels.
        height: i32,
        /// The most pixels a picture.
        most: u64,
    },
    /// The renderer failed.
    #[error("the picture could not be drawn or read")]
    Graphics(#[from] atomos_graphics::Error),
}

/// What a capture asks for: the whole output or an area of it, and whether
/// the pointer is in the picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The area of the screen, in the logical space; the whole screen for
    /// `None`.
    pub area: Option<Rectangle<Logical>>,
    /// Whether the pointer is drawn into the picture.
    pub cursor: bool,
}

/// A picture taken: `width` by `height` pixels, each four bytes -- red,
/// green, blue and alpha, the DRM format `ABGR8888` -- rows from the top,
/// none padded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// Its pixels.
    pub pixels: Vec<u8>,
}

/// A capture read back: its ticket, and its picture or why it has none.
pub type Taken = (Ticket, Result<Picture, Error>);

/// Where a capture's picture goes once the GPU read it back, and what is
/// woken then: its taker's own channel, so that a taker gone -- its
/// receiver dropped -- leaves nothing kept for it.
#[derive(Debug)]
pub struct Delivery {
    /// The taker's channel.
    pub to: mpsc::Sender<Taken>,
    /// What wakes the taker's loop, where it has one.
    pub wake: Option<Ping>,
}

/// Where a stream's pictures go once the GPU read them back: the newest
/// alone, a newer one taking the place of one not yet taken, so that a
/// taker slower than the pictures drops them and never holds the
/// compositor -- and what wakes the taker.
#[derive(Debug)]
pub struct Mailbox {
    newest: Mutex<Option<Picture>>,
    wake: Wake,
}

/// What wakes a thread of its own: an eventfd its loop polls, written to
/// from any thread. Unlike the loop's [`Ping`], whose source belongs to
/// the loop it is made in, it is made before its thread is.
#[derive(Debug, Clone)]
pub struct Wake(Arc<File>);

impl Wake {
    /// A new one, not yet written.
    ///
    /// # Errors
    ///
    /// When no eventfd can be made.
    pub fn new() -> Result<Self, io::Error> {
        let counter = eventfd(0, EventfdFlags::NONBLOCK)?;
        Ok(Self(Arc::new(File::from(counter))))
    }

    /// Wakes the thread.
    pub fn wake(&self) {
        // A write fails only where the counter is at its greatest: the
        // thread is woken already.
        let _written = self.0.as_ref().write(&1_u64.to_ne_bytes());
    }

    /// Reads what woke the thread, so that it is not woken again for it.
    pub fn take(&self) {
        let mut counter = [0_u8; 8];
        // Nothing to read: nothing woke it.
        let _read = self.0.as_ref().read(&mut counter);
    }

    /// The eventfd, for the thread's loop to poll.
    #[must_use]
    pub fn file(&self) -> Arc<File> {
        Arc::clone(&self.0)
    }
}

impl Mailbox {
    /// An empty mailbox whose taker is woken by `wake`.
    #[must_use]
    pub fn new(wake: Wake) -> Self {
        Self {
            newest: Mutex::new(None),
            wake,
        }
    }

    /// Puts `picture` in, in the place of one not yet taken, and wakes the
    /// taker: whether one was replaced.
    pub fn put(&self, picture: Picture) -> bool {
        let replaced = self
            .newest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(picture)
            .is_some();
        self.wake.wake();
        replaced
    }

    /// The newest picture, taken, where one waits.
    pub fn take(&self) -> Option<Picture> {
        self.newest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// The area `asked` names on `screen`, its area of the logical space: the
/// whole screen for none, and an area only where it holds a pixel and lies
/// wholly on the screen -- gnome-shell's `_checkArea`.
///
/// # Errors
///
/// [`Error::Outside`] for an area that does not.
pub fn area(
    asked: Option<Rectangle<Logical>>,
    screen: Rectangle<Logical>,
) -> Result<Rectangle<Logical>, Error> {
    match asked {
        None => Ok(screen),
        // An empty area meets nothing.
        Some(area) if screen.intersection(area) == Some(area) => Ok(area),
        Some(area) => Err(Error::Outside { area, screen }),
    }
}

/// Whether `desktop` takes a capture asked now: never while the session is
/// locked, nor while a question of the protected dialog is shown -- the
/// lock first, where a question shows above the lock screen.
///
/// # Errors
///
/// [`Error::Locked`] or [`Error::Prompting`]: the capture is refused, and
/// says why.
pub fn admitted(desktop: &Desktop) -> Result<(), Error> {
    if desktop.is_locked() {
        Err(Error::Locked)
    } else if desktop.is_prompting() {
        Err(Error::Prompting)
    } else {
        Ok(())
    }
}

/// Whether every capture leaves `surface` out: a surface of a client of a
/// role left out of captures ([`ShellRole::is_left_out_of_captures`]), or
/// one marked protected, itself or a surface above it in its tree
/// ([`protected_surface::is_protected`]). The one predicate of what a
/// capture leaves out, which [`elements`] alone reads, of every surface it
/// draws.
#[must_use]
pub fn leaves_out(surface: &WlSurface) -> bool {
    // A surface whose client is gone, whose role nobody can tell any more,
    // is left out too: what a capture leaves out fails closed.
    surface.client().is_none_or(|client| {
        access::role_of(&client).is_some_and(ShellRole::is_left_out_of_captures)
    }) || protected_surface::is_protected(surface)
}

/// What a capture taken when the session had locked `taken_at` times
/// ([`Desktop::locks`]) may hand on now that it has locked `locks` times:
/// `taken` as it is where the session has not locked since, and
/// [`Error::LockedSince`] where it has, whatever was read back. Asked
/// wherever a picture is handed on -- by the session to its taker, and by
/// its taker to whoever asked -- so that nothing of the session leaves
/// after a lock (the security list's L13).
///
/// # Errors
///
/// `taken`'s own, and [`Error::LockedSince`].
pub fn released(
    taken: Result<Picture, Error>,
    taken_at: u64,
    locks: u64,
) -> Result<Picture, Error> {
    if taken_at == locks {
        taken
    } else {
        Err(Error::LockedSince)
    }
}

/// Whether a capture keeps `surface`: what it does not leave out.
fn kept(surface: &WlSurface) -> bool {
    !leaves_out(surface)
}

/// What a capture shows: what the screen shows, or a window and its popups
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// What the screen shows of the area taken.
    Screen,
    /// The window of this toplevel and its popups.
    Window(ObjectId),
}

/// The elements of a capture, bottom to top, as [`elements`] alone makes
/// them: what [`drawn`] draws, and nothing else, so that no capture draws
/// what [`leaves_out`] leaves out.
#[derive(Debug)]
pub struct Elements<'a>(Vec<Element<'a>>);

impl<'a> Elements<'a> {
    /// The elements, bottom to top.
    #[must_use]
    pub fn as_slice(&self) -> &[Element<'a>] {
        &self.0
    }
}

/// The elements of a capture of `desktop` on `view` -- the area taken, at
/// the picture's scale --, bottom to top: what `shown` names -- what a
/// frame shows of the windows ([`paint::windows`]), or one window and its
/// popups -- but every surface [`leaves_out`] leaves out -- each surface of
/// every tree asked -- and what is drawn for a window whose root it leaves
/// out -- its dimming, its close button, its caption --, what lies beneath
/// it showing in its place; and the pointer where `cursor` asks for it, but
/// none where its image is a surface left out, and none while the pointer
/// is the compositor's own ([`Desktop::guards_pointer`]: a question shown,
/// the session locked), when where it points is the person's alone.
/// Neither the flash nor the handover frame is among them. The one
/// function every capture draws by, a screenshot's and a cast's.
#[must_use]
pub fn elements<'a>(
    desktop: &'a Desktop,
    shown: &Shown,
    view: &View,
    cursor: bool,
) -> Elements<'a> {
    let mut elements: Vec<Element<'a>> = desktop
        .drawn_for(shown, view.area(), kept)
        .map(|drawn| paint::element(&drawn, view))
        .collect();
    if cursor
        && !desktop.guards_pointer()
        && let Some(shown) = desktop.cursor_of(view.scale, kept)
    {
        elements.push(paint::pointer(shown, desktop.pointer_position(), view));
    }
    Elements(elements)
}

/// Starts the picture of `desktop` on `view` -- the area taken, at the
/// picture's scale -- drawn by `renderer` into a framebuffer of the
/// picture's size, its [`elements`] with the pointer where `cursor` says,
/// drawn whole ([`scene::draw_whole`]), and its read back started by
/// `readbacks`, whose ticket names it until its pixels come
/// ([`Readbacks::finished`]). The buffers clients committed since the last
/// frame are read first, as a frame reads them; the next frame is then
/// asked for, and the scene finds what they changed by the textures'
/// revisions, which keep the damage the upload took.
///
/// # Errors
///
/// When the renderer cannot draw the picture or start its read back.
pub(crate) fn start(
    renderer: &mut Renderer,
    readbacks: &mut Readbacks,
    desktop: &mut Desktop,
    view: &View,
    cursor: bool,
) -> Result<Ticket, Error> {
    desktop.upload(renderer);
    desktop.redraw();
    let elements = elements(desktop, &Shown::Screen, view, cursor);
    drawn(renderer, readbacks, &elements, view.size, paint::BACKGROUND)
}

/// Draws `elements` whole on `background` into a framebuffer of `size`
/// drawn by `renderer`, and starts its read back by `readbacks`: the
/// ticket that names it until its pixels come. A capture's picture and a
/// stream's are drawn so, of what [`elements`] made alone.
///
/// # Errors
///
/// When the renderer cannot draw the picture or start its read back.
pub fn drawn(
    renderer: &mut Renderer,
    readbacks: &mut Readbacks,
    elements: &Elements<'_>,
    size: Size,
    background: Colour,
) -> Result<Ticket, Error> {
    let mut target = renderer.offscreen(size)?;
    let mut frame = renderer.frame(&mut target)?;
    scene::draw_whole(elements.as_slice(), &mut frame, size, background);
    frame.finish()?;
    // The read back takes the framebuffer: nothing draws into it again.
    Ok(readbacks.start(renderer, target, Rect::of(size))?)
}

/// A capture's flash: the area taken, covered in white that fades out to
/// nothing over [`FLASH_US`] -- a transition of its opacity from 1 to 0 on
/// the fade's curve, started as every transition of the desktop starts
/// (the module `desktop::transition`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Flash {
    area: Rectangle<Logical>,
    opacity: Transition,
}

impl Flash {
    /// The flash of `area` of the logical space, white until the first
    /// frame that draws it starts it ([`Flash::start`]).
    #[must_use]
    pub fn new(area: Rectangle<Logical>) -> Self {
        let mut opacity = Transition::resting(1.0, Curve::Fade);
        opacity.go(0.0, 0, FLASH_US);
        Self { area, opacity }
    }

    /// The area it covers.
    #[must_use]
    pub const fn area(&self) -> Rectangle<Logical> {
        self.area
    }

    /// Starts it at `frame`, by the rule every transition starts by: from
    /// the first frame that draws it, that frame's lateness counted out
    /// once it was presented late.
    pub fn start(&mut self, frame: FrameTime) {
        self.opacity.start(frame);
    }

    /// Its colour in a frame presented at `at_us`, premultiplied as the
    /// renderer blends: white whose opacity falls from 1 to 0 on the
    /// fade's curve, `1 - ease(t)` at the share `t` of its length gone;
    /// `None` once it is over.
    #[must_use]
    pub fn colour(&self, at_us: i64) -> Option<Colour> {
        if !self.opacity.is_moving(at_us) {
            return None;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an opacity from 0 to 1, which a float holds"
        )]
        let opacity = self.opacity.value(at_us) as f32;
        Some(Colour {
            red: opacity,
            green: opacity,
            blue: opacity,
            alpha: opacity,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_graphics::Colour;
    use atomos_motion::Curve;
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::time::Timespec;
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
    use proptest::prelude::*;

    use super::{
        Error, FLASH_US, Flash, LEAST_PIXEL_BUDGET, Mailbox, Picture, Wake, area, released,
    };
    use crate::desktop::{Before, FrameTime, PresentationTime};

    const SCREEN: Rectangle<Logical> = rect(0, 0, 320, 240);

    const fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    #[test]
    fn no_area_is_the_whole_screen_and_an_area_on_it_is_itself() {
        assert_eq!(area(None, SCREEN).ok(), Some(SCREEN));
        assert_eq!(
            area(Some(rect(10, 20, 30, 40)), SCREEN).ok(),
            Some(rect(10, 20, 30, 40))
        );
        assert_eq!(area(Some(SCREEN), SCREEN).ok(), Some(SCREEN));
    }

    #[test]
    fn an_area_empty_or_off_the_screen_is_refused() {
        for refused in [
            rect(0, 0, 0, 10),
            rect(0, 0, 10, 0),
            rect(0, 0, -1, 10),
            rect(-1, 0, 10, 10),
            rect(0, -1, 10, 10),
            rect(311, 0, 10, 10),
            rect(0, 231, 10, 10),
            rect(i32::MAX, 0, 1, 1),
            rect(0, 0, i32::MAX, 1),
        ] {
            assert!(
                matches!(area(Some(refused), SCREEN), Err(Error::Outside { area, .. }) if area == refused),
                "{refused:?}"
            );
        }
        assert_eq!(
            atomos_error::said(&Error::Outside {
                area: rect(-1, 0, 10, 10),
                screen: SCREEN,
            }),
            "the area of 10x10 at (-1, 0) is not wholly on the screen of 320x240"
        );
    }

    /// A frame to be presented at `at_us` after one that changed nothing.
    const fn frame(at_us: i64) -> FrameTime {
        FrameTime {
            at_us,
            before: Before::Unchanged,
        }
    }

    /// A flash of `area` its first frame, presented at `at_us`, started.
    fn started(area: Rectangle<Logical>, at_us: i64) -> Flash {
        let mut flash = Flash::new(area);
        flash.start(frame(at_us));
        flash
    }

    const WHITE: Colour = Colour {
        red: 1.0,
        green: 1.0,
        blue: 1.0,
        alpha: 1.0,
    };

    #[test]
    fn the_flash_starts_white_eases_out_and_ends() {
        // Before a frame drew it, it is white, and waits.
        assert_eq!(Flash::new(rect(1, 2, 3, 4)).colour(i64::MAX), Some(WHITE));
        let flash = started(rect(1, 2, 3, 4), 1_000);
        assert_eq!(flash.area(), rect(1, 2, 3, 4));
        let white = WHITE;
        assert_eq!(flash.colour(1_000), Some(white));
        // A frame presented before it started shows it whole.
        assert_eq!(flash.colour(0), Some(white));
        // Half way, the fade's curve has gone four fifths of its way.
        let half = flash
            .colour(1_000 + FLASH_US / 2)
            .map_or(f32::NAN, |c| c.alpha);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an opacity from 0 to 1, which a float holds"
        )]
        let faded = (1.0 - Curve::Fade.at(0.5)) as f32;
        assert!((half - faded).abs() < f32::EPSILON, "{half}");
        assert!((half - 0.197_6).abs() < 1e-3, "{half}");
        assert_eq!(
            flash.colour(1_000 + FLASH_US - 1).map(|c| c.alpha > 0.0),
            Some(true)
        );
        assert_eq!(flash.colour(1_000 + FLASH_US), None);
        assert_eq!(flash.colour(i64::MAX), None);
    }

    #[test]
    fn a_first_frame_presented_late_has_its_lateness_counted_out_of_the_flash() {
        // Requirement: decision 0257, the flash counted as the overview
        // counts its move. Technique: state transition; oracle: the fade's
        // curve from the first frame's time and its lateness.
        const REFRESH_US: i64 = 16_667;
        let mut flash = started(rect(0, 0, 1, 1), 1_000);
        // The first frame, predicted for 1 000, shown two refreshes late.
        let next = 1_000 + 3 * REFRESH_US;
        flash.start(FrameTime {
            at_us: next,
            before: Before::Presented(PresentationTime {
                predicted_us: 1_000,
                at_us: 1_000 + 2 * REFRESH_US,
            }),
        });
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_precision_loss,
            reason = "an opacity from 0 to 1, which a float holds, of spans far below 2^52"
        )]
        let after_one = (1.0 - Curve::Fade.at(REFRESH_US as f64 / FLASH_US as f64)) as f32;
        assert_eq!(flash.colour(next).map(|c| c.alpha), Some(after_one));
        // It ends its whole length after the first frame was seen.
        assert!(
            flash
                .colour(1_000 + 2 * REFRESH_US + FLASH_US - 1)
                .is_some()
        );
        assert_eq!(flash.colour(1_000 + 2 * REFRESH_US + FLASH_US), None);
    }

    /// Whether `wake`'s eventfd says it was written.
    fn woken(wake: &Wake) -> bool {
        let file = wake.file();
        let mut polled = [PollFd::new(&*file, PollFlags::IN)];
        poll(&mut polled, Some(&Timespec::from(Duration::ZERO))).expect("polled");
        polled[0].revents().contains(PollFlags::IN)
    }

    /// Verifies: REQ-COMPOSITOR-8, R22.45. Technique: state-transition.
    /// Oracle: specification -- a taker slower than the pictures finds the newest
    /// alone, and nothing holds the one who puts them in.
    #[test]
    fn a_mailbox_keeps_the_newest_picture_alone_and_wakes_its_taker() {
        let wake = Wake::new().expect("an eventfd");
        let mailbox = Mailbox::new(wake.clone());
        let picture = |value| Picture {
            width: 1,
            height: 1,
            pixels: vec![value; 4],
        };
        assert_eq!(mailbox.take(), None);
        assert!(!woken(&wake));
        assert!(!mailbox.put(picture(1)));
        assert!(woken(&wake));
        assert!(mailbox.put(picture(2)), "the older one replaced");
        wake.take();
        assert!(!woken(&wake), "read, it wakes nobody again");
        assert_eq!(mailbox.take(), Some(picture(2)));
        assert_eq!(mailbox.take(), None);
    }

    #[test]
    fn the_refusals_say_why() {
        assert_eq!(
            atomos_error::said(&Error::Away),
            "the session is not in front of its seat"
        );
        assert_eq!(
            atomos_error::said(&Error::TooSoon { since_us: 7 }),
            "a capture was taken 7 microseconds ago and its flash still shows"
        );
        assert_eq!(atomos_error::said(&Error::Locked), "the session is locked");
        assert_eq!(
            atomos_error::said(&Error::Prompting),
            "a question of the protected dialog is shown"
        );
        assert_eq!(
            atomos_error::said(&Error::LockedSince),
            "the session locked since the capture was taken"
        );
        assert_eq!(
            atomos_error::said(&Error::Unshown),
            "the window, output or area to cast shows nothing"
        );
        assert_eq!(
            atomos_error::said(&Error::Oversized {
                width: 16_385,
                height: 50,
                most: 16_384
            }),
            "the window, output or area to cast is 16385x50 pixels, more than the 16384 a side a stream carries"
        );
        assert_eq!(
            atomos_error::said(&Error::TooManyPixels {
                width: 601,
                height: 13_801,
                most: LEAST_PIXEL_BUDGET
            }),
            "the window, output or area to cast is 601x13801 pixels, more than the 8294400 pixels a cast's picture holds"
        );
    }

    /// Verifies: REQ-COMPOSITOR-7. Technique: partition. Oracle: specification.
    ///
    /// The security list's L13: nothing of the session is handed on after
    /// a lock.
    /// Partition of the locks counted since the capture was taken: none
    /// (what was read back handed on as it is, a picture or a failure), one
    /// or more, and a count that wrapped (refused, whatever was read back).
    #[test]
    fn a_picture_is_handed_on_only_where_the_session_has_not_locked_since_it_was_taken() {
        let picture = || {
            Ok(Picture {
                width: 1,
                height: 1,
                pixels: vec![1, 2, 3, 4],
            })
        };
        assert_eq!(released(picture(), 3, 3).ok(), picture().ok());
        assert!(matches!(released(Err(Error::Away), 3, 3), Err(Error::Away)));
        for (taken_at, locks) in [(3, 4), (3, 9), (u64::MAX, 0)] {
            assert!(
                matches!(
                    released(picture(), taken_at, locks),
                    Err(Error::LockedSince)
                ),
                "{taken_at} then {locks}"
            );
            assert!(matches!(
                released(Err(Error::Away), taken_at, locks),
                Err(Error::LockedSince)
            ));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_flash_only_ever_fades(start in -1_000_000_i64..1_000_000, a in 0_i64..600_000, b in 0_i64..600_000) {
            let flash = started(rect(0, 0, 1, 1), start);
            let (early, late) = (a.min(b), a.max(b));
            let opacity = |gone: i64| flash.colour(start + gone).map_or(0.0, |colour| colour.alpha);
            prop_assert!(opacity(early) >= opacity(late));
            prop_assert!((0.0..=1.0).contains(&opacity(early)));
        }
    }
}

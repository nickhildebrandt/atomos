// SPDX-License-Identifier: GPL-3.0-or-later

//! What a session draws on, as the session asks it: a screen of heads,
//! each drawn, flipped and blanked through [`Screen`], and what a frame's
//! drawing and flip said.

use std::fmt::Debug;
use std::rc::Rc;

use atomos_display_scale::Scale;
use atomos_event_loop::LoopHandle;
use atomos_graphics::Renderer;
use atomos_journal::Said;
use atomos_monotonic::Now;
use atomos_syscall::sync_file;
use atomos_syscall_process::Errno;
use atomos_wayland_server::ObjectId;

use super::{Error, Session};
use crate::compose::Check;
use crate::desktop::Desktop;
use crate::paint::View;
use crate::scene::Painted;
use crate::time::microseconds;

/// A page flip completed: when, in microseconds of `CLOCK_MONOTONIC`, and
/// the output's vertical retrace counter at it, as the kernel's event says,
/// and when the frame's drawing finished, as its buffer's fences say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flip {
    /// When the frame turned into light.
    pub time_us: i64,
    /// The output's vertical retrace counter at that time.
    pub sequence: u64,
    /// What the fences of the frame's buffer said once it was shown.
    pub drawing: Drawing,
}

/// What the fences of a frame's buffer -- its writers', the GPU drawing
/// it -- said once its page flip completed: when the drawing finished,
/// which the frame clock counts in an update's duration as Mutter counts
/// the time its frame's fence signalled (`kms_ready_time_us`). A display
/// waits for those fences before it latches the buffer, so a frame whose
/// drawing ends after the vertical blank it was meant for is shown a
/// refresh later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drawing {
    /// Nothing says: the buffer could not be shared or its fences not
    /// asked, and its drawing is taken to have ended when its commit was
    /// made. (A buffer no device wrote -- the processor drew it -- has the
    /// kernel's stub fence, signalled for good: [`Drawing::Finished`] at a
    /// time before its commit.)
    Unknown,
    /// Finished at this time, in microseconds of `CLOCK_MONOTONIC`.
    Finished(i64),
    /// Not finished when it was shown, or finished only after: the device
    /// showed the buffer without waiting for its fences, and may have
    /// shown it half drawn.
    Unfinished,
    /// The GPU failed it -- its driver reset a GPU that hung, or cancelled
    /// the work -- with this error number: what it shows is undefined.
    Failed(Errno),
}

impl Drawing {
    /// What a sync file of the buffer's fences said, or the error of its
    /// asking ([`atomos_syscall::sync_file::state`]): one that cannot be
    /// asked says nothing.
    #[must_use]
    pub fn of_fences(state: Result<sync_file::State, Errno>) -> Self {
        match state {
            // Microseconds of a `u64` of nanoseconds always fit an `i64`.
            Ok(sync_file::State::Signalled { at_ns }) => {
                Self::Finished(i64::try_from(at_ns / 1000).unwrap_or(i64::MAX))
            }
            Ok(sync_file::State::Pending) => Self::Unfinished,
            Ok(sync_file::State::Failed(error)) => Self::Failed(error),
            Err(_) => Self::Unknown,
        }
    }
}

/// How long a frame drawn may wait for its page flip before the session
/// says so, in microseconds: sixty refreshes at 60 Hz. A GPU whose work
/// never ends holds its head's frame until its driver resets it -- i915's
/// heartbeat in a few seconds, the GPU scheduler's job timeout in ten --,
/// and nothing more is drawn on the head meanwhile; the frame clock's
/// estimate is bounded apart from it, by three refreshes.
pub const FLIP_OVERDUE_US: i64 = 1_000_000;

/// One monitor of a screen, as the session shows it: an output to
/// clients, a frame clock of its own, an area of the desktop.
#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    /// Its name, unique among the screen's heads: the connector's, `eDP-1`,
    /// or `HEADLESS-1`.
    pub name: String,
    /// What it is, for a person: `Built-in display`, a monitor's name.
    pub description: String,
    /// Its maker.
    pub make: String,
    /// Its model.
    pub model: String,
    /// Its size in millimetres, nought where unknown.
    pub size_millimetres: (u32, u32),
    /// The size of its mode, in pixels.
    pub size: atomos_graphics::Size,
    /// Its refresh rate, in millihertz.
    pub refresh_millihertz: u32,
    /// How long its vertical blank lasts, in microseconds: the frame
    /// clock's deadlines end where it begins. 0 where there is none.
    pub vblank_duration_us: i64,
    /// The scale it shows the logical space at (`atomos_monitor`): its
    /// area of the space is its mode at this scale, and every client on it
    /// is told it.
    pub scale: Scale,
    /// The screen's number for it: the same for as long as the screen
    /// goes on showing it, a new one where it was set anew. The session
    /// keeps a head's clock and its frames on their way only while its
    /// number stays.
    pub serial: u64,
    /// Its CRTC's index, as DRM's events name the output a blank or a flip
    /// is of; a screen without CRTCs gives its heads their places. A
    /// frame's record names its head by it ([`crate::frame_record`]).
    pub crtc: u32,
    /// The DRM device whose GPU draws it, where one does: a frame's record
    /// reads its clock ([`crate::frame_record::Clocks`]).
    pub device: Option<crate::logind::DeviceNumber>,
}

/// What a session draws on: the headless screen
/// ([`crate::headless::Headless`]) or a DRM device's monitors
/// ([`crate::kms::Kms`]), each a [`Head`] the session gives a frame clock.
pub trait Screen: Debug {
    /// Now on the clock the screen's frames count in, in microseconds
    /// ([`crate::time`]): when one was drawn, and at which vertical blank
    /// it is shown. The session reads the time of a frame from it alone.
    ///
    /// # Errors
    ///
    /// Where the clock cannot be read.
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.clock().monotonic().map(microseconds)
    }

    /// That clock, shared: what the session reads the time of a frame by
    /// ([`Screen::now_us`]), and the desktop times its reads of the
    /// clients' buffers by, within the frame it draws
    /// ([`Desktop::time_reads_by`]).
    fn clock(&self) -> Rc<dyn Now>;

    /// The heads, in the order the desktop lays them out from the left:
    /// the first is the primary, which answers the clients' frame
    /// callbacks. Never none.
    fn heads(&self) -> Vec<Head>;

    /// The renderer it draws with: what a capture draws its picture with
    /// too ([`Session::capture`]).
    fn renderer(&mut self) -> &mut Renderer;

    /// Where the hardware it draws on says what holds it back, which the
    /// frame record asks as a drop begins
    /// ([`crate::frame_record::Hardware`]): a DRM device's machine and
    /// card; none for a screen of no hardware.
    fn hardware(&self) -> Option<crate::frame_record::Hardware> {
        None
    }

    /// Draws what of `desktop` changed on `view` -- the head's area of the
    /// logical space at its scale -- since the
    /// frame the buffer of the head at `head` holds, whose refresh lasts
    /// `interval_us`, and hands it to the display for the vertical blank
    /// `presentation_us` its frame clock drew it for, where it names one:
    /// the frame is shown at that blank, or later where it was drawn too
    /// late for it, and never before (roadmap M22.358) -- a display that
    /// takes a frame for its next blank is given it only once that blank
    /// is the one it aims at ([`Screen::commit_held`]). A frame that changed
    /// nothing on the head is neither drawn nor handed on (rules R22.29).
    ///
    /// # Errors
    ///
    /// [`Error::Away`] when the device is another session's now, which
    /// drops the frame; any other when the renderer or the device fails.
    fn render(
        &mut self,
        head: usize,
        desktop: &mut Desktop,
        view: &View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, Error>;

    /// What the last frame drawn on the head at `head` drew.
    fn painted(&self, head: usize) -> Painted {
        let _ = head;
        Painted::default()
    }

    /// The surface of the client's buffer the last frame of the head at
    /// `head` shows as it is -- scanned out, never copied --, where it
    /// shows one: whose presentation feedback says so (`zero_copy`). None
    /// on a screen that scans nothing out.
    fn scanned_out(&self, head: usize) -> Option<ObjectId> {
        let _ = head;
        None
    }

    /// Whether the head at `head` cannot take a frame now: one waits for
    /// its flip, or the screen is away or off ([`Screen::blank`]).
    fn is_busy(&self, head: usize) -> bool {
        let _ = head;
        false
    }

    /// The flips completed since the last call, each by its head's place.
    ///
    /// # Errors
    ///
    /// When the device's events cannot be read.
    fn flips(&mut self) -> Result<Vec<(usize, Flip)>, Error> {
        Ok(Vec::new())
    }

    /// The session left the front (`false`) or came back to it: the screen
    /// draws nothing while it is away, and a screen on a device another
    /// session's compositor may read lets go of everything that held the
    /// session's picture as it leaves (decision 0293, rule 3). A screen of
    /// no seat is always in front.
    fn set_active(&mut self, active: bool) {
        let _ = active;
    }

    /// The screen locks: the frames from now on are drawn into buffers
    /// that never held the session's picture, and the ones that did are let
    /// go as the frames drawn locked replace them (decision 0293, rule 4),
    /// the pointer's buffers on its cursor planes among them, which keep
    /// where the pointer is. A screen whose buffers no other process can
    /// reach has nothing to renew.
    fn renew(&mut self) {}

    /// Draws every head whole at its next frame: what their buffers hold is
    /// not what the last frames drew -- the session in front meanwhile
    /// drew there -- or is to be measured drawn whole.
    fn invalidate(&mut self) {}

    /// Switches the check of every frame drawn on or off
    /// ([`crate::compose`]).
    fn set_checking(&mut self, on: bool) {
        let _ = on;
    }

    /// What the check found of the last frame drawn on the head at
    /// `head`.
    fn check(&self, head: usize) -> Check {
        let _ = head;
        Check::Off
    }

    /// Reads what says a monitor was plugged: whether one may have been,
    /// and the monitors are to be read again.
    fn read_hot_plugs(&mut self) -> bool {
        false
    }

    /// Reads the monitors again, after a hot plug: whether the heads
    /// changed, and the session must lay them out anew.
    ///
    /// # Errors
    ///
    /// When the device cannot be read or a mode cannot be set.
    fn rescan(&mut self) -> Result<bool, Error> {
        Ok(false)
    }

    /// The lines the screen said since the last call, taken.
    fn take_said(&mut self) -> Vec<Said> {
        Vec::new()
    }

    /// Every monitor turned off for want of input: until
    /// [`Screen::unblank`] nothing is drawn, and [`Screen::is_busy`] says
    /// so of every head.
    ///
    /// # Errors
    ///
    /// When the device refuses to turn them off; [`Error::Away`] when it is
    /// another session's now.
    fn blank(&mut self) -> Result<(), Error>;

    /// Every monitor turned on again: the next frames draw them whole.
    fn unblank(&mut self);
    /// Shows the pointer's image of `desktop` on the cursor planes of the
    /// heads showing `views` (in the order of [`Screen::heads`]), each at
    /// its view's scale, moved by an input at `input_us` where one moved
    /// it: for each head, whether its plane shows it, so that its frames do
    /// not draw it. A screen without them shows it in the frames.
    fn place_cursor(
        &mut self,
        desktop: &mut Desktop,
        views: &[View],
        input_us: Option<i64>,
    ) -> Vec<bool> {
        let _ = (desktop, input_us);
        vec![false; views.len()]
    }

    /// When the screen next commits something at a time of its own, in
    /// microseconds: a frame held for the blank it was drawn for
    /// ([`Screen::commit_held`]), or a cursor plane's move waiting for its
    /// point before the blank that latches it ([`Screen::commit_cursors`]).
    fn commit_deadline(&self) -> Option<i64> {
        None
    }

    /// Commits the frame the head at `head` holds for the blank it was
    /// drawn for where its point has come at `now_us`, carrying the head's
    /// pointer: committed then, it is latched at that blank, not before.
    ///
    /// # Errors
    ///
    /// [`Error::Away`] when the device is another session's now, which
    /// drops the frame; any other when the device refuses it.
    fn commit_held(&mut self, head: usize, now_us: i64) -> Result<(), Error> {
        let _ = (head, now_us);
        Ok(())
    }

    /// Commits the cursor planes whose moves' time has come at `now_us`,
    /// leaving each to its head's next frame where that is ready at
    /// `frames` -- by the head's place -- before the blank that latches
    /// the move: whether the planes still show the pointer, which a device
    /// that refused them no longer does.
    ///
    /// # Errors
    ///
    /// [`Error::Away`] when the device is another session's now.
    fn commit_cursors(&mut self, now_us: i64, frames: &[Option<i64>]) -> Result<bool, Error> {
        let _ = (now_us, frames);
        Ok(false)
    }

    /// The pointer's moves shown on its plane since the last call, each
    /// from its input to its commit and to the screen -- the first pixel
    /// after the blank that latched it --, in microseconds.
    fn take_cursor_measures(&mut self) -> Vec<(i64, i64)> {
        Vec::new()
    }

    /// The pointer's moves committed alone on its plane since the last
    /// call after they were left to a frame that did not take them --
    /// one that drew nothing, or came too late (decision 0289, amended
    /// 2026-12-28) --: each one's head and its lead to the latch it was
    /// committed for, in microseconds.
    fn take_cursor_leads(&mut self) -> Vec<(usize, i64)> {
        Vec::new()
    }

    /// Whether the frame drawn last on the head at `head` set the
    /// display's mode before it was committed -- the first frame of a
    /// configuration --, so that its time is the mode set's as much as its
    /// own and no measure of a frame's (D-7): asked once a frame.
    fn take_mode_set(&mut self, _head: usize) -> bool {
        false
    }

    /// Whether the screen gave up heads of its own since the last call --
    /// a configuration the device refused, shown without them -- and the
    /// session must lay them out anew.
    fn take_heads_changed(&mut self) -> bool {
        false
    }

    /// The heads, by their indices, whose colours the screen came to map
    /// another way than the frames it shows were drawn by -- at a mode set
    /// -- since the last call: each is to be drawn whole at its next frame,
    /// which the session asks for though nothing on it changed.
    fn take_recoloured(&mut self) -> Vec<usize> {
        Vec::new()
    }

    /// Leaves the frame on the screen there past the compositor's end, for
    /// the screen's next holder to take over (decision 0294): asked once, as
    /// the session stops, and only while that frame is the handover frame
    /// alone. A screen whose frames are nobody else's to take over leaves
    /// nothing.
    ///
    /// # Errors
    ///
    /// When the device refuses to leave it.
    fn leave_shown(&mut self) -> Result<(), Error> {
        Ok(())
    }

    /// Adds the screen's own sources to the session's loop: the device
    /// whose readiness says a flip completed, and what says a monitor was
    /// plugged, where there are.
    ///
    /// # Errors
    ///
    /// When a source cannot be added.
    fn register<T: Screen + 'static>(&self, handle: &LoopHandle<Session<T>>) -> Result<(), Error> {
        let _ = handle;
        Ok(())
    }
}

/// What became of a frame a screen was asked to draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rendered {
    /// Drawn, and shown at this time, in microseconds of `CLOCK_MONOTONIC`.
    Shown(i64),
    /// Drawn and handed to the display: a page flip will say when it is
    /// shown ([`Screen::flips`]).
    Flipping,
    /// Nothing on the output changed: nothing was drawn or handed on, and
    /// what is shown stays.
    Unchanged,
}

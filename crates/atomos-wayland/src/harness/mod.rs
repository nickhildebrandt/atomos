// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A reference compositor and a wire driver, for the fuzz targets that
//! drive each protocol of this crate from a client's side (§7: every parser
//! boundary), and for the pair tests of other crates whose clients meet a
//! compositor -- atomos-notifications' `tests/activation.rs`, which relies
//! on [`Harness`] granting an activation token for its latest serial, the
//! press the token was asked for, and activating the surface it is handed
//! back with. Compiled only with the `reference` feature, the reference
//! compositor, a development dependency there, and the wire driver only
//! with `harness`, the fuzz targets' alone; no program has either.
//!
//! - [`Harness`] is a compositor state that serves every protocol of the
//!   crate and answers as a compositor would: it configures what asks to
//!   be configured, presents what was committed, grants what may be
//!   granted. What it does is driven by [`Harness::act`], so that a fuzz
//!   input reaches the states a real compositor's answers open.
//! - [`Driver`](wire::Driver) speaks to it over a socket pair as a client
//!   whose messages are read from the fuzz input: each request well framed,
//!   on an object the client holds, with arguments of its signature's
//!   types but of any value -- so that the input reaches the handlers
//!   rather than the backend's refusal of a malformed frame, which the
//!   backend's own parser answers.
//!
//! The oracle is the compositor's: whatever a client sends, a dispatch
//! ends in the request served or the client ended with a protocol error,
//! never in a panic, and a second client of the same display is still
//! served.

mod lock;
#[cfg(feature = "harness")]
pub mod wire;

use std::sync::Arc;

use atomos_display_scale::Scale;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, ClientId, Descriptors, DisplayHandle, Resource};

use crate::activation::{ActivationHandler, ActivationState, TokenData};
use crate::clipboard_history::ClipboardHistoryState;
use crate::compositor::{CompositorHandler, CompositorState};
use crate::data_control::DataControlState;
use crate::data_device::{DataDeviceHandler, DataDeviceState};
use crate::dialog::DialogState;
use crate::geometry::{Point, Size, Transform};
use crate::motion::{MotionHandler, MotionState, Running};
use crate::output::{Identity, Mode, Output, State};
use crate::primary_selection::PrimarySelectionState;
use crate::protected_surface::{ProtectedSurfaceHandler, ProtectedSurfaceState};
use crate::retained::{Retained, RetainedHandler};
use crate::seat::{
    CursorImage, Gesture, GestureUpdate, Hold, KeymapFile, PointerConstraintsState,
    PointerGesturesState, RelativeMotion, RelativePointerState, Repeat, SeatHandler, SeatState,
};
use crate::security_context::{SecurityContext, SecurityContextState};
use crate::selection::SelectionHandler;
use crate::serial::{Serial, SerialCounter};
use crate::session_lock::SessionLockState;
use crate::session_management::{SessionManagementHandler, SessionManagementState};
use crate::shm::ShmState;
use crate::toplevel_tag::ToplevelTagState;
use crate::xdg::{PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState};

/// What the compositor does between two of the client's requests, chosen
/// by the input: each opens states a client alone cannot reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Every window, popup and role surface that waits for a configure is
    /// sent one.
    Configure,
    /// A frame is shown: every content update whose time has come for it
    /// is applied, every surface's frame callbacks and presentation
    /// feedback are answered, and then every fifo barrier is cleared and
    /// what waited for it applied.
    Present,
    /// Every popup is dismissed and every window asked to close.
    Dismiss,
    /// The last surface made is given the keyboard and the pointer.
    Focus,
    /// The keyboard and the pointer leave every surface, and the drag
    /// going on, if one does, is over none.
    Unfocus,
    /// The drag going on, if one does, is moved over the last surface
    /// made, a pixel further each time: a motion, or an enter where it was
    /// over another or none.
    DragOver,
    /// The drag going on, if one does, is dropped where it is: the last
    /// button let go.
    Drop,
    /// The drag going on, if one does, is cancelled: the session leaves
    /// the front of its seat.
    CancelDrag,
    /// The field with the focus turns sensitive, or plain again: a
    /// selection set while it is sensitive is marked, as one copied from a
    /// password's field is (decision 0303, item 7).
    Sensitive,
    /// A touchpad's gesture moves on a step: a swipe, a pinch and a hold
    /// in turn begin, are updated where they have updates, and end --
    /// cancelled every other time --, one step each time, to the surface
    /// with the pointer's focus, if one has it.
    Gesture,
    /// A device moves the pointer a step over the surface with its focus:
    /// told to its client as relative motion, and as motion where no lock
    /// holds the pointer, held to a confinement's region where one does.
    Motion,
}

impl Act {
    /// Every act, in the order the input's byte picks them by.
    pub const ALL: [Self; 11] = [
        Self::Configure,
        Self::Present,
        Self::Dismiss,
        Self::Focus,
        Self::Unfocus,
        Self::DragOver,
        Self::Drop,
        Self::CancelDrag,
        Self::Sensitive,
        Self::Gesture,
        Self::Motion,
    ];
}

/// The reference compositor: every protocol of the crate served, every
/// object it is told of kept.
#[derive(Debug)]
pub struct Harness {
    /// `wl_compositor` and `wl_subcompositor`.
    pub compositor: CompositorState,
    /// `wl_shm`.
    pub shm: ShmState,
    /// The descriptors its clients have it keep, counted.
    pub descriptors: Descriptors,
    /// The bytes of what its clients say that it keeps, counted.
    pub retained: Retained,
    /// xdg-shell.
    pub xdg: XdgShellState,
    /// `wl_data_device_manager`.
    pub data_device: DataDeviceState,
    /// `zwp_primary_selection_device_manager_v1`.
    pub primary_selection: PrimarySelectionState,
    /// `ext_data_control_manager_v1`, the clipboard history's.
    pub data_control: DataControlState,
    /// `atomos_clipboard_history_v1`, the clipboard history's own.
    pub clipboard_history: ClipboardHistoryState,
    /// The one output.
    pub output: Output,
    /// `seat0`.
    pub seat: SeatState,
    /// The session lock.
    pub session_lock: SessionLockState,
    /// Security contexts.
    pub security_context: SecurityContextState,
    /// Each security context committed, kept accepting.
    pub contexts: Vec<SecurityContext>,
    /// The compositor's one counter of serials: its latest is what a
    /// client's request naming "the last serial" names.
    pub serials: Arc<SerialCounter>,
    /// Each surface made, oldest first.
    pub surfaces: Vec<WlSurface>,
    /// Each window made.
    pub toplevels: Vec<ToplevelSurface>,
    /// Each popup made.
    pub popups: Vec<PopupSurface>,
    /// xdg-activation, and the tokens held.
    pub activation: ActivationState,
    /// The compositor's monotonic clock, in microseconds: a frame's length
    /// on at each frame shown.
    pub now_us: i64,
    /// How often a drag was moved over a surface: where the next
    /// [`Act::DragOver`] puts it.
    pub drag_moves: u32,
    /// Whether the field with the focus is sensitive -- a password's --:
    /// what [`Act::Sensitive`] turns.
    pub sensitive_field: bool,
    /// How many reads of a copied secret were withheld, before any act of
    /// the person's reached their reader: the harness keeps no journal.
    pub secrets_withheld: u32,
    /// How many steps of gestures were made: which the next
    /// [`Act::Gesture`] makes.
    pub gesture_steps: u32,
    /// How many pointer motions were made: how far the next
    /// [`Act::Motion`] moves.
    pub pointer_motions: u32,
    /// Where on the surface with the pointer's focus the pointer is, as
    /// the harness put it.
    pub pointer_at: (f64, f64),
    /// Each surface told paced, its content updates waiting or its fifo
    /// barrier standing, until a frame finds it neither.
    pub paced: Vec<WlSurface>,
    /// `xdg_toplevel_tag_manager_v1`.
    pub toplevel_tag: ToplevelTagState,
    /// xdg-session-management's sessions in use.
    pub sessions: SessionManagementState,
    /// The sessions it keeps, by their ids: every session it made and
    /// nobody removed, so that a client that asks for one again is
    /// restored.
    pub sessions_kept: Vec<String>,
    /// How many sessions it made: the next one's number. It never goes
    /// back, so that no id is made twice -- a count of the sessions kept
    /// would, once one before the latest was removed (the fuzz target
    /// `drive_session_management`, 2026-12-29).
    pub sessions_made: u64,
    /// `atomos_motion_manager_v1`.
    pub motion: MotionState,
    /// Each motion a commit applied that has not ended, a surface's last.
    pub motions: Vec<(WlSurface, Running)>,
    /// `atomos_protected_surface_manager_v1`.
    pub protection: ProtectedSurfaceState,
    /// How many marks of a surface as protected were granted.
    pub protections_granted: u64,
    /// How many marks of a surface as protected were refused.
    pub protections_refused: u64,
    /// `xdg_wm_dialog_v1`.
    pub dialog: DialogState,
    /// The windows modal, as the compositor was told of each change
    /// (`modal_changed`): the fuzz target holds it to what each window
    /// says.
    pub modal: Vec<WlSurface>,
}

/// The keymap of the harness's seat: a text no client compiles.
const KEYMAP: &str = "xkb_keymap { the harness's };";

impl Harness {
    /// The compositor, its globals made on `handle`.
    ///
    /// # Errors
    ///
    /// Where the seat's keymap cannot be put in a sealed file: memory the
    /// kernel refuses, which no input changes.
    pub fn new(handle: &DisplayHandle) -> Result<Self, std::io::Error> {
        let serials = Arc::new(SerialCounter::new());
        let output = Output::new(
            Identity {
                name: const { WireString::literal("HARNESS-1") },
                description: const { WireString::literal("the harness's screen") },
                make: const { WireString::literal("atomos") },
                model: const { WireString::literal("harness") },
                size_millimetres: Size::new(300, 200),
            },
            State {
                mode: Mode {
                    size: Size::new(1280, 800),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: Scale::ONE,
                location: Point::new(0, 0),
            },
        );
        let _ = output.create_global::<Self>(handle);
        // The protocols the compositor is told nothing by: globals alone.
        let _ = crate::presentation::PresentationState::new::<Self>(handle);
        let _ = crate::viewporter::ViewporterState::new::<Self>(handle);
        let _ = crate::fractional_scale::FractionalScaleState::new::<Self>(handle);
        let _ = crate::single_pixel_buffer::SinglePixelBufferState::new::<Self>(handle);
        let _ = crate::alpha_modifier::AlphaModifierState::new::<Self>(handle);
        let seat = SeatState::new::<Self>(
            handle,
            const { WireString::literal("seat0") },
            KeymapFile::new(KEYMAP)?,
            Repeat {
                rate: 33,
                delay: 500,
            },
            serials.clone(),
        );
        let _ = PointerGesturesState::new::<Self>(handle, &seat);
        let _ = PointerConstraintsState::new::<Self>(handle, &seat);
        let _ = RelativePointerState::new::<Self>(handle, &seat);
        let _ = crate::fifo::FifoState::new::<Self>(handle);
        let _ = crate::commit_timing::CommitTimingState::new::<Self>(handle);
        let _ = crate::tearing_control::TearingControlState::new::<Self>(handle);
        let _ = SessionManagementState::global::<Self>(handle);
        Ok(Self {
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            descriptors: handle.descriptors(),
            retained: Retained::new(),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            primary_selection: PrimarySelectionState::new::<Self>(handle),
            session_lock: SessionLockState::new::<Self>(handle, serials.clone()),
            security_context: SecurityContextState::new::<Self>(handle),
            contexts: Vec::new(),
            seat,
            output,
            serials,
            surfaces: Vec::new(),
            toplevels: Vec::new(),
            popups: Vec::new(),
            activation: ActivationState::new::<Self>(handle),
            now_us: 0,
            drag_moves: 0,
            sensitive_field: false,
            secrets_withheld: 0,
            gesture_steps: 0,
            pointer_motions: 0,
            pointer_at: (1.0, 1.0),
            paced: Vec::new(),
            toplevel_tag: ToplevelTagState::new::<Self>(handle),
            sessions: SessionManagementState::default(),
            sessions_kept: Vec::new(),
            sessions_made: 0,
            // Made last, so that the names of the globals before them stay.
            data_control: DataControlState::new::<Self>(handle),
            clipboard_history: ClipboardHistoryState::new::<Self>(handle),
            motion: MotionState::new::<Self>(handle),
            motions: Vec::new(),
            protection: ProtectedSurfaceState::new::<Self>(handle),
            protections_granted: 0,
            protections_refused: 0,
            dialog: DialogState::new::<Self>(handle),
            modal: Vec::new(),
        })
    }

    /// The compositor does `act`.
    pub fn act(&mut self, act: Act) {
        match act {
            Act::Configure => {
                self.configure();
                self.configure_lock();
            }
            Act::Present => {
                self.present();
                self.present_lock();
            }
            Act::Dismiss => {
                for popup in &self.popups {
                    popup.send_popup_done();
                }
                for toplevel in &self.toplevels {
                    toplevel.send_close();
                }
            }
            Act::Focus => {
                if let Some(surface) = self.surfaces.iter().rev().find(|s| s.is_alive()) {
                    self.seat.set_keyboard_focus(Some(surface));
                    self.pointer_at = (1.0, 1.0);
                    self.seat.set_pointer_focus(Some((surface, 1.0, 1.0)), 0);
                }
            }
            Act::Unfocus => {
                self.seat.set_keyboard_focus(None);
                self.seat.set_pointer_focus(None, 0);
                self.seat.drag_to(None, 0);
            }
            Act::DragOver => {
                if let Some(surface) = self.surfaces.iter().rev().find(|s| s.is_alive()) {
                    self.drag_moves = self.drag_moves.wrapping_add(1);
                    let at = f64::from(self.drag_moves % 64);
                    self.seat.drag_to(Some((surface, at, at)), self.drag_moves);
                }
            }
            Act::Drop => {
                let _dropped = self.seat.drop_drag();
            }
            Act::CancelDrag => self.seat.cancel_drag(),
            Act::Sensitive => self.sensitive_field = !self.sensitive_field,
            Act::Gesture => self.gesture_step(),
            Act::Motion => self.motion(),
        }
    }

    /// The motion [`Act::Motion`] makes: a step of up to three pixels each
    /// way, changing with each, as the compositor makes it of a device's --
    /// the pointer left where a lock holds it and held to a confinement's
    /// region --, and told as relative motion.
    fn motion(&mut self) {
        let step = self.pointer_motions;
        self.pointer_motions = step.wrapping_add(1);
        let (dx, dy) = (f64::from(step % 7) - 3.0, f64::from(step % 5) - 2.0);
        self.seat.relative_motion(RelativeMotion {
            time_us: u64::from(step) * 1000,
            dx,
            dy,
            dx_unaccelerated: dx,
            dy_unaccelerated: dy,
        });
        if self.seat.pointer_hold() != Hold::Locked {
            let (moved_x, moved_y) = self.seat.confined_motion(dx, dy);
            self.pointer_at = (self.pointer_at.0 + moved_x, self.pointer_at.1 + moved_y);
            self.seat
                .pointer_motion(step, self.pointer_at.0, self.pointer_at.1);
        }
        self.seat.relative_motion_end();
    }

    /// The next step of the gestures [`Act::Gesture`] makes: of every
    /// eight, a swipe's begin, update and end, a pinch's begin, update and
    /// end, and a hold's begin and end, each end cancelled every other
    /// round.
    fn gesture_step(&mut self) {
        let step = self.gesture_steps;
        self.gesture_steps = step.wrapping_add(1);
        let cancelled = (step / 8) % 2 == 1;
        let update = f64::from(step % 64);
        match step % 8 {
            0 => self.seat.gesture_begin(Gesture::Swipe, step, 3),
            1 => self.seat.gesture_update(
                step,
                GestureUpdate::Swipe {
                    dx: update,
                    dy: -update,
                },
            ),
            3 => self.seat.gesture_begin(Gesture::Pinch, step, 2),
            4 => self.seat.gesture_update(
                step,
                GestureUpdate::Pinch {
                    dx: update,
                    dy: update,
                    scale: 1.0 + update / 32.0,
                    rotation: -update,
                },
            ),
            6 => self.seat.gesture_begin(Gesture::Hold, step, 2),
            _ => self.seat.gesture_end(step, cancelled),
        }
    }

    /// Every window and popup not yet configured, configured; a window
    /// named in a session to be restored told so first, as a compositor
    /// that keeps its layout tells it.
    fn configure(&mut self) {
        self.toplevels.retain(ToplevelSurface::is_alive);
        self.popups.retain(PopupSurface::is_alive);
        for toplevel in &self.toplevels {
            toplevel.tell_restored();
            let _serial = toplevel.send_configure();
        }
        for popup in &self.popups {
            let _serial = popup.send_configure();
        }
        // Each configure moves every surface to the next of three scales.
        for surface in &self.surfaces {
            let next = match crate::fractional_scale::preferred_scale(surface).map(Scale::in_120ths)
            {
                Some(120) => 150,
                Some(150) => 240,
                _ => 120,
            };
            crate::fractional_scale::set_preferred_scale(
                surface,
                Scale::from_120ths(next).unwrap_or(Scale::ONE),
            );
        }
    }

    /// A frame shown: a copied secret whose time is up unset, as a
    /// compositor's loop unsets it; each motion that ends told it ended, as
    /// though its end had come, what waited for its time applied, each live
    /// surface's callbacks answered, then every barrier cleared after the
    /// frame latched it and what waited for one applied.
    fn present(&mut self) {
        self.now_us = self.now_us.saturating_add(16_667);
        let now_us = self.now_us;
        let _ended = self.seat.end_secrets(now_us);
        self.motions.retain(|(_, running)| {
            if running.request.motion.ends_us().is_none() {
                return running.object.is_alive();
            }
            crate::motion::done(&running.object, now_us);
            false
        });
        self.surfaces.retain(Resource::is_alive);
        let presented = self.monotonic();
        for surface in self.paced.clone() {
            crate::compositor::release(&surface, presented, self);
        }
        for surface in &self.surfaces {
            let (callbacks, feedback) = crate::compositor::with_state(surface, |state| {
                state.buffer = None;
                (
                    std::mem::take(&mut state.frame_callbacks),
                    std::mem::take(&mut state.presentation_feedback),
                )
            })
            .unwrap_or_default();
            for callback in callbacks {
                callback.done(0);
            }
            let now = u64::try_from(self.now_us).unwrap_or_default();
            crate::presentation::presented(
                feedback,
                Some(&self.output),
                &crate::presentation::Presented {
                    time: std::time::Duration::from_micros(now),
                    refresh: crate::presentation::Refresh::Fixed(16_666_667),
                    sequence: now / 16_667,
                    flags: atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::Kind::VSYNC,
                },
            );
        }
        for surface in std::mem::take(&mut self.paced) {
            let _stood = crate::compositor::clear_barrier(&surface);
            let waiting = crate::compositor::release(&surface, presented, self);
            if surface.is_alive() && waiting.updates > 0 {
                self.paced(&surface);
            }
        }
    }

    /// The compositor's clock, as a time on `CLOCK_MONOTONIC`.
    fn monotonic(&self) -> std::time::Duration {
        std::time::Duration::from_micros(u64::try_from(self.now_us).unwrap_or_default())
    }
}

impl CompositorHandler for Harness {
    fn new_surface(&mut self, surface: &WlSurface) {
        self.surfaces.push(surface.clone());
    }

    fn commit(&mut self, surface: &WlSurface) {
        // A buffer applied is the compositor's to read and let go of, with
        // its commit's release callbacks.
        let taken = crate::compositor::with_state(surface, |state| {
            (
                state.buffer.take(),
                std::mem::take(&mut state.release_callbacks),
            )
        });
        if let Some((Some(crate::compositor::BufferAssignment::New(held)), releases)) = taken {
            crate::compositor::Attached::new(held, releases).release();
        }
        // A motion applied runs instead of the surface's last, where its
        // object still lives.
        let applied = crate::compositor::with_state(surface, |state| state.motion.take()).flatten();
        if let Some(running) = applied.filter(|running| running.object.is_alive()) {
            self.motions.retain(|(of, _)| of != surface);
            self.motions.push((surface.clone(), running));
        }
    }

    /// Now is the harness's clock, and every surface is shown.
    fn pace(&self, _surface: &WlSurface) -> crate::compositor::Pace {
        crate::compositor::Pace {
            now: self.monotonic(),
            shown: true,
        }
    }

    fn paced(&mut self, surface: &WlSurface) {
        if !self.paced.contains(surface) {
            self.paced.push(surface.clone());
        }
    }
}

impl ProtectedSurfaceHandler for Harness {
    /// A password's field, enabled, wherever the field with the focus is
    /// sensitive ([`Act::Sensitive`]): the harness has one client.
    fn field_on(&self, _surface: &WlSurface) -> Option<crate::text_input::TextState> {
        self.sensitive_field
            .then(|| crate::text_input::TextState {
                enabled: true,
                purpose: atomos_wayland_server::protocol::WEnum::Value(
                    atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ContentPurpose::Password,
                ),
                ..crate::text_input::TextState::default()
            })
    }

    fn mark_granted(
        &mut self,
        _client: &Client,
        _surface: &WlSurface,
        _ground: crate::protected_surface::Ground,
    ) {
        self.protections_granted += 1;
    }

    fn mark_refused(&mut self, _client: &Client, _surface: &WlSurface) {
        self.protections_refused += 1;
    }
}

impl MotionHandler for Harness {
    fn motion_state(&mut self) -> &mut MotionState {
        &mut self.motion
    }

    fn motion_stopped(&mut self, surface: &WlSurface) {
        self.motions.retain(|(of, _)| of != surface);
    }
}

impl XdgShellHandler for Harness {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        self.toplevels.push(toplevel);
    }

    fn new_popup(&mut self, popup: PopupSurface) {
        self.popups.push(popup);
    }

    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        // Granted for the last serial alone, as a compositor grants one for
        // its client's last press.
        if serial != self.serials.latest() {
            popup.send_popup_done();
        }
    }

    fn window_request(&mut self, toplevel: ToplevelSurface, request: WindowRequest) {
        if matches!(request, WindowRequest::Maximise | WindowRequest::Fullscreen) {
            toplevel.with_pending(|pending| pending.size = Some(Size::new(1280, 800)));
        }
    }

    /// Acts on every request a window may make, so that every capability
    /// is told and every request driven.
    fn acts_on(&self, _request: &WindowRequest) -> bool {
        true
    }

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        // A window made again on the surface starts without the hint.
        self.modal.retain(|modal| modal != toplevel.wl_surface());
    }

    fn modal_changed(&mut self, toplevel: ToplevelSurface) {
        let surface = toplevel.wl_surface();
        self.modal.retain(|modal| modal != surface);
        if toplevel.is_modal() {
            self.modal.push(surface.clone());
        }
    }
}

impl SeatHandler for Harness {
    fn cursor_image(&mut self, image: CursorImage) {
        let _ = image;
    }

    /// The pointer put where the lock's client said, and its client told,
    /// as a compositor puts it.
    fn unlocked_at(&mut self, _surface: &WlSurface, at: (f64, f64)) {
        self.pointer_at = at;
        self.seat.pointer_motion(self.pointer_motions, at.0, at.1);
    }
}

/// Granted for the latest serial alone, as a compositor grants a selection
/// for its focused client's last input.
impl SelectionHandler for Harness {
    fn grants_selection(&self, _client: &ClientId, serial: Serial) -> bool {
        serial == self.serials.latest()
    }

    /// Whether the field with the focus is sensitive, as the input's
    /// [`Act::Sensitive`] last turned it: the harness has one client.
    fn copies_from_sensitive_field(&self, _client: &ClientId) -> bool {
        self.sensitive_field
    }

    /// Granted while the session is not locked, as the compositor grants
    /// it.
    fn grants_control(&self) -> bool {
        !self.session_lock.is_locked()
    }

    /// Every copy may outlive its program: the harness's one client is
    /// none the compositor tells apart.
    fn stands_in_for(&self, _client: &Client) -> bool {
        true
    }

    /// The harness's clock, a frame's length on at each frame shown.
    fn monotonic_us(&self) -> i64 {
        self.now_us
    }

    /// Counted: the harness keeps no journal, and its clients' reads of a
    /// secret before any act are what a fuzz target drives.
    fn secret_withheld(&mut self, _client: &Client) {
        self.secrets_withheld = self.secrets_withheld.saturating_add(1);
    }
}

/// A drag granted for the latest serial alone, as for a press; it goes on
/// until its source goes, since the harness moves no pointer.
impl DataDeviceHandler for Harness {
    fn grants_drag(&self, _client: &ClientId, _origin: &WlSurface, serial: Serial) -> bool {
        serial == self.serials.latest()
    }

    fn drag_refused(&mut self, _origin: &WlSurface, _serial: Serial) {}

    fn drag_started(&mut self) {}

    fn drag_ended(&mut self) {}
}

impl RetainedHandler for Harness {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

crate::delegate_compositor!(Harness);
crate::delegate_shm!(Harness);
crate::delegate_output!(Harness);
crate::delegate_xdg_shell!(Harness);
crate::delegate_data_device!(Harness);
crate::delegate_primary_selection!(Harness);
crate::delegate_data_control!(Harness);
crate::delegate_clipboard_history!(Harness);
crate::delegate_seat!(Harness);
crate::delegate_pointer_gestures!(Harness);
crate::delegate_pointer_constraints!(Harness);
crate::delegate_relative_pointer!(Harness);
crate::delegate_activation!(Harness);
crate::delegate_presentation!(Harness);
crate::delegate_viewporter!(Harness);
crate::delegate_fractional_scale!(Harness);
crate::delegate_fifo!(Harness);
crate::delegate_commit_timing!(Harness);
crate::delegate_tearing_control!(Harness);
crate::delegate_single_pixel_buffer!(Harness);
crate::delegate_alpha_modifier!(Harness);
crate::delegate_motion!(Harness);
atomos_wayland_server::delegate_global_dispatch!(Harness: [atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1: ()] => crate::protected_surface::ProtectedSurfaceState);
atomos_wayland_server::delegate_dispatch!(Harness: [atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1: ()] => crate::protected_surface::ProtectedSurfaceState);
atomos_wayland_server::delegate_make!(Harness: [atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1: ()] => crate::protected_surface::ProtectedSurfaceState);
atomos_wayland_server::delegate_dispatch!(Harness: [atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_v1::AtomosProtectedSurfaceV1: crate::protected_surface::ProtectedSurfaceData] => crate::protected_surface::ProtectedSurfaceState);

impl ActivationHandler for Harness {
    fn activation_state(&mut self) -> &mut ActivationState {
        &mut self.activation
    }

    fn monotonic_us(&self) -> i64 {
        self.now_us
    }

    /// None: the harness's inputs are its own making, no person's.
    fn inputs(&self) -> u64 {
        0
    }

    /// Granted for the latest serial alone, as a compositor grants one
    /// for its focused client's last input.
    fn token_requested(&mut self, data: &TokenData) -> bool {
        data.serial
            .as_ref()
            .is_some_and(|(serial, _)| *serial == self.serials.latest())
    }

    fn activation_requested(&mut self, _data: TokenData, surface: WlSurface) {
        self.seat.set_keyboard_focus(Some(&surface));
    }
}
crate::delegate_session_lock!(Harness);
crate::delegate_security_context!(Harness);
crate::delegate_toplevel_tag!(Harness);
crate::delegate_dialog!(Harness);
crate::delegate_session_management!(Harness);

/// A session kept from its `created` until it is removed: a client that
/// asks for it again is restored, as a compositor that keeps its windows'
/// layouts restores it.
impl SessionManagementHandler for Harness {
    fn session_management_state(&mut self) -> &mut SessionManagementState {
        &mut self.sessions
    }

    fn knows_session(&self, session: &str) -> bool {
        self.sessions_kept.iter().any(|kept| kept == session)
    }

    fn new_session_id(&mut self) -> Option<String> {
        let made = self.sessions_made;
        self.sessions_made = made.checked_add(1)?;
        let id = format!("session-{made}");
        self.sessions_kept.push(id.clone());
        Some(id)
    }

    fn session_removed(&mut self, session: &str) {
        self.sessions_kept.retain(|kept| kept != session);
    }

    fn window_removed(&mut self, _session: &str, _name: &str) {}

    fn window_renamed(&mut self, _session: &str, _from: &str, _to: &str) {}
}

/// The reference compositor's copy and paste and drag and drop, driven as
/// the fuzz targets drive it: its grants for the latest serial, a drag
/// begun, refused and ended.
#[cfg(test)]
#[cfg(feature = "harness")]
mod tests {
    use atomos_wayland_protocols::selection::SECRET_MARK;
    use atomos_wayland_server::Display;

    use super::Harness;
    use crate::access::Access;
    use crate::harness::wire::{ACT_BASE, Driver, Ending};
    use crate::session_management::SessionManagementHandler;

    /// The client's globals, in the order it holds them: the compositor (0),
    /// the seat (1), the data device manager (2), the primary selection's
    /// manager (3).
    fn transferring() -> Driver {
        Driver::new(
            Access::Public,
            &[
                "wl_compositor",
                "wl_seat",
                "wl_data_device_manager",
                "zwp_primary_selection_device_manager_v1",
            ],
        )
        .expect("the harness")
    }

    /// A record offering `text/plain` on the source the client holds at
    /// `source`.
    fn offered(source: u8) -> Vec<u8> {
        let mut record = vec![source, 0, 10];
        record.extend(b"text/plain");
        record
    }

    /// Verifies: R22.37. Technique: state-transition. Oracle: specification.
    ///
    /// The selections set for the latest serial, after the surface took the
    /// focus; a drag for it begun and ended with its source; a drag for an
    /// older serial refused, and never begun.
    #[test]
    fn the_harness_grants_the_latest_serial_and_a_drag_ends_with_its_source() {
        let mut driver = transferring();
        // A surface (4), given the focus; a data device (5) and a source (6),
        // made the clipboard for the latest serial: its offer to the client,
        // which has the focus, held (7).
        let mut input = vec![0, 0, ACT_BASE + 3, 2, 1, 1, 2, 0];
        input.extend(offered(6));
        input.extend([5, 1, 6, 1]);
        // Another source (8), dragged from the surface for the latest serial.
        input.extend([2, 0]);
        input.extend(offered(8));
        input.extend([5, 0, 8, 4, 0, 1]);
        assert_eq!(driver.run(&input, |_, _| {}), Ending::Served);
        assert!(driver.harness().seat.is_dragging());
        // Its source destroyed: the drag ends. Another (8 again), for serial
        // 0, is refused.
        let mut input = vec![8, 1, 2, 0];
        input.extend(offered(8));
        input.extend([5, 0, 8, 4, 0, 0, 0, 0, 0, 0]);
        assert_eq!(driver.run(&input, |_, _| {}), Ending::Served);
        assert!(!driver.harness().seat.is_dragging());
        // The primary selection: a device (9), a source (10), set.
        let mut input = vec![3, 1, 1, 3, 0];
        input.extend(offered(10));
        input.extend([9, 0, 10, 1]);
        assert_eq!(driver.run(&input, |_, _| {}), Ending::Served);
    }

    /// Verifies: R22.37. Technique: state-transition. Oracle: specification
    /// (D-20261227-2253-3: "a program gets a copied secret only after a
    /// click or key in it").
    ///
    /// A secret the client copied -- its source offers the mark -- read
    /// twice through its offer before any act of the person's reached the
    /// client, which has no keyboard or pointer: both reads withheld, and
    /// told to the harness once, for the one offer.
    #[test]
    fn a_read_of_a_secret_before_any_act_is_withheld_and_told_once() {
        let mut driver = transferring();
        // A surface (4), given the focus; a data device (5) and a source (6)
        // offering the text and the mark, made the clipboard for the latest
        // serial: its offer held (7).
        let mut input = vec![0, 0, ACT_BASE + 3, 2, 1, 1, 2, 0];
        input.extend(offered(6));
        input.extend([6, 0, u8::try_from(SECRET_MARK.len()).expect("a short type")]);
        input.extend(SECRET_MARK.as_bytes());
        input.extend([5, 1, 6, 1]);
        // `receive` of `text/plain` on the offer, into a pipe, twice.
        for _ in 0..2 {
            input.extend([7, 1, 10]);
            input.extend(b"text/plain");
            input.push(2);
        }
        assert_eq!(driver.run(&input, |_, _| {}), Ending::Served);
        assert_eq!(driver.harness().secrets_withheld, 1);
    }

    /// Verifies: M0.611. Technique: state-transition. Oracle: specification.
    ///
    /// A session's id is never one in use or kept (the trait's contract):
    /// two made, the first removed, a third made -- three ids apart, the
    /// third not the second's again, as it was while the harness counted
    /// the sessions it kept (`drive_session_management`'s crash of
    /// 2026-12-29, "session-1 in use twice").
    #[test]
    fn a_session_s_id_is_never_made_twice() {
        let display = Display::<Harness>::new(crate::quota::IDS);
        let mut harness = Harness::new(&display.handle()).expect("the harness");
        let first = harness.new_session_id();
        let second = harness.new_session_id();
        harness.session_removed(first.as_deref().unwrap_or_default());
        let third = harness.new_session_id();
        assert_eq!(
            [first, second, third],
            [
                Some("session-0".to_owned()),
                Some("session-1".to_owned()),
                Some("session-2".to_owned()),
            ]
        );
        assert_eq!(harness.sessions_kept, ["session-1", "session-2"]);
    }
}

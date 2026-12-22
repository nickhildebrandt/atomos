// SPDX-License-Identifier: Apache-2.0

//! A reference compositor and a wire driver, for the fuzz targets that
//! drive each protocol of this crate from a client's side (§7: every parser
//! boundary). Compiled only with the `harness` feature; no program has it.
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
//! - [`arrangements`] reads layer surfaces' states from an input and holds
//!   their arrangement to its oracle, for the pure arrangement's target.
//!
//! The oracle is the compositor's: whatever a client sends, a dispatch
//! ends in the request served or the client ended with a protocol error,
//! never in a panic, and a second client of the same display is still
//! served.

pub mod arrangements;
mod layer_shell;
mod lock;
pub mod wire;

use std::sync::Arc;

use atomos_wayland_protocols::wayland::server::wl_data_source::WlDataSource;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::{DisplayHandle, Resource};

use crate::activation::{ActivationHandler, ActivationState, TokenData};
use crate::compositor::{CompositorHandler, CompositorState};
use crate::data_device::{DataDeviceHandler, DataDeviceState};
use crate::geometry::{Point, Size, Transform};
use crate::layer_shell::LayerShellState;
use crate::output::{Identity, Mode, Output, State};
use crate::seat::{CursorImage, KeymapFile, Repeat, SeatHandler, SeatState};
use crate::security_context::{SecurityContext, SecurityContextState};
use crate::serial::{Serial, SerialCounter};
use crate::session_lock::SessionLockState;
use crate::shm::ShmState;
use crate::xdg::{PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState};

/// What the compositor does between two of the client's requests, chosen
/// by the input: each opens states a client alone cannot reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Every window, popup and role surface that waits for a configure is
    /// sent one.
    Configure,
    /// A frame is shown: every surface's frame callbacks and presentation
    /// feedback are answered.
    Present,
    /// Every popup is dismissed and every window asked to close.
    Dismiss,
    /// The last surface made is given the keyboard and the pointer.
    Focus,
}

impl Act {
    /// Every act, in the order the input's byte picks them by.
    pub const ALL: [Self; 4] = [Self::Configure, Self::Present, Self::Dismiss, Self::Focus];
}

/// The reference compositor: every protocol of the crate served, every
/// object it is told of kept.
#[derive(Debug)]
pub struct Harness {
    /// `wl_compositor` and `wl_subcompositor`.
    pub compositor: CompositorState,
    /// `wl_shm`.
    pub shm: ShmState,
    /// xdg-shell.
    pub xdg: XdgShellState,
    /// `wl_data_device_manager`.
    pub data_device: DataDeviceState,
    /// The one output.
    pub output: Output,
    /// `seat0`.
    pub seat: SeatState,
    /// layer-shell, which the harness's own client sees as a panel's.
    pub layer_shell: LayerShellState,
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
                name: "HARNESS-1".to_owned(),
                description: "the harness's screen".to_owned(),
                make: "atomos".to_owned(),
                model: "harness".to_owned(),
                size_millimetres: Size::new(300, 200),
            },
            State {
                mode: Mode {
                    size: Size::new(1280, 800),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: 1,
                location: Point::new(0, 0),
            },
        );
        let _ = output.create_global::<Self>(handle);
        // The protocols the compositor is told nothing by: globals alone.
        let _ = crate::presentation::PresentationState::new::<Self>(handle);
        let _ = crate::viewporter::ViewporterState::new::<Self>(handle);
        let _ = crate::fractional_scale::FractionalScaleState::new::<Self>(handle);
        Ok(Self {
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            session_lock: SessionLockState::new::<Self>(handle, serials.clone()),
            layer_shell: LayerShellState::new::<Self>(handle, serials.clone()),
            security_context: SecurityContextState::new::<Self>(handle),
            contexts: Vec::new(),
            seat: SeatState::new::<Self>(
                handle,
                "seat0",
                KeymapFile::new(KEYMAP)?,
                Repeat {
                    rate: 33,
                    delay: 500,
                },
                serials.clone(),
            ),
            output,
            serials,
            surfaces: Vec::new(),
            toplevels: Vec::new(),
            popups: Vec::new(),
            activation: ActivationState::new::<Self>(handle),
            now_us: 0,
        })
    }

    /// The compositor does `act`.
    pub fn act(&mut self, act: Act) {
        match act {
            Act::Configure => {
                self.configure();
                self.configure_lock();
                self.configure_layers();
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
                self.close_layers();
            }
            Act::Focus => {
                if let Some(surface) = self.surfaces.iter().rev().find(|s| s.is_alive()) {
                    self.seat.set_keyboard_focus(Some(surface));
                    self.seat.set_pointer_focus(Some((surface, 1.0, 1.0)), 0);
                }
            }
        }
    }

    /// Every window and popup not yet configured, configured.
    fn configure(&mut self) {
        self.toplevels.retain(ToplevelSurface::is_alive);
        self.popups.retain(PopupSurface::is_alive);
        for toplevel in &self.toplevels {
            let _serial = toplevel.send_configure();
        }
        for popup in &self.popups {
            let _serial = popup.send_configure();
        }
        // Each configure moves every surface to the next of three scales.
        for surface in &self.surfaces {
            let next = match crate::fractional_scale::preferred_scale(surface) {
                Some(120) => 150,
                Some(150) => 240,
                _ => 120,
            };
            crate::fractional_scale::set_preferred_scale(surface, next);
        }
    }

    /// A frame shown: each live surface's callbacks answered.
    fn present(&mut self) {
        self.now_us = self.now_us.saturating_add(16_667);
        self.surfaces.retain(Resource::is_alive);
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
}

impl SeatHandler for Harness {
    fn cursor_image(&mut self, image: CursorImage) {
        let _ = image;
    }
}

impl DataDeviceHandler for Harness {
    fn selection_requested(&mut self, source: Option<WlDataSource>) {
        if let Some(source) = source {
            source.cancelled();
        }
    }
}

crate::delegate_compositor!(Harness);
crate::delegate_shm!(Harness);
crate::delegate_output!(Harness);
crate::delegate_xdg_shell!(Harness);
crate::delegate_data_device!(Harness);
crate::delegate_seat!(Harness);
crate::delegate_activation!(Harness);
crate::delegate_presentation!(Harness);
crate::delegate_viewporter!(Harness);
crate::delegate_fractional_scale!(Harness);

impl ActivationHandler for Harness {
    fn activation_state(&mut self) -> &mut ActivationState {
        &mut self.activation
    }

    fn monotonic_us(&self) -> i64 {
        self.now_us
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

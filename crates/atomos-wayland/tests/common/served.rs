// SPDX-License-Identifier: Apache-2.0

//! The compositors a test's display serves: the reference compositor of
//! `atomos-wayland-harness`, answering as the tests set it, and one that
//! keeps every handler's default; and what the display knows of a test's
//! client.

use std::sync::{Arc, Mutex};

use atomos_wayland::compositor::{CompositorHandler, CompositorState};
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::dialog::DialogState;
use atomos_wayland::fifo::FifoState;
use atomos_wayland::primary_selection::PrimarySelectionState;
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::seat::{CursorImage, ResolvedKey, SeatHandler, SeatState};
use atomos_wayland::selection::SelectionHandler;
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::session_lock::SessionLockState;
use atomos_wayland::shm::ShmState;
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland_harness::{Conduct, Grants, Harness, Naming, screen, seat};
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::{Handling, Modifier};
use atomos_wayland_protocols::wayland::server::wl_seat::{self, WlSeat};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, DisplayHandle, Resource};
use atomos_wayland_server::{ClientData, ClientId, Descriptors, DisconnectReason};

/// A state type a test's display serves: its globals made on `handle`.
pub(crate) trait Served: Sized + 'static {
    /// The state, its globals made.
    fn made(handle: &DisplayHandle) -> Self;
}

/// The reference compositor as the tests set it: it keeps what it is told
/// and does nothing more ([`Conduct::Recording`]), grants every selection,
/// drag, grab and token, names the sessions `first`, `second` and
/// `third`, and its clock reads a second.
impl Served for Harness {
    fn made(handle: &DisplayHandle) -> Self {
        let mut harness = Self::new(handle).expect("the reference compositor");
        harness.conduct = Conduct::Recording;
        harness.grants = Grants::Input;
        harness.grants_control = Grants::Input;
        harness.tokens = Grants::Input;
        harness.naming = Naming::Listed(vec![
            "first".to_owned(),
            "second".to_owned(),
            "third".to_owned(),
        ]);
        harness.now_us = 1_000_000;
        harness
    }
}

/// A key that means nothing: no keysym, no modifier, no text, the
/// client's -- what a test that is not about its meaning sends it as.
pub(crate) const fn unresolved_key() -> ResolvedKey {
    ResolvedKey {
        keysym: 0,
        latin_keysym: 0,
        modifiers: Modifier::empty(),
        consumed: Modifier::empty(),
        handling: Handling::Client,
        text: String::new(),
        composing: None,
    }
}

/// A compositor that keeps every handler's default: what the crate does when
/// the compositor asks to be told only what it must. It grants no selection
/// and no drag.
pub(crate) struct Quiet {
    pub(crate) compositor: CompositorState,
    pub(crate) shm: ShmState,
    pub(crate) descriptors: Descriptors,
    pub(crate) retained: Retained,
    pub(crate) xdg: XdgShellState,
    pub(crate) data_device: DataDeviceState,
    pub(crate) primary_selection: PrimarySelectionState,
    pub(crate) seat: SeatState,
    pub(crate) committed: usize,
    pub(crate) session_lock: SessionLockState,
    pub(crate) toplevels: Vec<ToplevelSurface>,
}

impl Served for Quiet {
    fn made(handle: &DisplayHandle) -> Self {
        let _ = screen().create_global::<Self>(handle);
        let serials = Arc::new(SerialCounter::new());
        // fifo-v1 served, its pacing left to the handlers' defaults.
        let _ = FifoState::new::<Self>(handle);
        let quiet = Self {
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            descriptors: handle.descriptors(),
            retained: Retained::new(),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            primary_selection: PrimarySelectionState::new::<Self>(handle),
            seat: seat::<Self>(handle, serials.clone()).expect("the seat's keymap"),
            committed: 0,
            session_lock: SessionLockState::new::<Self>(handle, serials),
            toplevels: Vec::new(),
        };
        // xdg-dialog served last, its hints left to the handlers' defaults.
        let _ = DialogState::new::<Self>(handle);
        quiet
    }
}

impl CompositorHandler for Quiet {
    fn commit(&mut self, _surface: &WlSurface) {
        self.committed += 1;
    }
}

impl SelectionHandler for Quiet {
    fn grants_selection(&self, _client: &ClientId, _serial: Serial) -> bool {
        false
    }

    fn copies_from_sensitive_field(&self, _client: &ClientId) -> bool {
        false
    }

    fn grants_control(&self) -> bool {
        false
    }

    fn stands_in_for(&self, _client: &Client) -> bool {
        false
    }

    fn monotonic_us(&self) -> i64 {
        0
    }

    fn secret_withheld(&mut self, _client: &Client) {}
}

impl DataDeviceHandler for Quiet {
    fn grants_drag(&self, _client: &ClientId, _origin: &WlSurface, _serial: Serial) -> bool {
        false
    }

    fn drag_started(&mut self) {}

    fn drag_ended(&mut self) {}

    fn drag_refused(&mut self, _origin: &WlSurface, _serial: Serial) {}
}

impl RetainedHandler for Quiet {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

impl SeatHandler for Quiet {
    fn cursor_image(&mut self, _image: CursorImage) {}

    fn unlocked_at(&mut self, _surface: &WlSurface, _at: (f64, f64)) {}
}

impl XdgShellHandler for Quiet {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        self.toplevels.push(toplevel);
    }

    fn new_popup(&mut self, _popup: PopupSurface) {}

    fn acts_on(&self, _request: &WindowRequest) -> bool {
        false
    }
}

// Each protocol a compositor that keeps every default serves, delegated.
atomos_wayland::delegate_compositor!(Quiet);
atomos_wayland::delegate_shm!(Quiet);
atomos_wayland::delegate_output!(Quiet);
atomos_wayland::delegate_xdg_shell!(Quiet);
atomos_wayland::delegate_data_device!(Quiet);
atomos_wayland::delegate_primary_selection!(Quiet);
atomos_wayland::delegate_seat!(Quiet);
atomos_wayland::delegate_pointer_gestures!(Quiet);
atomos_wayland::delegate_pointer_constraints!(Quiet);
atomos_wayland::delegate_relative_pointer!(Quiet);
atomos_wayland::delegate_presentation!(Quiet);
atomos_wayland::delegate_viewporter!(Quiet);
atomos_wayland::delegate_fractional_scale!(Quiet);
atomos_wayland::delegate_fifo!(Quiet);
atomos_wayland::delegate_dialog!(Quiet);

/// What the display knows of the test's client: why it was disconnected,
/// once it was.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub(crate) reason: Mutex<Option<DisconnectReason>>,
}

impl ClientData for Kept {
    // The backend's own empty answer to the client's start is kept: the
    // tests read only why it ended.
    fn disconnected(&self, _client: ClientId, reason: DisconnectReason) {
        *self.reason.lock().expect("the reason's lock") = Some(reason);
    }
}

/// What a `wl_seat` of no seat of the crate's carries: a seat another
/// implementation serves on the display, which this compositor never does.
pub(crate) struct ForeignSeat;

impl atomos_wayland_server::GlobalDispatch<WlSeat, ForeignSeat> for Harness {
    fn bind(
        _state: &mut Self,
        _handle: &atomos_wayland_server::DisplayHandle,
        _client: &atomos_wayland_server::Client,
        resource: atomos_wayland_server::New<WlSeat>,
        _global_data: &ForeignSeat,
        data_init: &mut atomos_wayland_server::DataInit<'_, Self>,
    ) -> atomos_wayland_server::Taken {
        data_init.init(resource, ForeignSeat).1
    }
}

impl atomos_wayland_server::Dispatch<WlSeat, ForeignSeat> for Harness {
    fn request(
        _state: &mut Self,
        _client: &atomos_wayland_server::Client,
        _seat: &WlSeat,
        _request: wl_seat::Request,
        _data: &ForeignSeat,
        _handle: &atomos_wayland_server::DisplayHandle,
        _data_init: &mut atomos_wayland_server::DataInit<'_, Self>,
    ) {
    }
}

impl atomos_wayland_server::Make<WlSeat, ForeignSeat> for Harness {
    // A seat of none of the crate's has no device of any kind: what it is
    // asked for, it never had, as the protocol words it.
    fn make(
        _state: &mut Self,
        _client: &atomos_wayland_server::Client,
        seat: &WlSeat,
        making: wl_seat::Making,
        _data: &ForeignSeat,
        _handle: &atomos_wayland_server::DisplayHandle,
        data_init: &mut atomos_wayland_server::DataInit<'_, Self>,
    ) -> atomos_wayland_server::Taken {
        let code = wl_seat::Error::MissingCapability;
        match making {
            wl_seat::Making::GetPointer { id } => {
                data_init.refuse_on(id, &seat.id(), code, "the seat has no pointer")
            }
            wl_seat::Making::GetKeyboard { id } => {
                data_init.refuse_on(id, &seat.id(), code, "the seat has no keyboard")
            }
            wl_seat::Making::GetTouch { id } => {
                data_init.refuse_on(id, &seat.id(), code, "the seat has no touch")
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The compositor of the text input's tests: the core protocols and the
//! text input; and the clients' side of them -- a field's client.

use std::sync::Arc;

use atomos_wayland::compositor::{CompositorHandler, CompositorState};
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::seat::{CursorImage, KeymapFile, SeatHandler, SeatState};
use atomos_wayland::selection::SelectionHandler;
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::shm::ShmState;
use atomos_wayland::text_input::TextInputState;
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::ZwpTextInputV3;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_server::{Client, DisplayHandle};
use atomos_wayland_server::{ClientId, Descriptors};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;

use super::server::{KEYMAP, REPEAT, Served, screen};
use super::{Neighbour, World, bound};

/// The compositor of the text input's tests.
pub(crate) struct Typist {
    pub(crate) compositor: CompositorState,
    pub(crate) shm: ShmState,
    pub(crate) descriptors: Descriptors,
    pub(crate) retained: Retained,
    pub(crate) xdg: XdgShellState,
    pub(crate) data_device: DataDeviceState,
    pub(crate) seat: SeatState,
    pub(crate) text_input: TextInputState,
}

impl Served for Typist {
    fn made(handle: &DisplayHandle) -> Self {
        let _ = screen().create_global::<Self>(handle);
        let serials = Arc::new(SerialCounter::new());
        let seat = SeatState::new::<Self>(
            handle,
            super::wire("seat0"),
            KeymapFile::new(KEYMAP).expect("the keymap's file"),
            REPEAT,
            serials.clone(),
        );
        Self {
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            descriptors: handle.descriptors(),
            retained: Retained::new(),
            xdg: XdgShellState::new::<Self>(handle, serials),
            data_device: DataDeviceState::new::<Self>(handle),
            text_input: TextInputState::new::<Self>(handle),
            seat,
        }
    }
}

impl CompositorHandler for Typist {
    fn commit(
        &mut self,
        _surface: &atomos_wayland_protocols::wayland::server::wl_surface::WlSurface,
    ) {
    }
}

// The typist's tests take no selection and start no drag.
impl SelectionHandler for Typist {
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
}

impl DataDeviceHandler for Typist {
    fn grants_drag(&self, _client: &ClientId, _origin: &ServerSurface, _serial: Serial) -> bool {
        false
    }

    fn drag_started(&mut self) {}

    fn drag_ended(&mut self) {}

    fn drag_refused(&mut self, _origin: &ServerSurface, _serial: Serial) {}
}

impl RetainedHandler for Typist {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

impl SeatHandler for Typist {
    fn cursor_image(&mut self, _image: CursorImage) {}
}

impl XdgShellHandler for Typist {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, _toplevel: ToplevelSurface) {}

    fn new_popup(&mut self, _popup: PopupSurface) {}

    fn acts_on(&self, _request: &WindowRequest) -> bool {
        false
    }
}

atomos_wayland::delegate_compositor!(Typist);
atomos_wayland::delegate_shm!(Typist);
atomos_wayland::delegate_output!(Typist);
atomos_wayland::delegate_xdg_shell!(Typist);
atomos_wayland::delegate_data_device!(Typist);
atomos_wayland::delegate_seat!(Typist);
atomos_wayland::delegate_text_input!(Typist);

/// A field's client: a second client with a surface, a keyboard and a text
/// input.
pub(crate) struct Field {
    pub(crate) neighbour: Neighbour,
    pub(crate) surface: WlSurface,
    /// The surface, as the server holds it.
    pub(crate) surface_on_server: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface,
    pub(crate) manager: ZwpTextInputManagerV3,
    pub(crate) seat: WlSeat,
    pub(crate) input: ZwpTextInputV3,
}

impl World<Typist> {
    /// A field's client speaking text-input version 1, as GTK 4 does, its
    /// surface given the keyboard's focus and the text inputs' where
    /// `focused`.
    pub(crate) fn field(&mut self, focused: bool) -> Field {
        self.field_of_version(focused, 1)
    }

    /// A field's client, its text input of `version`, its surface given the
    /// keyboard's focus and the text inputs' where `focused`.
    pub(crate) fn field_of_version(&mut self, focused: bool, version: u32) -> Field {
        let seated = self.seated_neighbour();
        let mut neighbour = seated.neighbour;
        let handle = neighbour.queue.handle();
        neighbour.heard.globals.clear();
        let registry = neighbour.connection.display().get_registry(&handle, ());
        self.neighbour_heard(&mut neighbour);
        let manager: ZwpTextInputManagerV3 = bound(&neighbour.heard, &registry, &handle, version);
        let seat: WlSeat = bound(&neighbour.heard, &registry, &handle, 1);
        if focused {
            self.focus(Some(&seated.surface_on_server));
        }
        let input = manager.get_text_input(&seat, &handle, ());
        let _heard = self.neighbour_heard(&mut neighbour);
        Field {
            neighbour,
            surface: seated.surface,
            surface_on_server: seated.surface_on_server,
            manager,
            seat,
            input,
        }
    }

    /// The keyboard's and the text inputs' focus moved to `surface`.
    pub(crate) fn focus(
        &mut self,
        surface: Option<&atomos_wayland_protocols::wayland::server::wl_surface::WlSurface>,
    ) {
        self.server.seat.set_keyboard_focus(surface);
        self.server.text_input.set_focus(surface);
    }
}

impl Field {
    /// The field's client's queue's handle, which new objects are made on.
    pub(crate) fn queue(&self) -> wayland_client::QueueHandle<super::client::Heard> {
        self.neighbour.queue.handle()
    }

    /// The field's client's connection.
    pub(crate) const fn connection(&self) -> &wayland_client::Connection {
        &self.neighbour.connection
    }

    /// The interfaces of the globals the field's client was offered.
    pub(crate) fn interfaces_seen(&self) -> Vec<String> {
        self.neighbour
            .heard
            .globals
            .iter()
            .map(|global| global.interface.clone())
            .collect()
    }

    /// The version of the global of `interface` the field's client was
    /// offered.
    pub(crate) fn version_offered(&self, interface: &str) -> u32 {
        self.neighbour
            .heard
            .globals
            .iter()
            .find(|global| global.interface == interface)
            .expect("the global offered")
            .version
    }

    /// The events the field's client heard, taken: both sides pumped
    /// first.
    pub(crate) fn heard(&mut self, world: &mut World<Typist>) -> Vec<super::client::Event> {
        world.neighbour_heard(&mut self.neighbour)
    }
}

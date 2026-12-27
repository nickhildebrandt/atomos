// SPDX-License-Identifier: Apache-2.0

//! The compositor of the text input's tests: the core protocols, the text
//! input, the input method and the virtual keyboard, each thing the
//! compositor is told kept for the test to read; and the clients' side of
//! them -- a field's client and the input method.

use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use atomos_wayland::compositor::{CompositorHandler, CompositorState};
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::descriptors::{DescriptorHandler, Descriptors};
use atomos_wayland::input_method::{InputMethodHandler, InputMethodState};
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::seat::{CursorImage, KeymapFile, Modifiers, SeatHandler, SeatState};
use atomos_wayland::selection::SelectionHandler;
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::shm::ShmState;
use atomos_wayland::text_input::{Sent, TextInputHandler, TextInputState};
use atomos_wayland::virtual_keyboard::{VirtualKeyboardHandler, VirtualKeyboardManagerState};
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland_protocols::input_method::client::zwp_input_method_manager_v2::ZwpInputMethodManagerV2;
use atomos_wayland_protocols::text_input::client::zwp_text_input_manager_v3::ZwpTextInputManagerV3;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::ZwpTextInputV3;
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ZwpTextInputV3 as ServerTextInput;
use atomos_wayland_protocols::virtual_keyboard::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_server::backend::ClientId;
use wayland_server::{Client, DisplayHandle};

use super::server::{KEYMAP, Kept, REPEAT, Served, screen};
use super::{Neighbour, World, bound};

/// Whether `client` is served as the input method: what the test said of
/// it.
fn is_input_method(client: &Client) -> bool {
    client
        .get_data::<Kept>()
        .is_some_and(|kept| kept.input_method.load(Ordering::SeqCst))
}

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
    pub(crate) input_method: InputMethodState,
    pub(crate) virtual_keyboard: VirtualKeyboardManagerState,
    /// Each text input committed, in order.
    pub(crate) committed: Vec<ServerTextInput>,
    /// Each text input destroyed.
    pub(crate) inputs_destroyed: usize,
    /// How often a surface's commit applied a cursor rectangle that moved.
    pub(crate) cursors_moved: usize,
    /// What the input method committed, in order.
    pub(crate) sent: Vec<Sent>,
    /// How many of its commits answered late, after a `supersede`.
    pub(crate) late: usize,
    /// How often an input method came, took the keyboard, and left or let
    /// it go.
    pub(crate) arrived: usize,
    pub(crate) grabbed: usize,
    pub(crate) left: usize,
    /// The keys a virtual keyboard typed, and the modifiers it said.
    pub(crate) keys: Vec<(u32, u32, bool)>,
    pub(crate) modifiers: Vec<Modifiers>,
    /// How often a keymap was refused.
    pub(crate) refused: usize,
    /// What each virtual keyboard held as it went.
    pub(crate) released: Vec<Vec<u32>>,
}

impl Served for Typist {
    fn made(handle: &DisplayHandle) -> Self {
        Self::keyed(handle, KEYMAP)
    }
}

impl Typist {
    /// The compositor, its seat's keymap `keymap`.
    pub(crate) fn keyed(handle: &DisplayHandle, keymap: &str) -> Self {
        let _ = screen().create_global::<Self>(handle);
        let serials = Arc::new(SerialCounter::new());
        let seat = SeatState::new::<Self>(
            handle,
            super::wire("seat0"),
            KeymapFile::new(keymap).expect("the keymap's file"),
            REPEAT,
            serials.clone(),
        );
        Self {
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            descriptors: Descriptors::new(),
            retained: Retained::new(),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            text_input: TextInputState::new::<Self>(handle),
            input_method: InputMethodState::new::<Self>(
                handle,
                seat.keymap(),
                seat.repeat(),
                serials,
                Box::new(is_input_method),
            ),
            virtual_keyboard: VirtualKeyboardManagerState::new::<Self>(
                handle,
                seat.keymap(),
                Box::new(is_input_method),
            ),
            seat,
            committed: Vec::new(),
            inputs_destroyed: 0,
            cursors_moved: 0,
            sent: Vec::new(),
            arrived: 0,
            grabbed: 0,
            left: 0,
            late: 0,
            keys: Vec::new(),
            modifiers: Vec::new(),
            refused: 0,
            released: Vec::new(),
        }
    }
}

impl CompositorHandler for Typist {
    // A cursor rectangle a field of version 2 held aside applies with its
    // surface's commit, as a compositor applies it.
    fn commit(
        &mut self,
        surface: &atomos_wayland_protocols::wayland::server::wl_surface::WlSurface,
    ) {
        if self.text_input.surface_committed(surface) {
            self.cursors_moved += 1;
        }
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

impl DescriptorHandler for Typist {
    fn descriptors(&self) -> &Descriptors {
        &self.descriptors
    }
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

impl TextInputHandler for Typist {
    fn text_input_committed(&mut self, text_input: &ServerTextInput) {
        self.committed.push(text_input.clone());
    }

    fn text_input_destroyed(&mut self, _text_input: &ServerTextInput) {
        self.inputs_destroyed += 1;
    }
}

impl InputMethodHandler for Typist {
    fn input_method_committed(&mut self, sent: Sent) {
        self.sent.push(sent);
    }

    fn input_method_answered_late(&mut self) {
        self.late += 1;
    }

    fn input_method_arrived(&mut self) {
        self.arrived += 1;
    }

    fn keyboard_grabbed(&mut self) {
        self.grabbed += 1;
    }

    fn input_method_left(&mut self) {
        self.left += 1;
    }
}

impl VirtualKeyboardHandler for Typist {
    fn virtual_key(&mut self, time: u32, key: u32, pressed: bool) {
        self.keys.push((time, key, pressed));
    }

    fn virtual_modifiers(&mut self, modifiers: Modifiers) {
        self.modifiers.push(modifiers);
    }

    fn keymap_refused(&mut self) {
        self.refused += 1;
    }

    fn virtual_keys_let_go(&mut self, held: Vec<u32>) {
        self.released.push(held);
    }
}

atomos_wayland::delegate_compositor!(Typist);
atomos_wayland::delegate_shm!(Typist);
atomos_wayland::delegate_output!(Typist);
atomos_wayland::delegate_xdg_shell!(Typist);
atomos_wayland::delegate_data_device!(Typist);
atomos_wayland::delegate_seat!(Typist);
atomos_wayland::delegate_text_input!(Typist);
atomos_wayland::delegate_input_method!(Typist);
atomos_wayland::delegate_virtual_keyboard!(Typist);

/// The input method's globals, as the world's own client binds them once
/// it is served as the input method.
pub(crate) struct Method {
    pub(crate) manager: ZwpInputMethodManagerV2,
    pub(crate) keyboards: ZwpVirtualKeyboardManagerV1,
}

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
    /// A socket whose other end the display serves as the input method: for
    /// a program of its own to speak over.
    pub(crate) fn input_method_socket(&mut self) -> UnixStream {
        let (theirs, ours) = UnixStream::pair().expect("a socket pair");
        let kept = Arc::new(Kept::default());
        kept.input_method.store(true, Ordering::SeqCst);
        let _ = self
            .display
            .handle()
            .insert_client(theirs, kept)
            .expect("the input method taken by the display");
        ours
    }

    /// The globals the world's client sees, by their interfaces' names: a
    /// registry of its own asked anew.
    pub(crate) fn interfaces_seen(&mut self) -> Vec<String> {
        let _registry = self.fresh_registry();
        self.heard
            .globals
            .iter()
            .map(|global| global.interface.clone())
            .collect()
    }

    /// A registry asked anew, its globals heard in place of the old ones.
    fn fresh_registry(&mut self) -> WlRegistry {
        self.heard.globals.clear();
        let registry = self.connection.display().get_registry(&self.queue(), ());
        self.pump();
        registry
    }

    /// The world's client served as the input method from now on, and the
    /// input method's globals it then sees, bound.
    pub(crate) fn as_input_method(&mut self) -> Method {
        self.kept.input_method.store(true, Ordering::SeqCst);
        let registry = self.fresh_registry();
        let handle = self.queue();
        let manager = bound(&self.heard, &registry, &handle, 1);
        let keyboards = bound(&self.heard, &registry, &handle, 1);
        self.pump();
        Method { manager, keyboards }
    }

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

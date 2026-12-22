// SPDX-License-Identifier: Apache-2.0

//! The compositor's side of a test: a state type that implements each
//! handler of the crate and delegates each protocol to it, as a compositor
//! does.

use std::sync::{Arc, Mutex};

use atomos_wayland::compositor::{self, CompositorHandler, CompositorState};
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::seat::{CursorImage, KeymapFile, Repeat, SeatData, SeatHandler, SeatState};
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::shm::ShmState;
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland_protocols::wayland::server::wl_data_source::WlDataSource;
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::{ClientData, ClientId, DisconnectReason};
use wayland_server::{DisplayHandle, GlobalDispatch};

/// The keymap of the tests' seat: a text no client of the tests compiles,
/// handed over as it is.
pub(crate) const KEYMAP: &str = "xkb_keymap { the tests' };";

/// How the tests' keyboard repeats: GNOME's defaults.
pub(crate) const REPEAT: Repeat = Repeat {
    rate: 33,
    delay: 500,
};

/// The tests' seat, `seat0`.
fn seat<D>(handle: &DisplayHandle, serials: Arc<SerialCounter>) -> SeatState
where
    D: GlobalDispatch<WlSeat, SeatData> + 'static,
{
    SeatState::new::<D>(
        handle,
        "seat0",
        KeymapFile::new(KEYMAP).expect("the keymap's file"),
        REPEAT,
        serials,
    )
}

/// A state type a test's display serves: its globals made on `handle`.
pub(crate) trait Served: Sized + 'static {
    /// The state, its globals made.
    fn made(handle: &DisplayHandle) -> Self;
}

/// The screen every test's display has.
pub(crate) fn screen() -> Output {
    Output::new(
        Identity {
            name: "HEADLESS-1".to_owned(),
            description: "the tests' screen".to_owned(),
            make: "atomos".to_owned(),
            model: "headless".to_owned(),
            size_millimetres: Size::new(300, 200),
        },
        State {
            mode: Mode {
                size: Size::new(1920, 1080),
                refresh: 60_000,
            },
            transform: Transform::Normal,
            scale: 1,
            location: Point::new(0, 0),
        },
    )
}

/// The compositor of the tests: every handler, each call it is told of kept
/// for the test to read.
pub(crate) struct Server {
    pub(crate) compositor: CompositorState,
    pub(crate) shm: ShmState,
    pub(crate) xdg: XdgShellState,
    pub(crate) data_device: DataDeviceState,
    pub(crate) output: Output,
    pub(crate) seat: SeatState,
    pub(crate) serials: Arc<SerialCounter>,
    /// Each surface made, oldest first.
    pub(crate) created: Vec<WlSurface>,
    /// Each surface whose state was applied, in the order it was.
    pub(crate) committed: Vec<WlSurface>,
    /// Each surface destroyed.
    pub(crate) destroyed: Vec<WlSurface>,
    /// Each surface whose `wl_subsurface` was destroyed, with the parent it
    /// had as the compositor was told.
    pub(crate) subsurfaces_destroyed: Vec<(WlSurface, Option<WlSurface>)>,
    /// Each window made.
    pub(crate) toplevels: Vec<ToplevelSurface>,
    /// Each popup made.
    pub(crate) popups: Vec<PopupSurface>,
    /// Each window whose role object was destroyed.
    pub(crate) toplevels_destroyed: Vec<ToplevelSurface>,
    /// Each popup whose role object was destroyed.
    pub(crate) popups_destroyed: Vec<PopupSurface>,
    /// What the windows asked for, in order.
    pub(crate) requests: Vec<WindowRequest>,
    /// Which requests it acts on: by default every one.
    pub(crate) acting: fn(&WindowRequest) -> bool,
    /// Each selection a client asked for, in order.
    pub(crate) selections: Vec<Option<WlDataSource>>,
    /// Each cursor a client asked for, in order.
    pub(crate) cursors: Vec<CursorImage>,
    /// Each grab a popup asked for, with its serial, in order: granted.
    pub(crate) grabs: Vec<(PopupSurface, Serial)>,
}

impl Served for Server {
    fn made(handle: &DisplayHandle) -> Self {
        let serials = Arc::new(SerialCounter::new());
        let output = screen();
        let _ = output.create_global::<Self>(handle);
        Self {
            seat: seat::<Self>(handle, serials.clone()),
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            output,
            serials,
            created: Vec::new(),
            committed: Vec::new(),
            destroyed: Vec::new(),
            subsurfaces_destroyed: Vec::new(),
            toplevels: Vec::new(),
            popups: Vec::new(),
            toplevels_destroyed: Vec::new(),
            popups_destroyed: Vec::new(),
            requests: Vec::new(),
            acting: |_| true,
            selections: Vec::new(),
            cursors: Vec::new(),
            grabs: Vec::new(),
        }
    }
}

impl CompositorHandler for Server {
    fn new_surface(&mut self, surface: &WlSurface) {
        self.created.push(surface.clone());
    }

    fn commit(&mut self, surface: &WlSurface) {
        self.committed.push(surface.clone());
    }

    fn destroyed(&mut self, surface: &WlSurface) {
        self.destroyed.push(surface.clone());
    }

    fn subsurface_destroyed(&mut self, surface: &WlSurface) {
        self.subsurfaces_destroyed
            .push((surface.clone(), compositor::parent(surface)));
    }
}

impl XdgShellHandler for Server {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        self.toplevels.push(toplevel);
    }

    fn new_popup(&mut self, popup: PopupSurface) {
        self.popups.push(popup);
    }

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        self.toplevels_destroyed.push(toplevel);
    }

    fn popup_destroyed(&mut self, popup: PopupSurface) {
        self.popups_destroyed.push(popup);
    }

    fn window_request(&mut self, _toplevel: ToplevelSurface, request: WindowRequest) {
        self.requests.push(request);
    }

    fn acts_on(&self, request: &WindowRequest) -> bool {
        (self.acting)(request)
    }

    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        self.grabs.push((popup, serial));
    }
}

impl SeatHandler for Server {
    fn cursor_image(&mut self, image: CursorImage) {
        self.cursors.push(image);
    }
}

impl DataDeviceHandler for Server {
    fn selection_requested(&mut self, source: Option<WlDataSource>) {
        self.selections.push(source);
    }
}

/// A compositor that keeps every handler's default: what the crate does when
/// the compositor asks to be told only what it must.
pub(crate) struct Quiet {
    pub(crate) compositor: CompositorState,
    pub(crate) shm: ShmState,
    pub(crate) xdg: XdgShellState,
    pub(crate) data_device: DataDeviceState,
    pub(crate) seat: SeatState,
    pub(crate) committed: usize,
}

impl Served for Quiet {
    fn made(handle: &DisplayHandle) -> Self {
        let _ = screen().create_global::<Self>(handle);
        let serials = Arc::new(SerialCounter::new());
        Self {
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            seat: seat::<Self>(handle, serials),
            committed: 0,
        }
    }
}

impl CompositorHandler for Quiet {
    fn commit(&mut self, _surface: &WlSurface) {
        self.committed += 1;
    }
}

impl DataDeviceHandler for Quiet {}

impl SeatHandler for Quiet {
    fn cursor_image(&mut self, _image: CursorImage) {}
}

impl XdgShellHandler for Quiet {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, _toplevel: ToplevelSurface) {}

    fn new_popup(&mut self, _popup: PopupSurface) {}

    fn acts_on(&self, _request: &WindowRequest) -> bool {
        false
    }
}

/// Each protocol of the crate delegated.
macro_rules! served {
    ($state:ty) => {
        atomos_wayland::delegate_compositor!($state);
        atomos_wayland::delegate_shm!($state);
        atomos_wayland::delegate_output!($state);
        atomos_wayland::delegate_xdg_shell!($state);
        atomos_wayland::delegate_data_device!($state);
        atomos_wayland::delegate_seat!($state);
    };
}

served!(Server);
served!(Quiet);

/// What the display knows of the test's client: why it was disconnected,
/// once it was, and whether it is served as the input method -- what a
/// compositor decides by how it connected the client.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub(crate) reason: Mutex<Option<DisconnectReason>>,
    pub(crate) input_method: std::sync::atomic::AtomicBool,
}

impl ClientData for Kept {
    // The backend's own empty answer to the client's start is kept: the
    // tests read only why it ended.
    fn disconnected(&self, _client: ClientId, reason: DisconnectReason) {
        *self.reason.lock().expect("the reason's lock") = Some(reason);
    }
}

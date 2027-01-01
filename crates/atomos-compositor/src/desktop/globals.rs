// SPDX-License-Identifier: GPL-3.0-or-later

//! The globals the desktop makes on its display, each where its place in
//! the order of the display's globals is kept: those every client sees,
//! those made after every other, those of typing, and those of the atomos
//! user interface library.

use std::sync::Arc;

use atomos_wayland::alpha_modifier::AlphaModifierState;
use atomos_wayland::clipboard_history::ClipboardHistoryState;
use atomos_wayland::commit_timing::CommitTimingState;
use atomos_wayland::compositor::CompositorState;
use atomos_wayland::data_control::DataControlState;
use atomos_wayland::data_device::DataDeviceState;
use atomos_wayland::dialog::DialogState;
use atomos_wayland::fifo::FifoState;
use atomos_wayland::fractional_scale::FractionalScaleState;
use atomos_wayland::motion::MotionState;
use atomos_wayland::presentation::PresentationState;
use atomos_wayland::primary_selection::PrimarySelectionState;
use atomos_wayland::protected_surface::ProtectedSurfaceState;
use atomos_wayland::seat::{
    PointerConstraintsState, PointerGesturesState, RelativePointerState, SeatState,
};
use atomos_wayland::serial::SerialCounter;
use atomos_wayland::session_management::SessionManagementState;
use atomos_wayland::shm::ShmState;
use atomos_wayland::single_pixel_buffer::SinglePixelBufferState;
use atomos_wayland::tablet::TabletState;
use atomos_wayland::tearing_control::TearingControlState;
use atomos_wayland::toplevel_tag::ToplevelTagState;
use atomos_wayland::viewporter::ViewporterState;
use atomos_wayland_server::DisplayHandle;

use super::Desktop;

impl Desktop {
    /// The globals every client sees, made on `display`: surfaces, shared
    /// memory, the clipboard and drag and drop -- the clipboard offered to
    /// the client with the keyboard's focus alone (`transfer`, D-10) --, and
    /// a surface's crop and scale, its preferred fractional scale and the
    /// times frames are shown at, which GTK 4 uses where they are served.
    pub(super) fn public_globals(display: &DisplayHandle) {
        let _compositor = CompositorState::new::<Self>(display).compositor_global();
        let _shm = ShmState::new::<Self>(display).global();
        let _data_device = DataDeviceState::new::<Self>(display).global();
        let _viewporter = ViewporterState::new::<Self>(display).global();
        let _fractional_scale = FractionalScaleState::new::<Self>(display).global();
        let _presentation = PresentationState::new::<Self>(display).global();
    }
    /// The globals made after every other one, in this order, each after
    /// those before it, so that every global made before them is announced
    /// at the place it had; `seat` is the seat whose pointer the gestures,
    /// the constraints and the relative pointers are of, and `serials` the
    /// counter tablets' serials come from. Returns tablet-v2's state, made
    /// last.
    pub(super) fn globals_made_last(
        display: &DisplayHandle,
        seat: &SeatState,
        serials: Arc<SerialCounter>,
    ) -> TabletState {
        // The primary selection: public, offered as the clipboard is
        // (`transfer`, D-10). Made after the globals above, so that each of
        // them is announced at the place it had.
        let _primary_selection = PrimarySelectionState::new::<Self>(display).global();
        // Data-control, seen by the clipboard history's role alone
        // (`Privilege::DataControl`, decision 0303, items 6 and 7); made
        // after the primary selection for the same reason.
        let _data_control = DataControlState::new::<Self>(display).global();
        // The clipboard history's own, seen by its role alone
        // (`Privilege::ClipboardHistory`): its copy kept after its program
        // closed (D-20261224-1413-13); made after data-control for the same
        // reason.
        let _clipboard_history = ClipboardHistoryState::new::<Self>(display).global();
        // A touchpad's swipe, pinch and hold: public, as the pointer is,
        // told to the client under it alone. Made after every global before
        // it, so that each is announced at the place it had.
        let _pointer_gestures = PointerGesturesState::new::<Self>(display, seat).global();
        // The pacing of a client's frames, which Vulkan's swapchains and
        // games ask for: public, made after every global before them
        // (`pacing`).
        let _fifo = FifoState::new::<Self>(display).global();
        let _commit_timing = CommitTimingState::new::<Self>(display).global();
        let _tearing_control = TearingControlState::new::<Self>(display).global();
        // Which of its application's windows a window is, and a client's
        // session of windows: public, by which each window is given back
        // its layout (`restore`, decision 0361). After every global
        // before them, which keep their places.
        let _toplevel_tag = ToplevelTagState::new::<Self>(display).global();
        let _sessions = SessionManagementState::global::<Self>(display);
        // A pointer locked or confined to a window, and a device's motion
        // as it came: public, as the pointer is, and held only for the
        // window with both foci (`atomos_wayland::seat`, M22.373). After
        // every global before them, which keep their places.
        let _pointer_constraints = PointerConstraintsState::new::<Self>(display, seat).global();
        let _relative_pointer = RelativePointerState::new::<Self>(display, seat).global();
        // Drawing tablets, their tools and pads: public, as the pointer is,
        // told to the client under a tool and to the keyboard's for a pad
        // (`tablet`, roadmap M22.155). After every global before it, which
        // keep their places.
        let tablets = TabletState::new::<Self>(display, serials);
        // A window marked as a modal dialog of the window it belongs to:
        // public, as it says something of its client's own windows alone,
        // by which the dialog is attached to its parent (`dialog`). After
        // every global before it, which keep their places.
        let _dialog = DialogState::new::<Self>(display).global();
        tablets
    }
    /// The global of typing beside `seat`, made on `display`: keys
    /// resolved and composed once, for every client that reads them so
    /// (`atomos_keys_v1`) -- public, as a client learns of its own keys
    /// alone.
    pub(super) fn typing_globals(display: &DisplayHandle, seat: &SeatState) {
        let _keys = seat.serve_keys::<Self>(display);
    }
    /// A layer of one colour, the factor a surface is drawn at, the
    /// desktop's motions run on an app's layers while it sleeps, and a
    /// surface marked protected, left out of every capture: public globals
    /// the atomos user interface library uses (decision 0393), made on
    /// `display` in this order, and the motions' state. Who may mark a
    /// surface is asked of each mark, not of the global
    /// (`atomos_wayland::protected_surface::ground`).
    pub(super) fn library_globals(display: &DisplayHandle) -> MotionState {
        let _single_pixel_buffer = SinglePixelBufferState::new::<Self>(display).global();
        let _alpha_modifier = AlphaModifierState::new::<Self>(display).global();
        let motion = MotionState::new::<Self>(display);
        let _protected_surface = ProtectedSurfaceState::new::<Self>(display);
        motion
    }
}

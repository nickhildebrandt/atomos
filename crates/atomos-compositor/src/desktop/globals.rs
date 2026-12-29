// SPDX-License-Identifier: GPL-3.0-or-later

//! The globals made after every other one, in the order they are
//! announced in: each made after those before it, so that every global
//! already offered keeps the place it had ([`Desktop::new`]).

use std::sync::Arc;

use atomos_wayland::clipboard_history::ClipboardHistoryState;
use atomos_wayland::commit_timing::CommitTimingState;
use atomos_wayland::data_control::DataControlState;
use atomos_wayland::fifo::FifoState;
use atomos_wayland::primary_selection::PrimarySelectionState;
use atomos_wayland::seat::{PointerGesturesState, SeatState};
use atomos_wayland::serial::SerialCounter;
use atomos_wayland::session_management::SessionManagementState;
use atomos_wayland::tablet::TabletState;
use atomos_wayland::tearing_control::TearingControlState;
use atomos_wayland::toplevel_tag::ToplevelTagState;
use wayland_server::DisplayHandle;

use super::Desktop;

impl Desktop {
    /// The globals made after every other one, in this order, each after
    /// those before it, so that every global made before them is announced
    /// at the place it had; `seat` is the seat whose pointer the gestures
    /// are of, and `serials` the counter tablets' serials come from. Returns
    /// tablet-v2's state, made last.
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
        // Drawing tablets, their tools and pads: public, as the pointer is,
        // told to the client under a tool and to the keyboard's for a pad
        // (`tablet`, roadmap M22.155). After every global before it, which
        // keep their places.
        TabletState::new::<Self>(display, serials)
    }
}

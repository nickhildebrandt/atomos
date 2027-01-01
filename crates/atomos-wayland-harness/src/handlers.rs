// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The reference compositor's answer to each handler of `atomos-wayland`:
//! every call kept for a test to read, and each answer the one its fields
//! give -- as a compositor acts ([`Conduct::Acting`]), or only kept
//! ([`Conduct::Recording`]).

use atomos_wayland::activation::{ActivationHandler, ActivationState, TokenData};
use atomos_wayland::compositor::{
    self, Attached, BufferAssignment, CompositorHandler, Pace, Unready,
};
use atomos_wayland::data_device::DataDeviceHandler;
use atomos_wayland::geometry::Size;
use atomos_wayland::motion::{MotionHandler, MotionState};
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::seat::{CursorImage, SeatHandler};
use atomos_wayland::protected_surface::{Ground, ProtectedSurfaceHandler, ProtectedSurfaceState};
use atomos_wayland::selection::{SecretTerms, SelectionHandler};
use atomos_wayland::serial::Serial;
use atomos_wayland::session_management::{SessionManagementHandler, SessionManagementState};
use atomos_wayland::shell::{Area, ShellHandler, ShellState};
use atomos_wayland::tablet::{TabletHandler, ToolId};
use atomos_wayland::text_input::TextState;
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_manager_v1::AtomosProtectedSurfaceManagerV1;
use atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_v1::AtomosProtectedSurfaceV1;
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ContentPurpose;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{Client, ClientId, Resource};

use crate::{Conduct, Field, Grants, Harness, Naming, Seen, ShellRequest};

/// The screen's size, which a window maximised or made full screen is
/// given ([`crate::screen`]).
const SCREEN: (i32, i32) = (1920, 1080);

impl CompositorHandler for Harness {
    fn new_surface(&mut self, surface: &WlSurface) {
        self.surfaces.push(surface.clone());
    }

    fn commit(&mut self, surface: &WlSurface) {
        self.committed.push(surface.clone());
        if self.conduct == Conduct::Recording {
            return;
        }
        // A buffer applied is the compositor's to read and let go of, with
        // its commit's release callbacks.
        let taken = compositor::with_state(surface, |state| {
            (
                state.buffer.take(),
                std::mem::take(&mut state.release_callbacks),
            )
        });
        if let Some((Some(BufferAssignment::New(held)), releases)) = taken {
            Attached::new(held, releases).release();
        }
        // A motion applied runs instead of the surface's last, where its
        // object still lives.
        let applied = compositor::with_state(surface, |state| state.motion.take()).flatten();
        if let Some(running) = applied.filter(|running| running.object.is_alive()) {
            self.motions.retain(|(of, _)| of != surface);
            self.motions.push((surface.clone(), running));
        }
    }

    /// Now is the harness's clock, and every surface is shown unless a
    /// test hid them.
    fn pace(&self, _surface: &WlSurface) -> Pace {
        Pace {
            now: self.monotonic(),
            shown: self.seen == Seen::Shown,
        }
    }

    fn paced(&mut self, surface: &WlSurface) {
        if !self.paced.contains(surface) {
            self.paced.push(surface.clone());
        }
    }

    fn destroyed(&mut self, surface: &WlSurface) {
        self.destroyed.push(surface.clone());
    }

    fn subsurface_destroyed(&mut self, surface: &WlSurface) {
        self.subsurfaces_destroyed
            .push((surface.clone(), compositor::parent(surface)));
    }

    fn unready(&mut self, surface: &WlSurface, unready: Unready) {
        self.unready.push((surface.clone(), unready));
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

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        // A window made again on the surface starts without the hint.
        self.modal.retain(|modal| modal != toplevel.wl_surface());
        self.toplevels_destroyed.push(toplevel);
    }

    fn answered(&mut self, client: &Client) {
        self.answered.push(client.id());
    }

    fn popup_destroyed(&mut self, popup: PopupSurface) {
        self.popups_destroyed.push(popup);
    }

    /// A grab refused is dismissed, as a compositor dismisses a popup
    /// whose grab it does not grant.
    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        if !self.grants.grant(serial, self.serials.latest()) {
            popup.send_popup_done();
        }
        self.grabs.push((popup, serial));
    }

    fn window_request(&mut self, toplevel: ToplevelSurface, request: WindowRequest) {
        if self.conduct == Conduct::Acting
            && matches!(request, WindowRequest::Maximise | WindowRequest::Fullscreen)
        {
            toplevel.with_pending(|pending| pending.size = Some(Size::new(SCREEN.0, SCREEN.1)));
        }
        self.requests.push(request);
    }

    fn acts_on(&self, request: &WindowRequest) -> bool {
        (self.acting)(request)
    }

    fn parent_changed(&mut self, toplevel: ToplevelSurface) {
        self.parents_told.push(toplevel.wl_surface().clone());
    }

    fn modal_changed(&mut self, toplevel: ToplevelSurface) {
        let surface = toplevel.wl_surface();
        self.modal.retain(|modal| modal != surface);
        if toplevel.is_modal() {
            self.modal.push(surface.clone());
        }
        self.modal_told.push((surface.clone(), toplevel.is_modal()));
    }
}

impl SeatHandler for Harness {
    fn cursor_image(&mut self, image: CursorImage) {
        self.cursors.push(image);
    }

    /// The pointer put where the lock's client said, and its client told,
    /// as a compositor puts it.
    fn unlocked_at(&mut self, surface: &WlSurface, at: (f64, f64)) {
        if self.conduct == Conduct::Acting {
            self.pointer_at = at;
            self.seat.pointer_motion(self.pointer_motions, at.0, at.1);
        }
        self.unlocked_at.push((surface.clone(), at));
    }
}

impl SelectionHandler for Harness {
    fn grants_selection(&self, client: &ClientId, serial: Serial) -> bool {
        self.selection_grants
            .borrow_mut()
            .push((client.clone(), serial));
        self.grants.grant(serial, self.serials.latest())
    }

    fn copies_from_sensitive_field(&self, _client: &ClientId) -> bool {
        self.field == Field::Sensitive
    }

    /// Never while the session is locked, as the compositor grants it.
    fn grants_control(&self) -> bool {
        self.grants_control != Grants::Nothing && !self.session_lock.is_locked()
    }

    fn stands_in_for(&self, client: &Client) -> bool {
        self.unkept.as_ref() != Some(&client.id())
    }

    /// The harness's clock, a frame's length on at each frame shown.
    fn monotonic_us(&self) -> i64 {
        self.now_us
    }

    /// Kept: the harness keeps no journal, and its clients' reads of a
    /// secret before any act are what a test reads and a fuzz target
    /// drives.
    fn secret_withheld(&mut self, client: &Client) {
        self.secrets_withheld.push(client.id());
    }

    /// [`Harness::narrowed`]'s terms for a secret whose source offers its
    /// mime type, the default for every other.
    fn secret_terms(&self, _client: &ClientId, mime_types: &[WireString]) -> SecretTerms {
        self.narrowed
            .filter(|(marker, _)| mime_types.iter().any(|offered| offered.as_str() == *marker))
            .map_or(SecretTerms::DEFAULT, |(_, terms)| terms)
    }
}

impl ProtectedSurfaceHandler for Harness {
    /// A password's field, enabled, wherever the field with the focus is
    /// sensitive ([`crate::Act::Sensitive`]): the harness has one client.
    fn field_on(&self, _surface: &WlSurface) -> Option<TextState> {
        (self.field == Field::Sensitive).then(|| TextState {
            enabled: true,
            purpose: WEnum::Value(ContentPurpose::Password),
            ..TextState::default()
        })
    }

    fn mark_granted(&mut self, _client: &Client, _surface: &WlSurface, _ground: Ground) {
        self.protections_granted += 1;
    }

    fn mark_refused(&mut self, _client: &Client, _surface: &WlSurface) {
        self.protections_refused += 1;
    }
}

impl TabletHandler for Harness {
    fn tool_cursor(&mut self, tool: ToolId, image: CursorImage) {
        self.tool_cursors.push((tool, image));
    }
}

/// A drag goes on until its source goes, or an act drops or cancels it.
impl DataDeviceHandler for Harness {
    fn grants_drag(&self, client: &ClientId, origin: &WlSurface, serial: Serial) -> bool {
        self.drag_grants
            .borrow_mut()
            .push((client.clone(), origin.clone(), serial));
        self.grants.grant(serial, self.serials.latest())
    }

    fn drag_started(&mut self) {
        self.drags_started += 1;
    }

    fn drag_ended(&mut self) {
        self.drags_ended += 1;
    }

    fn drag_refused(&mut self, _origin: &WlSurface, _serial: Serial) {
        self.drags_refused += 1;
    }
}

impl RetainedHandler for Harness {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

impl ActivationHandler for Harness {
    fn activation_state(&mut self) -> &mut ActivationState {
        &mut self.activation
    }

    fn monotonic_us(&self) -> i64 {
        self.now_us
    }

    fn inputs(&self) -> u64 {
        self.inputs
    }

    fn token_requested(&mut self, data: &TokenData) -> bool {
        self.token_requests.push(data.clone());
        match self.tokens {
            Grants::Latest => data
                .serial
                .as_ref()
                .is_some_and(|(serial, _)| *serial == self.serials.latest()),
            Grants::Input => true,
            Grants::Nothing => false,
        }
    }

    fn activation_requested(&mut self, data: TokenData, surface: WlSurface) {
        if self.conduct == Conduct::Acting {
            self.seat.set_keyboard_focus(Some(&surface));
        }
        self.activations.push((data, surface));
    }
}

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
        match &mut self.naming {
            Naming::Counted => {
                let made = self.sessions_made;
                self.sessions_made = made.checked_add(1)?;
                let id = format!("session-{made}");
                self.sessions_kept.push(id.clone());
                Some(id)
            }
            Naming::Listed(ids) => (!ids.is_empty()).then(|| ids.remove(0)),
        }
    }

    fn session_removed(&mut self, session: &str) {
        self.sessions_told.push(format!("removed {session}"));
        self.sessions_kept.retain(|kept| kept != session);
    }

    fn window_removed(&mut self, session: &str, name: &str) {
        self.sessions_told
            .push(format!("window removed {session} {name}"));
    }

    fn window_renamed(&mut self, session: &str, from: &str, to: &str) {
        self.sessions_told
            .push(format!("renamed {session} {from} {to}"));
    }
}

/// The shell's global is shown and bound, and a caption set kept; nothing
/// else is asked of it -- the protocol is tested with its own compositor
/// in `atomos-wayland`'s `desktop_shell` tests.
impl ShellHandler for Harness {
    fn shell_state(&mut self) -> &mut ShellState {
        &mut self.shell
    }

    fn bound(&mut self) {
        self.shell_requests.push(ShellRequest::Bound);
    }

    fn unbound(&mut self) {
        self.shell_requests.push(ShellRequest::Unbound);
    }

    fn set_overview(&mut self, shown: bool) {
        self.shell_requests.push(ShellRequest::Overview(shown));
    }

    fn activate_application(&mut self, app_id: &str) {
        self.shell_requests
            .push(ShellRequest::Application(app_id.to_owned()));
    }

    fn activate_window(&mut self, window: u32) {
        self.shell_requests.push(ShellRequest::Activate(window));
    }

    fn close_window(&mut self, window: u32) {
        self.shell_requests.push(ShellRequest::Close(window));
    }

    fn switch_workspace(&mut self, index: u32) {
        self.shell_requests.push(ShellRequest::Workspace(index));
    }

    fn move_window_to_workspace(&mut self, window: u32, index: u32) {
        self.shell_requests
            .push(ShellRequest::MoveToWorkspace(window, index));
    }

    fn set_overview_areas(
        &mut self,
        windows: Option<Area>,
        strip: Option<Area>,
        dock: Option<Area>,
    ) {
        self.shell_requests
            .push(ShellRequest::OverviewAreas(windows, strip, dock));
    }

    fn click_switcher_application(&mut self, window: u32) {
        self.shell_requests
            .push(ShellRequest::SwitcherApplication(window));
    }

    fn click_switcher_window(&mut self, window: u32) {
        self.shell_requests
            .push(ShellRequest::SwitcherWindow(window));
    }

    fn wait_for_window(&mut self, window: u32) {
        self.shell_requests.push(ShellRequest::Wait(window));
    }

    fn force_quit_window(&mut self, window: u32) {
        self.shell_requests.push(ShellRequest::ForceQuit(window));
    }

    fn set_caption(&mut self, window: u32, icon: WlSurface, title: WlSurface) {
        self.captions.push((window, icon, title));
    }
}

atomos_wayland::delegate_compositor!(Harness);
atomos_wayland::delegate_shm!(Harness);
atomos_wayland::delegate_output!(Harness);
atomos_wayland::delegate_xdg_shell!(Harness);
atomos_wayland::delegate_data_device!(Harness);
atomos_wayland::delegate_primary_selection!(Harness);
atomos_wayland::delegate_data_control!(Harness);
atomos_wayland::delegate_clipboard_history!(Harness);
atomos_wayland::delegate_seat!(Harness);
atomos_wayland::delegate_pointer_gestures!(Harness);
atomos_wayland::delegate_pointer_constraints!(Harness);
atomos_wayland::delegate_relative_pointer!(Harness);
atomos_wayland::delegate_activation!(Harness);
atomos_wayland::delegate_presentation!(Harness);
atomos_wayland::delegate_viewporter!(Harness);
atomos_wayland::delegate_fractional_scale!(Harness);
atomos_wayland::delegate_fifo!(Harness);
atomos_wayland::delegate_commit_timing!(Harness);
atomos_wayland::delegate_tearing_control!(Harness);
atomos_wayland::delegate_single_pixel_buffer!(Harness);
atomos_wayland::delegate_alpha_modifier!(Harness);
atomos_wayland::delegate_motion!(Harness);
atomos_wayland::delegate_session_lock!(Harness);
atomos_wayland::delegate_security_context!(Harness);
atomos_wayland::delegate_toplevel_tag!(Harness);
atomos_wayland::delegate_dialog!(Harness);
atomos_wayland::delegate_session_management!(Harness);
atomos_wayland::delegate_shell!(Harness);
atomos_wayland::delegate_text_input!(Harness);
atomos_wayland::delegate_tablet!(Harness);
atomos_wayland_server::delegate_global_dispatch!(Harness: [AtomosProtectedSurfaceManagerV1: ()] => ProtectedSurfaceState);
atomos_wayland_server::delegate_dispatch!(Harness: [AtomosProtectedSurfaceManagerV1: ()] => ProtectedSurfaceState);
atomos_wayland_server::delegate_make!(Harness: [AtomosProtectedSurfaceManagerV1: ()] => ProtectedSurfaceState);
atomos_wayland_server::delegate_dispatch!(Harness: [AtomosProtectedSurfaceV1: atomos_wayland::protected_surface::ProtectedSurfaceData] => ProtectedSurfaceState);

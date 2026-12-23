// SPDX-License-Identifier: Apache-2.0

//! Who a client is, and which privileged globals it may see.
//!
//! A Wayland global is either public -- surfaces, buffers, windows, the
//! seat, every client needs them -- or privileged: a global that lets its
//! client draw above every window, lock the session, or speak for other
//! programs. The public socket advertises no privileged global (rules
//! R22.34, desktop-quality SE-16), and each privileged global is seen only
//! by the roles this module's one table, [`ROLES`], gives it to (SE-17):
//! the lock client gets the session lock and nothing else, the launcher
//! the security contexts, the input method its own global and the virtual
//! keyboard, and so on. There is no single "privileged" bit.
//!
//! A client's [`Access`] is fixed when the compositor inserts it, by the
//! [`ClientAccess`] it is inserted with, and never changes:
//!
//! - **[`Access::Public`]**: a client of the public socket.
//! - **[`Access::Shell`]**: a program the compositor started in a role --
//!   a component of the shell, or the input method -- on one end of a
//!   socket pair it made, the other end handed to the child as
//!   `WAYLAND_SOCKET`. A connection nobody else
//!   can obtain is the only unforgeable privilege: nothing here goes by a
//!   program's path, its application id, its cgroup or its environment
//!   (desktop-quality ST-3).
//! - **[`Access::Sandboxed`]**: a client of a socket made through
//!   `wp_security_context_v1` (the [`crate::security_context`] module), the
//!   sandbox's metadata attached. It sees the public globals only, and may
//!   not make a security context of its own (no nesting).
//!
//! A global is hidden by `GlobalDispatch::can_view`, which every privileged
//! global answers by [`permits`]: this crate's own, and the input method's
//! and the virtual keyboard's through the filter the compositor hands them. The backend refuses a bind
//! of a global its client may not view as a bind of a global that does not
//! exist -- `wl_display.invalid_object`, ending the client -- so a client
//! that guesses a global's name gains nothing (the protocol tests bind
//! every privileged global from every access by name).
//!
//! A client inserted with a [`wayland_server::backend::ClientData`] of
//! another type is public: the least privilege is the default.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use wayland_server::Client;
use wayland_server::backend::protocol::ProtocolError;
use wayland_server::backend::{ClientData, ClientId, DisconnectReason};

use crate::locking::locked;

/// A program the compositor starts in a role on a socket pair (rules
/// R22.38) -- a component of the shell, or the input method -- each with
/// the privileges [`ROLES`] gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellRole {
    /// The top bar: the clock and its calendar, the quick settings.
    Panel,
    /// The activities overview: the search, the dock, the workspaces and
    /// the windows' captions in the overview the compositor draws.
    Overview,
    /// The application switcher of Alt+Tab, a process of its own so that
    /// it works while the overview's is gone (desktop-quality ST-1).
    Switcher,
    /// Notifications, as banners and in their list.
    Notifications,
    /// The lock screen, the one client that may lock and unlock the
    /// session (SE-21).
    Lock,
    /// The login screen: one full-screen window, the only client of a
    /// compositor in greeter mode, which has no public socket. It needs no
    /// privileged global; its connection is what sets it apart.
    Greeter,
    /// The sandbox's launcher, which makes each sandboxed app's own socket
    /// through `wp_security_context_v1` (SE-12).
    Launcher,
    /// The input method (decision 0222): it is told what the focused field
    /// holds, writes into it and types keys for it, so it alone may (SE-17).
    InputMethod,
}

/// A privileged global: one a public client never sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Privilege {
    /// `zwlr_layer_shell_v1`: surfaces placed on the output's layers,
    /// above or below every window, with exclusive zones.
    LayerShell,
    /// `ext_session_lock_manager_v1`: locking the session.
    SessionLock,
    /// `wp_security_context_manager_v1`: making sockets whose clients are
    /// sandboxed.
    SecurityContext,
    /// `zwp_input_method_manager_v2`: being told the focused field's text
    /// and writing into it.
    InputMethod,
    /// `zwp_virtual_keyboard_manager_v1`: typing keys as the seat's
    /// keyboard.
    VirtualKeyboard,
}

/// Each role and the privileges it has: the one table every privileged
/// global is answered from. A role not named has none.
pub const ROLES: &[(ShellRole, &[Privilege])] = &[
    (ShellRole::Panel, &[Privilege::LayerShell]),
    (ShellRole::Overview, &[Privilege::LayerShell]),
    (ShellRole::Switcher, &[]),
    (ShellRole::Notifications, &[Privilege::LayerShell]),
    (ShellRole::Lock, &[Privilege::SessionLock]),
    (ShellRole::Greeter, &[]),
    (ShellRole::Launcher, &[Privilege::SecurityContext]),
    (
        ShellRole::InputMethod,
        &[Privilege::InputMethod, Privilege::VirtualKeyboard],
    ),
];

/// The privileges `role` has, as [`ROLES`] gives them.
#[must_use]
pub fn privileges(role: ShellRole) -> &'static [Privilege] {
    ROLES
        .iter()
        .find(|(held, _)| *held == role)
        .map_or(&[], |(_, privileges)| privileges)
}

/// What a sandbox said of the app whose socket it made: each field as
/// `wp_security_context_v1` set it, or `None` where it was not set.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct SandboxIdentity {
    /// The sandbox engine, reverse-DNS: `de.ts13.atomos.sandbox`.
    pub engine: Option<String>,
    /// The app's id, as its sandbox names it.
    pub app_id: Option<String>,
    /// The running instance of the app.
    pub instance_id: Option<String>,
}

/// Who a client is: how it reached the compositor.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Access {
    /// A client of the public socket.
    Public,
    /// A client of a socket a sandbox made for one app.
    Sandboxed(SandboxIdentity),
    /// A component of the shell, on a socket pair the compositor made.
    Shell(ShellRole),
}

/// What the display holds for each client: its [`Access`], why it was
/// disconnected once it was, and whether a refusal of its DMA-BUF buffers
/// was said -- what lasts exactly as long as the client, and goes with it.
/// Every client of the compositor is inserted with one.
#[derive(Debug)]
pub struct ClientAccess {
    access: Access,
    ended: Mutex<Option<DisconnectReason>>,
    dmabuf_refused: AtomicBool,
}

impl ClientAccess {
    /// A client with `access`.
    #[must_use]
    pub const fn new(access: Access) -> Self {
        Self {
            access,
            ended: Mutex::new(None),
            dmabuf_refused: AtomicBool::new(false),
        }
    }

    /// A client of the public socket.
    #[must_use]
    pub const fn public() -> Self {
        Self::new(Access::Public)
    }

    /// A component of the shell in `role`.
    #[must_use]
    pub const fn shell(role: ShellRole) -> Self {
        Self::new(Access::Shell(role))
    }

    /// A client of a sandbox's socket, with what the sandbox said of it.
    #[must_use]
    pub const fn sandboxed(identity: SandboxIdentity) -> Self {
        Self::new(Access::Sandboxed(identity))
    }

    /// Who the client is.
    #[must_use]
    pub const fn access(&self) -> &Access {
        &self.access
    }

    /// Whether the client was disconnected.
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        locked(&self.ended).is_some()
    }

    /// The protocol error the client was ended with, where it was ended
    /// for one rather than by closing its connection.
    #[must_use]
    pub fn protocol_error(&self) -> Option<ProtocolError> {
        match &*locked(&self.ended) {
            Some(DisconnectReason::ProtocolError(error)) => Some(error.clone()),
            Some(DisconnectReason::ConnectionClosed) | None => None,
        }
    }

    /// Whether this is the first refusal of the client's DMA-BUF buffers:
    /// the one a compositor says, once of each client, so that a client
    /// refused again and again fills no journal.
    pub fn first_dmabuf_refusal(&self) -> bool {
        !self.dmabuf_refused.swap(true, Ordering::Relaxed)
    }
}

impl ClientData for ClientAccess {
    // The backend's own empty answer to the client's start is kept.
    fn disconnected(&self, _client: ClientId, reason: DisconnectReason) {
        *locked(&self.ended) = Some(reason);
    }
}

/// Who `client` is; [`Access::Public`] for a client inserted without a
/// [`ClientAccess`].
#[must_use]
pub fn access_of(client: &Client) -> Access {
    client
        .get_data::<ClientAccess>()
        .map_or(Access::Public, |data| data.access.clone())
}

/// The shell role `client` was inserted with, where it is a component of
/// the shell.
#[must_use]
pub fn role_of(client: &Client) -> Option<ShellRole> {
    match client.get_data::<ClientAccess>()?.access {
        Access::Shell(role) => Some(role),
        Access::Public | Access::Sandboxed(_) => None,
    }
}

/// Whether `client` may see and bind the global of `privilege`: only a
/// shell component whose role [`ROLES`] gives it.
#[must_use]
pub fn permits(client: &Client, privilege: Privilege) -> bool {
    role_of(client).is_some_and(|role| privileges(role).contains(&privilege))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{ClientAccess, Privilege, ROLES, ShellRole, privileges};

    /// Every role, so that a role added without a row of the table is
    /// found by the test below.
    const EVERY_ROLE: [ShellRole; 8] = [
        ShellRole::Panel,
        ShellRole::Overview,
        ShellRole::Switcher,
        ShellRole::Notifications,
        ShellRole::Lock,
        ShellRole::Greeter,
        ShellRole::Launcher,
        ShellRole::InputMethod,
    ];

    #[test]
    fn a_client_s_first_dmabuf_refusal_is_its_only_first_and_another_s_is_its_own() {
        let client = ClientAccess::public();
        assert!(client.first_dmabuf_refusal());
        assert!(!client.first_dmabuf_refusal());
        assert!(!client.first_dmabuf_refusal());
        let another = ClientAccess::shell(ShellRole::Panel);
        assert!(another.first_dmabuf_refusal());
    }

    #[test]
    fn every_role_has_exactly_one_row_and_no_privilege_twice() {
        for role in EVERY_ROLE {
            let rows = ROLES.iter().filter(|(held, _)| *held == role).count();
            assert_eq!(rows, 1, "{role:?} has {rows} rows");
            let held = privileges(role);
            let distinct: HashSet<_> = held.iter().collect();
            assert_eq!(distinct.len(), held.len(), "{role:?} names one twice");
        }
        assert_eq!(ROLES.len(), EVERY_ROLE.len());
    }

    #[test]
    fn the_lock_and_the_launcher_have_their_one_privilege_alone() {
        // SE-17: the lock client gets the session lock only, and nothing
        // else may lock; the launcher alone makes security contexts.
        assert_eq!(privileges(ShellRole::Lock), [Privilege::SessionLock]);
        assert_eq!(
            privileges(ShellRole::Launcher),
            [Privilege::SecurityContext]
        );
        for (role, held) in ROLES {
            if *role != ShellRole::Lock {
                assert!(!held.contains(&Privilege::SessionLock), "{role:?}");
            }
            if *role != ShellRole::Launcher {
                assert!(!held.contains(&Privilege::SecurityContext), "{role:?}");
            }
        }
        assert_eq!(privileges(ShellRole::Greeter), []);
    }

    #[test]
    fn the_input_method_alone_speaks_for_the_keyboard() {
        // SE-17: what a field holds, and keys typed for it, are the input
        // method's alone.
        assert_eq!(
            privileges(ShellRole::InputMethod),
            [Privilege::InputMethod, Privilege::VirtualKeyboard]
        );
        for (role, held) in ROLES {
            if *role != ShellRole::InputMethod {
                assert!(!held.contains(&Privilege::InputMethod), "{role:?}");
                assert!(!held.contains(&Privilege::VirtualKeyboard), "{role:?}");
            }
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell: its components, each a process of its own that the
//! compositor starts and keeps running ([`supervisor`], with the waits of
//! [`backoff`]), and what they are told and ask over atomos's private
//! protocol, `atomos_shell_v1` (`atomos_wayland::shell`).
//!
//! gnome-shell is one process with Mutter; here the top bar, the overview
//! with its search and dock, the window switcher and the close dialog are
//! each a GTK 4 process (`atomos-shell`, the rulebook's R22.38), so that a
//! crash of one leaves the compositor and the others running and the
//! crashed one comes back -- after 100 ms, each wait twice the last up to
//! 5 s, and given up at its sixth end within a minute (desktop-quality
//! ST-1, ST-2). One that hangs instead -- its main loop held, so that it
//! does not answer the compositor's ping -- is ended through its pidfd and
//! comes back the same way (`desktop::liveness`). The compositor draws
//! the windows' pictures in the overview itself, so that no window's
//! content ever leaves it; a component draws only its own widgets, placed
//! by its role.
//!
//! In greeter mode the compositor starts no component but the greeter, its
//! one client, and ends with it ([`greeter`]).

pub mod backoff;
pub mod greeter;
pub mod supervisor;

use atomos_wayland_protocols::role::ShellRole;

/// The shell's components, each by its role -- which decides the globals
/// its connections see (`atomos_wayland::access`), and whose word its
/// process is started with: the top bar; the overview's search,
/// workspaces, window captions and dock; the window switcher's popup; and
/// the close dialog over a window whose client does not answer. The
/// switcher is a process of its own so that Alt+Tab is shown while the
/// overview's process is down, and the close dialog so that it is shown
/// whatever another component does.
pub const COMPONENTS: [ShellRole; 4] = [
    ShellRole::Panel,
    ShellRole::Overview,
    ShellRole::Switcher,
    ShellRole::CloseDialog,
];

// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell: its components, each a process of its own that the
//! compositor starts and keeps running ([`supervisor`], with the waits of
//! [`backoff`]), and what they are told and ask over atomos's private
//! protocol, `atomos_shell_v1` (`atomos_wayland::shell`).
//!
//! gnome-shell is one process with Mutter; here the top bar, the overview
//! with its search and dock, and the window switcher are each a GTK 4
//! process (`atomos-shell`, the rulebook's R22.38), so that a crash of one
//! leaves the compositor and the others running and the crashed one comes
//! back -- after 100 ms, each wait twice the last up to 5 s, and given up
//! at its sixth end within a minute (desktop-quality ST-1, ST-2). The compositor draws
//! the windows' pictures in the overview itself, so that no window's
//! content ever leaves it; a component draws only its own widgets, placed
//! by its role.

pub mod backoff;
pub mod supervisor;

use atomos_wayland_protocols::role::ShellRole;

/// The shell's components, each by its role -- which decides the globals
/// its connections see (`atomos_wayland::access`), and whose word its
/// process is started with: the top bar; the overview's search,
/// workspaces, window captions and dock; and the window switcher's popup.
/// The switcher is a process of its own so that Alt+Tab is shown while the
/// overview's process is down.
pub const COMPONENTS: [HandedRole; 3] = [
    HandedRole::Panel,
    HandedRole::Overview,
    HandedRole::Switcher,
];

/// A role the compositor hands a program it starts itself, with a socket
/// whose other end only that program holds (rules R22.34): every
/// [`ShellRole`] but the protected dialog's, whose role comes only with a
/// live question's cookie from the login daemon (roadmap M22.227). So no
/// path that serves a started program can be written to serve it as the
/// dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandedRole {
    /// [`ShellRole::Panel`].
    Panel,
    /// [`ShellRole::Overview`].
    Overview,
    /// [`ShellRole::Switcher`].
    Switcher,
    /// [`ShellRole::Notifications`].
    Notifications,
    /// [`ShellRole::Lock`].
    Lock,
    /// [`ShellRole::Greeter`].
    Greeter,
    /// [`ShellRole::Launcher`].
    Launcher,
    /// [`ShellRole::InputMethod`].
    InputMethod,
}

impl HandedRole {
    /// The role `role` is, where the compositor hands it: never
    /// [`ShellRole::Prompt`].
    #[must_use]
    pub const fn of(role: ShellRole) -> Option<Self> {
        match role {
            ShellRole::Panel => Some(Self::Panel),
            ShellRole::Overview => Some(Self::Overview),
            ShellRole::Switcher => Some(Self::Switcher),
            ShellRole::Notifications => Some(Self::Notifications),
            ShellRole::Lock => Some(Self::Lock),
            ShellRole::Greeter => Some(Self::Greeter),
            ShellRole::Launcher => Some(Self::Launcher),
            ShellRole::InputMethod => Some(Self::InputMethod),
            ShellRole::Prompt => None,
        }
    }

    /// The shell role this is.
    #[must_use]
    pub const fn shell_role(self) -> ShellRole {
        match self {
            Self::Panel => ShellRole::Panel,
            Self::Overview => ShellRole::Overview,
            Self::Switcher => ShellRole::Switcher,
            Self::Notifications => ShellRole::Notifications,
            Self::Lock => ShellRole::Lock,
            Self::Greeter => ShellRole::Greeter,
            Self::Launcher => ShellRole::Launcher,
            Self::InputMethod => ShellRole::InputMethod,
        }
    }

    /// The role's word ([`ShellRole::word`]): its program's argument.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.shell_role().word()
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;

    use super::HandedRole;

    /// Verifies: R22.34. Technique: partition. Oracle: specification.
    ///
    /// Roadmap M22.227. Every shell role is one the compositor hands, and
    /// is that role again, but the protected dialog's, which it never
    /// hands.
    #[test]
    fn every_role_but_the_dialog_s_is_handed_as_itself() {
        for role in ShellRole::ALL {
            let handed = HandedRole::of(role);
            assert_eq!(
                handed.map(HandedRole::shell_role),
                (role != ShellRole::Prompt).then_some(role),
                "{role:?}"
            );
            assert_eq!(handed.map(HandedRole::word), handed.map(|_| role.word()));
        }
    }
}

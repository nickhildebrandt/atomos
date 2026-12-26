// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell: its components, each a process of its own in a system unit
//! of its own, and what they are told and ask over atomos's private
//! protocol, `atomos_shell_v1` (`atomos_wayland::shell`), once the
//! compositor granted each its role by its unit ([`grant`]).
//!
//! gnome-shell is one process with Mutter; here the top bar, the overview
//! with its search and dock, the window switcher and the close dialog are
//! each a GTK 4 process (`atomos-shell`, the rulebook's R22.38), so that a
//! crash of one leaves the compositor and the others running and the
//! crashed one comes back. Each is a unit of the system's service manager,
//! run as the person in the person's session slice, started with the
//! session and stopped with it, and started again by its unit whenever it
//! ends by itself -- after 100 ms, the waits growing to 5 s and never given
//! up, counted afresh by each session (desktop-quality ST-1, ST-2) --
//! never by the compositor (decision D-20261222-2030). One that hangs
//! instead -- its main loop held, so that it does not answer the
//! compositor's ping -- is ended through the pidfd the kernel named as it
//! connected, and its unit starts it again the same way
//! (`desktop::liveness`). The components are `atomos_programs::SHELL_PARTS`.
//! The compositor draws the windows' pictures in the overview itself, so
//! that no window's content ever leaves it; a component draws only its own
//! widgets, placed by its role.
//!
//! In greeter mode the compositor serves no component but the greeter, its
//! one client, which it starts itself, and ends with it ([`greeter`]).

pub mod grant;
pub mod greeter;

use atomos_wayland_protocols::role::ShellRole;

/// A role the compositor grants a program -- by the unit that runs it
/// ([`grant`]), or by starting it itself on a socket whose other end only
/// that program holds ([`greeter`]; rules R22.34): every [`ShellRole`] but
/// the protected dialog's, whose role comes only with a live question's
/// cookie from the login daemon (roadmap M22.227). So no path that serves
/// a granted or started program can be written to serve it as the dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandedRole {
    /// [`ShellRole::Panel`].
    Panel,
    /// [`ShellRole::Overview`].
    Overview,
    /// [`ShellRole::Switcher`].
    Switcher,
    /// [`ShellRole::CloseDialog`].
    CloseDialog,
    /// [`ShellRole::ClipboardHistory`].
    ClipboardHistory,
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
            ShellRole::CloseDialog => Some(Self::CloseDialog),
            ShellRole::ClipboardHistory => Some(Self::ClipboardHistory),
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
            Self::CloseDialog => ShellRole::CloseDialog,
            Self::ClipboardHistory => ShellRole::ClipboardHistory,
            Self::Notifications => ShellRole::Notifications,
            Self::Lock => ShellRole::Lock,
            Self::Greeter => ShellRole::Greeter,
            Self::Launcher => ShellRole::Launcher,
            Self::InputMethod => ShellRole::InputMethod,
        }
    }

    /// The role's word ([`ShellRole::word`]): its unit's name's part, or
    /// its program's argument.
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

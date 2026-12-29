// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The component a process is: the program runs once per component,
//! `atomos-shell <role>`, each in a process of its own, so that one failing
//! takes no other with it (desktop-quality ST-1, the rulebook's R22.38).
//!
//! Each component plays one of the desktop's roles, the one enumeration the
//! compositor serves them by (`atomos_wayland_protocols::role`), and is
//! named by that role's word; this program plays four of them, so a
//! component is the role's part this program has a window for, and the
//! roles of other programs -- notifications, the lock screen, the greeter,
//! the launcher, and the clipboard history, a program of its own
//! (`atomos-clipboard-history`, roadmap M22.161) -- are none of its.

use std::fmt;

use atomos_wayland_protocols::role::ShellRole;

/// A component of the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The top bar: the Activities button, the clock and its date menu.
    Panel,
    /// The activities overview: the search, the workspace strip, the
    /// windows' captions and the dock.
    Overview,
    /// The window switcher of Alt+Tab.
    Switcher,
    /// The close dialog over a window whose client does not answer.
    CloseDialog,
}

/// Every role, in the order the usage names them.
pub const ROLES: [Role; 4] = [
    Role::Panel,
    Role::Overview,
    Role::Switcher,
    Role::CloseDialog,
];

impl Role {
    /// The desktop's role the component plays.
    #[must_use]
    pub const fn role(self) -> ShellRole {
        match self {
            Self::Panel => ShellRole::Panel,
            Self::Overview => ShellRole::Overview,
            Self::Switcher => ShellRole::Switcher,
            Self::CloseDialog => ShellRole::CloseDialog,
        }
    }

    /// The component's word on the command line: its role's.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.role().word()
    }
}

impl fmt::Display for Role {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;

    use super::ROLES;

    /// Verifies: REQ-ARG-16. Technique: partition -- the four roles this
    /// program plays. Oracle: specification (`atomos_wayland_protocols::role`,
    /// the one enumeration the compositor serves the components by: each
    /// component is named by its role's word, and no two play one role).
    #[test]
    fn the_shell_plays_four_roles_each_named_by_its_word() {
        let mut played: Vec<ShellRole> = Vec::new();
        for role in ROLES {
            assert_eq!(role.to_string(), role.role().word());
            assert!(!played.contains(&role.role()), "{role} twice");
            played.push(role.role());
        }
        assert_eq!(played.len(), 4);
    }
}

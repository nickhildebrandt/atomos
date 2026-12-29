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
//! the launcher, the input method, and the clipboard history, a program of
//! its own (`atomos-clipboard-history`, roadmap M22.161) -- are none of its.

use std::fmt;
use std::str::FromStr;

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

/// A role the command line named that is none of this program's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{given:?} is no role of the desktop shell: it is one of panel, overview, switcher or \
     close-dialog"
)]
pub struct Unknown {
    /// What was given.
    pub given: String,
}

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

    /// The component that plays `role`, where this program has one.
    #[must_use]
    pub const fn of(role: ShellRole) -> Option<Self> {
        match role {
            ShellRole::Panel => Some(Self::Panel),
            ShellRole::Overview => Some(Self::Overview),
            ShellRole::Switcher => Some(Self::Switcher),
            ShellRole::CloseDialog => Some(Self::CloseDialog),
            ShellRole::ClipboardHistory
            | ShellRole::Notifications
            | ShellRole::Lock
            | ShellRole::Greeter
            | ShellRole::Launcher
            | ShellRole::InputMethod
            | ShellRole::Prompt => None,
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

impl FromStr for Role {
    type Err = Unknown;

    fn from_str(given: &str) -> Result<Self, Self::Err> {
        ShellRole::from_word(given)
            .and_then(Self::of)
            .ok_or_else(|| Unknown {
                given: given.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;

    use super::{ROLES, Role, Unknown};

    #[test]
    fn each_role_reads_back_by_its_word() {
        for role in ROLES {
            assert_eq!(role.to_string().parse::<Role>(), Ok(role));
            assert_eq!(Role::of(role.role()), Some(role));
        }
        assert_eq!(
            "dock".parse::<Role>(),
            Err(Unknown {
                given: "dock".to_owned()
            })
        );
    }

    #[test]
    fn the_roles_of_other_programs_are_none_of_the_shell_s() {
        // Partition of the desktop's roles: the four this program plays,
        // and every other, which is refused by its own word.
        let played: Vec<ShellRole> = ROLES.into_iter().map(Role::role).collect();
        for role in ShellRole::ALL {
            let component = role.word().parse::<Role>();
            if played.contains(&role) {
                assert_eq!(component.map(Role::role), Ok(role));
            } else {
                assert_eq!(
                    component,
                    Err(Unknown {
                        given: role.word().to_owned()
                    })
                );
            }
        }
    }
}

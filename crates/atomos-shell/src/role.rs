// SPDX-License-Identifier: GPL-3.0-or-later

//! The component a process is: the compositor starts the program once per
//! role, `atomos-shell <role>`, each in a process of its own, so that one
//! failing takes no other with it (desktop-quality ST-1, the rulebook's
//! R22.38).

use std::fmt;
use std::str::FromStr;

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
}

/// Every role, in the order the usage names them.
pub const ROLES: [Role; 3] = [Role::Panel, Role::Overview, Role::Switcher];

/// A role the command line named that is none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{given:?} is no role of the shell: it is one of panel, overview or switcher")]
pub struct Unknown {
    /// What was given.
    pub given: String,
}

impl Role {
    /// The role's word on the command line.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Panel => "panel",
            Self::Overview => "overview",
            Self::Switcher => "switcher",
        }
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
        ROLES
            .into_iter()
            .find(|role| role.word() == given)
            .ok_or_else(|| Unknown {
                given: given.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{ROLES, Role, Unknown};

    #[test]
    fn each_role_reads_back_by_its_word() {
        for role in ROLES {
            assert_eq!(role.to_string().parse::<Role>(), Ok(role));
        }
        assert_eq!(
            "dock".parse::<Role>(),
            Err(Unknown {
                given: "dock".to_owned()
            })
        );
    }
}

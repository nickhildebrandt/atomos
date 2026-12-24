// SPDX-License-Identifier: Apache-2.0

//! The session at a machine's seat: what its screen, keyboard and pointer
//! are given to -- a desktop session, or a kiosk -- as logind has it, a
//! session with a seat (`sd_session_get_seat`, `seat0`).
//!
//! One fact with two blocks that say it, `desktop` and `kiosk`, which the
//! check step refuses together: whatever follows from a machine having a
//! seat session -- what its logins may hold of the memory, and what the
//! account the session runs its programs as holds (Q-229, measurement 0193)
//! -- follows from [`SeatSession::of`], never from either field read by
//! itself (Q-465: a machine is what its configuration holds, never a label).

use atomos_yaml::Spanned;

use crate::error::Location;
use crate::expectations::Origin;
use crate::schema::desktop::Desktop;
use crate::schema::kiosk::Kiosk;
use crate::schema::{Config, at};

/// The session at a machine's seat, by the block that declares it.
#[derive(Debug, Clone, Copy)]
pub enum SeatSession<'a> {
    /// A desktop session (Q-465): a person's, their compositor, shell and
    /// apps.
    Desktop(&'a Spanned<Desktop>),
    /// A kiosk (Q-109): one page or one program, as one account.
    Kiosk(&'a Spanned<Kiosk>),
}

impl<'a> SeatSession<'a> {
    /// `config`'s seat session, if it has one: its desktop session, or its
    /// kiosk. The check step refuses the two together; were both written,
    /// the desktop session is the one.
    #[must_use]
    pub fn of(config: &'a Config) -> Option<Self> {
        config
            .desktop
            .as_ref()
            .map(Self::Desktop)
            .or_else(|| config.kiosk.as_ref().map(Self::Kiosk))
    }

    /// The block that declares it, as the configuration writes it:
    /// `desktop` or `kiosk`.
    #[must_use]
    pub const fn block(self) -> &'static str {
        match self {
            Self::Desktop(_) => "desktop",
            Self::Kiosk(_) => "kiosk",
        }
    }

    /// What it is called in a sentence: `the desktop session`, `the kiosk`.
    #[must_use]
    pub const fn named(self) -> &'static str {
        match self {
            Self::Desktop(_) => "the desktop session",
            Self::Kiosk(_) => "the kiosk",
        }
    }

    /// Where the block is written.
    #[must_use]
    pub fn declared(self) -> Location {
        match self {
            Self::Desktop(desktop) => at(desktop),
            Self::Kiosk(kiosk) => at(kiosk),
        }
    }

    /// What is derived from it, by the block's place in the file
    /// ([`Origin::placed`]).
    #[must_use]
    pub fn origin(self) -> Origin {
        match self {
            Self::Desktop(desktop) => Origin::placed(self.block(), desktop),
            Self::Kiosk(kiosk) => Origin::placed(self.block(), kiosk),
        }
    }

    /// The line the block is written on.
    #[must_use]
    pub fn line(self) -> u64 {
        self.declared().line
    }

    /// The field that names the accounts the session runs its programs as:
    /// `desktop.users` or `kiosk.user`.
    #[must_use]
    pub const fn accounts_field(self) -> &'static str {
        match self {
            Self::Desktop(_) => "desktop.users",
            Self::Kiosk(_) => "kiosk.user",
        }
    }

    /// The accounts the session runs its programs as, each where the block
    /// names it: a desktop session's people, a kiosk's one account. Each
    /// holds of the memory what every login together may (measurement
    /// 0193), not an account's own share.
    #[must_use]
    pub fn accounts(self) -> Vec<&'a Spanned<String>> {
        match self {
            Self::Desktop(desktop) => desktop.value.users.iter().collect(),
            Self::Kiosk(kiosk) => vec![&kiosk.value.user],
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Whether an action of the machine may be taken, as gnome-session main
//! answers its `CanShutdown`, `CanReboot` and `CanSuspend` on
//! `org.gnome.SessionManager` (`GsmActionAvailability`, a `u` from 0 to
//! 3) and gnome-shell main reads it (`GnomeSession.ActionAvailability`,
//! `js/misc/gnomeSession.js`): the one definition of the numbers, which
//! atomos's session manager answers and atomos's shell reads (roadmap
//! M22.377), so that the two never number them apart.

/// Whether an action may be taken, in gnome-session's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActionAvailability {
    /// It cannot be taken, or its owner is not there: 0.
    #[default]
    Unavailable,
    /// Something holds it back, an inhibitor; asking shows what: 1.
    Blocked,
    /// It may be taken after an authentication: 2.
    Challenge,
    /// It may be taken: 3.
    Available,
}

impl ActionAvailability {
    /// Every availability, by its number.
    pub const ALL: [Self; 4] = [
        Self::Unavailable,
        Self::Blocked,
        Self::Challenge,
        Self::Available,
    ];

    /// Its number on the bus.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Unavailable => 0,
            Self::Blocked => 1,
            Self::Challenge => 2,
            Self::Available => 3,
        }
    }

    /// The availability numbered `number` on the bus; any other number is
    /// none gnome-session gives, and unavailable.
    #[must_use]
    pub const fn of_number(number: u32) -> Self {
        match number {
            1 => Self::Blocked,
            2 => Self::Challenge,
            3 => Self::Available,
            _ => Self::Unavailable,
        }
    }

    /// Whether a menu offers it: anything but unavailable
    /// (`SystemActions._updateHaveShutdown`).
    #[must_use]
    pub const fn offered(self) -> bool {
        !matches!(self, Self::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    //! Requirement: one numbering of gnome-session's availability (roadmap
    //! M22.377). Technique: a round trip over every value, and the numbers
    //! beyond them. Oracle: gnome-session main's `GsmActionAvailability`.

    use super::ActionAvailability;

    #[test]
    fn each_availability_is_numbered_as_gnome_session_numbers_it() {
        assert_eq!(
            ActionAvailability::ALL.map(ActionAvailability::number),
            [0, 1, 2, 3]
        );
        for availability in ActionAvailability::ALL {
            assert_eq!(
                ActionAvailability::of_number(availability.number()),
                availability
            );
        }
        for beyond in [4, u32::MAX] {
            assert_eq!(
                ActionAvailability::of_number(beyond),
                ActionAvailability::Unavailable
            );
        }
        assert_eq!(
            ActionAvailability::ALL.map(ActionAvailability::offered),
            [false, true, true, true]
        );
        assert_eq!(
            ActionAvailability::default(),
            ActionAvailability::Unavailable
        );
    }
}

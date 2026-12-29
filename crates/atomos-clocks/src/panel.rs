// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/clock.vala`; ported to Rust as one enum, no GObject interface
//! of the program's own.
//!
//! The four faces of the window (GNOME Clocks' `PanelId` and the
//! `Clock` interface, `src/clock.vala`): which one is shown, kept in the
//! settings by its nick, and the order the navigation keys step through.
//!
//! Upstream's faces implemented a GObject interface of their own; here
//! (R6.3) the window asks each face through this enum.

/// A face of the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosClocksPanel")]
pub enum Panel {
    /// The world clocks.
    #[default]
    #[enum_value(nick = "world")]
    World,
    /// The alarms.
    #[enum_value(nick = "alarm")]
    Alarm,
    /// The stopwatch.
    #[enum_value(nick = "stopwatch")]
    Stopwatch,
    /// The timers.
    #[enum_value(nick = "timer")]
    Timer,
}

impl Panel {
    /// Every face, in the window's order.
    pub const ALL: [Self; 4] = [Self::World, Self::Alarm, Self::Stopwatch, Self::Timer];

    /// The face's word: its nick in the settings, and its page's name in the
    /// window's stack.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::World => "world",
            Self::Alarm => "alarm",
            Self::Stopwatch => "stopwatch",
            Self::Timer => "timer",
        }
    }

    /// The face of a word; none for a word no face has.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|panel| panel.word() == word)
    }

    /// The face after this one, the first after the last
    /// (`on_navigate_forward`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::World => Self::Alarm,
            Self::Alarm => Self::Stopwatch,
            Self::Stopwatch => Self::Timer,
            Self::Timer => Self::World,
        }
    }

    /// The face before this one, the last before the first
    /// (`on_navigate_backward`).
    #[must_use]
    pub const fn previous(self) -> Self {
        match self {
            Self::World => Self::Timer,
            Self::Alarm => Self::World,
            Self::Stopwatch => Self::Alarm,
            Self::Timer => Self::Stopwatch,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Panel;

    #[test]
    fn every_face_is_found_by_its_name() {
        for panel in Panel::ALL {
            assert_eq!(Panel::of_word(panel.word()), Some(panel));
        }
        assert_eq!(Panel::of_word("weather"), None);
    }

    #[test]
    fn the_navigation_steps_round() {
        for panel in Panel::ALL {
            assert_eq!(panel.next().previous(), panel);
        }
        assert_eq!(Panel::Timer.next(), Panel::World);
        assert_eq!(Panel::World.previous(), Panel::Timer);
        let mut walked = vec![Panel::World];
        for _ in 0..3 {
            walked.push(walked[walked.len() - 1].next());
        }
        assert_eq!(walked, Panel::ALL);
    }
}

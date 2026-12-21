// SPDX-License-Identifier: GPL-3.0-or-later

//! The window switcher's choice: gnome-shell's `altTab.js` and
//! `switcherPopup.js` without their popup, which comes with the shell.
//!
//! Alt+Tab starts it on the applications in the order they were last used,
//! each standing for its most recently used window; the first press already
//! chooses the second, so that Alt+Tab and its release go back to the
//! application used before. Each further press moves on, with Shift back;
//! Escape cancels, and letting go of the modifier commits the choice. The
//! group switcher does the same over the windows of the focused
//! application. The shell's switcher component is told the entries and the
//! choice and draws the popup; while it is not shown, the chosen window is
//! shown above the others while the switch lasts, so that the choice is
//! seen.

/// A choice among entries, one of them chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switcher<T> {
    entries: Vec<T>,
    chosen: usize,
}

impl<T> Switcher<T> {
    /// A switcher over `entries`, most recently used first: the second
    /// chosen, or the last where it starts `backward`. `None` where there
    /// is nothing to switch between.
    #[must_use]
    pub fn start(entries: Vec<T>, backward: bool) -> Option<Self> {
        let count = entries.len();
        if count == 0 {
            return None;
        }
        let chosen = if backward { count - 1 } else { 1 % count };
        Some(Self { entries, chosen })
    }

    /// Moves the choice one on, or one back, round the ends.
    pub fn step(&mut self, backward: bool) {
        let count = self.entries.len();
        self.chosen = if backward {
            (self.chosen + count - 1) % count
        } else {
            (self.chosen + 1) % count
        };
    }

    /// The entry chosen.
    #[must_use]
    pub fn chosen(&self) -> &T {
        &self.entries[self.chosen]
    }

    /// The entries, and the index of the one chosen.
    #[must_use]
    pub fn entries(&self) -> (&[T], usize) {
        (&self.entries, self.chosen)
    }
}

/// The applications among `windows`, most recently used first, each as
/// its most recently used window: windows of one application id are one
/// application, and a window with no id is one of its own.
#[must_use]
pub fn applications<T: Clone>(windows: &[(T, Option<String>)]) -> Vec<T> {
    let mut seen: Vec<&str> = Vec::new();
    windows
        .iter()
        .filter(|(_, application)| match application {
            None => true,
            Some(application) if seen.contains(&application.as_str()) => false,
            Some(application) => {
                seen.push(application);
                true
            }
        })
        .map(|(window, _)| window.clone())
        .collect()
}

/// The windows among `windows`, most recently used first, of the
/// application of the first: the focused one's group. Empty where there is
/// no window; a window with no application id is a group alone.
#[must_use]
pub fn group<T: Clone>(windows: &[(T, Option<String>)]) -> Vec<T> {
    let Some((first, application)) = windows.first() else {
        return Vec::new();
    };
    let Some(application) = application else {
        return vec![first.clone()];
    };
    windows
        .iter()
        .filter(|(_, other)| other.as_ref() == Some(application))
        .map(|(window, _)| window.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Switcher, applications, group};

    fn windows() -> Vec<(u32, Option<String>)> {
        vec![
            (1, Some("org.gnome.Calculator".to_owned())),
            (2, Some("org.gnome.TextEditor".to_owned())),
            (3, Some("org.gnome.Calculator".to_owned())),
            (4, None),
            (5, None),
        ]
    }

    #[test]
    fn the_first_press_chooses_the_application_used_before() {
        let mut switcher = Switcher::start(applications(&windows()), false).expect("a switcher");
        assert_eq!(*switcher.chosen(), 2);
        assert_eq!(switcher.entries(), (&[1, 2, 4, 5][..], 1));
        switcher.step(false);
        assert_eq!(*switcher.chosen(), 4);
        switcher.step(false);
        switcher.step(false);
        // Round the end, back to the first.
        assert_eq!(*switcher.chosen(), 1);
        switcher.step(true);
        assert_eq!(*switcher.chosen(), 5);
    }

    #[test]
    fn backward_starts_at_the_least_recently_used() {
        let switcher = Switcher::start(applications(&windows()), true).expect("a switcher");
        assert_eq!(*switcher.chosen(), 5);
    }

    #[test]
    fn one_entry_is_chosen_itself_and_none_starts_nothing() {
        let mut one = Switcher::start(vec![7], false).expect("a switcher");
        assert_eq!(*one.chosen(), 7);
        one.step(true);
        assert_eq!(*one.chosen(), 7);
        assert_eq!(Switcher::<u32>::start(Vec::new(), false), None);
    }

    #[test]
    fn a_group_is_the_focused_window_s_application() {
        assert_eq!(group(&windows()), vec![1, 3]);
        assert_eq!(group(&windows()[3..]), vec![4]);
        assert_eq!(group::<u32>(&[]), Vec::<u32>::new());
    }
}

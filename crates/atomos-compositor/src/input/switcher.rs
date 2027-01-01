// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/altTab.js`, `js/ui/switcherPopup.js`; ported to Rust without the
//! popup, the pointer never choosing by hovering.
//!
//! The window switcher's choice: gnome-shell's `AppSwitcherPopup`
//! (`altTab.js`, `switcherPopup.js`), the keys and the state without
//! the popup, which the shell's switcher component shows, told by the
//! desktop (`desktop::switcher`).
//!
//! The switcher holds the applications in the order they were last used,
//! each with its windows in that order: windows of one application id are
//! one application, and a window with no id is one of its own. It chooses
//! an application -- standing for its most recently used window -- or,
//! once the application's windows are shown, one of them:
//!
//! - Alt+Tab starts on the application used before (the second), Shift
//!   on the least recent; Tab moves on, Shift+Tab back, round the ends.
//! - Alt+`Above_Tab` starts among the windows of the application with the
//!   focus, on its second window, Shift on its last; `Above_Tab` moves on
//!   among the windows of the application chosen, Shift back; pressed
//!   while the applications are chosen among, it chooses the chosen
//!   application's first window.
//! - Left and Right move among the windows where they are shown, else
//!   among the applications; Down shows the chosen application's windows
//!   and chooses its first, Up goes back to the applications.
//!
//! Letting go of the modifier commits the choice; Escape cancels it. The
//! owner's rules of 2026-12-23 (07:42, D-20261223-0742-2) depart from
//! gnome-shell's pointer, and are this model's alone, so that whatever
//! draws the list -- the shell's switcher component -- shows them and
//! decides none:
//!
//! - An application chosen stands for its most recently used window,
//!   which letting go of the modifier raises; where its windows show,
//!   the list marks that window from the start ([`Switcher::marked`]), so
//!   that nothing raised comes as a surprise.
//! - The pointer never chooses by hovering: no entry of this model follows
//!   it, where gnome-shell's `SwitcherList` chooses the item under a
//!   moving pointer.
//! - A click on an application of one window raises it; on one of several
//!   it shows its windows at once, without the 500 ms of their own, and
//!   raises nothing; a click on a window shown raises it
//!   ([`Switcher::click_application`], [`Switcher::click_window`]).
//! - The windows of every workspace are switched between, with no setting
//!   (gnome-shell's `current-workspace-only` is not ported).

/// How a switch starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Among the applications (`switch-applications`).
    Applications,
    /// Among the windows of the application with the focus
    /// (`switch-group`).
    Group,
}

/// What a click on the switcher's list does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Click<T> {
    /// The choice is made on this window: it is raised.
    Raise(T),
    /// The application clicked is chosen and its windows shown, its most
    /// recently used marked; nothing is raised.
    Listed,
}

/// The switcher's applications and its choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switcher<T> {
    /// The applications, most recently used first, each its windows most
    /// recently used first; never empty, nor any of them.
    applications: Vec<Vec<T>>,
    /// The application chosen.
    application: usize,
    /// The window chosen of it, where its windows are shown.
    window: Option<usize>,
}

/// One step through `count` entries from `at`, on or back, round the ends;
/// `count` is never 0, as no list of the switcher is empty.
const fn step(at: usize, count: usize, backward: bool) -> usize {
    if backward {
        (at + count - 1) % count
    } else {
        (at + 1) % count
    }
}

impl<T: Clone + PartialEq> Switcher<T> {
    /// The switcher over `windows`, most recently used first, each with
    /// its group -- its app, its program --, started as `start` says,
    /// `backward` with Shift. `None` where there is nothing to switch
    /// between.
    #[must_use]
    pub fn start<G: PartialEq>(
        windows: &[(T, Option<G>)],
        start: Start,
        backward: bool,
    ) -> Option<Self> {
        let applications = applications(windows);
        let count = applications.len();
        if count == 0 {
            return None;
        }
        let mut switcher = Self {
            applications,
            application: 0,
            window: None,
        };
        match start {
            Start::Applications if count == 1 => {}
            Start::Applications => switcher.application = if backward { count - 1 } else { 1 },
            Start::Group => {
                let windows = switcher.applications[0].len();
                switcher.window = Some(if backward { windows - 1 } else { 1 % windows });
            }
        }
        Some(switcher)
    }

    /// The next application, or the one before: its windows not shown.
    pub fn step_application(&mut self, backward: bool) {
        self.application = step(self.application, self.applications.len(), backward);
        self.window = None;
    }

    /// The next window of the application chosen, or the one before: its
    /// windows shown. From none chosen, either way chooses its first, as
    /// gnome-shell's `AppSwitcherPopup` does: on, `_keyPressHandler`
    /// selects window 0 while the thumbnails have no focus; back,
    /// `_previousWindow` takes the unset state for window 1 and steps back
    /// from it, to window 0. Shift+Alt+`Above_Tab` pressed to start a switch
    /// is another matter: it starts on the last window
    /// (`_initialSelection`, [`Switcher::start`]).
    pub fn step_window(&mut self, backward: bool) {
        let count = self.applications[self.application].len();
        self.window = Some(
            self.window
                .map_or(0, |window| step(window, count, backward)),
        );
    }

    /// Left or Right: among the windows where they are shown, else among
    /// the applications.
    pub fn step_across(&mut self, backward: bool) {
        if self.window.is_some() {
            self.step_window(backward);
        } else {
            self.step_application(backward);
        }
    }

    /// Down: the chosen application's windows shown, its first chosen.
    pub fn show_windows(&mut self) {
        if self.window.is_none() {
            self.window = Some(0);
        }
    }

    /// Up: back to the applications, the same one chosen.
    pub fn hide_windows(&mut self) {
        self.window = None;
    }

    /// The window the choice stands for: the window chosen, or the chosen
    /// application's most recently used.
    #[must_use]
    pub fn chosen(&self) -> &T {
        &self.applications[self.application][self.marked()]
    }

    /// The index among the chosen application's windows of the one the
    /// choice stands for, which a list of them marks from the moment it
    /// shows: the window chosen, else its most recently used, the first --
    /// the window letting go of the modifier raises (the owner, 2026-12-23
    /// 07:42).
    #[must_use]
    pub fn marked(&self) -> usize {
        self.window.unwrap_or(0)
    }

    /// A click on the application holding `window` -- the window its entry
    /// is told by: of one window, the choice is made on it; of several, it
    /// is chosen with its windows shown, its most recently used chosen
    /// among them, and nothing raised (the owner, 2026-12-23 07:42). `None`
    /// where no application holds `window`, gone since it was told.
    pub fn click_application(&mut self, window: &T) -> Option<Click<T>> {
        let application = self
            .applications
            .iter()
            .position(|windows| windows.contains(window))?;
        self.application = application;
        let windows = &self.applications[application];
        if let [alone] = windows.as_slice() {
            self.window = None;
            return Some(Click::Raise(alone.clone()));
        }
        self.window = Some(0);
        Some(Click::Listed)
    }

    /// A click on `window` among the chosen application's windows: the
    /// choice is made on it, and it is raised. `None` where it is not one
    /// of them -- of another application, or gone since it was told.
    pub fn click_window(&mut self, window: &T) -> Option<T> {
        let at = self.applications[self.application]
            .iter()
            .position(|held| held == window)?;
        self.window = Some(at);
        Some(window.clone())
    }

    /// The windows of the application chosen.
    #[must_use]
    pub fn chosen_application(&self) -> &[T] {
        &self.applications[self.application]
    }

    /// The applications, each its windows, the index of the one chosen,
    /// and that of the window chosen of it where its windows are shown.
    #[must_use]
    pub fn view(&self) -> (&[Vec<T>], usize, Option<usize>) {
        (&self.applications, self.application, self.window)
    }

    /// The switcher with only the windows `kept` holds -- those gone or
    /// hidden since the switch started dropped, an application with none
    /// left with them -- and the choice kept where it can be: on the same
    /// window or application, else on the one now in its place. `None`
    /// where nothing is left to choose.
    #[must_use]
    pub fn kept(&self, kept: impl Fn(&T) -> bool) -> Option<Self> {
        let mut left = self.clone();
        left.keep(kept).then_some(left)
    }

    /// [`Switcher::kept`] in place; `false`, the switcher left empty, where
    /// nothing is left.
    fn keep(&mut self, kept: impl Fn(&T) -> bool) -> bool {
        let chosen_application = self.applications[self.application][0].clone();
        let chosen_window = self
            .window
            .map(|window| self.applications[self.application][window].clone());
        for windows in &mut self.applications {
            windows.retain(&kept);
        }
        let before = self.application;
        self.applications.retain(|windows| !windows.is_empty());
        if self.applications.is_empty() {
            return false;
        }
        let found = self
            .applications
            .iter()
            .position(|windows| windows.contains(&chosen_application))
            .or_else(|| {
                chosen_window.as_ref().and_then(|window| {
                    self.applications
                        .iter()
                        .position(|windows| windows.contains(window))
                })
            });
        self.application = found.unwrap_or_else(|| before.min(self.applications.len() - 1));
        let windows = &self.applications[self.application];
        // The windows stay shown only for the same application: one in the
        // place of an application gone is chosen whole, as gnome-shell's
        // `_itemRemovedHandler` selects it.
        self.window = self.window.filter(|_| found.is_some()).map(|at| {
            chosen_window
                .and_then(|window| windows.iter().position(|held| *held == window))
                .unwrap_or_else(|| at.min(windows.len() - 1))
        });
        true
    }
}

/// The applications among `windows`, most recently used first, each with
/// its windows in that order: windows of one group -- an app, a program --
/// are one application, and a window of none is one of its own.
#[must_use]
pub fn applications<T: Clone, G: PartialEq>(windows: &[(T, Option<G>)]) -> Vec<Vec<T>> {
    let mut named: Vec<(&G, usize)> = Vec::new();
    let mut applications: Vec<Vec<T>> = Vec::new();
    for (window, application) in windows {
        match application {
            Some(application) => {
                if let Some((_, at)) = named.iter().find(|(name, _)| *name == application) {
                    applications[*at].push(window.clone());
                } else {
                    named.push((application, applications.len()));
                    applications.push(vec![window.clone()]);
                }
            }
            None => applications.push(vec![window.clone()]),
        }
    }
    applications
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Click, Start, Switcher, applications};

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
    fn windows_of_one_id_are_one_application_and_one_without_an_id_its_own() {
        assert_eq!(
            applications(&windows()),
            vec![vec![1, 3], vec![2], vec![4], vec![5]]
        );
        assert_eq!(applications::<u32, String>(&[]), Vec::<Vec<u32>>::new());
    }

    #[test]
    fn alt_tab_starts_on_the_application_used_before_and_goes_round() {
        let mut switcher =
            Switcher::start(&windows(), Start::Applications, false).expect("a switcher");
        assert_eq!(*switcher.chosen(), 2);
        assert_eq!(switcher.view().1, 1);
        switcher.step_application(false);
        assert_eq!(*switcher.chosen(), 4);
        switcher.step_application(false);
        switcher.step_application(false);
        // Round the end, back to the first: its most recent window.
        assert_eq!(*switcher.chosen(), 1);
        switcher.step_application(true);
        assert_eq!(*switcher.chosen(), 5);
        let backward = Switcher::start(&windows(), Start::Applications, true).expect("a switcher");
        assert_eq!(*backward.chosen(), 5);
        // One application alone is chosen itself.
        let one = Switcher::start(&windows()[..1], Start::Applications, false).expect("one");
        assert_eq!(*one.chosen(), 1);
        assert_eq!(
            Switcher::<u32>::start::<String>(&[], Start::Applications, false),
            None
        );
    }

    #[test]
    fn down_shows_an_application_s_windows_and_the_arrows_go_among_them() {
        let mut switcher =
            Switcher::start(&windows(), Start::Applications, true).expect("a switcher");
        // Back to the first application, the Calculator: two windows.
        switcher.step_application(false);
        assert_eq!(switcher.view().1, 0);
        switcher.show_windows();
        assert_eq!(switcher.view().2, Some(0));
        assert_eq!(*switcher.chosen(), 1);
        // Down again keeps the window chosen.
        switcher.step_window(false);
        switcher.show_windows();
        assert_eq!(*switcher.chosen(), 3);
        switcher.step_across(false);
        assert_eq!(*switcher.chosen(), 1, "round its windows");
        switcher.step_across(true);
        assert_eq!(*switcher.chosen(), 3);
        assert_eq!(switcher.chosen_application(), [1, 3]);
        // Up: back among the applications, the same one chosen.
        switcher.hide_windows();
        assert_eq!(switcher.view().2, None);
        switcher.step_across(false);
        assert_eq!(*switcher.chosen(), 2);
        // Tab from among the windows chooses the next application whole.
        switcher.show_windows();
        switcher.step_application(false);
        assert_eq!((switcher.view().1, switcher.view().2), (2, None));
    }

    #[test]
    fn alt_above_tab_starts_among_the_focused_application_s_windows() {
        let mut group = Switcher::start(&windows(), Start::Group, false).expect("a switcher");
        assert_eq!((group.view().1, group.view().2), (0, Some(1)));
        assert_eq!(*group.chosen(), 3);
        group.step_window(false);
        assert_eq!(*group.chosen(), 1);
        let back = Switcher::start(&windows(), Start::Group, true).expect("a switcher");
        assert_eq!(*back.chosen(), 3);
        // A window alone is its own group: chosen itself.
        let alone = Switcher::start(&windows()[3..], Start::Group, false).expect("one");
        assert_eq!(*alone.chosen(), 4);
        // From no window chosen, either way chooses the first, as
        // gnome-shell's `_previousWindow` does from its unset state (it
        // takes it for window 1, then steps back); then on and back round
        // its windows.
        let mut apps = Switcher::start(&windows(), Start::Applications, true).expect("a switcher");
        apps.step_application(false);
        apps.step_window(false);
        assert_eq!((*apps.chosen(), apps.view().2), (1, Some(0)));
        apps.step_window(false);
        assert_eq!(*apps.chosen(), 3);
        apps.hide_windows();
        apps.step_window(true);
        assert_eq!((*apps.chosen(), apps.view().2), (1, Some(0)));
        apps.step_window(true);
        assert_eq!(*apps.chosen(), 3);
    }

    #[test]
    fn windows_gone_are_dropped_and_the_choice_stays_where_it_can() {
        let mut switcher =
            Switcher::start(&windows(), Start::Applications, false).expect("a switcher");
        // The Text Editor chosen; the Calculator's first window goes.
        switcher = switcher.kept(|window| *window != 1).expect("windows left");
        assert_eq!(*switcher.chosen(), 2);
        assert_eq!(switcher.view().0, [vec![3], vec![2], vec![4], vec![5]]);
        // The chosen application goes whole: the next takes its place.
        switcher = switcher.kept(|window| *window != 2).expect("windows left");
        assert_eq!(*switcher.chosen(), 4);
        // Among windows, the chosen window gone: the one in its place.
        let mut group = Switcher::start(&windows(), Start::Group, false).expect("a switcher");
        group = group.kept(|window| *window != 3).expect("windows left");
        assert_eq!((*group.chosen(), group.view().2), (1, Some(0)));
        // The application whose windows are shown gone whole: the one in
        // its place is chosen whole.
        let mut shown =
            Switcher::start(&windows(), Start::Applications, false).expect("a switcher");
        shown.show_windows();
        shown = shown.kept(|window| *window != 2).expect("windows left");
        assert_eq!((*shown.chosen(), shown.view().2), (4, None));
        // Every application but the last gone, the one whose windows were
        // shown with them: the last chosen whole; then nothing.
        group = group.kept(|window| *window == 5).expect("a window left");
        assert_eq!((*group.chosen(), group.view().2), (5, None));
        assert_eq!(group.kept(|_| false), None);
    }

    /// Verifies: R21.7. Technique: state-transition. Oracle: specification
    /// -- "releasing Alt raises the window used last", and the list "marks
    /// that window from the start" (the owner, 2026-12-23 07:42).
    #[test]
    fn the_list_marks_from_the_start_the_window_letting_go_raises() {
        // Alt+Tab onto the Text Editor, then back to the Calculator: two
        // windows, its most recently used, 1, marked before any is chosen.
        let mut switcher =
            Switcher::start(&windows(), Start::Applications, false).expect("a switcher");
        assert_eq!((switcher.marked(), *switcher.chosen()), (0, 2));
        switcher.step_application(true);
        assert_eq!((switcher.view().1, switcher.view().2), (0, None));
        assert_eq!((switcher.marked(), *switcher.chosen()), (0, 1));
        // Shown by Down, the same window stays marked and chosen.
        switcher.show_windows();
        assert_eq!((switcher.marked(), *switcher.chosen()), (0, 1));
        // Another chosen among them is what is marked, and raised.
        switcher.step_window(false);
        assert_eq!((switcher.marked(), *switcher.chosen()), (1, 3));
        // Up, back among the applications: the most recently used again.
        switcher.hide_windows();
        assert_eq!((switcher.marked(), *switcher.chosen()), (0, 1));
    }

    /// Verifies: R21.7. Technique: state-transition, partition. Oracle:
    /// specification -- "a click on an app with several windows opens its
    /// list and raises nothing", one of one window raises it, and "a click
    /// on a window there raises it" (the owner, 2026-12-23 07:42).
    #[test]
    fn a_click_raises_an_application_of_one_window_and_lists_one_of_several() {
        let mut switcher =
            Switcher::start(&windows(), Start::Applications, false).expect("a switcher");
        // The Calculator, by the window its entry is told by: two windows,
        // listed, its most recently used chosen, nothing raised.
        assert_eq!(switcher.click_application(&1), Some(Click::Listed));
        assert_eq!(
            (switcher.view().1, switcher.view().2, *switcher.chosen()),
            (0, Some(0), 1)
        );
        // A click on its other window raises that one.
        assert_eq!(switcher.click_window(&3), Some(3));
        assert_eq!((switcher.marked(), *switcher.chosen()), (1, 3));
        // A window of another application is none of the list's.
        assert_eq!(switcher.click_window(&2), None);
        assert_eq!(*switcher.chosen(), 3);
        // A click on the Calculator again, by any of its windows, lists it
        // anew from its most recently used.
        assert_eq!(switcher.click_application(&3), Some(Click::Listed));
        assert_eq!((switcher.view().2, *switcher.chosen()), (Some(0), 1));
        // The Text Editor has one window: chosen whole, and raised.
        assert_eq!(switcher.click_application(&2), Some(Click::Raise(2)));
        assert_eq!((switcher.view().1, switcher.view().2), (1, None));
        // A window with no id is an application of its own.
        assert_eq!(switcher.click_application(&5), Some(Click::Raise(5)));
        // A window gone since its entry was told: nothing changes.
        assert_eq!(switcher.click_application(&9), None);
        assert_eq!(switcher.click_window(&9), None);
        assert_eq!(*switcher.chosen(), 5);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.7. Technique: property, state-transition. Oracle:
        /// invariant -- whatever the windows, the keys and the clicks, the
        /// choice is always one of the windows held, among the chosen
        /// application's, and a click raises the window chosen or lists an
        /// application of several with its most recently used chosen.
        #[test]
        fn the_choice_is_always_a_window_held(
            ids in proptest::collection::vec(proptest::option::of(0_u8..4), 1..12),
            keys in proptest::collection::vec((0_u8..9, 0_usize..12), 0..40),
            start in any::<bool>(),
            backward in any::<bool>(),
        ) {
            let windows: Vec<(usize, Option<String>)> = ids
                .iter()
                .enumerate()
                .map(|(window, id)| (window, id.map(|id| format!("app{id}"))))
                .collect();
            let start = if start { Start::Applications } else { Start::Group };
            let mut switcher = Switcher::start(&windows, start, backward).expect("windows");
            let mut gone = Vec::new();
            for (key, at) in keys {
                let window = at % windows.len();
                match key {
                    0 => switcher.step_application(false),
                    1 => switcher.step_application(true),
                    2 => switcher.step_window(false),
                    3 => switcher.step_across(true),
                    4 => switcher.show_windows(),
                    5 => switcher.hide_windows(),
                    6 => match switcher.click_application(&window) {
                        Some(Click::Raise(raised)) => {
                            prop_assert_eq!(raised, *switcher.chosen());
                            prop_assert_eq!(switcher.chosen_application(), [raised]);
                        }
                        Some(Click::Listed) => {
                            prop_assert!(switcher.chosen_application().len() > 1);
                            prop_assert!(switcher.chosen_application().contains(&window));
                            prop_assert_eq!(switcher.view().2, Some(0));
                        }
                        None => prop_assert!(gone.contains(&window)),
                    },
                    7 => {
                        let listed = switcher.chosen_application().contains(&window);
                        match switcher.click_window(&window) {
                            Some(raised) => {
                                prop_assert!(listed);
                                prop_assert_eq!(raised, *switcher.chosen());
                            }
                            None => prop_assert!(!listed),
                        }
                    }
                    _ => {
                        gone.push(*switcher.chosen());
                        let Some(left) = switcher.kept(|window| !gone.contains(window)) else {
                            prop_assert_eq!(gone.len(), windows.len());
                            return Ok(());
                        };
                        switcher = left;
                    }
                }
                let chosen = *switcher.chosen();
                prop_assert!(!gone.contains(&chosen));
                prop_assert!(switcher.chosen_application().contains(&chosen));
                let (applications, application, window) = switcher.view();
                prop_assert!(application < applications.len());
                prop_assert!(window.is_none_or(|window| window < applications[application].len()));
            }
        }
    }
}

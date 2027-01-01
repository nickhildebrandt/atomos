// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/windowManager.js`; `WorkspaceTracker` ported to Rust, kept by the
//! compositor.
//!
//! GNOME's dynamic workspaces: gnome-shell's `WorkspaceTracker`
//! (`windowManager.js`), with Mutter's `dynamic-workspaces`, which
//! gnome-shell turns on.
//!
//! There are always at least two workspaces, and the last is always empty:
//! a window moved onto it makes a new empty one after it. A workspace left
//! empty goes, unless it is the last or the one shown -- the one shown goes
//! once another is shown. Workspaces are numbered from 0, left to right, as
//! GNOME lays them out since 40; a window keeps its workspace by number,
//! renumbered when one before it goes.

/// The fewest workspaces there are (`MIN_NUM_WORKSPACES`).
pub const MINIMUM: usize = 2;

/// The workspaces: how many, and which is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Workspaces {
    count: usize,
    active: usize,
}

impl Default for Workspaces {
    fn default() -> Self {
        Self {
            count: MINIMUM,
            active: 0,
        }
    }
}

/// What settling the workspaces changed: for each workspace before, its
/// number after, or `None` where it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renumbering(Vec<Option<usize>>);

impl Renumbering {
    /// The number after of the workspace numbered `before`; a number past
    /// those there were is kept, as nothing stood on it.
    #[must_use]
    pub fn of(&self, before: usize) -> usize {
        self.0.get(before).copied().flatten().unwrap_or(before)
    }

    /// Whether no workspace went or moved.
    #[must_use]
    pub fn is_identity(&self) -> bool {
        self.0
            .iter()
            .enumerate()
            .all(|(index, after)| *after == Some(index))
    }
}

impl Workspaces {
    /// How many workspaces there are.
    #[must_use]
    pub const fn count(self) -> usize {
        self.count
    }

    /// The number of the workspace shown.
    #[must_use]
    pub const fn active(self) -> usize {
        self.active
    }

    /// The number of the last workspace, the empty one.
    #[must_use]
    pub const fn last(self) -> usize {
        self.count - 1
    }

    /// Shows the workspace numbered `index`, or the last where there is no
    /// such workspace.
    pub fn show(&mut self, index: usize) {
        self.active = index.min(self.last());
    }

    /// A new empty workspace put in before the one numbered `index` -- after
    /// the last where `index` is past it --, as gnome-shell's
    /// `insertWorkspace` puts one in for a window dropped between two in the
    /// overview's strip (`windowManager.js`): those from `index` on move up
    /// by one, the one shown with them. The number it was given is
    /// returned.
    pub fn insert(&mut self, index: usize) -> usize {
        let index = index.min(self.count);
        self.count += 1;
        if self.active >= index {
            self.active += 1;
        }
        index
    }

    /// An empty workspace added at the end where the last is occupied,
    /// `occupied` holding the number of the workspace of each window, and
    /// none taken away: the part of settling that moves no workspace.
    pub fn grow(&mut self, occupied: impl IntoIterator<Item = usize>) {
        let last = self.last();
        if occupied.into_iter().any(|index| index == last) {
            self.count += 1;
        }
    }

    /// The workspaces settled as `_checkWorkspaces` settles them, `occupied`
    /// holding the number of the workspace of each window: an empty one
    /// added at the end where the last is not empty, every empty one but
    /// the last and the one shown removed. The renumbering of what stood on
    /// them is returned.
    pub fn settle(&mut self, occupied: impl IntoIterator<Item = usize>) -> Renumbering {
        let mut empty = vec![true; self.count];
        for index in occupied {
            if let Some(slot) = empty.get_mut(index) {
                *slot = false;
            }
        }
        // There are never fewer than the minimum, so there is a last.
        if empty.last() != Some(&true) {
            empty.push(true);
        }
        // The empty workspace kept is the one after the last occupied.
        let kept = empty
            .iter()
            .rposition(|is_empty| !is_empty)
            .map_or(0, |index| index + 1);
        empty[self.active] = false;
        let mut count = empty.len();
        let mut removed = vec![false; empty.len()];
        for index in (0..empty.len()).rev() {
            if count == MINIMUM {
                break;
            }
            if empty[index] && index != kept {
                removed[index] = true;
                count -= 1;
            }
        }
        let mut next = 0;
        let renumbering: Vec<Option<usize>> = removed
            .iter()
            .map(|gone| {
                if *gone {
                    None
                } else {
                    next += 1;
                    Some(next - 1)
                }
            })
            .collect();
        self.count = count;
        self.active = renumbering.get(self.active).copied().flatten().unwrap_or(0);
        Renumbering(renumbering)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MINIMUM, Workspaces};

    #[test]
    fn there_are_two_workspaces_at_first_the_first_shown() {
        let workspaces = Workspaces::default();
        assert_eq!((workspaces.count(), workspaces.active()), (2, 0));
        assert_eq!(workspaces.last(), 1);
    }

    #[test]
    fn a_window_on_the_last_workspace_makes_an_empty_one_after_it() {
        let mut workspaces = Workspaces::default();
        let renumbering = workspaces.settle([0, 1]);
        assert!(renumbering.is_identity());
        assert_eq!(workspaces.count(), 3);
        assert_eq!(renumbering.of(2), 2);
    }

    #[test]
    fn an_empty_workspace_goes_unless_it_is_shown_and_those_after_it_move_down() {
        let mut workspaces = Workspaces {
            count: 4,
            active: 0,
        };
        // The window of workspace 1 went: workspaces 0 and 2 hold windows.
        let renumbering = workspaces.settle([0, 2]);
        assert_eq!(workspaces.count(), 3);
        assert_eq!(renumbering.of(0), 0);
        assert_eq!(renumbering.of(2), 1);
        assert!(!renumbering.is_identity());
        // The shown workspace stays though empty, and goes once left.
        let mut workspaces = Workspaces {
            count: 4,
            active: 1,
        };
        workspaces.settle([0, 2]);
        assert_eq!((workspaces.count(), workspaces.active()), (4, 1));
        workspaces.show(2);
        let renumbering = workspaces.settle([0, 2]);
        assert_eq!((workspaces.count(), workspaces.active()), (3, 1));
        assert_eq!(renumbering.of(2), 1);
        // Past the last, the last is shown.
        workspaces.show(3);
        assert_eq!(workspaces.active(), 2);
    }

    #[test]
    fn never_fewer_than_two_and_a_number_past_the_end_is_kept() {
        let mut workspaces = Workspaces {
            count: 5,
            active: 4,
        };
        let renumbering = workspaces.settle([]);
        assert_eq!((workspaces.count(), workspaces.active()), (2, 1));
        assert_eq!(renumbering.of(9), 9);
        let mut workspaces = Workspaces::default();
        workspaces.settle([7]);
        assert_eq!(workspaces.count(), MINIMUM);
    }

    #[test]
    fn grown_alone_an_empty_one_follows_an_occupied_last_and_none_goes() {
        let mut workspaces = Workspaces {
            count: 4,
            active: 2,
        };
        workspaces.grow([0, 2]);
        assert_eq!((workspaces.count(), workspaces.active()), (4, 2));
        workspaces.grow([3]);
        assert_eq!((workspaces.count(), workspaces.active()), (5, 2));
    }

    #[test]
    fn a_workspace_put_in_moves_those_after_it_and_the_one_shown_with_them() {
        let mut workspaces = Workspaces {
            count: 3,
            active: 1,
        };
        assert_eq!(workspaces.insert(1), 1);
        assert_eq!((workspaces.count(), workspaces.active()), (4, 2));
        assert_eq!(workspaces.insert(3), 3);
        assert_eq!((workspaces.count(), workspaces.active()), (5, 2));
        // Past the last, it goes at the end.
        assert_eq!(workspaces.insert(9), 5);
        assert_eq!((workspaces.count(), workspaces.active()), (6, 2));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn settled_workspaces_end_in_one_empty_and_keep_every_window_s(
            count in 2_usize..10,
            active_seed in any::<usize>(),
            occupied in proptest::collection::vec(0_usize..10, 0..12),
        ) {
            let occupied: Vec<usize> = occupied.into_iter().map(|index| index % count).collect();
            let mut workspaces = Workspaces { count, active: active_seed % count };
            let renumbering = workspaces.settle(occupied.iter().copied());
            prop_assert!(workspaces.count() >= MINIMUM);
            prop_assert!(workspaces.active() < workspaces.count());
            let after: Vec<usize> = occupied.iter().map(|index| renumbering.of(*index)).collect();
            // Every window's workspace is one there is, the last is empty,
            // and order is kept.
            prop_assert!(after.iter().all(|index| *index < workspaces.last()));
            for one in &occupied {
                for other in &occupied {
                    prop_assert_eq!(one < other, renumbering.of(*one) < renumbering.of(*other));
                }
            }
            // Settling again changes nothing but what the shown one keeps.
            let again = workspaces.settle(after.iter().copied());
            prop_assert!(again.is_identity());
        }
    }
}

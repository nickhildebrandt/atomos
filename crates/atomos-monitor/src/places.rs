// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `src/core/window.c`; `kwin`: `src/placementtracker.cpp`; read in behaviour
//! and not translated, each window's place kept per set of monitors.
//!
//! Every window's place, kept per set of monitors and returned when the
//! set returns (decision 0341).
//!
//! When the monitors change, Mutter moves a window to the monitor it last
//! preferred where that monitor is still there, and to the primary
//! otherwise, by its share of the monitor; when the set returns, the window
//! stays where it was moved (Mutter's issues 3692, 4463 and 5263; KDE's
//! 479694 and 502806). Here a window's place -- the monitor it is on,
//! wherever that is plugged, its workspace and its area relative to the
//! monitor -- is kept for each set it was shown in, and [`Places::restore`]
//! puts every window, when a set is applied:
//!
//! 1. where it was the last time this set was shown, if its monitor is
//!    shown -- the dock at the desk gives each window back its monitor,
//!    workspace and area;
//! 2. else where it is now, if its monitor is still shown;
//! 3. else on the primary monitor, at the same place relative to it.
//!
//! Each area is fitted to its monitor -- no larger than it, wholly on it --
//! so that no window is ever off every screen. The places are the session's
//! own and are not written anywhere: a window is known by the compositor's
//! handle for it, which lives no longer than the session (`KWin`'s placement
//! tracker keeps its places in memory alike).

use crate::arrangement::Rectangle;
use crate::set::{Key, Set, correspondence};

/// The most sets the places are kept for; the least recently used goes
/// first.
pub const MOST_SETS: usize = 16;

/// A monitor shown, as the places see it: who it is and its area.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Screen {
    /// The monitor.
    pub monitor: Key,
    /// Its area of the logical space.
    pub area: Rectangle,
}

/// Where a window is: its monitor by its key -- wherever it is plugged, its
/// connector only for a twin --, its workspace, and its area relative to
/// the monitor's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Place {
    /// The monitor it is on.
    pub monitor: Key,
    /// Its workspace.
    pub workspace: usize,
    /// Its area, its origin the monitor's.
    pub area: Rectangle,
}

impl Place {
    /// The place of a window of `area` on `workspace` among `screens`: on
    /// the screen it covers the most of, the nearest where it covers none;
    /// none where there is no screen.
    #[must_use]
    pub fn of(area: Rectangle, workspace: usize, screens: &[Screen]) -> Option<Self> {
        let covered = |screen: &Screen| {
            let (left, top) = (
                i64::from(area.x).max(i64::from(screen.area.x)),
                i64::from(area.y).max(i64::from(screen.area.y)),
            );
            let right = (i64::from(area.x) + i64::from(area.width))
                .min(i64::from(screen.area.x) + i64::from(screen.area.width));
            let bottom = (i64::from(area.y) + i64::from(area.height))
                .min(i64::from(screen.area.y) + i64::from(screen.area.height));
            (right - left).max(0) * (bottom - top).max(0)
        };
        let distance = |screen: &Screen| {
            let centre = |area: Rectangle, along: bool| {
                if along {
                    i64::from(area.x) * 2 + i64::from(area.width)
                } else {
                    i64::from(area.y) * 2 + i64::from(area.height)
                }
            };
            let across = centre(area, true) - centre(screen.area, true);
            let down = centre(area, false) - centre(screen.area, false);
            across
                .saturating_mul(across)
                .saturating_add(down.saturating_mul(down))
        };
        let screen = screens
            .iter()
            .max_by_key(|screen| (covered(screen), -distance(screen)))?;
        Some(Self {
            monitor: screen.monitor.clone(),
            workspace,
            area: Rectangle {
                x: area.x.saturating_sub(screen.area.x),
                y: area.y.saturating_sub(screen.area.y),
                ..area
            },
        })
    }
}

/// Where a window is put: the screen, by its place, the workspace, and its
/// area of the logical space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Placed {
    /// The screen.
    pub screen: usize,
    /// The workspace.
    pub workspace: usize,
    /// The area.
    pub area: Rectangle,
}

/// The windows' places, per set, the most recently used set first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places<W> {
    sets: Vec<(Set, Vec<(W, Place)>)>,
}

impl<W> Default for Places<W> {
    fn default() -> Self {
        Self { sets: Vec::new() }
    }
}

impl<W: Copy + Eq> Places<W> {
    /// Keeps `windows`' places as `set`'s, in place of those kept for its
    /// monitors on these connectors or others.
    pub fn remember(&mut self, set: &Set, windows: Vec<(W, Place)>) {
        self.sets
            .retain(|(kept, _)| correspondence(kept, set).is_none());
        self.sets.insert(0, (set.clone(), windows));
        self.sets.truncate(MOST_SETS);
    }

    /// Lets go of `window`'s places in every set: it was closed.
    pub fn forget(&mut self, window: W) {
        for (_, windows) in &mut self.sets {
            windows.retain(|(kept, _)| *kept != window);
        }
    }

    /// The place kept for `window` in `set`'s monitors, on these connectors
    /// or others -- a dock on another port --, its monitor the one it
    /// corresponds to now. A place on a monitor not of the set it was kept
    /// in is none.
    #[must_use]
    pub fn kept(&self, set: &Set, window: W) -> Option<Place> {
        let (kept, windows, places) = self
            .sets
            .iter()
            .find_map(|(kept, windows)| Some((kept, windows, correspondence(kept, set)?)))?;
        let (_, place) = windows.iter().find(|(kept, _)| *kept == window)?;
        let now = *places.get(kept.position(&place.monitor)?)?;
        Some(Place {
            monitor: set.keys().get(now)?.clone(),
            ..place.clone()
        })
    }

    /// Where each of `windows`, each with its place now, is put when `set`
    /// is shown on `screens`, the one at `primary` the primary, with
    /// `workspaces` workspaces: its place in this set where it has one on a
    /// screen shown, its place now where its monitor is shown, the primary
    /// otherwise; fitted to its screen, its workspace one there is. Nothing
    /// where there is no screen.
    #[must_use]
    pub fn restore(
        &self,
        set: &Set,
        screens: &[Screen],
        primary: usize,
        workspaces: usize,
        windows: &[(W, Place)],
    ) -> Vec<(W, Placed)> {
        // The screen of the monitor itself; else, for a twin kept by its
        // connector, the one twin left, which needs none any more.
        let screen_of = |place: &Place| {
            screens
                .iter()
                .position(|screen| screen.monitor == place.monitor)
                .or_else(|| {
                    screens.iter().position(|screen| {
                        screen.monitor.connector().is_none()
                            && screen.monitor.monitor() == place.monitor.monitor()
                    })
                })
        };
        let primary = primary.min(screens.len().saturating_sub(1));
        windows
            .iter()
            .filter_map(|(window, now)| {
                let (screen, place) = self
                    .kept(set, *window)
                    .and_then(|kept| Some((screen_of(&kept)?, kept)))
                    .or_else(|| Some((screen_of(now)?, now.clone())))
                    .unwrap_or((primary, now.clone()));
                let shown = screens.get(screen)?;
                Some((
                    *window,
                    Placed {
                        screen,
                        workspace: place.workspace.min(workspaces.max(1) - 1),
                        area: fitted(place.area, shown.area),
                    },
                ))
            })
            .collect()
    }
}

/// `relative`, an area relative to `screen`'s origin, as an area of the
/// logical space wholly on `screen`: no larger than it, moved onto it.
fn fitted(relative: Rectangle, screen: Rectangle) -> Rectangle {
    let width = relative.width.clamp(1, screen.width.max(1));
    let height = relative.height.clamp(1, screen.height.max(1));
    let room = |whole: u32, own: u32| (i64::from(whole) - i64::from(own)).max(0);
    let x = i64::from(relative.x).clamp(0, room(screen.width, width));
    let y = i64::from(relative.y).clamp(0, room(screen.height, height));
    let at = |origin: i32, offset: i64| i32::try_from(i64::from(origin) + offset).unwrap_or(origin);
    Rectangle {
        x: at(screen.x, x),
        y: at(screen.y, y),
        width,
        height,
    }
}

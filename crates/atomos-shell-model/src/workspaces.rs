// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/panel.js`, `js/ui/workspaceThumbnail.js`; ported to Rust
//! without a screen, the easing left to the shell's program.
//!
//! The top bar's workspace indicator, which GNOME 45 put into the
//! Activities button: a dot per workspace, the active one drawn wider and
//! whole (`js/ui/panel.js`, `WorkspaceIndicators` and `WorkspaceDot`).
//! Upstream eases each dot's `expansion` between 0 and 1 as
//! the active workspace moves; here the compositor tells the desktop's
//! position along the workspaces at every frame it moves -- under the
//! person's fingers too -- the shell's program moves no dot by a motion of
//! its own, and this module is what a dot looks like at a position.

/// The most workspaces the overview shows no strip for
/// (`NUM_WORKSPACES_THRESHOLD`, `js/ui/workspaceThumbnail.js:16`).
pub const STRIP_THRESHOLD: u32 = 2;

/// Whether the overview shows its workspace strip for `count` workspaces:
/// only for more than [`STRIP_THRESHOLD`], as `ThumbnailsBox`'s
/// `_updateShouldShow` decides with dynamic workspaces, the atomos
/// Desktop's (`js/ui/workspaceThumbnail.js:703-707`). Where it shows none,
/// the overview tells the compositor a strip of no size, which draws none.
#[must_use]
pub const fn strip_shown(count: u32) -> bool {
    count > STRIP_THRESHOLD
}

/// How much smaller an inactive dot is drawn (`INACTIVE_WORKSPACE_DOT_SCALE`).
pub(crate) const INACTIVE_SCALE: f64 = 0.75;

/// How much wider the active dot is than an inactive one, by how many dots
/// there are (`_updateExpansion`).
#[must_use]
pub const fn width_multiplier(dots: u32) -> f64 {
    match dots {
        0..=2 => 3.625,
        3..=5 => 3.25,
        _ => 2.75,
    }
}

/// A dot's expansion: 1 for the active workspace, 0 for any other, and
/// between for a position between two (`_updateExpansion`).
#[must_use]
pub fn expansion(index: u32, active: f64) -> f64 {
    (1.0 - (f64::from(index) - active).abs()).clamp(0.0, 1.0)
}

/// A dot at `expansion`, its size `dot` pixels: its width, its scale and
/// its opacity (`WorkspaceDot`'s `vfunc_get_preferred_width` and
/// `_updateVisuals`).
#[must_use]
pub fn dot(dot: f64, expansion: f64, multiplier: f64) -> Dot {
    Dot {
        width: (dot * lerp(1.0, multiplier, expansion)).round(),
        scale: lerp(INACTIVE_SCALE, 1.0, expansion),
        opacity: lerp(0.5, 1.0, expansion),
    }
}

/// What a dot looks like.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Dot {
    /// Its width, in pixels.
    pub width: f64,
    /// Its scale.
    pub scale: f64,
    /// Its opacity.
    pub opacity: f64,
}

/// `start` to `end` at `progress` (`Util.lerp`).
fn lerp(start: f64, end: f64, progress: f64) -> f64 {
    start + progress * (end - start)
}

#[cfg(test)]
mod tests {
    use super::{Dot, dot, expansion, strip_shown, width_multiplier};

    #[test]
    fn the_strip_shows_for_more_than_two_workspaces() {
        assert!(!strip_shown(0));
        assert!(!strip_shown(1));
        assert!(!strip_shown(2));
        assert!(strip_shown(3));
        assert!(strip_shown(36));
    }

    #[test]
    fn the_active_dot_is_wider_by_how_many_there_are() {
        assert!((width_multiplier(1) - 3.625).abs() < f64::EPSILON);
        assert!((width_multiplier(5) - 3.25).abs() < f64::EPSILON);
        assert!((width_multiplier(6) - 2.75).abs() < f64::EPSILON);
    }

    #[test]
    fn a_dot_is_expanded_by_its_distance_to_the_active_one() {
        assert!((expansion(1, 1.0) - 1.0).abs() < f64::EPSILON);
        assert!((expansion(0, 1.0)).abs() < f64::EPSILON);
        assert!((expansion(1, 0.5) - 0.5).abs() < f64::EPSILON);
        assert!((expansion(4, 0.0)).abs() < f64::EPSILON);
        assert_eq!(
            dot(8.0, 1.0, 3.25),
            Dot {
                width: 26.0,
                scale: 1.0,
                opacity: 1.0,
            }
        );
        assert_eq!(
            dot(8.0, 0.0, 3.25),
            Dot {
                width: 8.0,
                scale: 0.75,
                opacity: 0.5,
            }
        );
    }
}

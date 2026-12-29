// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/overviewControls.js`, `js/ui/dash.js`,
//! `js/ui/workspaceThumbnail.js`; ported to Rust without a screen, every
//! distance a share of the height below the top bar.
//!
//! The activities overview's layout: where gnome-shell's
//! `ControlsManagerLayout` lays the search entry, the workspaces' strip,
//! the workspace shown and the dash, and how large its `Dash` draws its
//! icons -- gnome-shell 51.0 (`js/ui/overviewControls.js:22-249`,
//! `js/ui/dash.js:303-628`, `js/ui/workspaceThumbnail.js:19` and
//! `:1204-1220`), unchanged since 48.7. The rule, in logical pixels, for
//! whatever draws the overview: the desktop shell's component lays its
//! widgets by it, and the compositor draws the workspace into the area it
//! leaves.
//!
//! Every distance is a share of the height the overview has below the top
//! bar, never a number for one display: the space between the parts is
//! [`VERTICAL_SPACING_RATIO`] of it, the dash at most
//! [`DASH_MAX_HEIGHT_RATIO`], the strip at most [`MAX_THUMBNAIL_SCALE`]; the
//! workspace takes what is left between the search and the dash, the
//! strip's room taken out where it shows. Between the search and the
//! workspace, or the strip, lies [`THUMBNAILS_SPACING_ADJUSTMENT_TOP`] of
//! the space, between the strip and the workspace the rest of it, and
//! between the workspace and the dash a whole space, so that the workspace
//! stands a little nearer the search than the dash, as upstream's does.
//!
//! The search's results take the room from a whole space under the search
//! to a whole space above the dash (`SearchController`'s box); the strip
//! hides while they show. The app grid's states are none of the atomos
//! Desktop's, which has no app grid (the dash holds every app).

use crate::desktop::Area;

/// The space between the overview's parts, as a share of the height below
/// the top bar (`VERTICAL_SPACING_RATIO`, `overviewControls.js:24`).
pub const VERTICAL_SPACING_RATIO: f64 = 0.02;

/// The most of the height below the top bar the dash takes
/// (`DASH_MAX_HEIGHT_RATIO`, `overviewControls.js:23`).
pub const DASH_MAX_HEIGHT_RATIO: f64 = 0.16;

/// The share of the space that lies between the search and the strip, or
/// the workspace where no strip shows (`THUMBNAILS_SPACING_ADJUSTMENT_TOP`,
/// `overviewControls.js:25`).
pub const THUMBNAILS_SPACING_ADJUSTMENT_TOP: f64 = 0.6;

/// The share of the space between the strip and the workspace, where the
/// strip shows (`THUMBNAILS_SPACING_ADJUSTMENT_BOTTOM`,
/// `overviewControls.js:26`).
pub const THUMBNAILS_SPACING_ADJUSTMENT_BOTTOM: f64 = 0.4;

/// The most of the height below the top bar the strip takes
/// (`MAX_THUMBNAIL_SCALE`, `workspaceThumbnail.js:19`, as
/// `overviewControls.js:191-193` caps the strip by it).
pub const MAX_THUMBNAIL_SCALE: f64 = 0.05;

/// The sizes the dash draws its icons at, in logical pixels, smallest first
/// (`baseIconSizes`, `dash.js:303`): the largest that fits is taken.
pub const DASH_ICON_SIZES: [i32; 6] = [16, 22, 24, 32, 48, 64];

/// The heights a part asks for, with its margins, in logical pixels: the
/// least it can be drawn in, and the one it would have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Asked {
    /// The least.
    pub least: i32,
    /// The natural.
    pub natural: i32,
}

impl Asked {
    /// Its natural height held to `cap`, but never below its least: what
    /// upstream's `Math.min(natural, cap)` comes to where a part cannot
    /// shrink as far as upstream's, whose thumbnails and icons scale.
    const fn capped(self, cap: i32) -> i32 {
        let held = if self.natural < cap {
            self.natural
        } else {
            cap
        };
        if held > self.least { held } else { self.least }
    }
}

/// What the overview's parts ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    /// The search entry's natural height, with its margins.
    pub search: i32,
    /// The workspaces' strip's, where it shows; `None` where it does not.
    pub strip: Option<Asked>,
    /// The dash's, at the icon size [`dash_icon_size`] gave.
    pub dash: Asked,
}

/// Where the overview's parts go, in the coordinates of the area below the
/// top bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// The space between the parts.
    pub spacing: i32,
    /// The search entry: at the top, as tall as it asks, as wide as the
    /// area.
    pub search: Area,
    /// The workspaces' strip; an area of none where it does not show.
    pub strip: Area,
    /// The workspace shown, its windows laid out in it: the room between
    /// the search, or the strip, and the dash, less the space.
    pub workspace: Area,
    /// The search's results, while they show in the workspace's place.
    pub results: Area,
    /// The dash: at the bottom, as tall as it asks, at most
    /// [`DASH_MAX_HEIGHT_RATIO`] of the height.
    pub dash: Area,
}

/// `value` rounded to the nearest whole pixel, half away from nought, as
/// JavaScript's `Math.round` takes a positive length; held to `i32`.
fn pixels(value: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a length on an output, held to i32"
    )]
    let whole = value
        .round()
        .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
    whole
}

/// The space between the overview's parts for an area `height` tall below
/// the top bar (`overviewControls.js:162`).
#[must_use]
pub fn spacing(height: i32) -> i32 {
    pixels(f64::from(height.max(0)) * VERTICAL_SPACING_RATIO)
}

/// The tallest the dash may be in an area `height` tall below the top bar
/// (`overviewControls.js:174`).
#[must_use]
pub fn dash_max_height(height: i32) -> i32 {
    pixels(f64::from(height.max(0)) * DASH_MAX_HEIGHT_RATIO)
}

/// Lays the overview's parts out in an area `width` by `height` below the
/// top bar, each part asking for `wanted` (`ControlsManagerLayout`'s
/// `vfunc_allocate` and `_computeWorkspacesBoxForState` in the window
/// picker's state, `overviewControls.js:81-111`, `:156-249`). The dash and
/// the strip have their natural heights up to their caps, never less than
/// their least. An area too low for the parts leaves the workspace and the
/// results with no height, never a negative one, and keeps every part
/// within it.
#[must_use]
pub fn layout(width: i32, height: i32, wanted: Wanted) -> Layout {
    let (width, height) = (width.max(0), height.max(0));
    let spacing = spacing(height);
    let search = wanted.search.clamp(0, height);
    let dash = wanted
        .dash
        .capped(dash_max_height(height))
        .clamp(0, height - search);
    let above = pixels(f64::from(spacing) * THUMBNAILS_SPACING_ADJUSTMENT_TOP);
    let below_strip = pixels(f64::from(spacing) * THUMBNAILS_SPACING_ADJUSTMENT_BOTTOM);
    let dash_top = height - dash;
    let strip_top = (search + above).min(dash_top);
    let (strip, workspace_top) = match wanted.strip {
        Some(asked) => {
            let tall = asked
                .capped(pixels(f64::from(height) * MAX_THUMBNAIL_SCALE))
                .clamp(0, dash_top - strip_top);
            (
                Area {
                    x: 0,
                    y: strip_top,
                    width,
                    height: tall,
                },
                strip_top + tall + below_strip,
            )
        }
        None => (Area::default(), strip_top),
    };
    let workspace_top = workspace_top.min(dash_top);
    let workspace_bottom = (dash_top - spacing).max(workspace_top);
    let results_top = (search + spacing).min(dash_top);
    let results_bottom = (dash_top - spacing).max(results_top);
    Layout {
        spacing,
        search: Area {
            x: 0,
            y: 0,
            width,
            height: search,
        },
        strip,
        workspace: Area {
            x: 0,
            y: workspace_top,
            width,
            height: workspace_bottom - workspace_top,
        },
        results: Area {
            x: 0,
            y: results_top,
            width,
            height: results_bottom - results_top,
        },
        dash: Area {
            x: 0,
            y: dash_top,
            width,
            height: dash,
        },
    }
}

/// What of the dash is not its icons, in logical pixels: the room it takes
/// beside the icons it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashRoom {
    /// Its height but an icon's: its background's padding and margin, an
    /// item's own padding.
    pub height: i32,
    /// Its width but its icons': its background's padding, and each item's
    /// padding and margins.
    pub width: i32,
}

/// The size the dash draws its `items` icons at in an overview `width` wide
/// whose dash may be `max_height` tall ([`dash_max_height`]), the dash
/// taking `room` beside its icons: the largest of [`DASH_ICON_SIZES`] that
/// fits both the height and an item's share of the width, the smallest
/// where none does (`Dash._adjustIconSize`, `dash.js:587-628`). Without an
/// item, the height alone decides.
#[must_use]
pub fn dash_icon_size(width: i32, max_height: i32, items: u32, room: DashRoom) -> i32 {
    let by_height = i64::from(max_height) - i64::from(room.height);
    let largest = match i64::from(items) {
        0 => by_height,
        items => by_height.min((i64::from(width) - i64::from(room.width)).div_euclid(items)),
    };
    DASH_ICON_SIZES
        .into_iter()
        .rev()
        .find(|size| i64::from(*size) <= largest)
        .unwrap_or(DASH_ICON_SIZES[0])
}

#[cfg(test)]
mod tests {
    use super::{
        Asked, DASH_ICON_SIZES, DashRoom, Layout, Wanted, dash_icon_size, dash_max_height, layout,
        spacing,
    };
    use crate::desktop::Area;

    /// The search entry's height with its margins in gnome-shell's look at
    /// scale 1 (`_search-entry.scss:2-15`): 12 above, 6 below, its padding
    /// 9 and a line of 20.
    const SEARCH: i32 = 56;

    /// The dash's height at 64-pixel icons: its background's padding of 12
    /// and margin of 12, an icon's tile padding of 6 (`_dash.scss:4-99`).
    const DASH_64: Asked = Asked {
        least: 64 + 12 + 24 + 12,
        natural: 64 + 12 + 24 + 12,
    };

    /// A part that asks for `natural`, and can shrink to nought.
    const fn shrinking(natural: i32) -> Asked {
        Asked { least: 0, natural }
    }

    /// The dash's room beside its icons in the same look.
    const ROOM: DashRoom = DashRoom {
        height: 48,
        width: 20,
    };

    fn area(y: i32, width: i32, height: i32) -> Area {
        Area {
            x: 0,
            y,
            width,
            height,
        }
    }

    /// Verifies: R21.7. Technique: example (1920 by 1080, one workspace).
    /// Oracle: specification (gnome-shell 51.0's `ControlsManagerLayout`,
    /// its distances worked by hand at that size).
    #[test]
    fn a_full_hd_output_spaces_its_parts_as_gnome_shell_51_does() {
        // 1080 less a top bar of 32: 1048 tall, the space round(20.96).
        let laid = layout(
            1920,
            1048,
            Wanted {
                search: SEARCH,
                strip: None,
                dash: DASH_64,
            },
        );
        assert_eq!(
            laid,
            Layout {
                spacing: 21,
                search: area(0, 1920, 56),
                strip: Area::default(),
                // 56 + round(21 x 0.6); 1048 - 112 - 21 - that.
                workspace: area(69, 1920, 846),
                results: area(77, 1920, 838),
                dash: area(936, 1920, 112),
            }
        );
    }

    /// Verifies: R21.7. Technique: equivalence partition (a strip asking
    /// less than its share, more, and more than its share as its least).
    /// Oracle: specification (`MAX_THUMBNAIL_SCALE` and the 0.6 and 0.4 of
    /// the space around the strip, worked by hand at 2560 by 1440).
    #[test]
    fn the_strip_takes_its_room_and_the_space_is_shared_around_it() {
        // 1440 less 32: the strip capped at round(1408 x 0.05) = 70.
        let laid = layout(
            2560,
            1408,
            Wanted {
                search: SEARCH,
                strip: Some(shrinking(90)),
                dash: DASH_64,
            },
        );
        assert_eq!(laid.spacing, 28);
        assert_eq!(laid.strip, area(56 + 17, 2560, 70));
        assert_eq!(laid.workspace.y, 56 + 17 + 70 + 11);
        assert_eq!(laid.workspace.y + laid.workspace.height, laid.dash.y - 28);
        // A strip asking for less than its cap has what it asks.
        let small = layout(
            2560,
            1408,
            Wanted {
                search: SEARCH,
                strip: Some(shrinking(50)),
                dash: DASH_64,
            },
        );
        assert_eq!(small.strip.height, 50);
        // A strip that cannot shrink to its cap keeps its least.
        let stiff = layout(
            2560,
            1408,
            Wanted {
                search: SEARCH,
                strip: Some(Asked {
                    least: 80,
                    natural: 90,
                }),
                dash: DASH_64,
            },
        );
        assert_eq!(stiff.strip.height, 80);
    }

    /// Verifies: R21.7. Technique: boundary values (a dash shrinking to its
    /// share, and one that cannot). Oracle: specification
    /// (`DASH_MAX_HEIGHT_RATIO`, worked by hand).
    #[test]
    fn the_dash_is_capped_at_its_share_of_the_height() {
        assert_eq!(dash_max_height(1048), 168);
        let laid = layout(
            800,
            400,
            Wanted {
                search: SEARCH,
                strip: None,
                dash: shrinking(DASH_64.natural),
            },
        );
        assert_eq!(laid.dash, area(400 - 64, 800, 64));
        // A dash that cannot shrink so far keeps its least.
        let stiff = layout(
            800,
            400,
            Wanted {
                search: SEARCH,
                strip: None,
                dash: DASH_64,
            },
        );
        assert_eq!(stiff.dash, area(400 - 112, 800, 112));
    }

    /// Verifies: R21.7. Technique: boundary values (an area lower than its
    /// parts). Oracle: invariant (every part within the area, in order, none
    /// of a negative height).
    #[test]
    fn an_area_too_low_leaves_the_workspace_no_height_and_keeps_every_part_in_it() {
        let laid = layout(
            300,
            60,
            Wanted {
                search: SEARCH,
                strip: Some(shrinking(20)),
                dash: DASH_64,
            },
        );
        for part in [
            laid.search,
            laid.strip,
            laid.workspace,
            laid.results,
            laid.dash,
        ] {
            assert!(
                part.height >= 0 && part.y >= 0 && part.y + part.height <= 60,
                "{laid:?}"
            );
        }
        assert_eq!(laid.workspace.height, 0);
        let none = layout(
            -5,
            -5,
            Wanted {
                search: 10,
                strip: None,
                dash: shrinking(10),
            },
        );
        assert_eq!((none.search.height, none.dash.height), (0, 0));
    }

    /// Verifies: R21.7. Technique: example (heights of gnome-shell's
    /// outputs). Oracle: specification (`VERTICAL_SPACING_RATIO`, worked by
    /// hand).
    #[test]
    fn the_space_is_two_hundredths_of_the_height() {
        assert_eq!(spacing(1048), 21);
        assert_eq!(spacing(1408), 28);
        assert_eq!(spacing(688), 14);
        assert_eq!(spacing(-1), 0);
    }

    /// Verifies: R21.7. Technique: boundary values (each icon size at the
    /// height and the width where it just fits). Oracle: specification
    /// (`Dash._adjustIconSize`, worked by hand).
    #[test]
    fn the_dash_draws_the_largest_icon_that_fits_its_height_and_width() {
        // 1920 by 1048: 168 - 48 leaves 120, so 64.
        assert_eq!(dash_icon_size(1920, 168, 10, ROOM), 64);
        // 1280 by 688 at twice the scale, logically: 110 - 48 leaves 62.
        assert_eq!(dash_icon_size(1280, dash_max_height(688), 10, ROOM), 48);
        // Many apps share the width: 1920 - 20 over 60 leaves 31.
        assert_eq!(dash_icon_size(1920, 168, 60, ROOM), 24);
        // Without an item, the height alone.
        assert_eq!(dash_icon_size(0, 168, 0, ROOM), 64);
        // No room at all: the smallest.
        assert_eq!(dash_icon_size(10, 20, 3, ROOM), DASH_ICON_SIZES[0]);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The overview's dock as the compositor moves it (the owner, 2026-12-29
//! 20:49: the dock goes out below while a person searches and comes back
//! when the search is empty, and comes in from below and goes out below
//! with the overview; decision 0257, amended that day).
//!
//! The dock is drawn by the overview's component, in its own surface, at
//! the bottom of its layout; the component says where
//! (`atomos_desktop_shell_v1.set_overview_areas`). The compositor draws
//! that surface in two parts: everything above the dock's top edge where
//! it lies, and the band from that edge to the output's bottom edge moved
//! down by the share of its height the dock is out. Nothing of the
//! component draws again for it: its pixels are moved as they are, and
//! the dock moves on the compositor's own clock, the clock of the
//! windows' passage.
//!
//! How far the dock is in is the lesser of two shares, each 1 in its place
//! and 0 wholly out below:
//!
//! - the overview's passage itself ([`super::overview`]): opening, the dock
//!   comes in with the windows' move, and leaving, goes out with it -- one
//!   transition, so that both are one motion by construction, at every
//!   frame and on every turn;
//! - the search's share, a transition of its own over the one duration on
//!   the move's curve (`atomos_motion`, decision 0257): out while the
//!   component's search shows its results in the windows' place, in again
//!   when the search is emptied. It follows the search only while the
//!   overview shows: left, the dock goes out with the passage alone, so
//!   that a search the component empties as it is left brings nothing of
//!   the dock back meanwhile.
//!
//! A transition turned round mid-way goes on from where it is
//! ([`Transition::go`]), and so does the lesser of two. Where the person
//! asked for reduced motion, both take no time, as every motion of the
//! compositor's does (the desktop's rulebook R20.10): the dock is in or
//! out at once.
//!
//! The band takes the pointer's motion only resting in its place while
//! the overview shows ([`Desktop::is_out_of_reach`]): wholly out it is
//! neither drawn nor placed, and moving, or going out as the overview is
//! left, it is drawn where no hover is meant for it. When its motion ends,
//! the surface under a pointer that rested meanwhile is picked anew
//! (`Desktop::set_frame_time`). A press is judged where the dock goes
//! ([`Desktop::dock_press`]): on its way in, the press is the component's
//! at the point where the dock comes to rest -- a click on Files as the
//! dock slides back after a search starts Files --; on its way out, it
//! reaches no one, neither the leaving dock nor the overview's empty
//! space.
//!
//! Leaving, the band goes out below only from a surface the component
//! keeps mapped meanwhile: the component held ready, its window shown from
//! its start and hidden by the compositor while the overview is left (the
//! firstoverview block), does; one that unmaps its window as the overview
//! is left takes the band with it in that frame.

use atomos_motion::Curve;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;

use super::shell::ShellSurface;
use super::transition::{FrameTime, Transition};
use super::{Desktop, Placed};

/// The overview's dock as the compositor moves it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Dock {
    /// The rectangle of the component's surface that holds its dock, on
    /// the output; of no size until the component says one.
    area: Rectangle<Logical>,
    /// How far the search lets the dock in: 1 in its place, 0 out below.
    search: Transition,
}

impl Default for Dock {
    fn default() -> Self {
        Self {
            area: Rectangle::default(),
            search: Transition::resting(1.0, Curve::Move),
        }
    }
}

impl Dock {
    /// The rectangle of the component's surface that holds its dock, of no
    /// size for none.
    pub(super) const fn area(&self) -> Rectangle<Logical> {
        self.area
    }

    /// Its rectangle from now on: whether it changed.
    pub(super) fn set_area(&mut self, area: Rectangle<Logical>) -> bool {
        let changed = self.area != area;
        self.area = area;
        changed
    }

    /// The overview opened, its component's search emptied as it opens:
    /// the search lets the dock in again, from where it is, over
    /// `duration_us`, from the value the frame of `shown_us` showed.
    pub(super) fn opened(&mut self, shown_us: i64, duration_us: i64) {
        self.search.go(1.0, shown_us, duration_us);
    }

    /// The component's search shows its results, or does not, where
    /// `searching`: while the overview is `shown`, the dock goes out below
    /// or comes back over `duration_us`; left, it goes with the passage
    /// alone.
    pub(super) fn searched(
        &mut self,
        searching: bool,
        shown: bool,
        shown_us: i64,
        duration_us: i64,
    ) {
        if shown {
            self.search
                .go(if searching { 0.0 } else { 1.0 }, shown_us, duration_us);
        }
    }

    /// Whether the search lets the dock in: it rests in its place, or is
    /// on its way there.
    pub(super) fn is_coming_in(&self) -> bool {
        self.search.target() >= 1.0
    }

    /// Starts what was asked since the last frame at `frame`.
    pub(super) fn start(&mut self, frame: FrameTime) {
        self.search.start(frame);
    }

    /// Whether the search moves it at `at_us`, or is to with the next
    /// frame.
    pub(super) fn is_moving(&self, at_us: i64) -> bool {
        self.search.is_moving(at_us)
    }

    /// How far it is in at `at_us`, the overview's passage `passage` of the
    /// way open: 1 in its place, 0 wholly out below.
    pub(super) fn way(&self, passage: f64, at_us: i64) -> f64 {
        passage.min(self.search.value(at_us)).clamp(0.0, 1.0)
    }
}

/// What a press on the overview's dock does while it moves
/// ([`Desktop::dock_press`]).
#[derive(Debug, Clone, PartialEq)]
pub(super) enum DockPress {
    /// On its way in: the press is the component's, on this surface of
    /// its tree at this point of it, where the dock comes to rest.
    Arriving((WlSurface, f64, f64)),
    /// On its way out: the press reaches no one.
    Leaving,
}

/// The component's surface, placed on `output`, as it is drawn with its
/// dock `way` of the way in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Split {
    /// What is drawn where it lies: the output above the dock's top edge;
    /// none where that edge is the output's top.
    pub(super) rest: Option<Rectangle<Logical>>,
    /// The band from the dock's top edge to the output's bottom edge, as it
    /// is drawn: where it shows, and how far down it is moved; none while
    /// it is wholly out.
    pub(super) band: Option<(Rectangle<Logical>, i32)>,
}

/// How the component's surface on `output` is drawn with its dock in
/// `area`, `way` of the way in: none where it has no dock on the output,
/// and is drawn whole. The band is moved by whole pixels, rounded, so that
/// a frame never draws it between two.
pub(super) fn split(
    area: Rectangle<Logical>,
    output: Rectangle<Logical>,
    way: f64,
) -> Option<Split> {
    let dock = area.intersection(output)?;
    let top = dock.location.y;
    let bottom = output.location.y.saturating_add(output.size.height);
    let height = bottom.saturating_sub(top);
    let rest = Rectangle::new(
        output.location,
        Size::new(output.size.width, top.saturating_sub(output.location.y)),
    );
    // A way that is no number is out, as a curve takes no number for its
    // start.
    let way = if way > 0.0 { way.min(1.0) } else { 0.0 };
    let out = (1.0 - way) * f64::from(height);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a share of the band's height, rounded, is between 0 and the height"
    )]
    let offset = out.round() as i32;
    let shown = (offset < height).then(|| {
        (
            Rectangle::new(
                Point::new(output.location.x, top.saturating_add(offset)),
                Size::new(output.size.width, height - offset),
            ),
            offset,
        )
    });
    Some(Split {
        rest: (!rest.size.is_empty()).then_some(rest),
        band: shown,
    })
}

impl Desktop {
    /// How far the overview's dock is in at the frame being drawn: 1 in its
    /// place, 0 wholly out below.
    #[must_use]
    pub fn overview_dock(&self) -> f64 {
        self.management
            .overview
            .dock
            .way(self.overview_progress(), self.management.frame_us)
    }

    /// The overview's component's window, as the frame draws it, added to
    /// `placed`: while the overview shows, everything of it above its dock,
    /// and its popups, as far as the overview is open -- its search and its
    /// strip come and go with the passage, under the fingers too, as the
    /// shell is told (`overview`'s `progress`; the review of block
    /// workspacesfull, decision 6) --; and its dock's band as far as the
    /// dock is in, also while the overview is left and the dock goes out
    /// with the passage. A component that said no dock is drawn whole, as
    /// far as the overview is open, while the overview shows.
    pub(super) fn place_overview_component(&self, placed: &mut Vec<Placed>) {
        let shown = self.management.overview.shown;
        let progress = self.overview_progress();
        let way = self.overview_dock();
        let output = self.output_rect();
        for window in self
            .windows
            .iter()
            .filter(|window| window.part == Some(ShellSurface::Overview))
        {
            let Some(at) = window.location else {
                continue;
            };
            let Some(split) = split(self.management.overview.dock.area(), output, way) else {
                if shown {
                    self.place_with_popups(window, progress, placed);
                }
                continue;
            };
            let root = window.toplevel.wl_surface();
            let surface =
                |at: Point<Logical>, clip: Rectangle<Logical>, opacity: f64| Placed::Surface {
                    root: root.clone(),
                    at,
                    clip: Some(clip),
                    shadow: false,
                    into: None,
                    opacity,
                };
            if shown && let Some(rest) = split.rest {
                placed.push(surface(at, rest, progress));
            }
            if let Some((band, offset)) = split.band {
                placed.push(surface(
                    Point::new(at.x, at.y.saturating_add(offset)),
                    band,
                    1.0,
                ));
            }
            if shown {
                self.place_popups_of(root, progress, placed);
            }
        }
    }

    /// What a press at `x`, `y` on the overview's dock does while the dock
    /// moves, where nothing else of the shell's takes it: on its way in --
    /// the overview opening, or its search emptied -- the press is the
    /// component's, at the point of its surface where the dock comes to
    /// rest, judged there and not where the moving picture showed it this
    /// instant (the coordinator's ruling with the firstoverviewclick block,
    /// 2026-12-29); on its way out -- the search begun, or the overview
    /// left -- a press on it where it rests or where it is drawn reaches no
    /// one, so that it neither starts an app of a dock that is leaving nor
    /// leaves the overview as a press on empty space does. None where the
    /// dock rests, in its place or out, or the press is off it.
    pub(super) fn dock_press(&self, x: f64, y: f64) -> Option<DockPress> {
        let dock = &self.management.overview.dock;
        let output = self.output_rect();
        let way = self.overview_dock();
        let coming_in = self.management.overview.shown && dock.is_coming_in();
        if way >= 1.0 || (!coming_in && way <= 0.0) {
            return None;
        }
        let window = self
            .windows
            .iter()
            .find(|window| window.part == Some(ShellSurface::Overview))?;
        let at = window.location?;
        let root = window.toplevel.wl_surface();
        let (rest, _) = split(dock.area(), output, 1.0)?.band?;
        let at_rest = self.pick_in(root, at, Some(rest), x, y);
        if coming_in {
            return at_rest.map(DockPress::Arriving);
        }
        let drawn = split(dock.area(), output, way)?
            .band
            .and_then(|(band, offset)| {
                self.pick_in(
                    root,
                    Point::new(at.x, at.y.saturating_add(offset)),
                    Some(band),
                    x,
                    y,
                )
            });
        (at_rest.is_some() || drawn.is_some()).then_some(DockPress::Leaving)
    }

    /// Whether `root`, placed with its window geometry's corner at `at`,
    /// takes no pointer though it is drawn: the overview's component while
    /// the overview is left, and its dock's band drawn off its place, on
    /// its way in or out.
    pub(super) fn is_out_of_reach(&self, root: &WlSurface, at: Point<Logical>) -> bool {
        self.windows.iter().any(|window| {
            window.part == Some(ShellSurface::Overview)
                && window.toplevel.wl_surface() == root
                && (!self.management.overview.shown || window.location != Some(at))
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_motion::{Curve, MICROSECONDS};
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
    use proptest::collection::vec;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_oneof, proptest};

    use super::super::transition::{Before, FrameTime, Transition};
    use super::{Dock, Split, split};

    /// A refresh at 60 Hz, in microseconds.
    const REFRESH_US: i64 = 16_667;

    /// The steepest the move's curve rises, `3` at its start
    /// (`1 - (1 - t)^3`), over one refresh of the one duration: no frame
    /// moves the dock further, whatever turns it.
    #[expect(
        clippy::cast_precision_loss,
        reason = "a refresh and the one duration, far below 2^52"
    )]
    const STEP: f64 = 3.0 * REFRESH_US as f64 / MICROSECONDS as f64;

    fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    fn near(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    /// What a person and the component do.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Act {
        /// Super, the overview left: it opens, its search emptied.
        Open,
        /// Super, Escape on an empty search, an app started: it is left.
        Leave,
        /// The first character typed: the search shows its results.
        Search,
        /// The search emptied: by hand, by Escape, by the entry's button.
        Empty,
    }

    /// The overview, its component's search and the dock, as the desktop
    /// keeps them, on the test's clock at 60 Hz.
    struct Overview {
        shown: bool,
        searching: bool,
        passage: Transition,
        dock: Dock,
        /// The time of the last frame drawn.
        frame_us: i64,
        /// How long a motion takes: the one duration, or none.
        duration_us: i64,
    }

    impl Overview {
        fn new(duration_us: i64) -> Self {
            Self {
                shown: false,
                searching: false,
                passage: Transition::resting(0.0, Curve::Move),
                dock: Dock::default(),
                frame_us: 0,
                duration_us,
            }
        }

        /// What `act` asks, between two frames, as the desktop takes it.
        fn act(&mut self, act: Act) {
            let (at, duration) = (self.frame_us, self.duration_us);
            match act {
                Act::Open if !self.shown => {
                    self.shown = true;
                    self.searching = false;
                    self.passage.go(1.0, at, duration);
                    self.dock.opened(at, duration);
                }
                Act::Leave if self.shown => {
                    self.shown = false;
                    self.passage.go(0.0, at, duration);
                }
                Act::Search | Act::Empty => {
                    self.searching = act == Act::Search;
                    self.dock.searched(self.searching, self.shown, at, duration);
                }
                Act::Open | Act::Leave => {}
            }
        }

        /// The next frame drawn: how far the dock is in there.
        fn frame(&mut self) -> f64 {
            self.frame_us += REFRESH_US;
            let frame = FrameTime {
                at_us: self.frame_us,
                before: Before::Unchanged,
            };
            self.passage.start(frame);
            self.dock.start(frame);
            self.way()
        }

        fn way(&self) -> f64 {
            self.dock
                .way(self.passage.value(self.frame_us), self.frame_us)
        }

        /// Where the dock is to end: in while the overview shows and no
        /// search does, out below otherwise.
        fn wanted(&self) -> f64 {
            if self.shown && !self.searching {
                1.0
            } else {
                0.0
            }
        }

        /// Frames until nothing moves, at most the one duration and a frame
        /// more: each frame's dock.
        fn settle(&mut self) -> Vec<f64> {
            (0..=MICROSECONDS / REFRESH_US + 1)
                .map(|_| self.frame())
                .collect()
        }
    }

    mod model {
        use super::{Act, MICROSECONDS, Overview, STEP, near};

        /// Verifies: R21.7, R20.7. Technique: state-transition. Oracle: specification.
        #[test]
        fn opening_and_leaving_the_dock_is_the_passage_at_every_frame() {
            let mut overview = Overview::new(MICROSECONDS);
            overview.act(Act::Open);
            for _ in 0..14 {
                let way = overview.frame();
                assert!(near(way, overview.passage.value(overview.frame_us)));
            }
            assert!(near(overview.way(), 1.0));
            overview.act(Act::Leave);
            for _ in 0..14 {
                let way = overview.frame();
                assert!(near(way, overview.passage.value(overview.frame_us)));
            }
            assert!(near(overview.way(), 0.0));
        }

        /// Verifies: R21.7, R20.7. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_search_takes_the_dock_out_below_and_its_emptying_brings_it_back() {
            let mut overview = Overview::new(MICROSECONDS);
            overview.act(Act::Open);
            overview.settle();
            overview.act(Act::Search);
            let out = overview.settle();
            assert!(out.windows(2).all(|pair| pair[1] <= pair[0]), "{out:?}");
            assert!(near(*out.last().expect("frames"), 0.0), "{out:?}");
            // Its first frame shows where it starts; the next is a frame of
            // the move's curve on its way out.
            assert!(near(out[0], 1.0) && out[1] < 1.0, "{out:?}");
            overview.act(Act::Empty);
            let back = overview.settle();
            assert!(back.windows(2).all(|pair| pair[1] >= pair[0]), "{back:?}");
            assert!(near(*back.last().expect("frames"), 1.0), "{back:?}");
        }

        /// Verifies: R21.7, R20.7. Technique: state-transition. Oracle: specification.
        #[test]
        fn left_while_searching_the_dock_stays_out_whatever_the_search_does_meanwhile() {
            let mut overview = Overview::new(MICROSECONDS);
            overview.act(Act::Open);
            overview.settle();
            overview.act(Act::Search);
            overview.settle();
            // A result opened: the overview is left, and its component
            // empties its search as it is.
            overview.act(Act::Leave);
            overview.frame();
            overview.act(Act::Empty);
            let leaving = overview.settle();
            assert!(leaving.iter().all(|way| near(*way, 0.0)), "{leaving:?}");
            // Opened again: the dock comes in with the passage.
            overview.act(Act::Open);
            let opening = overview.settle();
            assert!(
                opening.windows(2).all(|pair| pair[1] >= pair[0]),
                "{opening:?}"
            );
            assert!(near(overview.way(), 1.0));
        }

        /// Verifies: R21.7, R20.7. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_motion_turned_round_half_way_goes_on_from_where_it_is() {
            let mut overview = Overview::new(MICROSECONDS);
            overview.act(Act::Open);
            for _ in 0..4 {
                overview.frame();
            }
            let turned_at = overview.way();
            assert!(turned_at > 0.0 && turned_at < 1.0, "{turned_at}");
            // Typed into at once: the dock turns from where it is, never
            // from its start, and goes out without ever being wholly in.
            overview.act(Act::Search);
            let turned = overview.settle();
            assert!(
                (turned[0] - turned_at).abs() <= STEP + 1e-9,
                "{turned:?} from {turned_at}"
            );
            assert!(turned.iter().all(|way| *way < 1.0), "{turned:?}");
            assert!(near(overview.way(), 0.0), "{turned:?}");
            // Emptied half way out, it comes back from where it is.
            overview.act(Act::Empty);
            overview.frame();
            overview.frame();
            overview.act(Act::Search);
            overview.frame();
            overview.act(Act::Empty);
            let back = overview.settle();
            assert!(near(*back.last().expect("frames"), 1.0), "{back:?}");
        }

        /// Verifies: R20.10. Technique: partition. Oracle: specification.
        #[test]
        fn with_reduced_motion_the_dock_is_in_or_out_at_once() {
            let mut overview = Overview::new(0);
            overview.act(Act::Open);
            assert!(near(overview.frame(), 1.0));
            overview.act(Act::Search);
            assert!(near(overview.frame(), 0.0));
            overview.act(Act::Empty);
            assert!(near(overview.frame(), 1.0));
            overview.act(Act::Leave);
            assert!(near(overview.frame(), 0.0));
        }
    }

    mod band {
        use super::{Split, rect, split};

        /// Verifies: R21.7. Technique: boundary. Oracle: specification.
        #[test]
        fn wholly_in_the_band_is_drawn_where_it_lies_beneath_the_rest() {
            let output = rect(0, 0, 320, 240);
            assert_eq!(
                split(rect(100, 200, 120, 30), output, 1.0),
                Some(Split {
                    rest: Some(rect(0, 0, 320, 200)),
                    band: Some((rect(0, 200, 320, 40), 0)),
                })
            );
        }

        /// Verifies: R21.7. Technique: boundary. Oracle: specification.
        #[test]
        fn the_band_moves_down_by_its_share_out_rounded_to_a_whole_pixel() {
            let output = rect(0, 0, 320, 240);
            assert_eq!(
                split(rect(100, 200, 120, 30), output, 0.5),
                Some(Split {
                    rest: Some(rect(0, 0, 320, 200)),
                    band: Some((rect(0, 220, 320, 20), 20)),
                })
            );
            // 0.99 of the way out: 39.6 pixels, drawn 40 down, out of sight.
            assert_eq!(
                split(rect(100, 200, 120, 30), output, 0.01),
                Some(Split {
                    rest: Some(rect(0, 0, 320, 200)),
                    band: None,
                })
            );
        }

        /// Verifies: R21.7. Technique: boundary. Oracle: specification.
        #[test]
        fn wholly_out_the_band_is_neither_drawn_nor_placed() {
            let output = rect(0, 0, 320, 240);
            for way in [0.0, -1.0, f64::NAN] {
                assert_eq!(
                    split(rect(100, 200, 120, 30), output, way).map(|split| split.band),
                    Some(None),
                    "{way}"
                );
            }
        }

        /// Verifies: R21.7. Technique: boundary. Oracle: specification.
        #[test]
        fn a_component_with_no_dock_on_the_output_is_drawn_whole() {
            let output = rect(0, 0, 320, 240);
            assert_eq!(split(rect(0, 0, 0, 0), output, 1.0), None);
            assert_eq!(split(rect(0, 300, 100, 20), output, 1.0), None);
        }

        /// Verifies: R21.7. Technique: boundary. Oracle: specification.
        #[test]
        fn a_dock_at_the_output_s_top_leaves_no_rest_and_one_on_another_output_its_own() {
            let output = rect(1920, 100, 800, 600);
            assert_eq!(
                split(rect(1920, 100, 800, 600), output, 1.0),
                Some(Split {
                    rest: None,
                    band: Some((rect(1920, 100, 800, 600), 0)),
                })
            );
            assert_eq!(
                split(rect(2000, 640, 200, 50), output, 1.0),
                Some(Split {
                    rest: Some(rect(1920, 100, 800, 540)),
                    band: Some((rect(1920, 640, 800, 60), 0)),
                })
            );
        }
    }

    /// One act, after some frames.
    fn acts() -> impl Strategy<Value = Vec<(u8, Act)>> {
        vec(
            (
                0_u8..16,
                prop_oneof![
                    Just(Act::Open),
                    Just(Act::Leave),
                    Just(Act::Search),
                    Just(Act::Empty)
                ],
            ),
            0..40,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: R21.7, R20.7. Technique: property. Oracle: invariant.
        ///
        /// The owner's words of 2026-12-29 20:49 on the dock.
        ///
        /// Any order of opening, leaving, searching and emptying, at any
        /// frames, with or without motion: the dock is always between in and
        /// out, moves no further in a frame than the move's curve at its
        /// steepest, and ends where the last state asks -- in while the
        /// overview shows with no search, out below otherwise.
        #[test]
        fn any_order_of_turns_ends_in_the_right_place_and_never_jumps(
            acts in acts(),
            reduced in proptest::bool::ANY,
        ) {
            let duration = if reduced { 0 } else { MICROSECONDS };
            let mut overview = Overview::new(duration);
            let mut last = overview.way();
            for (frames, act) in acts {
                for _ in 0..frames {
                    let way = overview.frame();
                    prop_assert!((0.0..=1.0).contains(&way), "{way}");
                    prop_assert!(reduced || (way - last).abs() <= STEP + 1e-9, "{last} to {way}");
                    last = way;
                }
                overview.act(act);
            }
            for way in overview.settle() {
                prop_assert!(reduced || (way - last).abs() <= STEP + 1e-9, "{last} to {way}");
                last = way;
            }
            prop_assert!(near(overview.way(), overview.wanted()), "{} for {}", overview.way(), overview.wanted());
            prop_assert!(!overview.dock.is_moving(overview.frame_us));
        }
    }
}

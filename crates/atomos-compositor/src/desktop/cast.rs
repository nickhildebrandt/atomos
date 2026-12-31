// SPDX-License-Identifier: GPL-3.0-or-later

//! What the screen casts show (roadmap M22.81, decision 0219), and what
//! follows from it: a surface a cast shows is seen, as a surface on the
//! screen is (the desktop's `occlusion` module).
//!
//! **What a cast shows.** A cast of a window shows the window and its
//! popups, wherever it is: covered, on a workspace not shown, minimised,
//! or with every monitor dark -- the picture is drawn for the cast alone,
//! never read from the screen ([`crate::capture`]). A cast of an output
//! or of an area shows what the screen shows there: its surfaces are
//! reckoned as the occlusion reckons an output's, each seen where any of
//! it lies in the area and nothing opaque above hides it -- also while
//! the monitors are dark, for the cast's pictures are drawn all the same.
//!
//! **Seen, as on the screen.** Every surface a cast shows has its frame
//! callbacks answered and its window kept from being suspended, as
//! Mutter keeps a window it streams (`meta_window_actor_is_streaming`,
//! which `meta_surface_actor_wayland_is_view_primary` reads before it
//! asks whether the actor is obscured): a cast of a covered window would
//! otherwise stand still, and a stream of a dark screen show a window
//! told it is suspended. While the monitors are dark no frame of theirs
//! answers a callback, and the casts' own frames do
//! ([`Desktop::take_cast_callbacks`]). Once the last cast showing a window
//! ends, the window is seen only as the screen sees it again: hidden
//! from then on where nobody sees it, and suspended after
//! [`super::SUSPEND_AFTER_US`].
//!
//! **Shown.** While a cast runs, every output shows its mark, above every
//! window ([`crate::paint::CAST_MARK`]): no program streams the screen
//! unseen (rulebook R22.37).
//!
//! **Damage.** A cast's pictures are compared as an output's frames are,
//! by a scene of its own ([`crate::scene::Scene`]): a picture is drawn only
//! where what the cast shows changed, so that a still screen streams
//! nothing.

use std::collections::{BTreeMap, BTreeSet};

use atomos_display_scale::Scale;
use atomos_graphics::Renderer;
use atomos_wayland::compositor::surface_tree;
use atomos_wayland::geometry::{Logical, Rectangle};
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource as _;

use super::outputs::area_of;
use super::{Changed, Desktop, Drawn, Held, Placed, every_surface};
use crate::capture::Shown;
use crate::paint::{self, View};
use crate::scene::Exposure;

/// What a cast shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cast {
    /// A window, by its toplevel's surface, and its popups.
    Window(ObjectId),
    /// An output, by its name, whatever it shows.
    Output(String),
    /// An area of the logical space, whatever the screen shows there.
    Area(Rectangle<Logical>),
}

/// A cast, named from its start to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CastId(u64);

impl CastId {
    /// Its number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

/// Why the session ended a cast of its own accord.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// What it showed is gone: its window closed, its output unplugged.
    Gone,
    /// The session locked since it started: it hands on nothing of the
    /// session from then on (the security list's L13).
    Locked,
}

/// The casts, and what they show.
#[derive(Debug, Default)]
pub(super) struct Casts {
    /// The next cast's number.
    next: u64,
    /// Each cast running.
    running: BTreeMap<CastId, Cast>,
    /// The surfaces the casts show, as last found.
    pub(super) shown: BTreeSet<ObjectId>,
    /// The buffers the outputs' and areas' casts are reckoned in.
    exposure: Exposure,
}

impl Desktop {
    /// Reads every buffer committed since the last frame of a tree placed,
    /// as [`Desktop::upload_whole`] does, whatever is seen of it on the
    /// screen, for a cast's picture: a cast leaves out what
    /// `capture::leaves_out` leaves out and shows what it covers, as every
    /// capture does. What changed is left for the screen's next frame,
    /// which still draws it.
    pub fn upload_kept(&mut self, renderer: &mut Renderer) {
        let changed = self.changed;
        self.upload_whole(renderer);
        self.changed = changed;
    }

    /// Starts a cast of `cast` at `now_us`: what it shows is seen from now
    /// on ([`Desktop::is_cast`]).
    pub fn start_cast(&mut self, cast: Cast, now_us: i64) -> CastId {
        let id = CastId(self.casts.next);
        self.casts.next += 1;
        self.casts.running.insert(id, cast);
        // The mark of a cast shows from the next frame on.
        self.changed = Changed::Places;
        self.follow_casts(now_us);
        id
    }

    /// Ends the cast `id` at `now_us`: what it alone showed is seen only as
    /// the screen sees it. Whether it ran.
    pub fn end_cast(&mut self, id: CastId, now_us: i64) -> bool {
        let ran = self.casts.running.remove(&id).is_some();
        if ran {
            self.changed = Changed::Places;
            self.follow_casts(now_us);
        }
        ran
    }

    /// The casts running, oldest first.
    pub fn casts(&self) -> impl Iterator<Item = (CastId, &Cast)> {
        self.casts.running.iter().map(|(id, cast)| (*id, cast))
    }

    /// Whether a cast running shows `surface`: of its window, or of an
    /// output or an area where it is seen.
    #[must_use]
    pub fn is_cast(&self, surface: &WlSurface) -> bool {
        self.casts.shown.contains(&surface.id())
    }

    /// The area of the logical space the cast `id` shows and the scale its
    /// picture is drawn at: its window's geometry where it lies, at the
    /// highest scale of the outputs it is on; the output's area at its
    /// scale; the area at the highest scale of the outputs it is on. None
    /// where the cast is not running, its window is gone or not yet shown,
    /// its output gone, or its area empty.
    #[must_use]
    pub fn cast_area(&self, id: CastId) -> Option<(Rectangle<Logical>, Scale)> {
        let area = match self.casts.running.get(&id)? {
            Cast::Window(window) => {
                let window = &self.windows[self.index_of(window)?];
                let at = window.location?;
                let geometry = self.geometry(window.toplevel.wl_surface());
                Rectangle::new(at, geometry.size)
            }
            Cast::Output(name) => {
                let shown = self
                    .outputs
                    .iter()
                    .find(|shown| shown.output.name() == *name)?;
                return Some((area_of(&shown.output), shown.output.state().scale));
            }
            Cast::Area(area) => *area,
        };
        let scale = self
            .outputs
            .iter()
            .filter(|shown| area_of(&shown.output).intersection(area).is_some())
            .map(|shown| shown.output.state().scale)
            .max()
            .unwrap_or(Scale::ONE);
        Some((area, scale)).filter(|(area, _)| shows_something(*area))
    }

    /// What the cast `id` shows, while it runs: its window and its popups
    /// alone, or what the screen shows ([`crate::capture::elements`] draws it).
    #[must_use]
    pub fn cast_shown(&self, id: CastId) -> Option<Shown> {
        self.casts.running.get(&id).map(|cast| match cast {
            Cast::Window(window) => Shown::Window(window.clone()),
            Cast::Output(_) | Cast::Area(_) => Shown::Screen,
        })
    }

    /// What a capture of what `shown` names draws on `area`, of the
    /// surfaces `kept` keeps ([`Desktop::drawn_of`]): of the screen, as a
    /// frame draws it, a window withheld left out as a frame leaves it
    /// out; of a window, that window and its popups as they last drew.
    pub(crate) fn drawn_for(
        &self,
        shown: &Shown,
        area: Rectangle<Logical>,
        kept: fn(&WlSurface) -> bool,
    ) -> impl Iterator<Item = Drawn<'_>> {
        let placed = match shown {
            Shown::Screen => self.placed(),
            Shown::Window(window) => self.placed_window(window),
        };
        self.drawn_of(placed, area, kept)
    }

    /// The window of the toplevel `window` and its popups, where it lies,
    /// at full opacity: what a cast of it draws.
    fn placed_window(&self, window: &ObjectId) -> Vec<Placed> {
        let mut placed = Vec::new();
        self.index_of(window)
            .iter()
            .for_each(|&index| self.place_with_popups(&self.windows[index], 1.0, &mut placed));
        placed
    }

    /// Whether a frame callback of a surface a cast shows waits: the casts'
    /// frames answer it while no frame of the screen does.
    #[must_use]
    pub fn has_cast_callbacks(&self) -> bool {
        let shown = &self.casts.shown;
        self.unexposed
            .iter()
            .chain(&self.callbacks)
            .any(|held| shown.contains(&held.surface.id()))
    }

    /// The frame callbacks of the surfaces the casts show, taken: answered
    /// by a cast's frame while the screen draws none -- every monitor dark.
    pub fn take_cast_callbacks(&mut self) -> Vec<WlCallback> {
        let shown = &self.casts.shown;
        let mut answered = Vec::new();
        for held in [&mut self.unexposed, &mut self.callbacks] {
            let (cast, kept): (Vec<Held>, Vec<Held>) = std::mem::take(held)
                .into_iter()
                .partition(|held| shown.contains(&held.surface.id()));
            *held = kept;
            answered.extend(cast.into_iter().map(|held| held.callback));
        }
        self.count_held();
        answered
    }

    /// Has every window's suspension follow what the casts show now, at
    /// `now_us` ([`Desktop::find_cast`]).
    fn follow_casts(&mut self, now_us: i64) {
        self.follow_suspension(now_us);
    }

    /// Finds the surfaces the casts show: every surface of a window cast,
    /// and those seen in an output's or an area's cast, reckoned as the
    /// occlusion reckons an output -- a window withheld as drawn. What the
    /// suspension follows each time it is followed.
    pub(super) fn find_cast(&mut self) {
        if self.casts.running.is_empty() {
            self.casts.shown.clear();
            return;
        }
        let mut shown = std::mem::take(&mut self.casts.shown);
        shown.clear();
        let mut exposure = std::mem::take(&mut self.casts.exposure);
        let casts: Vec<Cast> = self.casts.running.values().cloned().collect();
        // A window cast's surfaces: its window's and its popups', whole.
        let windows = casts.iter().filter_map(|cast| match cast {
            Cast::Window(window) => Some(window),
            Cast::Output(_) | Cast::Area(_) => None,
        });
        for window in windows {
            shown.extend(
                roots(self.placed_window(window))
                    .flat_map(|root| surface_tree(&root))
                    .map(|(surface, _)| surface.id()),
            );
        }
        // An output's or an area's: those seen there.
        let areas: Vec<Rectangle<Logical>> = casts
            .iter()
            .filter_map(|cast| match cast {
                Cast::Window(_) => None,
                Cast::Output(name) => self
                    .outputs
                    .iter()
                    .find(|output| output.output.name() == *name)
                    .map(|output| area_of(&output.output)),
                Cast::Area(area) => Some(*area),
            })
            .filter(|area| shows_something(*area))
            .collect();
        for area in areas {
            let length = |length: i32| u32::try_from(length).unwrap_or_default();
            let view = View {
                origin: area.location,
                scale: Scale::ONE,
                size: atomos_graphics::Size {
                    width: length(area.size.width),
                    height: length(area.size.height),
                },
            };
            let drawn: Vec<Drawn<'_>> = self
                .drawn_of(self.placed_withheld_too(), area, every_surface)
                .collect();
            let elements: Vec<_> = drawn
                .iter()
                .map(|drawn| paint::element(drawn, &view))
                .collect();
            for (drawn, seen) in drawn.iter().zip(exposure.of(&elements, view.size)) {
                if let (
                    true,
                    Drawn::Texture {
                        surface: Some(surface),
                        ..
                    },
                ) = (*seen, drawn)
                {
                    shown.insert(surface.clone());
                }
            }
        }
        self.casts.exposure = exposure;
        self.casts.shown = shown;
    }
}

/// Whether `area` holds a pixel: an empty one shows nothing.
const fn shows_something(area: Rectangle<Logical>) -> bool {
    area.size.width > 0 && area.size.height > 0
}

/// The root surfaces of `placed`, bottom to top: what of it is a surface's
/// tree.
pub(super) fn roots(placed: Vec<Placed>) -> impl Iterator<Item = WlSurface> {
    placed.into_iter().filter_map(|placed| match placed {
        Placed::Surface { root, .. } => Some(root),
        Placed::Fill { .. } | Placed::Shade { .. } | Placed::Close { .. } => None,
    })
}

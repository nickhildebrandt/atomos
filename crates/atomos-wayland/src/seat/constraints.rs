// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! pointer-constraints (`zwp_pointer_constraints_v1`, version 1): a program
//! locks the pointer where it is -- a game turning its view, a 3D viewer, a
//! browser's Pointer Lock API -- or confines it to a region of its surface,
//! and reads the pointer's motion meanwhile through its relative pointer
//! ([`super::relative`]). Written for atomos from the protocol's
//! specification; when a constraint holds is Mutter's rule
//! (`meta-wayland-pointer-constraints.c`, `should_constraint_be_enabled`,
//! read on its main branch in December 2026).
//!
//! A client asks for a lock or a confinement of one of its surfaces, with a
//! region of it -- all of it where it names none -- and a lifetime: a
//! oneshot constraint is spent once it ends, a persistent one may hold
//! again. A surface has one constraint at most (`already_constrained`).
//! The constraint *holds* -- its client told `locked` or `confined` -- only
//! while all of this does:
//!
//! - **its surface has the pointer's focus**;
//! - **its surface's window has the keyboard's focus**: the keyboard's focus
//!   is on the surface at the root of the constraint's surface's tree. So a
//!   program in the background never holds the pointer, and every move of
//!   the focus the compositor makes ends a constraint -- another window
//!   focused, the overview, the switcher, a popup's grab, the lock screen, a
//!   question of the protected dialog, the session away from its seat, and
//!   each of the compositor's keys that does one of these, none of which a
//!   client can keep from it;
//! - **the pointer is in the constraint's region** -- with the surface's
//!   input region and the surface itself, the *effective region* -- as it
//!   begins to hold, and, a confinement, all the while it holds.
//!
//! What no longer holds ends the constraint: its client is told `unlocked`
//! or `unconfined`, and a oneshot one is spent, its object defunct and the
//! surface free for another. The seat decides it at every move of either
//! focus, every motion and every question of the compositor's
//! ([`SeatState::pointer_hold`]), so no path of the compositor's can leave a
//! constraint holding past its focus.
//!
//! While a lock holds, the compositor moves the pointer not at all and
//! tells the client its motion through its relative pointer alone; while a
//! confinement holds, a motion is held to the effective region, sliding
//! along its edges ([`SeatState::confined_motion`]). A lock the client lets
//! go of while it holds puts the pointer where the client said its cursor is
//! (`set_cursor_position_hint`), where that is in the effective region, as
//! Mutter's `locked_pointer_destroy` does ([`SeatHandler::unlocked_at`]).
//!
//! What atomos does beyond Mutter, and why:
//!
//! - **The cursor's hint is double-buffered**, as the protocol says: Mutter
//!   takes it at the request.
//! - **A region applied that no longer holds the pointer unconfines it**,
//!   which the protocol allows instead of a warp into the new region:
//!   Mutter warps it to the nearest point of the region's outline, whose
//!   cost grows with the square of the region's rectangles, a client's to
//!   choose; here a region applied costs a test of the pointer's point and
//!   nothing more, and a persistent confinement holds again once the
//!   pointer is in its region.
//! - **A motion held to a region walks it cell by cell** ([`walked`]): it
//!   goes where the pointer can go without leaving the region, never
//!   through a gap between two of its parts, and slides along an edge it
//!   meets, as Weston's and Mutter's outline of the region does, with no
//!   outline to build. Its cost has two sizes, the rectangles of the
//!   regions and the pixels a motion crosses -- a mouse's motion a few, a
//!   tablet's jump across the surface as many as its width -- and they add,
//!   never multiply: each rectangle is read once a motion and its edges
//!   sorted, each edge passed as the motion crosses it (`Cells`), and a
//!   pixel crossed between two edges, where the answer cannot change,
//!   costs a few operations of arithmetic and no rectangle. So the
//!   rectangles tested follow the rectangles and their edges crossed, not
//!   the pixels: at the bounds of `quota::REGION_RECTANGLES`, a few
//!   thousand for one such jump, where every rectangle asked at every pixel
//!   (`Region::contains`) made millions.
//!
//! The global is public: a constraint holds only for the window with both
//! foci, so it takes nothing from any other client.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::pointer_constraints::server::zwp_confined_pointer_v1::{
    self, ZwpConfinedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::server::zwp_locked_pointer_v1::{
    self, ZwpLockedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::server::zwp_pointer_constraints_v1::{
    self, Lifetime, ZwpPointerConstraintsV1,
};
use atomos_wayland_protocols::wayland::server::wl_region::WlRegion;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, DisplayHandle, GlobalDispatch, GlobalId, Make, New,
    ObjectId, Resource, Taken,
};

use super::{Inner, SeatHandler, SeatState};
use crate::compositor::{INVALID_METHOD, Operation, Region, RegionData, parent, with_inner};
use crate::geometry::{Logical, Point, Size};
use crate::locking::locked;
use crate::retained::RetainedHandler;

/// The version of `zwp_pointer_constraints_v1` served: 1, the only one.
pub const POINTER_CONSTRAINTS_VERSION: u32 = 1;

/// What holds the pointer now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// Nothing: it goes where it is moved.
    Free,
    /// A lock: it stays where it is, and its motion is told as relative
    /// motion alone.
    Locked,
    /// A confinement: it moves within the effective region of the surface
    /// with its focus ([`SeatState::confined_motion`]).
    Confined,
}

/// A constraint's double-buffered state: its region and, a lock's, where
/// its client draws its cursor -- what `set_region` and
/// `set_cursor_position_hint` set, applied by the surface's commit -- and
/// the constraint it is of. A surface's pending state keeps it, as it keeps
/// its input region, and every commit carries it whole; a commit applies it
/// only over the state of the same constraint or an older one, so that a
/// commit made before a constraint was asked for -- waiting in a
/// synchronised subsurface's cache, or for its time -- never undoes the
/// region the constraint was asked with.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ConstraintState {
    /// The constraint's number, from one, in the order constraints were
    /// asked for; nought before the surface had one.
    generation: u64,
    /// The region, in the surface's logical pixels, shared with the
    /// region's object until its client changes it
    /// ([`RegionData::snapshot`]); the whole surface where none.
    region: Option<Arc<Region>>,
    /// Where a lock's client draws its cursor, in the surface's logical
    /// pixels, where it said.
    hint: Option<(f64, f64)>,
}

impl ConstraintState {
    /// This state, of a commit, applied over `into`, an earlier commit's or
    /// the current state: where it is of the same constraint as `into` or
    /// a later one.
    pub(crate) fn merge_into(self, into: &mut Self) {
        if self.generation >= into.generation {
            *into = self;
        }
    }

    /// The rectangles its region holds: what its client is charged for
    /// ([`crate::retained`]).
    pub(crate) fn rectangles(&self) -> usize {
        self.region
            .as_ref()
            .map_or(0, |region| region.rectangles.len())
    }
}

/// The number the next constraint asked for takes: one more than every
/// earlier one's, of any client.
static GENERATIONS: AtomicU64 = AtomicU64::new(1);

/// A constraint's object.
#[derive(Debug, Clone, PartialEq)]
enum Object {
    /// A lock.
    Locked(ZwpLockedPointerV1),
    /// A confinement.
    Confined(ZwpConfinedPointerV1),
}

impl Object {
    fn id(&self) -> ObjectId {
        match self {
            Self::Locked(locked) => locked.id(),
            Self::Confined(confined) => confined.id(),
        }
    }

    /// Its client told the constraint holds.
    fn tell_held(&self) {
        match self {
            Self::Locked(locked) => locked.locked(),
            Self::Confined(confined) => confined.confined(),
        }
    }

    /// Its client told the constraint ended.
    fn tell_ended(&self) {
        match self {
            Self::Locked(locked) => locked.unlocked(),
            Self::Confined(confined) => confined.unconfined(),
        }
    }
}

/// A surface's constraint, while it is asked for and not spent: what the
/// surface keeps of it beside its double-buffered state.
#[derive(Debug, Clone)]
pub(crate) struct Constraint {
    object: Object,
    lifetime: Lifetime,
    /// Its number ([`ConstraintState`]).
    generation: u64,
    /// Whether it holds now.
    active: bool,
}

impl Constraint {
    /// A constraint of `object`, of `lifetime`, numbered `generation`: not
    /// holding yet.
    const fn new(object: Object, lifetime: Lifetime, generation: u64) -> Self {
        Self {
            object,
            lifetime,
            generation,
            active: false,
        }
    }
}

/// The constraint of `surface`, where it has one.
fn constraint_of(surface: &WlSurface) -> Option<Constraint> {
    with_inner(surface, |inner| inner.constraint.clone()).flatten()
}

/// The surface at the root of `surface`'s tree of subsurfaces: its window's
/// surface, or the surface itself where it is no subsurface.
fn root_of(surface: &WlSurface) -> WlSurface {
    let mut current = surface.clone();
    // A tree is at most quota::SUBSURFACE_DEPTH deep, and has no cycle.
    while let Some(above) = parent(&current) {
        current = above;
    }
    current
}

/// The point `(x, y)` of the surface, in its logical pixels, as the pixel
/// that holds it: the cell a region's rectangles are tested by.
fn cell(x: f64, y: f64) -> Point<Logical> {
    Point::new(whole(x), whole(y))
}

/// A coordinate's whole pixel, towards minus infinity.
fn whole(coordinate: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a coordinate on a surface, floored, is a whole pixel; one past i32 saturates"
    )]
    let pixel = coordinate.floor() as i32;
    pixel
}

/// Whether the pixel `at` of `surface` is in the effective region of its
/// constraint: in the surface, as its current state measures it, in its
/// input region and in the constraint's region.
fn in_region(surface: &WlSurface, at: Point<Logical>) -> bool {
    with_inner(surface, |inner| {
        in_effective_region(
            crate::viewporter::surface_size(&inner.current, inner.attached_size),
            inner.current.input_region.as_deref(),
            inner.current.pointer_constraint.region.as_deref(),
            at,
        )
    })
    .unwrap_or(false)
}

/// Whether the pixel `at` is in the effective region of a surface of
/// `size` -- none where it has none --, with the input region `input` and
/// the constraint's region `constraint`, each the whole surface where
/// none: every rectangle of each region asked.
fn in_effective_region(
    size: Option<Size<Logical>>,
    input: Option<&Region>,
    constraint: Option<&Region>,
    at: Point<Logical>,
) -> bool {
    size.is_some_and(|size| (0..size.width).contains(&at.x) && (0..size.height).contains(&at.y))
        && input.is_none_or(|region| region.contains(at))
        && constraint.is_none_or(|region| region.contains(at))
}

/// Whether the constraint of `surface` may hold, as the seat's foci are in
/// `inner`: the surface alive with the pointer's focus, and the keyboard's
/// on its window; and, where `in_region_too` asks it, the pointer in the
/// effective region.
fn may_hold(inner: &Inner, surface: &WlSurface, in_region_too: bool) -> bool {
    surface.is_alive()
        && inner.pointer.surface.as_ref() == Some(surface)
        && inner.keyboard.surface.as_ref() == Some(&root_of(surface))
        && (!in_region_too || in_region(surface, cell(inner.pointer.x, inner.pointer.y)))
}

/// The constraint of `surface` ended: its client told so where its object
/// lives, and spent where it is oneshot.
fn end(inner: &mut Inner, surface: &WlSurface) {
    inner.held = None;
    with_inner(surface, |surface_inner| {
        // A constraint holds only while its record is on its surface.
        let spent = surface_inner.constraint.as_mut().map(|constraint| {
            constraint.active = false;
            constraint.object.tell_ended();
            constraint.lifetime == Lifetime::Oneshot
        });
        if spent == Some(true) {
            surface_inner.constraint = None;
        }
    });
}

/// The constraint that holds ended where something it needs no longer
/// holds; then the constraint of the surface with the pointer's focus made
/// to hold where everything it needs does. Told at every move of either
/// focus, every motion and every request that asks for or changes a
/// constraint.
pub(super) fn reconsider(inner: &mut Inner) {
    if let Some(surface) = inner.held.clone() {
        let confined = matches!(
            constraint_of(&surface).map(|constraint| constraint.object),
            Some(Object::Confined(_))
        );
        // A lock holds wherever its region is now: the pointer does not
        // move while it holds. A confinement holds while its region holds
        // the pointer.
        if may_hold(inner, &surface, confined) {
            return;
        }
        end(inner, &surface);
    }
    let Some(surface) = inner.pointer.surface.clone() else {
        return;
    };
    if constraint_of(&surface).is_none() || !may_hold(inner, &surface, true) {
        return;
    }
    let made = with_inner(&surface, |surface_inner| {
        surface_inner.constraint.as_mut().map(|constraint| {
            constraint.active = true;
            constraint.object.tell_held();
        })
    })
    .flatten();
    inner.held = made.map(|()| surface);
}

/// Whether a lock holds the pointer now: while one does, the pointer moves
/// not at all, and no `wl_pointer.motion` is told, as the protocol says.
pub(super) fn locks(inner: &Inner) -> bool {
    inner.held.as_ref().is_some_and(|surface| {
        matches!(
            constraint_of(surface).map(|constraint| constraint.object),
            Some(Object::Locked(_))
        )
    })
}

/// How the pointer at `from` moves towards `to`, both in a surface's
/// logical pixels, without leaving the region whose pixels `inside` holds:
/// pixel by pixel along the way, each pixel it would enter asked
/// (Amanatides and Woo's traversal of a grid). Where the next pixel across
/// a vertical edge is outside, the motion stops at that edge across and
/// goes on along it; the same for a horizontal edge; at a corner, through
/// the side that is inside, and stops on both where neither is. A motion
/// stopped at an edge stops one 256th inside it, the finest step a
/// surface's coordinates are told in (`wl_fixed`): short of a right or
/// bottom edge, which is outside its pixel, as Mutter's `clamp_to_border`
/// stops; and past a left or top edge too, so that no rounding of the
/// compositor's, which adds the motion to its own coordinates and takes
/// the surface's place from them again, puts the pointer in the pixel
/// outside. A point `from` that is outside the region stays where it is.
///
/// Its cost has two sizes: the pixels the way crosses, each a few
/// operations of arithmetic, and what `inside` costs to ask. Each pixel
/// entered is asked once, so a motion asks at most as many as the pixel
/// edges it crosses, and one more. The seat asks a confinement's
/// effective region through `Cells`, which tests a rectangle only where
/// the way crosses one of its edges: the rectangles tested follow the
/// rectangles and their edges crossed, not the pixels. The way is still
/// stepped pixel by pixel, for the arithmetic of each step decides, to its
/// last bit, which side of a corner the way passes on. However far `to`
/// lies -- `f64::MAX` away, or infinitely --, a step enters a pixel
/// `inside` holds or stops on an edge, and the way never turns back on
/// either axis: a walk takes at most as many steps as the region it walks
/// is wide and high, and three more, each asking `inside` once or twice.
/// The region of a surface is as large as its client made the surface; the
/// compositor holds `to` to its outputs before it asks
/// (`atomos-compositor`'s `Desktop::place_pointer`), which bounds a walk by
/// the outputs' width and height.
pub(crate) fn walked(
    mut inside: impl FnMut(i32, i32) -> bool,
    from: (f64, f64),
    to: (f64, f64),
) -> (f64, f64) {
    /// The step inside an edge a motion stops at.
    const SHORT: f64 = 1.0 / 256.0;
    let (mut x, mut y) = from;
    let (mut cell_x, mut cell_y) = (whole(x), whole(y));
    if !inside(cell_x, cell_y) {
        return from;
    }
    let (mut to_x, mut to_y) = to;
    loop {
        let (dx, dy) = (to_x - x, to_y - y);
        // The next vertical and horizontal pixel edge on the way, and how
        // far along the rest of the way each is, as a share of it.
        let edge_x = f64::from(cell_x) + if dx > 0.0 { 1.0 } else { 0.0 };
        let edge_y = f64::from(cell_y) + if dy > 0.0 { 1.0 } else { 0.0 };
        let across = if dx == 0.0 {
            f64::INFINITY
        } else {
            ((edge_x - x) / dx).max(0.0)
        };
        let down = if dy == 0.0 {
            f64::INFINITY
        } else {
            ((edge_y - y) / dy).max(0.0)
        };
        // The way ends in the pixel it is in: before the next edge on each
        // axis, or on a left or top edge, which is the pixel's own.
        let ends_before = |share: f64, delta: f64| share >= 1.0 && (share > 1.0 || delta < 0.0);
        if ends_before(across, dx) && ends_before(down, dy) {
            return (to_x, to_y);
        }
        let share = across.min(down);
        let crosses_across = across <= down;
        let crosses_down = down <= across;
        let next_x = cell_x.saturating_add(if dx > 0.0 { 1 } else { -1 });
        let next_y = cell_y.saturating_add(if dy > 0.0 { 1 } else { -1 });
        // To the edges crossed: exactly on each, so that no rounding puts
        // the point in a pixel it never entered.
        if crosses_across {
            x = edge_x;
            y = if crosses_down { edge_y } else { y + dy * share };
        } else {
            (x, y) = (x + dx * share, edge_y);
        }
        if crosses_across && inside(next_x, cell_y) {
            cell_x = next_x;
        } else if crosses_down && inside(cell_x, next_y) {
            cell_y = next_y;
        } else {
            // Stopped on every edge crossed here: what is left of the way
            // goes along them.
            if crosses_across {
                to_x = if dx > 0.0 {
                    edge_x - SHORT
                } else {
                    edge_x + SHORT
                };
                x = to_x;
            }
            if crosses_down {
                to_y = if dy > 0.0 {
                    edge_y - SHORT
                } else {
                    edge_y + SHORT
                };
                y = to_y;
            }
        }
    }
}

/// Of a rectangle, in a [`Held`]: its columns hold the cell's column.
const COLUMN: u8 = 1;
/// Its rows hold the cell's row.
const ROW: u8 = 2;
/// Both: it holds the cell.
const BOTH: u8 = COLUMN | ROW;
/// It adds to its region: where it is the last to hold a cell, the cell is
/// in the region.
const ADDS: u8 = 4;

/// The edges of a region's rectangles on one axis, sorted, and how far a
/// walk has passed them.
#[derive(Debug, Default)]
struct Edges {
    /// Each rectangle's two edges on the axis -- the first pixel it holds
    /// and the first past it -- with its index, ascending.
    sorted: Vec<(i64, usize)>,
    /// How many of them are at or before the cell's pixel on the axis.
    passed: usize,
}

impl Edges {
    /// Emptied, for the rectangles of another region.
    fn clear(&mut self) {
        self.sorted.clear();
        self.passed = 0;
    }

    /// The cell's pixel on the axis moved to `pixel`, either way: each edge
    /// between the two told to `pass` by its rectangle's index -- that
    /// rectangle begins or ends to hold the cell's pixel there.
    fn seek(&mut self, pixel: i64, mut pass: impl FnMut(usize)) {
        while let Some(&(edge, index)) = self.sorted.get(self.passed)
            && edge <= pixel
        {
            pass(index);
            self.passed += 1;
        }
        while let Some(last) = self.passed.checked_sub(1)
            && let Some(&(edge, index)) = self.sorted.get(last)
            && edge > pixel
        {
            pass(index);
            self.passed = last;
        }
    }
}

/// Which rectangles of a region hold a walk's cell, and what they decide.
#[derive(Debug, Default)]
struct Held {
    /// Of each rectangle, in the region's order: [`COLUMN`], [`ROW`] and
    /// [`ADDS`].
    flags: Vec<u8>,
    /// The rectangles that hold the cell, a bit each, by index.
    holding: Vec<u64>,
    /// Whether the region holds the cell, while no edge was passed since
    /// it was decided.
    decided: Option<bool>,
    /// The rectangles read and the edges passed since the region was
    /// prepared: what a walk asked of it.
    #[cfg(test)]
    tests: usize,
}

impl Held {
    /// An edge of the rectangle `index` on the axis `axis` passed: the
    /// rectangle begins or ends to hold the cell on that axis.
    fn pass(&mut self, index: usize, axis: u8) {
        #[cfg(test)]
        {
            self.tests += 1;
        }
        // Every edge is of a rectangle of the region, with flags and a bit.
        let Some(flags) = self.flags.get_mut(index) else {
            return;
        };
        *flags ^= axis;
        let bit = 1_u64 << (index % 64);
        if let Some(word) = self.holding.get_mut(index / 64) {
            if *flags & BOTH == BOTH {
                *word |= bit;
            } else {
                *word &= !bit;
            }
        }
        self.decided = None;
    }

    /// Whether the region holds the cell: the last rectangle holding it
    /// decides, as `Region::contains` has it, and none holds it where none
    /// does.
    fn decide(&mut self) -> bool {
        let Self {
            flags,
            holding,
            decided,
            ..
        } = self;
        *decided.get_or_insert_with(|| {
            let last = holding
                .iter()
                .enumerate()
                .rev()
                .find(|(_, word)| **word != 0)
                .map(|(at, word)| at * 64 + word.ilog2() as usize);
            last.and_then(|index| flags.get(index))
                .is_some_and(|flags| flags & ADDS != 0)
        })
    }
}

/// A region asked cell by cell along a walk: its rectangles read once and
/// their edges sorted, each edge passed as the walk crosses it, so that a
/// cell is asked of the rectangles whose edges were crossed since the
/// cell before, and a cell with none crossed of no rectangle at all.
#[derive(Debug, Default)]
struct Sweep {
    /// The region is the whole plane: a surface's input region, or a
    /// constraint's, where none is set.
    whole: bool,
    /// The rectangles' left and right edges.
    columns: Edges,
    /// Their top and bottom edges.
    rows: Edges,
    held: Held,
}

impl Sweep {
    /// Ready for a walk through `region`, the whole plane where none: no
    /// edge passed yet, as at a cell left of and above every rectangle.
    fn prepare(&mut self, region: Option<&Region>) {
        self.whole = region.is_none();
        self.columns.clear();
        self.rows.clear();
        self.held.flags.clear();
        self.held.holding.clear();
        self.held.decided = None;
        let rectangles = region.map_or(&[][..], |region| region.rectangles.as_slice());
        #[cfg(test)]
        {
            self.held.tests = rectangles.len();
        }
        for (index, (operation, rectangle)) in rectangles.iter().enumerate() {
            self.held.flags.push(if *operation == Operation::Add {
                ADDS
            } else {
                0
            });
            // An empty rectangle holds no cell: no edge of it is passed.
            if rectangle.size.width <= 0 || rectangle.size.height <= 0 {
                continue;
            }
            let left = i64::from(rectangle.location.x);
            let top = i64::from(rectangle.location.y);
            self.columns.sorted.extend([
                (left, index),
                (left + i64::from(rectangle.size.width), index),
            ]);
            self.rows.sorted.extend([
                (top, index),
                (top + i64::from(rectangle.size.height), index),
            ]);
        }
        self.held.holding.resize(rectangles.len().div_ceil(64), 0);
        self.columns.sorted.sort_unstable_by_key(|&(edge, _)| edge);
        self.rows.sorted.sort_unstable_by_key(|&(edge, _)| edge);
    }

    /// Whether the region holds the cell `(x, y)`: the walk's cell moved
    /// there, past the edges between.
    fn holds(&mut self, x: i32, y: i32) -> bool {
        if self.whole {
            return true;
        }
        let held = &mut self.held;
        self.columns
            .seek(i64::from(x), |index| held.pass(index, COLUMN));
        self.rows.seek(i64::from(y), |index| held.pass(index, ROW));
        held.decide()
    }
}

/// The effective region of a confined pointer's surface, as a motion walks
/// it: the surface, its input region and its constraint's region, each
/// region a [`Sweep`] -- what `in_region` asks of a single pixel, asked of
/// a walk's pixels one after the other. The seat keeps one for all
/// motions, so that a motion fills the memory an earlier one left, and
/// allocates only for regions larger than any before.
#[derive(Debug, Default)]
pub(super) struct Cells {
    /// The surface's width and height: nought where it has no size, so
    /// that it holds no cell.
    width: i32,
    height: i32,
    input: Sweep,
    constraint: Sweep,
}

impl Cells {
    /// Ready for a motion through a surface of `size` -- none where it has
    /// none --, its input region `input` and its constraint's region
    /// `constraint`, each the whole surface where none.
    fn prepare(
        &mut self,
        size: Option<Size<Logical>>,
        input: Option<&Region>,
        constraint: Option<&Region>,
    ) {
        (self.width, self.height) = size.map_or((0, 0), |size| (size.width, size.height));
        self.input.prepare(input);
        self.constraint.prepare(constraint);
    }

    /// Whether the pixel `(x, y)` is in the effective region.
    fn holds(&mut self, x: i32, y: i32) -> bool {
        (0..self.width).contains(&x)
            && (0..self.height).contains(&y)
            && self.input.holds(x, y)
            && self.constraint.holds(x, y)
    }

    /// The rectangles read and the edges passed since prepared, of both
    /// regions.
    #[cfg(test)]
    fn tests(&self) -> usize {
        self.input.held.tests + self.constraint.held.tests
    }
}

impl SeatState {
    /// What holds the pointer now: the constraint of the surface with the
    /// pointer's focus, where everything it needs holds -- decided anew,
    /// so that a region, an input region or a size applied since is
    /// heeded, and its client told where that ended or began it. The
    /// compositor asks before it moves the pointer.
    #[must_use]
    pub fn pointer_hold(&self) -> Hold {
        let mut inner = locked(&self.inner);
        reconsider(&mut inner);
        // A surface held has its constraint: none is free.
        inner.held.as_ref().and_then(constraint_of).map_or(
            Hold::Free,
            |constraint| match constraint.object {
                Object::Locked(_) => Hold::Locked,
                Object::Confined(_) => Hold::Confined,
            },
        )
    }

    /// How far a motion by `dx`, `dy` takes the pointer while a
    /// confinement holds it: from where the surface with the pointer's
    /// focus was last told it is, as far as the effective region lets it
    /// (`walked`), the region taken under one lock of the surface for the
    /// whole motion. Where no confinement holds, the whole motion.
    ///
    /// The walk takes a step for each pixel it crosses, at most the
    /// surface's width and height, which its client chooses: a caller
    /// holds the motion's end to what the pointer can reach before it
    /// asks, as the compositor holds it to its outputs
    /// (`atomos-compositor`'s `Desktop::place_pointer`).
    #[must_use]
    pub fn confined_motion(&self, dx: f64, dy: f64) -> (f64, f64) {
        let mut inner = locked(&self.inner);
        let Some(surface) = inner.held.clone() else {
            return (dx, dy);
        };
        let from = (inner.pointer.x, inner.pointer.y);
        let cells = &mut inner.cells;
        // The seat's lock, then the surface's: the order `reconsider`
        // takes them in.
        let to = with_inner(&surface, |surface_inner| {
            let confined = matches!(
                surface_inner
                    .constraint
                    .as_ref()
                    .map(|constraint| &constraint.object),
                Some(Object::Confined(_))
            );
            confined.then(|| {
                let current = &surface_inner.current;
                cells.prepare(
                    crate::viewporter::surface_size(current, surface_inner.attached_size),
                    current.input_region.as_deref(),
                    current.pointer_constraint.region.as_deref(),
                );
                walked(|x, y| cells.holds(x, y), from, (from.0 + dx, from.1 + dy))
            })
        })
        .flatten();
        to.map_or((dx, dy), |to| (to.0 - from.0, to.1 - from.1))
    }
}

/// The `zwp_pointer_constraints_v1` global.
#[derive(Debug)]
pub struct PointerConstraintsState {
    global: GlobalId,
}

impl PointerConstraintsState {
    /// The global of the seat `seat`, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle, seat: &SeatState) -> Self
    where
        D: GlobalDispatch<ZwpPointerConstraintsV1, PointerConstraintsData> + 'static,
    {
        Self {
            global: display.create_global::<D, ZwpPointerConstraintsV1, PointerConstraintsData>(
                POINTER_CONSTRAINTS_VERSION,
                PointerConstraintsData {
                    seat: Arc::clone(&seat.inner),
                },
            ),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// What the global and each `zwp_pointer_constraints_v1` instance carry:
/// the seat whose pointer they constrain. There is one seat, so every
/// `wl_pointer` a request names is of it, and the pointer names nothing
/// more.
#[derive(Debug)]
pub struct PointerConstraintsData {
    seat: Arc<Mutex<Inner>>,
}

/// What a locked or a confined pointer carries: the seat, the surface it
/// constrains the pointer to, and the number of its constraint.
#[derive(Debug)]
pub struct ConstraintData {
    seat: Arc<Mutex<Inner>>,
    surface: WlSurface,
    generation: u64,
}

impl ConstraintData {
    /// What the constraint numbered `generation` of `surface`, asked for
    /// of the global's instance of `data`, carries.
    fn of(data: &PointerConstraintsData, surface: &WlSurface, generation: u64) -> Self {
        Self {
            seat: Arc::clone(&data.seat),
            surface: surface.clone(),
            generation,
        }
    }

    /// Whether the surface's constraint is still this object's: neither
    /// spent nor ever refused.
    fn is_current(&self, object: &ObjectId) -> bool {
        constraint_of(&self.surface).is_some_and(|constraint| {
            constraint.generation == self.generation && constraint.object.id() == *object
        })
    }
}

impl<D> GlobalDispatch<ZwpPointerConstraintsV1, PointerConstraintsData, D>
    for PointerConstraintsState
where
    D: GlobalDispatch<ZwpPointerConstraintsV1, PointerConstraintsData>
        + Dispatch<ZwpPointerConstraintsV1, PointerConstraintsData>
        + Make<ZwpPointerConstraintsV1, PointerConstraintsData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpPointerConstraintsV1>,
        global_data: &PointerConstraintsData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(
                resource,
                PointerConstraintsData {
                    seat: Arc::clone(&global_data.seat),
                },
            )
            .1
    }
}

impl<D> Dispatch<ZwpPointerConstraintsV1, PointerConstraintsData, D> for PointerConstraintsState
where
    D: Dispatch<ZwpPointerConstraintsV1, PointerConstraintsData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _constraints: &ZwpPointerConstraintsV1,
        request: zwp_pointer_constraints_v1::Request,
        _data: &PointerConstraintsData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the constraints it made live on.
            zwp_pointer_constraints_v1::Request::Destroy => {}
        }
    }
}

/// A request for a constraint: of which surface, with what region and
/// lifetime.
struct Asked {
    surface: WlSurface,
    region: Option<WlRegion>,
    lifetime: WEnum<Lifetime>,
}

impl<D> Make<ZwpPointerConstraintsV1, PointerConstraintsData, D> for PointerConstraintsState
where
    D: Dispatch<ZwpLockedPointerV1, ConstraintData>
        + Dispatch<ZwpConfinedPointerV1, ConstraintData>
        + RetainedHandler
        + 'static,
{
    fn make(
        state: &mut D,
        client: &Client,
        constraints: &ZwpPointerConstraintsV1,
        making: zwp_pointer_constraints_v1::Making,
        data: &PointerConstraintsData,
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let (asked, constraint, taken) = match making {
            zwp_pointer_constraints_v1::Making::LockPointer {
                id,
                surface,
                region,
                lifetime,
                ..
            } => {
                let asked = Asked {
                    surface,
                    region,
                    lifetime,
                };
                let (id, lifetime) = match admitted(data_init, id, constraints, &asked) {
                    Ok(admitted) => admitted,
                    Err(refused) => return refused,
                };
                // Ordering: Relaxed -- a number apart from every earlier one is all
                // the counter gives; it publishes no data, the constraint being
                // made on this thread.
                let generation = GENERATIONS.fetch_add(1, Ordering::Relaxed);
                let (locked, taken) =
                    data_init.init(id, ConstraintData::of(data, &asked.surface, generation));
                let constraint = Constraint::new(Object::Locked(locked), lifetime, generation);
                (asked, constraint, taken)
            }
            zwp_pointer_constraints_v1::Making::ConfinePointer {
                id,
                surface,
                region,
                lifetime,
                ..
            } => {
                let asked = Asked {
                    surface,
                    region,
                    lifetime,
                };
                let (id, lifetime) = match admitted(data_init, id, constraints, &asked) {
                    Ok(admitted) => admitted,
                    Err(refused) => return refused,
                };
                // Ordering: Relaxed -- a number apart from every earlier one is all
                // the counter gives; it publishes no data, the constraint being
                // made on this thread.
                let generation = GENERATIONS.fetch_add(1, Ordering::Relaxed);
                let (confined, taken) =
                    data_init.init(id, ConstraintData::of(data, &asked.surface, generation));
                let constraint = Constraint::new(Object::Confined(confined), lifetime, generation);
                (asked, constraint, taken)
            }
        };
        held_by_its_surface(state, client, handle, data, &asked, constraint);
        taken
    }
}

/// The constraint `asked` for, its object `id`, admitted -- with the
/// lifetime asked -- or refused before it is made: a lifetime of no value
/// ends the client with `wl_display.invalid_method`, the interface naming
/// no error of its own for it; a surface with a constraint already, with
/// `already_constrained` on `constraints`.
fn admitted<I: Resource, D: 'static>(
    data_init: &mut DataInit<'_, D>,
    id: New<I>,
    constraints: &ZwpPointerConstraintsV1,
    asked: &Asked,
) -> Result<(New<I>, Lifetime), Taken> {
    let WEnum::Value(lifetime) = asked.lifetime else {
        return Err(data_init.refuse_on_display(
            id,
            INVALID_METHOD,
            "the lifetime is none of the protocol's",
        ));
    };
    let constrained =
        with_inner(&asked.surface, |inner| inner.constraint.is_some()).unwrap_or(false);
    if constrained {
        return Err(data_init.refuse_on(
            id,
            &constraints.id(),
            zwp_pointer_constraints_v1::Error::AlreadyConstrained,
            "the surface's pointer is already locked or confined, or asked to be",
        ));
    }
    Ok((id, lifetime))
}

/// `constraint`, made, the surface's that `asked` names: its region, the
/// one asked with, the constraint's at once -- a later one waits for the
/// surface's commit --, its client charged for it, and the seat of `data`
/// deciding anew whether it holds.
fn held_by_its_surface<D: RetainedHandler>(
    state: &D,
    client: &Client,
    handle: &DisplayHandle,
    data: &PointerConstraintsData,
    asked: &Asked,
    constraint: Constraint,
) {
    let asked_with = ConstraintState {
        generation: constraint.generation,
        region: snapshot(asked.region.as_ref()),
        hint: None,
    };
    with_inner(&asked.surface, |inner| {
        inner.constraint = Some(constraint);
        inner.pending.pointer_constraint = asked_with.clone();
        inner.current.pointer_constraint = asked_with;
    });
    crate::compositor::recount_surface(state, client, handle, &asked.surface);
    reconsider(&mut locked(&data.seat));
}

/// The surface's pending constraint state, where `data`'s constraint is
/// still the surface's, changed by `change`, and its client charged for
/// it.
fn change_pending<D: RetainedHandler>(
    state: &D,
    client: &Client,
    handle: &DisplayHandle,
    data: &ConstraintData,
    change: impl FnOnce(&mut ConstraintState),
) {
    let changed = with_inner(&data.surface, |inner| {
        // A constraint whose surface is gone is defunct: what it is asked
        // changes nothing.
        if !data.surface.is_alive()
            || inner.pending.pointer_constraint.generation != data.generation
        {
            return false;
        }
        change(&mut inner.pending.pointer_constraint);
        true
    })
    .unwrap_or(false);
    if changed {
        crate::compositor::recount_surface(state, client, handle, &data.surface);
    }
}

/// The region `region` names, as it stands now.
fn snapshot(region: Option<&WlRegion>) -> Option<Arc<Region>> {
    region.and_then(|region| region.data::<RegionData>().map(RegionData::snapshot))
}

impl<D> Dispatch<ZwpLockedPointerV1, ConstraintData, D> for PointerConstraintsState
where
    D: Dispatch<ZwpLockedPointerV1, ConstraintData> + SeatHandler + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        _locked: &ZwpLockedPointerV1,
        request: zwp_locked_pointer_v1::Request,
        data: &ConstraintData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            zwp_locked_pointer_v1::Request::SetCursorPositionHint {
                surface_x,
                surface_y,
            } => change_pending(state, client, handle, data, |pending| {
                pending.hint = Some((surface_x, surface_y));
            }),
            zwp_locked_pointer_v1::Request::SetRegion { region } => {
                let region = snapshot(region.as_ref());
                change_pending(state, client, handle, data, |pending| {
                    pending.region = region;
                });
            }
            // The destructor below lets go of the lock.
            zwp_locked_pointer_v1::Request::Destroy => {}
        }
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        locked: &ZwpLockedPointerV1,
        data: &ConstraintData,
    ) {
        // A lock let go of while it holds puts the pointer where its client
        // said its cursor is, where that is in the effective region.
        let held_at = forget(data, &locked.id());
        if let Some(at) = held_at {
            state.unlocked_at(&data.surface, at);
        }
    }
}

impl<D> Dispatch<ZwpConfinedPointerV1, ConstraintData, D> for PointerConstraintsState
where
    D: Dispatch<ZwpConfinedPointerV1, ConstraintData> + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        _confined: &ZwpConfinedPointerV1,
        request: zwp_confined_pointer_v1::Request,
        data: &ConstraintData,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        if let zwp_confined_pointer_v1::Request::SetRegion { region } = request {
            let region = snapshot(region.as_ref());
            change_pending(state, client, handle, data, |pending| {
                pending.region = region;
            });
        }
        // Destroy: the destructor below lets go of the confinement.
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        confined: &ZwpConfinedPointerV1,
        data: &ConstraintData,
    ) {
        let _held_at = forget(data, &confined.id());
    }
}

/// The constraint of `data`'s object `object`, destroyed by its client,
/// let go of: the surface free for another, and the seat holding the
/// pointer no more by it. Where it was a lock that held, with a cursor's
/// hint in the effective region of its surface, still there, the hint.
fn forget(data: &ConstraintData, object: &ObjectId) -> Option<(f64, f64)> {
    if !data.is_current(object) {
        return None;
    }
    let mut inner = locked(&data.seat);
    let (active, hint) = with_inner(&data.surface, |surface_inner| {
        let active = surface_inner
            .constraint
            .take()
            .is_some_and(|constraint| constraint.active);
        (active, surface_inner.current.pointer_constraint.hint)
    })
    .unwrap_or((false, None));
    if inner.held.as_ref() == Some(&data.surface) {
        inner.held = None;
    }
    // Another surface's constraint may hold now that this one does not --
    // none can while this one held, but one waiting under the pointer may
    // have been refused by nothing but this.
    reconsider(&mut inner);
    drop(inner);
    // A surface gone has no effective region: its lock's hint puts the
    // pointer nowhere.
    let hint = hint.filter(|(x, y)| {
        active && data.surface.is_alive() && in_region(&data.surface, cell(*x, *y))
    })?;
    Some(hint)
}

/// Delegates pointer-constraints' interfaces to [`PointerConstraintsState`]
/// for the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_pointer_constraints {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::pointer_constraints::server::zwp_pointer_constraints_v1::ZwpPointerConstraintsV1: $crate::seat::PointerConstraintsData] => $crate::seat::PointerConstraintsState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::pointer_constraints::server::zwp_pointer_constraints_v1::ZwpPointerConstraintsV1: $crate::seat::PointerConstraintsData] => $crate::seat::PointerConstraintsState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::pointer_constraints::server::zwp_pointer_constraints_v1::ZwpPointerConstraintsV1: $crate::seat::PointerConstraintsData] => $crate::seat::PointerConstraintsState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::pointer_constraints::server::zwp_locked_pointer_v1::ZwpLockedPointerV1: $crate::seat::ConstraintData] => $crate::seat::PointerConstraintsState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::pointer_constraints::server::zwp_confined_pointer_v1::ZwpConfinedPointerV1: $crate::seat::ConstraintData] => $crate::seat::PointerConstraintsState);
    };
}

#[cfg(test)]
mod tests {
    use super::{ConstraintState, walked};

    /// A region of two rooms joined by a corridor: the rooms (0..10, 0..10)
    /// and (20..30, 0..10), the corridor (10..20, 4..6).
    fn rooms(x: i32, y: i32) -> bool {
        let room = (0..10).contains(&y) && ((0..10).contains(&x) || (20..30).contains(&x));
        let corridor = (10..20).contains(&x) && (4..6).contains(&y);
        room || corridor
    }

    /// Verifies: M22.373. Technique: equivalence partitioning. Oracle:
    /// specification -- pointer-constraints-unstable-v1, the confined
    /// pointer kept in its region.
    #[test]
    fn a_motion_within_the_region_goes_where_it_was_moved() {
        assert_eq!(walked(rooms, (2.5, 2.5), (7.25, 8.75)), (7.25, 8.75));
        // Through the corridor into the other room.
        assert_eq!(walked(rooms, (5.0, 5.0), (25.0, 5.0)), (25.0, 5.0));
        assert_eq!(walked(rooms, (25.0, 5.5), (5.0, 4.5)), (5.0, 4.5));
    }

    /// Verifies: M22.373. Technique: boundary. Oracle: Mutter's
    /// `clamp_to_border` -- a right or bottom edge stopped at one 256th
    /// short -- and the specification's region: every edge stopped one
    /// 256th inside.
    #[test]
    fn a_motion_meeting_an_edge_stops_there_and_slides_along_it() {
        let short = 1.0 / 256.0;
        // Straight into the right wall of the first room, above the
        // corridor: stopped one 256th short of it.
        assert_eq!(walked(rooms, (5.0, 1.0), (15.0, 1.0)), (10.0 - short, 1.0));
        // Into the left wall.
        assert_eq!(walked(rooms, (5.0, 1.0), (-5.0, 1.0)), (short, 1.0));
        // Slanted into the right wall: the rest of the way goes down it.
        assert_eq!(walked(rooms, (8.0, 1.0), (12.0, 3.0)), (10.0 - short, 3.0));
        // Slanted into the bottom: along it to the right.
        assert_eq!(walked(rooms, (2.0, 8.0), (6.0, 12.0)), (6.0, 10.0 - short));
        // Slanted into the top: along it to the left.
        assert_eq!(walked(rooms, (6.0, 2.0), (3.0, -4.0)), (3.0, short));
    }

    /// Verifies: M22.373. Technique: boundary. Oracle: specification -- the
    /// pointer never leaves its region, and so never crosses a gap of it.
    #[test]
    fn a_motion_never_passes_a_gap_or_a_corner_outside_the_region() {
        // From the corridor up: stopped at its top, then along it to the
        // room's wall, never through the gap above it.
        let short = 1.0 / 256.0;
        assert_eq!(
            walked(rooms, (15.0, 5.0), (15.0, -5.0)),
            (15.0, 4.0 + short)
        );
        // Exactly through the corner of the first room into nothing: both
        // edges stop it.
        assert_eq!(
            walked(rooms, (9.5, 9.5), (10.5, 10.5)),
            (10.0 - short, 10.0 - short)
        );
        // Through a corner whose side is inside: round it.
        let ell = |x: i32, y: i32| {
            (0..10).contains(&x) && (0..10).contains(&y)
                || (10..20).contains(&x) && (0..5).contains(&y)
        };
        assert_eq!(walked(ell, (9.5, 4.5), (10.5, 5.5)), (10.5, 5.0 - short));
    }

    /// Verifies: M22.373. Technique: boundary. Oracle: specification -- a
    /// point outside the region is not moved.
    #[test]
    fn a_point_outside_the_region_stays_where_it_is() {
        assert_eq!(walked(rooms, (15.0, 1.0), (16.0, 1.0)), (15.0, 1.0));
        // Nothing moved, nothing asked beyond the point itself.
        assert_eq!(walked(rooms, (3.0, 3.0), (3.0, 3.0)), (3.0, 3.0));
    }

    /// Verifies: M22.373. Technique: boundary -- the ends of `f64`, and
    /// past them. Oracle: specification -- the walk's bound: a step enters
    /// a pixel inside or stops on an edge, never turning back, so no more
    /// steps than the region is wide and high, and three more.
    #[test]
    fn a_motion_of_any_length_takes_no_more_steps_than_the_region_is_wide_and_high() {
        let short = 1.0 / 256.0;
        let (far, near) = (f64::MAX, 1000.0 - short);
        for (to, end) in [
            ((far, far), (near, near)),
            ((-far, far), (short, near)),
            ((far, -far), (near, short)),
            ((-far, -far), (short, short)),
            ((far, 503.25), (near, 503.25)),
            ((f64::INFINITY, f64::NEG_INFINITY), (near, short)),
            ((f64::NEG_INFINITY, 7.0), (short, 7.0)),
        ] {
            let mut asked = 0;
            let square = |x: i32, y: i32| {
                asked += 1;
                (0..1000).contains(&x) && (0..1000).contains(&y)
            };
            assert_eq!(walked(square, (500.5, 250.25), to), end, "towards {to:?}");
            assert!(asked <= 1000 + 1000 + 3, "{asked} asked towards {to:?}");
        }
    }

    /// Verifies: M22.373. Technique: state-transition. Oracle:
    /// specification -- `wl_surface.commit`'s double-buffering, the
    /// constraint's state of a later constraint never undone by an earlier
    /// commit.
    #[test]
    fn a_commit_applies_a_constraint_s_state_over_its_own_or_an_older_one_alone() {
        let state = |generation, hint| ConstraintState {
            generation,
            region: None,
            hint,
        };
        let mut current = state(2, Some((1.0, 1.0)));
        // An older constraint's commit, waiting since before this one was
        // asked for: left.
        state(1, Some((5.0, 5.0))).merge_into(&mut current);
        assert_eq!(current, state(2, Some((1.0, 1.0))));
        // Its own: applied.
        state(2, Some((3.0, 3.0))).merge_into(&mut current);
        assert_eq!(current, state(2, Some((3.0, 3.0))));
        // A newer constraint's: applied whole.
        state(3, None).merge_into(&mut current);
        assert_eq!(current, state(3, None));
        assert_eq!(current.rectangles(), 0);
    }

    /// A confinement's effective region asked by its rectangles' edges
    /// (`Cells`), against every rectangle asked at every pixel
    /// (`in_effective_region`, what `in_region` asks).
    mod edges {
        use proptest::prelude::*;

        use super::super::{Cells, in_effective_region, walked};
        use crate::compositor::{Operation, Region};
        use crate::geometry::{Logical, Point, Rectangle, Size};
        use crate::quota;

        /// A rectangle near the surface's corner, overlapping others, often
        /// a single pixel thin, now and then empty.
        fn rectangle() -> impl Strategy<Value = (Operation, Rectangle<Logical>)> {
            let side = || prop_oneof![3 => Just(1), 6 => 1..12, 1 => -2..=0];
            (
                prop_oneof![2 => Just(Operation::Add), 1 => Just(Operation::Subtract)],
                -8..28,
                -8..28,
                side(),
                side(),
            )
                .prop_map(|(operation, x, y, width, height)| {
                    (
                        operation,
                        Rectangle::new(Point::new(x, y), Size::new(width, height)),
                    )
                })
        }

        /// Rectangles added and subtracted in order.
        fn region() -> impl Strategy<Value = Region> {
            prop::collection::vec(rectangle(), 0..14).prop_map(|rectangles| Region { rectangles })
        }

        /// A coordinate around the surface: on a pixel's edge or corner,
        /// half way across one, a 256th to either side of an edge, or on
        /// any 256th.
        fn coordinate() -> impl Strategy<Value = f64> {
            /// A 256th, the finest step of a surface's coordinates.
            const SHORT: f64 = 1.0 / 256.0;
            prop_oneof![
                (-12..40).prop_map(f64::from),
                (-24..80).prop_map(|half| f64::from(half) / 2.0),
                (-12..40, any::<bool>()).prop_map(|(edge, after)| {
                    f64::from(edge) + if after { SHORT } else { -SHORT }
                }),
                (-12 * 256..40 * 256).prop_map(|step| f64::from(step) * SHORT),
            ]
        }

        fn point() -> impl Strategy<Value = (f64, f64)> {
            (coordinate(), coordinate())
        }

        /// The size of a surface, none where it has none.
        fn size() -> impl Strategy<Value = Option<Size<Logical>>> {
            prop::option::weighted(0.9, (0..32, 0..32))
                .prop_map(|size| size.map(|(width, height)| Size::new(width, height)))
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: M22.373. Technique: property, differential --
            /// random regions of rectangles added and subtracted,
            /// overlapping, thin and empty, at negative coordinates; ways
            /// from and to corners, edges and 256ths, from outside the
            /// region too. Oracle: every rectangle asked at every pixel, as
            /// before the edges were sorted: the same point, exactly.
            #[test]
            fn a_walk_asked_by_edges_ends_where_one_asked_at_every_pixel_ends(
                size in size(),
                input in prop::option::weighted(0.5, region()),
                constraint in prop::option::weighted(0.9, region()),
                earlier in point(),
                from in point(),
                to in point(),
            ) {
                let mut cells = Cells::default();
                // A walk through other regions before: nothing of it is
                // left for the next.
                cells.prepare(size, constraint.as_ref(), input.as_ref());
                let _earlier = walked(|x, y| cells.holds(x, y), earlier, to);
                cells.prepare(size, input.as_ref(), constraint.as_ref());
                let by_edges = walked(|x, y| cells.holds(x, y), from, to);
                let by_pixels = walked(
                    |x, y| {
                        in_effective_region(
                            size,
                            input.as_ref(),
                            constraint.as_ref(),
                            Point::new(x, y),
                        )
                    },
                    from,
                    to,
                );
                prop_assert_eq!(by_edges, by_pixels);
            }

            /// Verifies: M22.373. Technique: property, differential -- a
            /// region's cells asked in any order, near and far, back and
            /// forth. Oracle: every rectangle asked.
            #[test]
            fn a_cell_asked_by_edges_is_held_as_every_rectangle_asked_holds_it(
                size in size(),
                input in prop::option::weighted(0.5, region()),
                constraint in prop::option::weighted(0.9, region()),
                cells_asked in prop::collection::vec((-12..40, -12..40), 1..40),
            ) {
                let mut cells = Cells::default();
                cells.prepare(size, input.as_ref(), constraint.as_ref());
                for (x, y) in cells_asked {
                    prop_assert_eq!(
                        cells.holds(x, y),
                        in_effective_region(
                            size,
                            input.as_ref(),
                            constraint.as_ref(),
                            Point::new(x, y),
                        ),
                        "the cell ({}, {})",
                        x,
                        y
                    );
                }
            }
        }

        /// A surface 5000 pixels wide, its region one rectangle over all of
        /// it and, past where the motions below go, single pixels taken
        /// from it up to `quota::REGION_RECTANGLES`: the first rectangle
        /// decides every pixel walked, the last one asked of every
        /// rectangle.
        fn wide() -> (Size<Logical>, Region) {
            let whole = Rectangle::new(Point::new(0, 0), Size::new(5000, 100));
            let mut rectangles = vec![(Operation::Add, whole)];
            rectangles.extend((0_i32..).take(quota::REGION_RECTANGLES - 1).map(|at| {
                let pixel = Rectangle::new(Point::new(4500 + at % 400, at / 400), Size::new(1, 1));
                (Operation::Subtract, pixel)
            }));
            (whole.size, Region { rectangles })
        }

        /// The rectangles tested as a motion `distance` to the right walks
        /// the wide region by its edges.
        fn tested_by_edges(distance: f64) -> usize {
            let (size, region) = wide();
            let mut cells = Cells::default();
            cells.prepare(Some(size), None, Some(&region));
            let to = (10.5 + distance, 50.5);
            assert_eq!(walked(|x, y| cells.holds(x, y), (10.5, 50.5), to), to);
            cells.tests()
        }

        /// The rectangles tested as the same motion asks every rectangle at
        /// every pixel, in `Region::contains`'s order: the last first,
        /// until one holds the pixel.
        fn tested_by_pixels(distance: f64) -> usize {
            let (size, region) = wide();
            let mut tested = 0;
            let to = (10.5 + distance, 50.5);
            let walked_to = walked(
                |x, y| {
                    let at = Point::new(x, y);
                    tested += region
                        .rectangles
                        .iter()
                        .rev()
                        .position(|(_, rectangle)| rectangle.contains(at))
                        .map_or(region.rectangles.len(), |found| found + 1);
                    in_effective_region(Some(size), None, Some(&region), at)
                },
                (10.5, 50.5),
                to,
            );
            assert_eq!(walked_to, to);
            tested
        }

        /// Verifies: M22.373. Technique: boundary -- a region of
        /// `quota::REGION_RECTANGLES` rectangles, a motion of 40 pixels
        /// and one of 4000. Oracle: specification -- the module's cost:
        /// the rectangles tested follow the rectangles and their edges
        /// crossed, not the pixels; every rectangle asked at every pixel,
        /// the breaker, grows with the pixels.
        #[test]
        fn a_motion_a_hundred_times_longer_tests_no_more_rectangles() {
            // Each rectangle read once, and the edges at and above and left
            // of the start passed once: the whole one's left and top, and
            // the pixels' tops and bottoms.
            let rectangles = quota::REGION_RECTANGLES;
            let by_edges = rectangles + 2 + 2 * (rectangles - 1);
            assert_eq!(tested_by_edges(40.0), by_edges);
            assert_eq!(tested_by_edges(4000.0), by_edges);
            // Every rectangle at the start and at each pixel entered.
            assert_eq!(tested_by_pixels(40.0), 41 * rectangles);
            assert_eq!(tested_by_pixels(4000.0), 4001 * rectangles);
        }
    }
}

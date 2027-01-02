// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/compositor/cache.rs`,
//! `src/wayland/compositor/handlers.rs`, `src/wayland/compositor/mod.rs`,
//! `src/wayland/compositor/transaction.rs`, `src/wayland/compositor/tree.rs`;
//! restructured for atomos.
//!
//! The core of the protocol: `wl_compositor`, `wl_surface`, `wl_region`,
//! `wl_subcompositor` and `wl_subsurface`.
//!
//! A surface holds three copies of its state, as the protocol defines it:
//! the *pending* state its requests change, the *cached* state of a
//! synchronised subsurface's commits that wait for its parent, and the
//! *current* state the compositor draws. A commit moves pending into
//! current -- or into cached, for a subsurface that is synchronised itself
//! or through any of its ancestors -- and applying a surface's state applies
//! its synchronised children's cached state with it. A commit carries its
//! subsurfaces' places and stacking order as they were when it was made, and
//! they apply with it, not as they are when it applies.
//! [`CompositorHandler::commit`] is told of each
//! surface whose state was applied, a parent before its children.
//!
//! What the module holds to, and why:
//!
//! - **The state is one typed record** ([`SurfaceState`]): every
//!   double-buffered field a protocol of this crate defines is a field of
//!   it, known to the compiler, and no state is looked up by its type at
//!   run time.
//! - **A role is a type** ([`Role`]), set for the surface's lifetime:
//!   wayland.xml gives a `wl_surface` one role for its whole life, and
//!   another is refused ([`RoleTaken`]).
//! - **No hook is registered at run time**: the checks before a commit --
//!   xdg-shell's, the lock surface's and the viewport's -- are called by
//!   name (`pre_commit`), so that every check a commit makes is read in
//!   one place and none can meet a state of a type it does not know.
//! - **Every bound of [`crate::quota`] holds**: damage, regions, frame
//!   callbacks, the depth, breadth and size of the subsurface tree. The tree
//!   is walked without recursion, so that its depth never reaches the
//!   compositor's stack.
//! - **Offsets of synchronised commits add up**: each commit's offset
//!   (`wl_surface.offset`, or `attach`'s x and y) is relative to the buffer
//!   before it (wayland.xml), so commits a parent applies at once move the
//!   buffer by the sum of theirs.
//! - **No lock is unwrapped** (the `locking` module), and no data a resource of
//!   this crate carries is assumed: a resource made by anyone else is refused
//!   as the protocol's `bad_surface` would be.
//! - **A buffer is released once nothing holds it** ([`Held`]): every
//!   commit holds its buffer, and every copy of a committed state that
//!   carries it -- a synchronised subsurface's cache, the current state,
//!   what the compositor took to draw -- holds it, on any surface;
//!   `wl_buffer.release` is sent when the last hold goes, so that no client
//!   is told to reuse a buffer the screen still shows. A buffer attached and
//!   attached over before a commit was never the compositor's, and is not
//!   released: wayland.xml's `wl_surface.attach` lets the compositor read a
//!   buffer from its commit until its release, and sends none for a buffer
//!   replaced before its commit.

mod queue;
mod readiness;
mod region;
mod subsurface;
mod surface;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::WpPresentationFeedback;
use atomos_wayland_protocols::tearing_control::server::wp_tearing_control_v1::PresentationHint;
use atomos_wayland_protocols::wayland::interfaces::WL_DISPLAY_INTERFACE;
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::wayland::server::wl_compositor::WlCompositor;
use atomos_wayland_protocols::wayland::server::wl_subcompositor::WlSubcompositor;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, DisplayHandle, GlobalDispatch, Resource};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::geometry::{Buffer, Logical, Point, Rectangle, Size, Transform};
use crate::linux_dmabuf::Dmabuf;
use crate::locking::locked;
use crate::motion::Running;
use crate::quota;
use crate::retained::RetainedHandler;
use crate::seat::ConstraintState;
use crate::shm::BufferData;
use crate::single_pixel_buffer::SinglePixel;
use crate::viewporter::Viewport;
use crate::xdg::RoleState;

pub(crate) use queue::Constraints;
pub use queue::{Pace, Waiting, clear_barrier, release, waiting};
pub use readiness::{Unready, await_ready};
pub use region::{Operation, Region, RegionData};
pub use subsurface::SubsurfaceData;
pub(crate) use surface::recount_surface;
pub use surface::{Inert, SurfaceData};

/// The version of `wl_compositor` served: 7, which adds its destructor and
/// a release callback for the buffer of one commit (`wl_surface.get_release`).
pub const COMPOSITOR_VERSION: u32 = 7;

/// The version of `wl_subcompositor` served: 1, the only one.
pub const SUBCOMPOSITOR_VERSION: u32 = 1;

/// What a surface is, once it is something: the one role it keeps for its
/// lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// A part of another surface, placed relative to it.
    Subsurface,
    /// A window.
    XdgToplevel,
    /// A menu, a tooltip or another short-lived surface placed against its
    /// parent.
    XdgPopup,
    /// The pointer's image, which a client with the pointer's focus set
    /// (`wl_pointer.set_cursor`).
    Cursor,
    /// The lock screen on one output (`ext_session_lock_surface_v1`).
    LockSurface,
    /// The image a drag shows under the pointer, a surface of the client
    /// that started it (`wl_data_device.start_drag`).
    DragIcon,
    /// What the overview shows with a window -- its application's icon or
    /// its title --, which the shell's overview draws and the compositor
    /// places with the window (`atomos_desktop_shell_v1.set_caption`).
    Caption,
}

/// A surface already had another role than the one it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the surface already has the role {0:?}")]
pub struct RoleTaken(pub Role);

/// What a commit does with the surface's buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BufferAssignment {
    /// The surface shows no buffer: it is unmapped.
    Removed,
    /// The surface shows this buffer, held.
    New(Held),
}

impl BufferAssignment {
    /// As a commit takes it: its buffer held from now on.
    fn committed(self) -> Self {
        match self {
            Self::New(attached) => Self::New(Held::new(attached.buffer().clone())),
            Self::Removed => Self::Removed,
        }
    }
}

/// One hold on a buffer: while any lives, the buffer is the compositor's,
/// and when the last goes it is the client's again (`wl_buffer.release`).
/// A commit holds its buffer, a copy of a committed state holds it once
/// more, and each copy lets go as it is dropped -- so a buffer committed
/// again, cached for a synchronised subsurface, or shown on two surfaces is
/// released once, after the last of them. A buffer attached and not yet
/// committed is not held: one attached again before its commit was never
/// the compositor's, and is not released (wayland.xml's
/// `wl_surface.attach`). The count is the buffer's own, in what its
/// `wl_buffer` carries ([`BufferData`], [`Dmabuf`], [`SinglePixel`]); a
/// buffer of none of them has none, and each of its holds is its last.
///
/// A hold of a commit the compositor took ([`Attached`]) carries that
/// commit's `wl_surface.get_release` callbacks, and so does each copy of
/// it: they are answered once the last of them goes, after the buffer's
/// `wl_buffer.release` -- a display that scans the buffer out holds a copy,
/// so that a client told its commit is done never draws into what the
/// screen still shows.
#[derive(Debug)]
pub struct Held {
    buffer: WlBuffer,
    /// Whether it counts: a commit's, not a pending attach's.
    counted: bool,
    /// The release callbacks of the commit the compositor took, shared by
    /// every copy of this hold.
    releases: Option<Arc<Releases>>,
}

impl PartialEq for Held {
    fn eq(&self, other: &Self) -> bool {
        self.buffer == other.buffer && self.counted == other.counted
    }
}

impl Eq for Held {}

/// The release callbacks of one commit, answered as the last hold that
/// carries them goes.
#[derive(Debug)]
struct Releases(Vec<WlCallback>);

impl Drop for Releases {
    fn drop(&mut self) {
        answer(std::mem::take(&mut self.0));
    }
}

impl Held {
    /// `buffer` as an attach names it, held by no commit yet.
    #[must_use]
    pub(crate) const fn attached(buffer: WlBuffer) -> Self {
        Self {
            buffer,
            counted: false,
            releases: None,
        }
    }

    /// A commit's hold on `buffer`.
    #[must_use]
    pub(crate) fn new(buffer: WlBuffer) -> Self {
        if let Some(holds) = holds_of(&buffer) {
            // Ordering: AcqRel -- a reference count, as `Arc`'s: a new hold is made from
            // one that lives, so the increment needs no more; AcqRel orders it all the same.
            holds.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            buffer,
            counted: true,
            releases: None,
        }
    }

    /// The buffer held.
    #[must_use]
    pub fn buffer(&self) -> &WlBuffer {
        &self.buffer
    }
}

impl Clone for Held {
    fn clone(&self) -> Self {
        let mut copy = if self.counted {
            Self::new(self.buffer.clone())
        } else {
            Self::attached(self.buffer.clone())
        };
        copy.releases.clone_from(&self.releases);
        copy
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.counted && let_go(&self.buffer) {
            self.buffer.release();
        }
    }
}

/// The count of holds on `buffer`, where its `wl_buffer` is one of this
/// crate's.
fn holds_of(buffer: &WlBuffer) -> Option<&AtomicUsize> {
    buffer
        .data::<BufferData>()
        .map(BufferData::holds)
        .or_else(|| buffer.data::<Dmabuf>().map(Dmabuf::holds))
        .or_else(|| buffer.data::<SinglePixel>().map(SinglePixel::holds))
}

/// One hold on `buffer` let go: whether it was the last.
fn let_go(buffer: &WlBuffer) -> bool {
    // Ordering: AcqRel -- as `Arc`'s drop: Release makes every holder's use of the buffer
    // happen before the last decrement, whose Acquire sees them before the release.
    holds_of(buffer).is_none_or(|holds| holds.fetch_sub(1, Ordering::AcqRel) == 1)
}

/// `buffer`'s size in its own pixels, where it is one of this crate's
/// kinds: a shared-memory buffer's, as its pool holds it, a DMA-BUF
/// buffer's, as its client made it, or a single pixel's, one by one.
/// Every rule that measures a surface by its buffer reads it -- a
/// viewport's bounds, a lock surface's size, the compositor's texture --
/// so that every kind is measured alike.
#[must_use]
pub fn buffer_size(buffer: &WlBuffer) -> Option<Size<Buffer>> {
    buffer
        .data::<BufferData>()
        .map(|data| data.layout().size)
        .or_else(|| buffer.data::<Dmabuf>().map(Dmabuf::size))
        .or_else(|| buffer.data::<SinglePixel>().map(|_| Size::new(1, 1)))
}

/// The buffer one commit attached, held, and the callbacks
/// `wl_surface.get_release` asked of that commit: what the compositor keeps
/// until it is done with the buffer for that commit.
#[derive(Debug, PartialEq, Eq)]
pub struct Attached {
    held: Held,
}

impl Attached {
    /// `held`, as a commit attached it with `releases`, which the hold
    /// carries from now on, and every copy of it ([`Held`]).
    #[must_use]
    pub fn new(mut held: Held, releases: Vec<WlCallback>) -> Self {
        if !releases.is_empty() {
            held.releases = Some(Arc::new(Releases(releases)));
        }
        Self { held }
    }

    /// The buffer.
    #[must_use]
    pub fn buffer(&self) -> &WlBuffer {
        self.held.buffer()
    }

    /// The hold on the buffer: cloned, a hold of its own, which keeps the
    /// buffer from its client as long as it lives -- a display scanning it
    /// out holds it so.
    #[must_use]
    pub const fn held(&self) -> &Held {
        &self.held
    }

    /// Done with for its commit: the hold let go -- the buffer is the
    /// client's again (`wl_buffer.release`) where nothing else holds it --
    /// and the commit's release callbacks answered where no copy of the
    /// hold lives on. The buffer first, as `wl_surface.get_release` orders
    /// it: a client told the commit is done finds its buffer free already
    /// (the hold's fields go after its own `drop`).
    pub fn release(self) {
        drop(self);
    }
}

/// Each release callback answered: its data is always nought.
fn answer(releases: Vec<WlCallback>) {
    for callback in releases {
        callback.done(0);
    }
}

/// A part of a surface that changed and has to be drawn again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// A rectangle in the surface's logical space.
    Surface(Rectangle<Logical>),
    /// A rectangle in the buffer's own pixels.
    Buffer(Rectangle<Buffer>),
    /// Everything: what more than [`quota::DAMAGE_RECTANGLES`] rectangles
    /// become.
    Whole,
}

/// A surface's double-buffered state: every field a protocol of this crate
/// defines as applied by a commit.
#[derive(Debug, Clone, PartialEq)]
pub struct SurfaceState {
    /// A buffer attached or removed and not yet taken by the compositor.
    pub buffer: Option<BufferAssignment>,
    /// How far the buffer's origin moved, not yet taken by the compositor.
    pub buffer_delta: Option<Point<Logical>>,
    /// The scale the buffer was drawn at.
    pub buffer_scale: i32,
    /// How the buffer is turned.
    pub buffer_transform: Transform,
    /// What changed and has to be drawn again, not yet taken by the
    /// compositor.
    pub damage: Vec<Damage>,
    /// What part of the surface hides what is beneath it: the region as
    /// the client handed it over, shared with the region's object until
    /// the client changes it ([`RegionData::snapshot`]).
    pub opaque_region: Option<Arc<Region>>,
    /// What part of the surface takes input; all of it where `None`.
    pub input_region: Option<Arc<Region>>,
    /// Callbacks to answer once a frame drawn with this state is shown.
    pub frame_callbacks: Vec<WlCallback>,
    /// Callbacks to answer once the compositor is done with the buffer this
    /// state attaches (`wl_surface.get_release`): never without a buffer
    /// attached, as the commit of one is refused. A compositor that takes
    /// the buffer takes these with it, into one [`Attached`]: left behind,
    /// they belong to no buffer and are dropped unanswered when a later
    /// commit attaches another.
    pub release_callbacks: Vec<WlCallback>,
    /// The part of the surface that is the window, without its shadows
    /// (`xdg_surface.set_window_geometry`).
    pub window_geometry: Option<Rectangle<Logical>>,
    /// The smallest size a window asks for; nought where it asks none.
    pub min_size: Size<Logical>,
    /// The largest size a window asks for; nought where it asks none.
    pub max_size: Size<Logical>,
    /// The part of the buffer shown and the size it is shown at
    /// (`wp_viewport`).
    pub viewport: Viewport,
    /// Feedback to send once a frame drawn with this state is shown, or
    /// its content replaced unseen (`wp_presentation.feedback`).
    pub presentation_feedback: Vec<WpPresentationFeedback>,
    /// How the surface's content may be shown: tear-free, or as soon as
    /// it is ready, torn where need be
    /// (`wp_tearing_control_v1.set_presentation_hint`).
    pub presentation_hint: PresentationHint,
    /// The factor the surface is drawn at, from nought to `u32::MAX`
    /// (`wp_alpha_modifier_surface_v1`).
    pub alpha_multiplier: u32,
    /// A motion run and not yet taken by the compositor
    /// (`atomos_motion_v1`): the latest of the commits it waited for.
    pub motion: Option<Running>,
    /// The region of the pointer's lock or confinement on the surface,
    /// and where a lock's client draws its cursor
    /// (`zwp_locked_pointer_v1.set_region`, `set_cursor_position_hint`,
    /// `zwp_confined_pointer_v1.set_region`).
    pub pointer_constraint: ConstraintState,
    /// The surface's mark as protected, left out of every capture of the
    /// screen with its subsurfaces (`atomos_protected_surface_v1`,
    /// [`crate::protected_surface`]): the tree it was granted in, by how
    /// many trees the surface had left then (`Inner::trees_left`); a mark
    /// of a tree the surface has left since applies no more
    /// ([`crate::protected_surface::is_marked`]).
    pub protected: Option<u64>,
}

impl Default for SurfaceState {
    fn default() -> Self {
        Self {
            buffer: None,
            buffer_delta: None,
            buffer_scale: 1,
            buffer_transform: Transform::Normal,
            damage: Vec::new(),
            opaque_region: None,
            input_region: None,
            frame_callbacks: Vec::new(),
            release_callbacks: Vec::new(),
            window_geometry: None,
            min_size: Size::default(),
            max_size: Size::default(),
            viewport: Viewport::default(),
            presentation_feedback: Vec::new(),
            presentation_hint: PresentationHint::Vsync,
            alpha_multiplier: crate::alpha_modifier::OPAQUE,
            motion: None,
            pointer_constraint: ConstraintState::default(),
            protected: None,
        }
    }
}

impl SurfaceState {
    /// The bytes of what its client said that the state holds: its damage
    /// and its regions, each region whole whether the state shares it with
    /// another or with the region's object or not: a bound above what the
    /// states share.
    pub(crate) fn retained_bytes(&self) -> usize {
        let rectangles = |region: &Option<Arc<Region>>| {
            region.as_ref().map_or(0, |region| region.rectangles.len())
        };
        self.damage.len() * size_of::<Damage>()
            + (rectangles(&self.opaque_region)
                + rectangles(&self.input_region)
                + self.pointer_constraint.rectangles())
                * region::RECTANGLE_BYTES
    }

    /// What a commit takes from the pending state: the fields that apply
    /// once (buffer, offset, damage, callbacks) are taken and the pending
    /// state forgets them; the others stay, as the protocol says, until the
    /// client changes them.
    fn take_commit(&mut self) -> Self {
        Self {
            buffer: self.buffer.take().map(BufferAssignment::committed),
            buffer_delta: self.buffer_delta.take(),
            buffer_scale: self.buffer_scale,
            buffer_transform: self.buffer_transform,
            damage: std::mem::take(&mut self.damage),
            opaque_region: self.opaque_region.clone(),
            input_region: self.input_region.clone(),
            frame_callbacks: std::mem::take(&mut self.frame_callbacks),
            release_callbacks: std::mem::take(&mut self.release_callbacks),
            window_geometry: self.window_geometry,
            min_size: self.min_size,
            max_size: self.max_size,
            viewport: self.viewport,
            presentation_feedback: std::mem::take(&mut self.presentation_feedback),
            presentation_hint: self.presentation_hint,
            alpha_multiplier: self.alpha_multiplier,
            motion: self.motion.take(),
            pointer_constraint: self.pointer_constraint.clone(),
            protected: self.protected,
        }
    }

    /// Done with for good, as its surface is destroyed: its buffer let go,
    /// released where a commit held it and nothing else does, and then its
    /// release callbacks answered.
    pub(crate) fn finish(&mut self) {
        let releases = std::mem::take(&mut self.release_callbacks);
        self.buffer = None;
        answer(releases);
    }

    /// This commit applied over `into`, an earlier one or the current state.
    fn merge_into(self, into: &mut Self) {
        if let Some(assignment) = self.buffer {
            // A buffer the compositor never took is done with for its
            // commit: its hold let go, and the buffer the client's again
            // where nothing else -- this commit among them -- holds it.
            let waiting = std::mem::take(&mut into.release_callbacks);
            if let Some(BufferAssignment::New(replaced)) = into.buffer.replace(assignment) {
                Attached::new(replaced, waiting).release();
            }
            into.release_callbacks = self.release_callbacks;
        }
        if let Some(delta) = self.buffer_delta {
            into.buffer_delta = Some(into.buffer_delta.unwrap_or_default().offset(delta));
        }
        into.buffer_scale = self.buffer_scale;
        into.buffer_transform = self.buffer_transform;
        add_damage(&mut into.damage, self.damage);
        into.opaque_region = self.opaque_region;
        into.input_region = self.input_region;
        into.frame_callbacks.extend(self.frame_callbacks);
        into.window_geometry = self.window_geometry;
        into.min_size = self.min_size;
        into.max_size = self.max_size;
        into.viewport = self.viewport;
        into.presentation_hint = self.presentation_hint;
        self.pointer_constraint
            .merge_into(&mut into.pointer_constraint);
        crate::presentation::superseded(
            &mut into.presentation_feedback,
            self.presentation_feedback,
        );
        into.alpha_multiplier = self.alpha_multiplier;
        into.protected = self.protected;
        if let Some(change) = self.motion {
            into.motion = Some(change);
        }
    }
}

/// `more` damage added to `damage`, which stays within
/// [`quota::DAMAGE_RECTANGLES`]: past it, the damage is the whole surface.
pub(crate) fn add_damage(damage: &mut Vec<Damage>, more: impl IntoIterator<Item = Damage>) {
    if damage.first() == Some(&Damage::Whole) {
        return;
    }
    for rectangle in more {
        if rectangle == Damage::Whole || damage.len() >= quota::DAMAGE_RECTANGLES {
            damage.clear();
            damage.push(Damage::Whole);
            return;
        }
        damage.push(rectangle);
    }
}

/// The compositor's two globals, `wl_compositor` and `wl_subcompositor`:
/// the first's id held, the second served as long as the first.
#[derive(Debug)]
pub struct CompositorState {
    compositor: GlobalId,
}

impl CompositorState {
    /// The two globals, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<WlCompositor, ()> + GlobalDispatch<WlSubcompositor, ()> + 'static,
    {
        let compositor = display.create_global::<D, WlCompositor, ()>(COMPOSITOR_VERSION, ());
        let _subcompositor =
            display.create_global::<D, WlSubcompositor, ()>(SUBCOMPOSITOR_VERSION, ());
        Self { compositor }
    }

    /// The `wl_compositor` global.
    #[must_use]
    pub fn compositor_global(&self) -> GlobalId {
        self.compositor.clone()
    }
}

/// What the compositor is told by this module.
pub trait CompositorHandler {
    /// A new surface was made.
    fn new_surface(&mut self, surface: &WlSurface) {
        let _ = surface;
    }

    /// `surface`'s state was applied: its buffer, damage and callbacks are
    /// current, to be taken with [`with_state`].
    fn commit(&mut self, surface: &WlSurface);

    /// How `surface`'s content updates are judged now ([`Pace`]): the time
    /// on `CLOCK_MONOTONIC`, and whether the surface is shown, which a
    /// fifo barrier is waited for only then. A compositor that paces
    /// nothing leaves it: every time has come, and no surface is shown, so
    /// that every update applies as it is committed.
    fn pace(&self, surface: &WlSurface) -> Pace {
        let _ = surface;
        Pace {
            now: std::time::Duration::MAX,
            shown: false,
        }
    }

    /// `surface` has a content update that waits, or a fifo barrier that
    /// stands: the compositor clears its barrier after the next refresh
    /// that latches it ([`clear_barrier`]) and releases what waits
    /// ([`release`]) as its constraints are met. Told once per update that
    /// waits and per barrier set; told again of a surface it holds already.
    fn paced(&mut self, surface: &WlSurface) {
        let _ = surface;
    }

    /// `surface` was destroyed.
    fn destroyed(&mut self, surface: &WlSurface) {
        let _ = surface;
    }

    /// `surface`'s `wl_subsurface` was destroyed: the surface is unmapped
    /// and has left its parent's tree, which is to be drawn again without
    /// it. Told after it left.
    fn subsurface_destroyed(&mut self, surface: &WlSurface) {
        let _ = surface;
    }

    /// A commit of `surface` waits for `fence` -- a copy of a fence of its
    /// buffer's writers, or one handed in ([`await_ready`]) -- to turn
    /// readable: the compositor watches it, once, and
    /// releases what waits ([`release`]) when it does, whatever else it
    /// waits for. Told once per fence, as the commit is made; the update
    /// that holds the commit may be an ancestor's, which claims a
    /// synchronised subsurface's commits. A compositor that watches none
    /// leaves an update that waits for a fence to the next release after
    /// the fence turned readable.
    fn await_fence(&mut self, surface: &WlSurface, fence: std::os::fd::OwnedFd) {
        let _ = (surface, fence);
    }

    /// A commit of `surface` applies without its buffer's writers waited
    /// for, as `unready` says why: the export of their fences refused, or a
    /// fence that signalled with an error.
    fn unready(&mut self, surface: &WlSurface, unready: Unready) {
        let _ = (surface, unready);
    }
}

/// A surface's place in the subsurface tree, and what it holds of its own.
#[derive(Debug)]
pub(crate) struct Inner {
    pub(crate) role: Option<Role>,
    pub(crate) pending: SurfaceState,
    /// The commits of a synchronised subsurface that wait for its parent,
    /// added up into one.
    pub(crate) cached: Option<Committed>,
    pub(crate) current: SurfaceState,
    /// Whether the last buffer applied is a buffer rather than its removal:
    /// what the compositor may since have taken out of `current`.
    pub(crate) buffer_applied: bool,
    /// Whether a `wl_subsurface` of the surface lives: while it does, the
    /// surface is a subsurface, of its parent or, the parent gone, of none.
    pub(crate) subsurface: bool,
    /// The parent, while the surface is a subsurface whose `wl_subsurface`
    /// and parent live.
    pub(crate) parent: Option<WlSurface>,
    /// Whether the surface, as a subsurface, waits for its parent.
    pub(crate) synchronised: bool,
    pub(crate) pending_position: Point<Logical>,
    pub(crate) position: Point<Logical>,
    /// The surface and its subsurfaces, bottom to top, as the next commit
    /// will stack them.
    pub(crate) pending_stack: Vec<Layer>,
    /// The same, as they are stacked now.
    pub(crate) current_stack: Vec<Layer>,
    /// The xdg-shell role's state, where the surface has one.
    pub(crate) xdg: Option<Arc<RoleState>>,
    /// The session lock's role state, where the surface has one.
    pub(crate) lock: Option<Arc<crate::session_lock::LockRole>>,
    /// The surface's `wp_viewport`, while one lives.
    pub(crate) viewport:
        Option<atomos_wayland_protocols::viewporter::server::wp_viewport::WpViewport>,
    /// The size of the buffer the surface's commits last attached; `None`
    /// before one, or after a removal: what a viewport's source is held
    /// to, the compositor having since taken the buffer itself.
    pub(crate) attached_size: Option<Size<Buffer>>,
    /// The scale the compositor prefers for the surface, and its
    /// `wp_fractional_scale_v1` while one lives.
    pub(crate) scale: crate::fractional_scale::ScaleState,
    /// What the damage and the regions the surface holds -- pending,
    /// waiting in the cache, waiting in its queue of content updates with
    /// the cached commits of its subsurfaces they claimed, and current --
    /// are counted as against its client's [`quota::RETAINED_BYTES`]:
    /// counted again at each request that adds to them and at each commit
    /// of the surface's own, so that what the compositor took since, and
    /// what an ancestor's update claimed of its cache, is counted until the
    /// next.
    pub(crate) retained: Option<crate::retained::Charge>,
    /// The surface's content updates and what paces them ([`queue`]).
    pub(crate) queue: queue::Queue,
    /// The surface's `wp_alpha_modifier_surface_v1`, while one lives.
    pub(crate) alpha_modifier: Option<
        atomos_wayland_protocols::alpha_modifier::server::wp_alpha_modifier_surface_v1::WpAlphaModifierSurfaceV1,
    >,
    /// What the surface holds of its `atomos_motion_v1` while one lives:
    /// its place in its client's counts.
    pub(crate) motion: Option<crate::motion::Tickets>,
    /// The lock or confinement of the pointer asked for on the surface,
    /// while it is not spent (`crate::seat`'s constraints).
    pub(crate) constraint: Option<crate::seat::Constraint>,
    /// How many trees of subsurfaces the surface has left: its
    /// `wl_subsurface` destroyed, or it, or a surface above it, made a
    /// subsurface ([`left_tree`]). A mark is granted for the tree the
    /// surface is in ([`SurfaceState::protected`]).
    pub(crate) trees_left: u64,
    /// The surface's `atomos_protected_surface_v1`, while one lives.
    pub(crate) protection: Option<
        atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_v1::AtomosProtectedSurfaceV1,
    >,
}

impl Inner {
    /// The bytes of what its client said that the surface holds: its
    /// damage and its regions, pending, cached, waiting in its queue and
    /// current, each state's regions whole whether it shares them with
    /// another state or with the region's object or not: counted as when
    /// each was a copy, a bound above what the states share.
    pub(crate) fn retained_bytes(&self) -> usize {
        self.pending.retained_bytes()
            + self
                .cached
                .as_ref()
                .map_or(0, |cached| cached.state.retained_bytes())
            + self.queue.retained_bytes()
            + self.current.retained_bytes()
    }
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            role: None,
            pending: SurfaceState::default(),
            cached: None,
            current: SurfaceState::default(),
            buffer_applied: false,
            subsurface: false,
            parent: None,
            synchronised: true,
            pending_position: Point::default(),
            position: Point::default(),
            pending_stack: vec![Layer::Itself],
            current_stack: vec![Layer::Itself],
            xdg: None,
            lock: None,
            viewport: None,
            attached_size: None,
            scale: crate::fractional_scale::ScaleState::default(),
            retained: None,
            queue: queue::Queue::default(),
            alpha_modifier: None,
            motion: None,
            constraint: None,
            trees_left: 0,
            protection: None,
        }
    }
}

/// One layer of a surface's stack: the surface itself, or a subsurface.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Layer {
    /// The parent surface's own content.
    Itself,
    /// A subsurface.
    Child(WlSurface),
}

/// What one commit of a surface applies: its state, and its subsurfaces'
/// stacking order and places as they were when it was committed. The order
/// and the places are the parent's to commit, as wayland.xml says of
/// `wl_subsurface.set_position` and `place_above`, so they wait in the cache
/// with the parent's state while the parent waits for its own.
#[derive(Debug)]
pub(crate) struct Committed {
    pub(crate) state: SurfaceState,
    stack: Vec<Layer>,
    places: Vec<(WlSurface, Point<Logical>)>,
    /// When it may apply, and whether it sets the fifo barrier.
    pub(crate) constraints: Constraints,
    /// The fences it waits for ([`readiness`]): its buffer's writers'
    /// that were not done as it was made, and those handed in.
    pub(crate) fences: Vec<readiness::Fence>,
}

impl Committed {
    /// `later`, a commit that waited after this one, added to it: the state
    /// adds up, and the order and places are the later commit's. A later
    /// buffer replaces the earlier one, which is never shown, and so the
    /// fences it waited for; the fences of both wait otherwise.
    fn absorb(&mut self, later: Self) {
        if later.state.buffer.is_some() {
            self.fences = later.fences;
        } else {
            self.fences.extend(later.fences);
        }
        later.state.merge_into(&mut self.state);
        self.stack = later.stack;
        self.places = later.places;
        self.constraints.absorb(later.constraints);
    }
}

/// The subsurfaces of `stack`, bottom to top.
fn children(stack: &[Layer]) -> Vec<WlSurface> {
    stack
        .iter()
        .filter_map(|layer| match layer {
            Layer::Child(child) => Some(child.clone()),
            Layer::Itself => None,
        })
        .collect()
}

/// The data of a surface this crate made; `None` for one it did not.
pub(crate) fn data_of(surface: &WlSurface) -> Option<&SurfaceData> {
    surface.data::<SurfaceData>()
}

/// `action` with `surface`'s place in the tree, where this crate made it.
pub(crate) fn with_inner<T>(
    surface: &WlSurface,
    action: impl FnOnce(&mut Inner) -> T,
) -> Option<T> {
    data_of(surface).map(|data| action(&mut locked(&data.inner)))
}

/// `action` with `surface`'s current state: what the compositor draws, and
/// where it takes a new buffer, the damage and the frame callbacks from.
/// `None` for a surface this crate did not make.
pub fn with_state<T>(
    surface: &WlSurface,
    action: impl FnOnce(&mut SurfaceState) -> T,
) -> Option<T> {
    with_inner(surface, |inner| action(&mut inner.current))
}

/// `surface`'s role, if it has one.
#[must_use]
pub fn role(surface: &WlSurface) -> Option<Role> {
    with_inner(surface, |inner| inner.role).flatten()
}

/// Gives `surface` the role `role`; giving it the role it has already is
/// allowed, since a role object destroyed may be made again.
///
/// # Errors
///
/// [`RoleTaken`] when it has another role, or is no surface of this crate's.
pub fn give_role(surface: &WlSurface, role: Role) -> Result<(), RoleTaken> {
    with_inner(surface, |inner| match inner.role {
        Some(held) if held != role => Err(RoleTaken(held)),
        _ => {
            inner.role = Some(role);
            Ok(())
        }
    })
    .unwrap_or(Err(RoleTaken(role)))
}

/// The parent of a subsurface.
#[must_use]
pub fn parent(surface: &WlSurface) -> Option<WlSurface> {
    with_inner(surface, |inner| inner.parent.clone()).flatten()
}

/// Whether `surface` alive: not yet destroyed.
#[must_use]
pub fn is_alive(surface: &WlSurface) -> bool {
    data_of(surface).is_some_and(SurfaceData::is_alive)
}

/// Whether a commit of `surface` waits for its parent: a subsurface that is
/// synchronised itself, or one of whose ancestors is.
#[must_use]
pub fn is_synchronised(surface: &WlSurface) -> bool {
    let mut current = surface.clone();
    loop {
        let Some((parent, synchronised)) =
            with_inner(&current, |inner| (inner.parent.clone(), inner.synchronised))
        else {
            return false;
        };
        match parent {
            None => return false,
            Some(_) if synchronised => return true,
            Some(parent) => current = parent,
        }
    }
}

/// `surface` and its own subsurfaces, bottom to top as they are stacked
/// now, each subsurface with its place relative to `surface`, and
/// `surface` itself at the origin: the one level of the tree its commit
/// changes. Empty for a surface this crate did not make.
#[must_use]
pub fn layers(surface: &WlSurface) -> Vec<(WlSurface, Point<Logical>)> {
    let stack = with_inner(surface, |inner| inner.current_stack.clone()).unwrap_or_default();
    stack
        .into_iter()
        .map(|layer| match layer {
            Layer::Itself => (surface.clone(), Point::default()),
            Layer::Child(child) => {
                let position = with_inner(&child, |inner| inner.position).unwrap_or_default();
                (child, position)
            }
        })
        .collect()
}

/// `root` and every subsurface under it, bottom to top as they are stacked
/// now, each with its place relative to `root`. The tree's depth is bounded
/// ([`quota::SUBSURFACE_DEPTH`]) and walked without recursion.
#[must_use]
pub fn surface_tree(root: &WlSurface) -> Vec<(WlSurface, Point<Logical>)> {
    surface_tree_of(root, Point::default())
}

/// The surfaces of the tree under `root`, placed at `place`, in drawing
/// order: a surface's subsurfaces below it, then the surface, then those
/// above it, each subsurface's own tree whole before the next.
fn surface_tree_of(root: &WlSurface, place: Point<Logical>) -> Vec<(WlSurface, Point<Logical>)> {
    // Each frame: the surface, its place, and the layers still to visit.
    enum Step {
        Visit(WlSurface, Point<Logical>),
        Draw(WlSurface, Point<Logical>),
    }
    let mut drawn = Vec::new();
    let mut work = vec![Step::Visit(root.clone(), place)];
    while let Some(step) = work.pop() {
        match step {
            Step::Draw(surface, place) => drawn.push((surface, place)),
            Step::Visit(surface, place) => {
                let Some(stack) = with_inner(&surface, |inner| inner.current_stack.clone()) else {
                    continue;
                };
                // The work list is a stack: push the top layer first so the
                // bottom one is visited first.
                for layer in stack.into_iter().rev() {
                    match layer {
                        Layer::Itself => work.push(Step::Draw(surface.clone(), place)),
                        Layer::Child(child) => {
                            let position =
                                with_inner(&child, |inner| inner.position).unwrap_or_default();
                            work.push(Step::Visit(child, place.offset(position)));
                        }
                    }
                }
            }
        }
    }
    drawn
}

/// What every role's protocol checks before a surface's commit, each in
/// turn: a role's own handshake, and what a viewport says against the
/// buffer. Returns whether the commit goes ahead; where it does not, the
/// client was told why.
pub(crate) fn pre_commit(surface: &WlSurface) -> bool {
    crate::xdg::pre_commit(surface)
        && crate::session_lock::pre_commit(surface)
        && crate::viewporter::pre_commit(surface)
}

/// `wl_display.error`'s `invalid_method`, "method doesn't exist on the
/// specified interface or malformed request", as wayland.xml numbers it.
pub(crate) const INVALID_METHOD: u32 = 1;

/// `wl_display.error`'s `no_memory`, as wayland.xml numbers it:
/// The server's side of the wire hands out no type for the display object's errors.
pub(crate) const NO_MEMORY: u32 = 2;

/// `wl_display.error`'s `implementation`, "implementation error in
/// compositor", as wayland.xml numbers it.
pub(crate) const IMPLEMENTATION: u32 = 3;

/// Ends `client` with `wl_display.no_memory`: what a client is told when it
/// asks the compositor to hold more than [`crate::quota`] allows. The error
/// is posted on the client's display object, its id 1, as libwayland's
/// `wl_client_post_no_memory` posts it; `Client::kill` would only disconnect
/// the client, which then never learns why.
pub(crate) fn exhausted(client: &Client, handle: &DisplayHandle, why: &str) {
    post_display_error(&client.id(), handle, NO_MEMORY, why);
}

/// Ends `client` with `wl_display.invalid_method`: a request whose argument
/// is malformed beyond what its type allows -- a mime type no type can be
/// -- where its own interface names no error for it.
pub(crate) fn malformed(client: &Client, handle: &DisplayHandle, why: &str) {
    post_display_error(&client.id(), handle, INVALID_METHOD, why);
}

/// Ends `client` with `wl_display.implementation`: the compositor found
/// itself in a state it never makes, and the client asking is ended rather
/// than answered wrongly.
pub(crate) fn implementation_error(client: &Client, handle: &DisplayHandle, why: &str) {
    post_display_error(&client.id(), handle, IMPLEMENTATION, why);
}

/// Ends the client `client` with `wl_display.error` `code`, `why` its
/// message, posted on its display object as [`exhausted`] posts it.
pub(crate) fn post_display_error(client: &ClientId, handle: &DisplayHandle, code: u32, why: &str) {
    let backend = handle.backend_handle();
    // A client already gone has no display object left to be told on.
    if let Ok(display) = backend.object_for_protocol_id(client, &WL_DISPLAY_INTERFACE, 1) {
        backend.post_error(&display, code, why);
    }
}

/// Where a commit goes: a synchronised surface's into its cache, to apply
/// with its parent's next content update; any other's, with what its cache
/// held, into its queue of content updates ([`queue`]), from which it
/// applies -- at once where nothing waits in front of it and its
/// constraints are met -- with the cached commits of its synchronised
/// subsurfaces it claims, each surface applied handed to `state` a parent
/// first ([`CompositorHandler::commit`]). `client` committed it. The
/// subsurfaces whose cached commits its update claimed: what they hold is
/// to be counted again.
pub(crate) fn commit<D: CompositorHandler + RetainedHandler>(
    surface: &WlSurface,
    client: &Client,
    handle: &DisplayHandle,
    state: &mut D,
) -> Vec<WlSurface> {
    let Some((surface_state, stack, mut constraints, mut fences)) = with_inner(surface, |inner| {
        (
            inner.pending.take_commit(),
            inner.pending_stack.clone(),
            std::mem::take(&mut inner.queue.pending),
            std::mem::take(&mut inner.queue.fences),
        )
    }) else {
        return Vec::new();
    };
    // A DMA-BUF whose writers are not done keeps the commit waiting: one
    // path, a refused export told and the commit applied.
    let (writers, refused) = match &surface_state.buffer {
        Some(BufferAssignment::New(held)) => readiness::of_buffer(held.buffer()),
        _ => (Vec::new(), None),
    };
    fences.extend(writers);
    readiness::tell(surface, state, refused);
    for watched in fences.iter().filter_map(readiness::Fence::watched) {
        state.await_fence(surface, watched);
    }
    let places = children(&stack)
        .into_iter()
        .map(|child| {
            let place = with_inner(&child, |inner| inner.pending_position).unwrap_or_default();
            (child, place)
        })
        .collect();
    if is_synchronised(surface) {
        // fifo-v1: the wait "must be ignored if the surface is a subsurface
        // in synchronized mode"; it applies with its parent's update.
        constraints.wait_barrier = false;
    }
    let mut commit = Committed {
        state: surface_state,
        stack,
        places,
        constraints,
        fences,
    };
    if is_synchronised(surface) {
        with_inner(surface, |inner| match inner.cached.as_mut() {
            Some(cached) => cached.absorb(commit),
            None => inner.cached = Some(commit),
        });
        return Vec::new();
    }
    // What waited while the surface was synchronised -- its parent since
    // gone, or its wl_subsurface -- applies with this commit, beneath it.
    if let Some(mut cached) = with_inner(surface, |inner| inner.cached.take()).flatten() {
        cached.absorb(commit);
        commit = cached;
    }
    queue::enqueue(surface, client, commit, handle, state)
}

/// What waited in `surface`'s cache made a content update of its own, now
/// that the surface no longer waits for its parent: what
/// `wl_subsurface.set_desync` does, as wayland.xml says. It applies as any
/// update does ([`queue`]), behind what of the surface an ancestor's
/// waiting update claimed. Its pending state stays pending. `client` asked.
/// What the subsurfaces whose cached commits the update claimed hold is
/// counted again, and then what the surface holds, as a commit's claims
/// are ([`surface`]).
pub(crate) fn apply_cached<D: CompositorHandler + RetainedHandler>(
    surface: &WlSurface,
    client: &Client,
    handle: &DisplayHandle,
    state: &mut D,
) {
    if is_synchronised(surface) {
        return;
    }
    if let Some(cached) = with_inner(surface, |inner| inner.cached.take()).flatten() {
        for claimed in queue::enqueue(surface, client, cached, handle, state) {
            let _counted = recount_surface(state, client, handle, &claimed);
        }
        let _counted = recount_surface(state, client, handle, surface);
    }
}

/// The surface at the root of `surface`'s tree of subsurfaces: `surface`
/// itself where it is no subsurface of a live parent.
#[must_use]
pub fn root_of(surface: &WlSurface) -> WlSurface {
    ancestry(surface).1
}

/// How many surfaces lie above `surface` in its tree, and the tree's root.
pub(crate) fn ancestry(surface: &WlSurface) -> (usize, WlSurface) {
    let mut depth = 0;
    let mut root = surface.clone();
    while let Some(above) = parent(&root) {
        depth += 1;
        root = above;
    }
    (depth, root)
}

/// `surface` and every surface of the tree under it left the tree they
/// were in -- the surface's `wl_subsurface` destroyed, or the surface made a
/// subsurface of another: each counts it, so that a mark granted in the
/// tree they left applies no more, and is asked for again in the one they
/// are in ([`crate::protected_surface::is_marked`]; the coordinator's
/// ruling on the design of the user interface library, section 12 A10).
/// Every tree holds at most [`quota::SUBSURFACE_TREE`] surfaces, so the
/// walk is bounded.
pub(crate) fn left_tree(surface: &WlSurface) {
    let mut work = vec![surface.clone()];
    while let Some(next) = work.pop() {
        with_inner(&next, |inner| {
            inner.trees_left = inner.trees_left.saturating_add(1);
            work.extend(children(&inner.pending_stack));
        });
    }
}

/// The tree under `surface`: how many levels of subsurfaces lie below it,
/// and how many surfaces it holds, itself among them. Every tree holds at
/// most [`quota::SUBSURFACE_TREE`] surfaces, so the walk is bounded.
pub(crate) fn extent(surface: &WlSurface) -> (usize, usize) {
    let mut highest = 0;
    let mut surfaces = 0;
    let mut work = vec![(surface.clone(), 0)];
    while let Some((next, level)) = work.pop() {
        highest = highest.max(level);
        surfaces += 1;
        with_inner(&next, |inner| {
            for layer in &inner.pending_stack {
                if let Layer::Child(child) = layer {
                    work.push((child.clone(), level + 1));
                }
            }
        });
    }
    (highest, surfaces)
}

/// Whether `candidate` is `surface` or lies above it in its tree.
pub(crate) fn is_ancestor_or_itself(candidate: &WlSurface, surface: &WlSurface) -> bool {
    let mut next = Some(surface.clone());
    while let Some(current) = next {
        if &current == candidate {
            return true;
        }
        next = parent(&current);
    }
    false
}

/// Delegates the five interfaces of this module to [`CompositorState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_compositor {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_compositor::WlCompositor: ()] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_subcompositor::WlSubcompositor: ()] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_compositor::WlCompositor: ()] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::wayland::server::wl_compositor::WlCompositor: ()] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_surface::WlSurface: $crate::compositor::SurfaceData] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::wayland::server::wl_surface::WlSurface: $crate::compositor::SurfaceData] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_region::WlRegion: $crate::compositor::RegionData] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_callback::WlCallback: ()] => $crate::compositor::Inert);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_subcompositor::WlSubcompositor: ()] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::wayland::server::wl_subcompositor::WlSubcompositor: ()] => $crate::compositor::CompositorState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::wayland::server::wl_subsurface::WlSubsurface: $crate::compositor::SubsurfaceData] => $crate::compositor::CompositorState);
    };
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use atomos_syscall::event::{EventfdFlags, eventfd};
    use atomos_syscall_process::Errno;
    use atomos_wayland_protocols::wayland::interfaces::WL_DISPLAY_INTERFACE;
    use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
    use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
    use atomos_wayland_server::ObjectId;
    use atomos_wayland_server::{Display, Resource};

    use super::{
        Attached, Damage, Held, SurfaceState, Unready, add_damage, commit, exhausted, let_go,
    };
    use crate::geometry::{Logical, Point, Rectangle, Size, Transform};
    use crate::quota;
    use crate::retained::{Retained, RetainedHandler};

    #[test]
    fn a_client_exhausted_is_told_on_its_display_and_one_gone_is_told_nothing() {
        let mut display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let mut handle = display.handle();
        let (theirs, mut ours) = UnixStream::pair().expect("a socket pair");
        ours.set_nonblocking(true)
            .expect("a socket that does not wait");
        let client = handle
            .insert_client(theirs, Arc::new(()))
            .expect("a client");
        exhausted(&client, &handle, "too much");
        // The error is flushed as it is posted.
        let mut told = [0; 256];
        let read = ours.read(&mut told).expect("the error read");
        assert!(
            told[..read].windows(8).any(|bytes| bytes == b"too much"),
            "{told:?}"
        );
        // Gone -- its end closed, and the display done with it -- the client
        // has no display object left to be told on.
        drop(ours);
        display
            .dispatch_clients(&mut ())
            .expect("the client let go");
        assert!(
            handle
                .backend_handle()
                .object_for_protocol_id(&client.id(), &WL_DISPLAY_INTERFACE, 1)
                .is_err()
        );
        exhausted(&client, &handle, "too much again");
    }

    #[test]
    fn a_buffer_of_none_of_this_crate_s_kinds_has_each_hold_as_its_last() {
        // No count to keep: each hold let go is its last, and releases it.
        let display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let inert =
            WlBuffer::from_id(&display.handle(), ObjectId::null()).expect("an inert object");
        let held = Held::new(inert.clone());
        let again = held.clone();
        assert_eq!(again, held);
        assert!(let_go(&inert));
        assert!(let_go(held.buffer()));
        // An attach is no hold, nor a copy of it.
        let attached = Held::attached(inert.clone());
        assert_eq!(attached.clone(), attached);
        assert_ne!(attached, held);
        // A commit's hold, cloned out of what it attached, holds as it does.
        let committed = Attached::new(held, Vec::new());
        assert_eq!(committed.held().clone(), again);
    }

    /// A compositor that counts the surfaces applied, and the bytes its
    /// clients have it keep.
    struct Counting(usize, Retained);

    impl RetainedHandler for Counting {
        fn retained(&self) -> &Retained {
            &self.1
        }
    }

    impl super::CompositorHandler for Counting {
        fn commit(&mut self, _surface: &WlSurface) {
            self.0 += 1;
        }

        fn paced(&mut self, _surface: &WlSurface) {}
    }

    #[test]
    fn a_surface_of_no_client_s_commits_nothing() {
        let display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let mut handle = display.handle();
        let (theirs, _ours) = UnixStream::pair().expect("a socket pair");
        let client = handle
            .insert_client(theirs, Arc::new(()))
            .expect("a client");
        let surface = WlSurface::from_id(&handle, ObjectId::null()).expect("an inert object");
        let mut applied = Counting(0, Retained::new());
        assert_eq!(
            commit(&surface, &client, &handle, &mut applied),
            Vec::<WlSurface>::new()
        );
        assert_eq!(applied.0, 0);
        // Its cache is none to make an update of either.
        super::apply_cached(&surface, &client, &handle, &mut applied);
        assert_eq!(applied.0, 0);
    }

    #[test]
    fn a_compositor_that_watches_no_fence_takes_a_fence_and_a_commit_unready_as_nothing() {
        let display = Display::<()>::new(crate::quota::IDS).expect("a display");
        let surface =
            WlSurface::from_id(&display.handle(), ObjectId::null()).expect("an inert object");
        let mut applied = Counting(0, Retained::new());
        let fence = eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd");
        super::CompositorHandler::await_fence(&mut applied, &surface, fence);
        super::CompositorHandler::unready(&mut applied, &surface, Unready::Failed(Errno::IO));
        assert_eq!(applied.0, 0);
    }

    fn rectangle(x: i32) -> Damage {
        Damage::Surface(Rectangle::<Logical>::new(Point::new(x, 0), Size::new(1, 1)))
    }

    #[test]
    fn damage_past_its_bound_becomes_the_whole_surface() {
        let mut damage = Vec::new();
        add_damage(&mut damage, (0..10).map(rectangle));
        assert_eq!(damage.len(), 10);
        add_damage(&mut damage, (0..1000).map(rectangle));
        assert_eq!(damage, [Damage::Whole]);
        // Once whole, it stays whole and holds nothing more.
        add_damage(&mut damage, [rectangle(1)]);
        assert_eq!(damage, [Damage::Whole]);
        let mut exactly = Vec::new();
        add_damage(
            &mut exactly,
            (0..i32::try_from(quota::DAMAGE_RECTANGLES).unwrap()).map(rectangle),
        );
        assert_eq!(exactly.len(), quota::DAMAGE_RECTANGLES);
        let mut whole = vec![rectangle(0)];
        add_damage(&mut whole, [Damage::Whole]);
        assert_eq!(whole, [Damage::Whole]);
    }

    #[test]
    fn a_commit_takes_what_applies_once_and_keeps_the_rest_pending() {
        let mut pending = SurfaceState {
            buffer_delta: Some(Point::new(2, 3)),
            buffer_scale: 2,
            buffer_transform: Transform::Rotated90,
            damage: vec![rectangle(0)],
            min_size: Size::new(10, 10),
            ..SurfaceState::default()
        };
        let snapshot = pending.take_commit();
        assert_eq!(snapshot.buffer_delta, Some(Point::new(2, 3)));
        assert_eq!(snapshot.damage, [rectangle(0)]);
        assert_eq!(pending.buffer_delta, None);
        assert_eq!(pending.damage, []);
        assert_eq!(pending.buffer_scale, 2);
        assert_eq!(pending.min_size, Size::new(10, 10));
        // Two commits applied at once move the buffer by both offsets.
        let mut current = SurfaceState::default();
        snapshot.clone().merge_into(&mut current);
        snapshot.merge_into(&mut current);
        assert_eq!(current.buffer_delta, Some(Point::new(4, 6)));
        assert_eq!(current.buffer_scale, 2);
        assert_eq!(current.buffer_transform, Transform::Rotated90);
        assert_eq!(current.damage.len(), 2);
    }
}

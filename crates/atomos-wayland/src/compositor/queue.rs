// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The queue of a surface's content updates, as `wl_surface.commit` has
//! defined it since wayland 1.23, and the three constraints that hold an
//! update in it: fifo-v1's barrier, commit-timing-v1's target time and the
//! readiness of its buffers ([`super::readiness`]).
//!
//! **Content updates.** A commit of a surface that is not synchronised
//! makes a content update and puts it at the end of the surface's queue
//! ([`enqueue`]); a synchronised surface's commit waits in its cache and is
//! claimed by its parent's next update, as wayland.xml's dependency edges
//! to "the SCU at end of the queue of every direct child surface" say.
//! Every update and every claim is numbered in the order it was committed
//! across all surfaces, and the order is kept: an update applies once it is
//! at the front of its queue, no ancestor's update committed before it
//! still holds what the surface committed synchronised, no subsurface whose
//! commits it claimed has an update of its own committed before it still
//! waiting, and its constraints are met; it applies whole, with what it
//! claimed, a parent before its children, as one. An update that waits for
//! nothing passes through the queue at once, so that there is one way a
//! commit applies.
//!
//! **Constraints.** An update with `wp_fifo_v1.wait_barrier` waits while
//! the surface's barrier stands; one applied with `set_barrier` sets it,
//! and the compositor clears it after the next refresh that latched the
//! surface's content ([`clear_barrier`]). The wait is ignored for a
//! synchronised subsurface's update, as fifo-v1 says, and for a surface the
//! compositor does not show ([`Pace::shown`]): fifo-v1 lets a compositor
//! ignore the constraint for a surface "not being updated", and a covered
//! window that waited would hold its client's swapchain until it is seen
//! again -- the hang Mesa's Wayland WSI guards against with
//! commit-timing's timestamps, which pace such a client instead. An update
//! with `wp_commit_timer_v1.set_timestamp` waits until the time it names
//! has come for the frame it would be shown in: the compositor releases it
//! for a frame whose presentation is at or after it ([`release`]), and the
//! time an update claims of its subsurfaces counts too -- the latest of
//! them, as Mutter's transaction takes it.
//!
//! **Bounds.** A surface's queue holds at most [`quota::CONTENT_UPDATES`]
//! waiting updates; a commit past it ends the client with
//! `wl_display.no_memory`, as every list of [`quota`] does.
//!
//! Against Mutter's `MetaWaylandTransaction` (51.1): one queue per surface
//! with the claims it holds and is held by, rather than one transaction
//! graph across surfaces -- ordered by a number all the same, as Mutter's
//! `has_dependencies` refuses a transaction that is not the first committed
//! of each of its surfaces; what an update claims is taken
//! at its commit, as wayland.xml says, where atomos took a synchronised
//! subsurface's cache when its parent's commit applied -- the same for an
//! update that waits for nothing, and right for one that waits, which must
//! not take what its subsurfaces committed after it.
//!
//! **Readiness.** An update whose buffer's writers are not done waits for
//! their fences, shown or not, held in order as the other constraints hold
//! it ([`readiness`]); `linux-drm-syncobj-v1`'s acquire points join it
//! through [`super::await_ready`].
//!
//! **A role's checks.** What a role checks before a commit -- xdg-shell's
//! handshake, the lock surface's buffer -- is checked as the commit is
//! made, not as the update it makes applies: a client that unmaps its
//! window while an update of it waits has the window gone before that
//! update is shown.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, DisplayHandle};

use super::readiness::{self, Fence};
use super::{Committed, CompositorHandler, Layer, Unready, children, is_alive, parent, with_inner};
use crate::quota::{self, Bound};
use crate::retained::RetainedHandler;

/// The content updates one surface may hold waiting.
const UPDATES: Bound = Bound::new(
    quota::CONTENT_UPDATES,
    "content updates of one surface waiting for their constraints",
);

/// What a commit adds to its content update beside the surface's state:
/// when it may apply, and the barrier it sets once applied. None of it is
/// state the compositor draws: an update spends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Constraints {
    /// `wp_fifo_v1.set_barrier`: applied, the update sets the surface's
    /// fifo barrier.
    pub(crate) set_barrier: bool,
    /// `wp_fifo_v1.wait_barrier`: the update waits while the surface's
    /// barrier stands.
    pub(crate) wait_barrier: bool,
    /// `wp_commit_timer_v1.set_timestamp`: the update is shown in no frame
    /// presented before this time, on `CLOCK_MONOTONIC`.
    pub(crate) target: Option<Duration>,
}

impl Constraints {
    /// `later`'s constraints added to these, for two commits that apply as
    /// one: a barrier set or waited for by either is, and the later time
    /// counts.
    pub(crate) fn absorb(&mut self, later: Self) {
        self.set_barrier |= later.set_barrier;
        self.wait_barrier |= later.wait_barrier;
        self.target = self.target.max(later.target);
    }
}

/// A surface's content updates and what paces them.
#[derive(Debug, Default)]
pub(crate) struct Queue {
    /// The constraints the next commit's content update takes: fifo-v1's
    /// and commit-timing-v1's requests since the last commit.
    pub(crate) pending: Constraints,
    /// The content updates that wait for their constraints, in the order
    /// they were committed.
    pub(crate) waiting: VecDeque<Update>,
    /// Whether the fifo barrier stands: set by an update applied with
    /// `set_barrier`, cleared by the compositor after the refresh that
    /// latched it.
    pub(crate) barrier: bool,
    /// The ancestors' waiting updates that claimed the surface's
    /// synchronised commits: the surface's own updates committed after one
    /// wait behind it, as `wl_surface.commit`'s dependencies say.
    pub(crate) held: Vec<Held>,
    /// Which of the objects that pace the surface's updates live: a
    /// surface may have one of each.
    pub(crate) objects: Paced,
    /// The fences handed in for the next commit to wait for
    /// ([`super::await_ready`]).
    pub(crate) fences: Vec<Fence>,
}

/// An ancestor's waiting update that claimed a surface's synchronised
/// commits.
#[derive(Debug)]
pub(crate) struct Held {
    /// The update's place in the order of commits.
    order: u64,
    /// The surface whose queue holds it.
    by: WlSurface,
}

/// The next place in the order of commits, across every surface: an
/// update's and its claims'.
fn next_order() -> u64 {
    static ORDER: AtomicU64 = AtomicU64::new(0);
    // Ordering: Relaxed -- a sequence whose read-modify-write alone yields each commit a distinct,
    // later place; it publishes no data.
    ORDER.fetch_add(1, Ordering::Relaxed)
}

/// Which of the objects that pace a surface's updates live: a surface may
/// have one of each, and a second is a protocol error of its manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Paced {
    /// A `wp_fifo_v1`.
    pub(crate) fifo: bool,
    /// A `wp_commit_timer_v1`.
    pub(crate) timer: bool,
    /// A `wp_tearing_control_v1`.
    pub(crate) tearing: bool,
}

/// How a compositor judges a surface's content updates as they are
/// committed ([`CompositorHandler::pace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// Now, on `CLOCK_MONOTONIC`: an update whose target time has come
    /// applies at once.
    pub now: Duration,
    /// Whether the surface is shown: its fifo barrier is waited for only
    /// then.
    pub shown: bool,
}

/// What of a surface's content updates waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Waiting {
    /// How many updates wait.
    pub updates: usize,
    /// The target time of the update at the front, where it has one: the
    /// time from which a frame may show it.
    pub target: Option<Duration>,
    /// Whether the surface's fifo barrier stands.
    pub barrier: bool,
}

/// One content update of a surface that is not synchronised: its commit,
/// and the cached commits of its synchronised subsurfaces it claimed as it
/// was committed.
#[derive(Debug)]
pub(crate) struct Update {
    /// Its place in the order of commits.
    order: u64,
    committed: Committed,
    claimed: Vec<Claim>,
    /// The latest target time of the commit and of what it claimed.
    target: Option<Duration>,
}

/// A synchronised subsurface's cached commits, claimed by an ancestor's
/// update: they apply with it, after `parent`'s.
#[derive(Debug)]
struct Claim {
    /// The surface whose commit's stack named the subsurface.
    parent: WlSurface,
    /// The subsurface.
    surface: WlSurface,
    /// Its commits, added up.
    committed: Committed,
}

impl Queue {
    /// The bytes of what its client said that the updates waiting hold,
    /// with the cached commits they claimed: their damage and regions
    /// ([`super::SurfaceState::retained_bytes`]).
    pub(crate) fn retained_bytes(&self) -> usize {
        self.waiting
            .iter()
            .flat_map(|update| {
                std::iter::once(&update.committed)
                    .chain(update.claimed.iter().map(|claim| &claim.committed))
            })
            .map(|committed| committed.state.retained_bytes())
            .sum()
    }
}

impl Update {
    /// Whether it may apply on a surface whose barrier stands or not,
    /// shown or not, for a frame presented at `reference`.
    fn is_ready(&self, barrier: bool, shown: bool, reference: Duration) -> bool {
        let waits_for_barrier = self.committed.constraints.wait_barrier && barrier && shown;
        !waits_for_barrier && self.target.is_none_or(|target| target <= reference)
    }

    /// Its place in the order, and every commit it holds, its own first.
    fn into_parts(self) -> (u64, Committed, Vec<Claim>) {
        (self.order, self.committed, self.claimed)
    }
}

/// `committed` made a content update of `surface` and put at the end of its
/// queue, which is then released at the present time ([`release`]): applied
/// at once where nothing waits in front of it and its constraints are met.
/// One that still waits is told to the compositor
/// ([`CompositorHandler::paced`]). A surface whose queue is full ends its
/// client, `client`, which committed it. The subsurfaces whose cached
/// commits the update claimed.
pub(crate) fn enqueue<D: CompositorHandler + RetainedHandler>(
    surface: &WlSurface,
    client: &Client,
    committed: Committed,
    handle: &DisplayHandle,
    state: &mut D,
) -> Vec<WlSurface> {
    let full =
        with_inner(surface, |inner| !UPDATES.admits(inner.queue.waiting.len())).unwrap_or(true);
    if full {
        quota::end(client, handle, UPDATES);
        return Vec::new();
    }
    let update = claim(surface, committed, next_order());
    let claimed = update
        .claimed
        .iter()
        .map(|claim| claim.surface.clone())
        .collect();
    with_inner(surface, |inner| inner.queue.waiting.push_back(update));
    let now = state.pace(surface).now;
    if release(surface, now, state).updates > 0 {
        state.paced(surface);
    }
    claimed
}

/// `committed`, the update at `order`, with the cached commits of the
/// synchronised subsurfaces its stack names, taken now and each subsurface
/// marked held by it: of each subsurface that is still `surface`'s, and
/// under it, of each subsurface its own cached commit's stack names -- in
/// drawing order's tree walk, a parent before its children, without
/// recursion.
fn claim(surface: &WlSurface, committed: Committed, order: u64) -> Update {
    let mut target = committed.constraints.target;
    let mut claimed = Vec::new();
    // A stack: the bottom child is pushed last, and so claimed first.
    let mut work: Vec<(WlSurface, WlSurface)> = children(&committed.stack)
        .into_iter()
        .rev()
        .map(|child| (surface.clone(), child))
        .collect();
    while let Some((above, child)) = work.pop() {
        if parent(&child).as_ref() != Some(&above) {
            continue;
        }
        let cached = with_inner(&child, |inner| {
            let cached = inner.cached.take();
            if cached.is_some() {
                inner.queue.held.push(Held {
                    order,
                    by: surface.clone(),
                });
            }
            cached
        })
        .flatten();
        let Some(cached) = cached else {
            continue;
        };
        target = target.max(cached.constraints.target);
        work.extend(
            children(&cached.stack)
                .into_iter()
                .rev()
                .map(|grandchild| (child.clone(), grandchild)),
        );
        claimed.push(Claim {
            parent: above,
            surface: child,
            committed: cached,
        });
    }
    Update {
        order,
        committed,
        claimed,
        target,
    }
}

/// Applies `surface`'s waiting content updates, in order, as long as the
/// one at the front may apply for a frame presented at `reference`: no
/// ancestor's update committed before it holds the surface's synchronised
/// commits, no subsurface it claimed has an update of its own committed
/// before it waiting, its fifo barrier does not stand -- or the surface is
/// not shown ([`CompositorHandler::pace`]) -- and its target time is not
/// after `reference`. Each surface applied is handed to `state`, a parent
/// first; the subsurfaces an applied update claimed are released in turn,
/// their own updates no longer behind it, and so are the ancestors whose
/// updates claimed the surface, which may have waited for it. What each
/// surface an update applied holds is counted again, its own first and then
/// what it claimed of its subsurfaces, now theirs, so that no byte is
/// counted twice or not at all ([`crate::retained`]). Answers what still
/// waits of `surface`.
pub fn release<D: CompositorHandler + RetainedHandler>(
    surface: &WlSurface,
    reference: Duration,
    state: &mut D,
) -> Waiting {
    let mut work = vec![surface.clone()];
    while let Some(next) = work.pop() {
        while let Some(update) = ready(&next, reference, state) {
            let released = apply_update(&next, update, state);
            super::surface::recount_own(state, &next);
            for child in &released {
                super::surface::recount_own(state, child);
            }
            work.extend(released);
            work.extend(holders(&next));
        }
    }
    waiting(surface)
}

/// The update at the front of `surface`'s queue, taken out of it, where it
/// may apply for a frame presented at `reference` ([`release`]'s rules),
/// its fences done ([`settle`]).
fn ready<D: CompositorHandler>(
    surface: &WlSurface,
    reference: Duration,
    state: &mut D,
) -> Option<Update> {
    let shown = state.pace(surface).shown;
    let unready = settle(surface, state);
    let (order, claimed) = with_inner(surface, |inner| {
        let front = inner.queue.waiting.front()?;
        let held = inner.queue.held.iter().any(|held| held.order < front.order);
        let ready = !held && !unready && front.is_ready(inner.queue.barrier, shown, reference);
        ready.then(|| {
            let claimed: Vec<WlSurface> = front
                .claimed
                .iter()
                .map(|claim| claim.surface.clone())
                .collect();
            (front.order, claimed)
        })
    })
    .flatten()?;
    // What a subsurface committed of its own before this update claimed
    // its synchronised commits applies first.
    let behind = claimed.iter().any(|child| {
        with_inner(child, |inner| {
            inner
                .queue
                .waiting
                .front()
                .is_some_and(|first| first.order < order)
        })
        .unwrap_or(false)
    });
    if behind {
        return None;
    }
    with_inner(surface, |inner| inner.queue.waiting.pop_front()).flatten()
}

/// The fences of the update at the front of `surface`'s queue -- its own
/// commit's, and those of each synchronised subsurface's commit it claimed
/// that is still the subsurface's parent's and alive -- asked at once,
/// those done let go of, each that signalled with an error told to `state`
/// ([`Unready::Failed`]): whether one still waits. A claim whose subsurface
/// left or was destroyed holds the update no longer.
fn settle<D: CompositorHandler>(surface: &WlSurface, state: &mut D) -> bool {
    let taken = with_inner(surface, |inner| {
        let front = inner.queue.waiting.front_mut()?;
        let claimed: Vec<(WlSurface, WlSurface, Vec<Fence>)> = front
            .claimed
            .iter_mut()
            .map(|claim| {
                let fences = std::mem::take(&mut claim.committed.fences);
                (claim.parent.clone(), claim.surface.clone(), fences)
            })
            .collect();
        Some((std::mem::take(&mut front.committed.fences), claimed))
    })
    .flatten();
    let Some((own, claimed)) = taken else {
        return false;
    };
    let mut failed = Vec::new();
    let own = readiness::pending(own, &mut failed);
    let claimed: Vec<Vec<Fence>> = claimed
        .into_iter()
        .map(|(above, child, fences)| {
            if is_alive(&child) && parent(&child).as_ref() == Some(&above) {
                readiness::pending(fences, &mut failed)
            } else {
                Vec::new()
            }
        })
        .collect();
    let waits = !own.is_empty() || claimed.iter().any(|fences| !fences.is_empty());
    // The front taken above is the front still -- nothing between changed
    // the queue --: what is left of its fences goes back to it.
    with_inner(surface, |inner| {
        let left = [(own, claimed)];
        for (front, (own, claimed)) in inner.queue.waiting.iter_mut().zip(left) {
            front.committed.fences = own;
            for (claim, fences) in front.claimed.iter_mut().zip(claimed) {
                claim.committed.fences = fences;
            }
        }
    });
    readiness::tell(surface, state, failed.into_iter().map(Unready::Failed));
    waits
}

/// The surfaces whose waiting updates claimed `surface`'s synchronised
/// commits: once `surface` applied an update, one of theirs may be next.
fn holders(surface: &WlSurface) -> Vec<WlSurface> {
    with_inner(surface, |inner| {
        inner
            .queue
            .held
            .iter()
            .map(|held| held.by.clone())
            .collect()
    })
    .unwrap_or_default()
}

/// What of `surface`'s content updates waits now.
#[must_use]
pub fn waiting(surface: &WlSurface) -> Waiting {
    with_inner(surface, |inner| Waiting {
        updates: inner.queue.waiting.len(),
        target: inner.queue.waiting.front().and_then(|front| front.target),
        barrier: inner.queue.barrier,
    })
    .unwrap_or_default()
}

/// Clears `surface`'s fifo barrier, as the compositor does once a refresh
/// latched its content after the update that set it; answers whether one
/// stood. What waited for it is released by [`release`].
#[must_use]
pub fn clear_barrier(surface: &WlSurface) -> bool {
    with_inner(surface, |inner| std::mem::take(&mut inner.queue.barrier)).unwrap_or(false)
}

/// `update` applied to `surface`, the claimed commits after it, each to its
/// subsurface where it is still its parent's -- one that left since waits
/// in its own cache again, beneath what it cached since, and one
/// destroyed is done with. Answers the subsurfaces whose claims it let go
/// of, whose own updates may apply now.
fn apply_update<D: CompositorHandler>(
    surface: &WlSurface,
    update: Update,
    state: &mut D,
) -> Vec<WlSurface> {
    let (order, committed, claimed) = update.into_parts();
    apply_one(surface, committed, state);
    let mut released = Vec::with_capacity(claimed.len());
    for claim in claimed {
        let Claim {
            parent: above,
            surface: child,
            committed,
        } = claim;
        let_go(&child, order);
        if !is_alive(&child) {
            discard(committed);
        } else if parent(&child).as_ref() == Some(&above) {
            apply_one(&child, committed, state);
        } else {
            give_back(&child, committed);
        }
        released.push(child);
    }
    released
}

/// `surface` no longer held by the update at `order`, which applied or was
/// given up.
fn let_go(surface: &WlSurface, order: u64) {
    with_inner(surface, |inner| {
        inner.queue.held.retain(|held| held.order != order);
    });
}

/// `committed` waits in `surface`'s cache again, beneath whatever was
/// cached since: claimed by an update that did not apply it.
fn give_back(surface: &WlSurface, mut committed: Committed) {
    with_inner(surface, |inner| {
        if let Some(later) = inner.cached.take() {
            committed.absorb(later);
        }
        inner.cached = Some(committed);
    });
}

/// `committed` never applied: its feedback told so, and its buffers and
/// release callbacks let go of.
fn discard(mut committed: Committed) {
    crate::presentation::discarded(std::mem::take(&mut committed.state.presentation_feedback));
    committed.state.finish();
}

/// `committed` applied to `surface` alone: its state merged into the
/// current one, its subsurfaces' order and places set, its barrier set;
/// the surface handed to `state`, and told to it as paced where the
/// barrier now stands.
fn apply_one<D: CompositorHandler>(surface: &WlSurface, committed: Committed, state: &mut D) {
    let Committed {
        state: surface_state,
        mut stack,
        places,
        constraints,
        fences: _,
    } = committed;
    // A subsurface that left since the commit -- its surface or its
    // wl_subsurface destroyed, or it made another's -- leaves the order,
    // and its place is no longer this surface's to set.
    let ours = |child: &WlSurface| parent(child).as_ref() == Some(surface);
    stack.retain(|layer| match layer {
        Layer::Itself => true,
        Layer::Child(child) => ours(child),
    });
    for (child, place) in places {
        if ours(&child) {
            with_inner(&child, |inner| inner.position = place);
        }
    }
    with_inner(surface, |inner| {
        if let Some(assignment) = &surface_state.buffer {
            inner.buffer_applied = matches!(assignment, super::BufferAssignment::New(_));
        }
        surface_state.merge_into(&mut inner.current);
        inner.current_stack = stack;
        inner.queue.barrier |= constraints.set_barrier;
    });
    state.commit(surface);
    if constraints.set_barrier {
        state.paced(surface);
    }
}

/// A destroyed surface's waiting updates given up: what each would have
/// shown never will be -- its feedback told so, its buffers let go of --
/// and what each claimed of a subsurface still alive waits in that
/// subsurface's cache again, counted there again, its own updates released
/// behind it.
pub(crate) fn surface_destroyed<D: CompositorHandler + RetainedHandler>(
    waiting: impl IntoIterator<Item = Update>,
    state: &mut D,
) {
    let mut released = Vec::new();
    for update in waiting {
        let (order, committed, claimed) = update.into_parts();
        discard(committed);
        for claim in claimed {
            let_go(&claim.surface, order);
            if is_alive(&claim.surface) {
                give_back(&claim.surface, claim.committed);
                released.push(claim.surface);
            } else {
                discard(claim.committed);
            }
        }
    }
    for surface in released {
        super::surface::recount_own(state, &surface);
        let now = state.pace(&surface).now;
        if release(&surface, now, state).updates > 0 {
            state.paced(&surface);
        }
    }
}

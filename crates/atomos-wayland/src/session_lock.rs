// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! ext-session-lock-v1: the session locked by the lock screen, and its
//! lock surfaces, one per output.
//!
//! The protocol's promise is the compositor's to keep, and this module
//! keeps the part of it that is the protocol's:
//!
//! - **Only the lock role sees the global** ([`crate::access`]): the lock
//!   client the compositor started, on its own connection (rules R22.36,
//!   desktop-quality SE-21). No other client may lock, and none may unlock.
//! - **One lock at a time.** A lock asked for while another client's lock
//!   holds the session is told `finished` at once, without the compositor
//!   being asked. A lock asked for while the session stays locked by a lock
//!   whose client is gone is the compositor's to accept: the way a lock
//!   client started again takes over (the protocol's "secure way to recover
//!   the session").
//! - **`locked` only when the compositor says**: it calls
//!   [`SessionLocker::send_locked`] once a frame that shows no window was
//!   presented on every output (SE-20); this module never sends it.
//! - **Fail closed.** The session is unlocked by `unlock_and_destroy` of the
//!   lock that holds it, after `locked` was sent, and by nothing else. A
//!   lock destroyed without it -- by `destroy` before `locked`, or by its
//!   client's end -- leaves the session locked
//!   ([`SessionLockHandler::lock_abandoned`]). The protocol allows a
//!   `destroy` before `locked` to give up a lock attempt; once the
//!   compositor accepted it and began to hide the windows, this module
//!   reads it as an abandonment and keeps them hidden, as wlroots' users do.
//! - **A lock surface is configured at once** with its output's size in
//!   logical pixels, as the protocol asks, and its every commit is held to
//!   the configure it acknowledged: none before the first acknowledgement,
//!   never without a buffer, and always exactly the acknowledged size, as
//!   [`viewporter::surface_size`] measures every surface.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_manager_v1::{
    self, ExtSessionLockManagerV1,
};
use atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_surface_v1::{
    self, ExtSessionLockSurfaceV1,
};
use atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_v1::{
    self, ExtSessionLockV1,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::access::{Privilege, permits};
use crate::compositor::{
    BufferAssignment, IMPLEMENTATION, Role, buffer_size, give_role, with_inner,
};
use crate::geometry::{Buffer, Logical, Size};
use crate::locking::locked;
use crate::output::Output;
use crate::quota;
use crate::serial::{Serial, SerialCounter};
use crate::viewporter;

/// The version of `ext_session_lock_manager_v1` served.
pub const SESSION_LOCK_VERSION: u32 = 1;

/// Where the session stands, shared by the global and every lock.
#[derive(Debug, Default)]
struct Session {
    /// The lock that holds the session: accepted, its client alive, not
    /// yet unlocked.
    holder: Option<ExtSessionLockV1>,
    /// Whether the session is locked: from a lock's acceptance until the
    /// holder unlocks it. It outlives a holder that is gone.
    locked: bool,
}

/// The `ext_session_lock_manager_v1` global, and the session's lock.
#[derive(Debug)]
pub struct SessionLockState {
    global: GlobalId,
    serials: Arc<SerialCounter>,
    session: Arc<Mutex<Session>>,
}

impl SessionLockState {
    /// The global, made on `display` and seen by the lock role alone; lock
    /// surfaces' configures take their serials from `serials`, the
    /// compositor's one counter.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle, serials: Arc<SerialCounter>) -> Self
    where
        D: GlobalDispatch<ExtSessionLockManagerV1, ()> + 'static,
    {
        Self {
            global: display
                .create_global::<D, ExtSessionLockManagerV1, ()>(SESSION_LOCK_VERSION, ()),
            serials,
            session: Arc::default(),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// Whether the session is locked: the compositor shows no window and
    /// gives no window input while it is.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        locked(&self.session).locked
    }

    /// The lock that holds the session, while its client is alive.
    #[must_use]
    pub fn holder(&self) -> Option<SessionLocker> {
        let holder = locked(&self.session).holder.clone()?;
        let data = holder.data::<LockData>()?;
        Some(SessionLocker {
            lock: holder.clone(),
            inner: data.inner.clone(),
            session: self.session.clone(),
        })
    }

    /// The lock surfaces of the lock that holds the session, alive, oldest
    /// first: what the compositor shows while the session is locked.
    #[must_use]
    pub fn lock_surfaces(&self) -> Vec<LockSurface> {
        self.holder()
            .map_or_else(Vec::new, |holder| holder.surfaces())
    }
}

/// What the compositor is told by the session lock.
pub trait SessionLockHandler {
    /// The module's state.
    fn session_lock_state(&mut self) -> &mut SessionLockState;

    /// A client asked to lock the session, and no other client's lock
    /// holds it. The compositor answers with [`SessionLocker::accept`] --
    /// from then on it shows no window -- and later
    /// [`SessionLocker::send_locked`], or with [`SessionLocker::refuse`].
    fn lock_requested(&mut self, locker: SessionLocker);

    /// A lock surface was made, and sent its first configure.
    fn lock_surface_created(&mut self, surface: LockSurface) {
        let _ = surface;
    }

    /// The session was unlocked by the lock that held it.
    fn unlocked(&mut self);

    /// The lock that held the session was destroyed without unlocking it,
    /// or its client is gone: the session stays locked, and only another
    /// lock the compositor accepts may unlock it.
    fn lock_abandoned(&mut self) {}
}

/// What a lock is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Asked for, not yet answered.
    Requested,
    /// Accepted: the session is locked, `locked` not yet sent.
    Accepted,
    /// `locked` sent.
    Locked,
    /// `finished` sent: the lock is refused or replaced.
    Finished,
    /// Unlocked or destroyed by its client.
    Ended,
}

/// What a lock holds.
#[derive(Debug)]
struct LockInner {
    phase: Phase,
    /// Its lock surfaces, oldest first.
    surfaces: Vec<LockSurface>,
}

/// What an `ext_session_lock_v1` carries.
#[derive(Debug)]
pub struct LockData {
    inner: Arc<Mutex<LockInner>>,
    serials: Arc<SerialCounter>,
    session: Arc<Mutex<Session>>,
}

/// A lock, as the compositor holds it: a handle; a clone is the same lock.
#[derive(Debug, Clone)]
pub struct SessionLocker {
    lock: ExtSessionLockV1,
    inner: Arc<Mutex<LockInner>>,
    session: Arc<Mutex<Session>>,
}

impl PartialEq for SessionLocker {
    fn eq(&self, other: &Self) -> bool {
        self.lock == other.lock
    }
}

impl SessionLocker {
    /// Accepts the lock: the session is locked from now on, and this lock
    /// holds it. Only a lock not yet answered is accepted; and only while
    /// no other lock holds the session. A lock not yet answered that cannot
    /// be accepted is refused there and then -- told `finished` -- so that
    /// every lock is answered, whatever its handler does next.
    ///
    /// Returns whether it was accepted.
    #[must_use = "a lock not accepted does not hold the session"]
    pub fn accept(&self) -> bool {
        let mut inner = locked(&self.inner);
        if inner.phase != Phase::Requested {
            return false;
        }
        let mut session = locked(&self.session);
        // A lock whose client went before it was answered holds nothing.
        if session.holder.is_some() || !self.lock.is_alive() {
            drop(session);
            inner.phase = Phase::Finished;
            self.lock.finished();
            return false;
        }
        inner.phase = Phase::Accepted;
        session.holder = Some(self.lock.clone());
        session.locked = true;
        true
    }

    /// Refuses a lock not yet answered: it is told `finished`.
    pub fn refuse(&self) {
        let mut inner = locked(&self.inner);
        if inner.phase == Phase::Requested {
            inner.phase = Phase::Finished;
            self.lock.finished();
        }
    }

    /// Tells the lock the session is locked, once: what the compositor
    /// does once a frame that shows no window was presented on every
    /// output. Only an accepted lock that holds the session is told.
    ///
    /// Returns whether it was told.
    #[must_use = "a lock not told is not locked"]
    pub fn send_locked(&self) -> bool {
        let mut inner = locked(&self.inner);
        if inner.phase != Phase::Accepted || !self.is_active() {
            return false;
        }
        inner.phase = Phase::Locked;
        self.lock.locked();
        true
    }

    /// Whether this lock holds the session.
    #[must_use]
    pub fn is_active(&self) -> bool {
        locked(&self.session).holder.as_ref() == Some(&self.lock)
    }

    /// Its lock surfaces, alive, oldest first.
    #[must_use]
    pub fn surfaces(&self) -> Vec<LockSurface> {
        let mut inner = locked(&self.inner);
        inner.surfaces.retain(LockSurface::is_alive);
        inner.surfaces.clone()
    }
}

/// A lock surface's role state, held by its surface.
#[derive(Debug)]
pub(crate) struct LockRole {
    inner: Mutex<RoleInner>,
}

/// What [`LockRole`] guards.
#[derive(Debug)]
struct RoleInner {
    resource: Option<ExtSessionLockSurfaceV1>,
    output: Output,
    /// Configures sent and not yet acknowledged, oldest first.
    sent: VecDeque<(Serial, Size<Logical>)>,
    /// The size last acknowledged: what every commit must match.
    acknowledged: Option<Size<Logical>>,
    /// Whether the surface shows a buffer.
    mapped: bool,
    /// The size of the buffer it shows, in its own pixels: what a commit
    /// without a new buffer keeps.
    shown: Option<Size<Buffer>>,
}

/// What an `ext_session_lock_surface_v1` carries.
#[derive(Debug)]
pub struct LockSurfaceData {
    role: Arc<LockRole>,
}

/// A lock surface, as the compositor holds it: a handle; a clone is the
/// same surface.
#[derive(Debug, Clone)]
pub struct LockSurface {
    surface: WlSurface,
    role: Arc<LockRole>,
    serials: Arc<SerialCounter>,
}

impl PartialEq for LockSurface {
    fn eq(&self, other: &Self) -> bool {
        self.surface == other.surface
    }
}

impl LockSurface {
    /// Its surface.
    #[must_use]
    pub fn wl_surface(&self) -> &WlSurface {
        &self.surface
    }

    /// The output it covers.
    #[must_use]
    pub fn output(&self) -> Output {
        locked(&self.role.inner).output.clone()
    }

    /// Whether it shows a buffer.
    #[must_use]
    pub fn is_mapped(&self) -> bool {
        locked(&self.role.inner).mapped
    }

    /// The size the client last acknowledged.
    #[must_use]
    pub fn acknowledged(&self) -> Option<Size<Logical>> {
        locked(&self.role.inner).acknowledged
    }

    /// Whether its surface and role object still live.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        crate::compositor::is_alive(&self.surface) && locked(&self.role.inner).resource.is_some()
    }

    /// Sends a configure of `size`, in logical pixels, and returns its
    /// serial; the oldest unanswered configure is forgotten past
    /// [`quota::PENDING_CONFIGURES`]. `None` once the role object is gone.
    #[must_use]
    pub fn send_configure(&self, size: Size<Logical>) -> Option<Serial> {
        configure(&self.role, &self.serials, size)
    }
}

/// A configure of `size` sent to the lock surface of `role`.
fn configure(role: &LockRole, serials: &SerialCounter, size: Size<Logical>) -> Option<Serial> {
    let mut inner = locked(&role.inner);
    let resource = inner.resource.clone()?;
    let serial = serials.next_serial();
    let width = u32::try_from(size.width).unwrap_or(0);
    let height = u32::try_from(size.height).unwrap_or(0);
    resource.configure(serial.into(), width, height);
    inner.sent.push_back((serial, size));
    if inner.sent.len() > quota::PENDING_CONFIGURES {
        inner.sent.pop_front();
    }
    Some(serial)
}

/// What the session lock checks before a surface's commit: none before
/// the first acknowledgement, never without a buffer, and the
/// acknowledged size exactly. Returns whether the commit goes ahead; where
/// it does not, the client was told why.
pub(crate) fn pre_commit(surface: &WlSurface) -> bool {
    let Some((role, pending, applied)) = with_inner(surface, |inner| {
        let role = inner.lock.clone()?;
        Some((role, inner.pending.clone(), inner.buffer_applied))
    })
    .flatten() else {
        return true;
    };
    let mut inner = locked(&role.inner);
    let Some(resource) = inner.resource.clone() else {
        // Its role object is gone: the surface is no longer shown, and its
        // commits are nobody's concern.
        return true;
    };
    let Some(acknowledged) = inner.acknowledged else {
        resource.post_error(
            ext_session_lock_surface_v1::Error::CommitBeforeFirstAck,
            "a lock surface was committed before its first configure was acknowledged",
        );
        return false;
    };
    // The buffer the commit leaves the surface showing, in its own pixels.
    let buffer = match &pending.buffer {
        Some(BufferAssignment::New(held)) => buffer_size(held.buffer()),
        None if applied => inner.shown,
        Some(BufferAssignment::Removed) | None => None,
    };
    // Measured by the one rule every role is measured by: the viewport's
    // destination, its source, or the buffer at its scale and transform.
    let Some(size) = viewporter::surface_size(&pending, buffer) else {
        resource.post_error(
            ext_session_lock_surface_v1::Error::NullBuffer,
            "a lock surface is always committed with a buffer",
        );
        return false;
    };
    if size != acknowledged {
        resource.post_error(
            ext_session_lock_surface_v1::Error::DimensionsMismatch,
            format!(
                "a lock surface of {}x{} was committed where {}x{} was acknowledged",
                size.width, size.height, acknowledged.width, acknowledged.height
            ),
        );
        return false;
    }
    inner.shown = buffer;
    inner.mapped = true;
    true
}

impl<D> GlobalDispatch<ExtSessionLockManagerV1, (), D> for SessionLockState
where
    D: GlobalDispatch<ExtSessionLockManagerV1, ()>
        + Dispatch<ExtSessionLockManagerV1, ()>
        + Make<ExtSessionLockManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ExtSessionLockManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }

    fn can_view(client: Client, _global_data: &()) -> bool {
        permits(&client, Privilege::SessionLock)
    }
}

impl<D> Dispatch<ExtSessionLockManagerV1, (), D> for SessionLockState
where
    D: Dispatch<ExtSessionLockManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ExtSessionLockManagerV1,
        request: ext_session_lock_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The manager's destructor leaves its locks as they are.
            ext_session_lock_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<ExtSessionLockManagerV1, (), D> for SessionLockState
where
    D: Dispatch<ExtSessionLockV1, LockData>
        + Make<ExtSessionLockV1, LockData>
        + SessionLockHandler
        + 'static,
{
    fn make(
        state: &mut D,
        _client: &Client,
        _manager: &ExtSessionLockManagerV1,
        making: ext_session_lock_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let ext_session_lock_manager_v1::Making::Lock { id } = making;
        let module = state.session_lock_state();
        let inner = Arc::new(Mutex::new(LockInner {
            phase: Phase::Requested,
            surfaces: Vec::new(),
        }));
        let session = module.session.clone();
        let (lock, taken) = data_init.init(
            id,
            LockData {
                inner: inner.clone(),
                serials: module.serials.clone(),
                session: session.clone(),
            },
        );
        let locker = SessionLocker {
            lock,
            inner,
            session,
        };
        let held = locked(&locker.session).holder.is_some();
        if held {
            // One lock at a time: another client's lock holds the
            // session, and only it may unlock it.
            locker.refuse();
        } else {
            state.lock_requested(locker);
        }
        taken
    }
}

impl<D> Dispatch<ExtSessionLockV1, LockData, D> for SessionLockState
where
    D: Dispatch<ExtSessionLockV1, LockData> + SessionLockHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        lock: &ExtSessionLockV1,
        request: ext_session_lock_v1::Request,
        data: &LockData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            ext_session_lock_v1::Request::UnlockAndDestroy => {
                let mut inner = locked(&data.inner);
                if inner.phase != Phase::Locked {
                    drop(inner);
                    lock.post_error(
                        ext_session_lock_v1::Error::InvalidUnlock,
                        "the session is unlocked only by a lock that was told it is locked",
                    );
                    return;
                }
                inner.phase = Phase::Ended;
                drop(inner);
                // Only the lock that holds the session is told `locked`,
                // and it holds it until it ends.
                let mut session = locked(&data.session);
                session.holder = None;
                session.locked = false;
                drop(session);
                state.unlocked();
            }
            ext_session_lock_v1::Request::Destroy => {
                let mut inner = locked(&data.inner);
                if inner.phase == Phase::Locked {
                    drop(inner);
                    lock.post_error(
                        ext_session_lock_v1::Error::InvalidDestroy,
                        "a lock told the session is locked is ended by unlock_and_destroy",
                    );
                    return;
                }
                inner.phase = Phase::Ended;
            }
        }
    }

    fn destroyed(state: &mut D, _client: ClientId, lock: &ExtSessionLockV1, data: &LockData) {
        let mut session = locked(&data.session);
        if session.holder.as_ref() == Some(lock) {
            // Destroyed, or its client gone, without an unlock: the session
            // stays locked.
            session.holder = None;
            drop(session);
            state.lock_abandoned();
        }
    }
}

impl<D> Make<ExtSessionLockV1, LockData, D> for SessionLockState
where
    D: Dispatch<ExtSessionLockSurfaceV1, LockSurfaceData> + SessionLockHandler + 'static,
{
    fn make(
        state: &mut D,
        _client: &Client,
        lock: &ExtSessionLockV1,
        making: ext_session_lock_v1::Making,
        data: &LockData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let ext_session_lock_v1::Making::GetLockSurface {
            id,
            surface,
            output,
        } = making;
        // Every wl_output of the display is one of this crate's outputs.
        // One that is not is the compositor's own fault, and the client is
        // ended for it with `wl_display`'s implementation error rather than
        // the new object made without its data.
        let Some(output) = output.data::<Output>().cloned() else {
            return data_init.refuse_on_display(
                id,
                IMPLEMENTATION,
                "the wl_output is none of this compositor's outputs",
            );
        };
        let (taken, created) = lock_surface(lock, data, (id, &surface, output), data_init);
        if let Some(created) = created {
            state.lock_surface_created(created);
        }
        taken
    }
}

/// `ext_session_lock_v1.get_lock_surface`: `surface` made the lock surface
/// of `output`, and sent its first configure; with the receipt of the new
/// object taken, and no lock surface where the request was refused, the
/// client told why on the lock.
fn lock_surface<D>(
    lock: &ExtSessionLockV1,
    data: &LockData,
    (id, surface, output): (New<ExtSessionLockSurfaceV1>, &WlSurface, Output),
    data_init: &mut DataInit<'_, D>,
) -> (Taken, Option<LockSurface>)
where
    D: Dispatch<ExtSessionLockSurfaceV1, LockSurfaceData> + 'static,
{
    let constructed = with_inner(surface, |inner| {
        inner.buffer_applied || inner.pending.buffer.is_some() || inner.cached.is_some()
    })
    .unwrap_or(false);
    if constructed {
        let taken = data_init.refuse_on(
            id,
            &lock.id(),
            ext_session_lock_v1::Error::AlreadyConstructed,
            "a lock surface's wl_surface must have no buffer attached or committed",
        );
        return (taken, None);
    }
    let mut inner = locked(&data.inner);
    inner.surfaces.retain(LockSurface::is_alive);
    if inner.surfaces.iter().any(|held| held.output() == output) {
        drop(inner);
        let taken = data_init.refuse_on(
            id,
            &lock.id(),
            ext_session_lock_v1::Error::DuplicateOutput,
            "the output already has a lock surface",
        );
        return (taken, None);
    }
    if give_role(surface, Role::LockSurface).is_err() {
        drop(inner);
        let taken = data_init.refuse_on(
            id,
            &lock.id(),
            ext_session_lock_v1::Error::Role,
            "the surface already has a role",
        );
        return (taken, None);
    }
    let role = Arc::new(LockRole {
        inner: Mutex::new(RoleInner {
            resource: None,
            output: output.clone(),
            sent: VecDeque::new(),
            acknowledged: None,
            mapped: false,
            shown: None,
        }),
    });
    let (resource, taken) = data_init.init(id, LockSurfaceData { role: role.clone() });
    locked(&role.inner).resource = Some(resource);
    with_inner(surface, |held| held.lock = Some(role.clone()));
    let created = LockSurface {
        surface: surface.clone(),
        role,
        serials: data.serials.clone(),
    };
    let _serial = created.send_configure(output.state().logical_size());
    inner.surfaces.push(created.clone());
    (taken, Some(created))
}

impl<D> Dispatch<ExtSessionLockSurfaceV1, LockSurfaceData, D> for SessionLockState
where
    D: Dispatch<ExtSessionLockSurfaceV1, LockSurfaceData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        resource: &ExtSessionLockSurfaceV1,
        request: ext_session_lock_surface_v1::Request,
        data: &LockSurfaceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        if let ext_session_lock_surface_v1::Request::AckConfigure { serial } = request {
            let serial = Serial::from(serial);
            let mut inner = locked(&data.role.inner);
            if let Some(at) = inner.sent.iter().position(|(held, _)| *held == serial) {
                let acknowledged = inner.sent.drain(..=at).next_back().map(|(_, size)| size);
                inner.acknowledged = acknowledged;
            } else {
                drop(inner);
                resource.post_error(
                    ext_session_lock_surface_v1::Error::InvalidSerial,
                    format!(
                        "no configure awaits an answer with the serial {}",
                        u32::from(serial)
                    ),
                );
            }
        }
        // Destroy: the destructor unmaps the surface.
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        _resource: &ExtSessionLockSurfaceV1,
        data: &LockSurfaceData,
    ) {
        let mut inner = locked(&data.role.inner);
        inner.resource = None;
        inner.mapped = false;
    }
}

/// Delegates ext-session-lock-v1's interfaces to [`SessionLockState`] for
/// the compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_session_lock {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_manager_v1::ExtSessionLockManagerV1: ()] => $crate::session_lock::SessionLockState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_manager_v1::ExtSessionLockManagerV1: ()] => $crate::session_lock::SessionLockState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_manager_v1::ExtSessionLockManagerV1: ()] => $crate::session_lock::SessionLockState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_v1::ExtSessionLockV1: $crate::session_lock::LockData] => $crate::session_lock::SessionLockState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_v1::ExtSessionLockV1: $crate::session_lock::LockData] => $crate::session_lock::SessionLockState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::ext_session_lock::server::ext_session_lock_surface_v1::ExtSessionLockSurfaceV1: $crate::session_lock::LockSurfaceData] => $crate::session_lock::SessionLockState);
    };
}

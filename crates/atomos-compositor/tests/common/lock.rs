// SPDX-License-Identifier: GPL-3.0-or-later

//! The lock client of the session lock's tests (`ext_session_lock_v1`): a
//! client of the lock's role that locks the session, shows its lock
//! surface and unlocks it again.

use atomos_compositor::session::Screen;
use atomos_wayland_protocols::ext_session_lock::client::ext_session_lock_v1::ExtSessionLockV1;
use atomos_wayland_protocols::role::ShellRole;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::protocol::{wl_keyboard, wl_pointer, wl_seat};

use super::world::{Guest, World};

/// The lock surface's colour, ARGB: blue.
const BLUE: u32 = 0xff00_00ff;

/// The lock client: its connection, its seat's objects, and its lock.
pub(crate) struct Locker {
    /// Its connection.
    pub(crate) guest: Guest,
    /// Its seat, keyboard and pointer, kept bound.
    pub(crate) seat: (
        wl_seat::WlSeat,
        wl_keyboard::WlKeyboard,
        wl_pointer::WlPointer,
    ),
    /// Its lock.
    pub(crate) lock: ExtSessionLockV1,
}

/// A lock client, its seat bound, that asked to lock the session; waits
/// until the session is locked.
pub(crate) fn lock_client<S: Screen>(world: &mut World<S>) -> Locker {
    lock_client_at(world, 9)
}

/// A lock client as [`lock_client`] makes one, its seat bound at
/// `version`.
pub(crate) fn lock_client_at<S: Screen>(world: &mut World<S>, version: u32) -> Locker {
    let mut guest = world.shell(ShellRole::Lock);
    let (seat, lock) = world.as_guest(&mut guest, |world| {
        let seat = world.seat_at(version);
        world.told.take_heard();
        let lock = world.lock();
        world.until_session(|session| session.desktop().is_locked(), "the lock accepted");
        (seat, lock)
    });
    Locker { guest, seat, lock }
}

/// A lock surface of `locker`'s lock shown in blue, once the lock was told
/// `locked`.
pub(crate) fn lock_screen<S: Screen>(world: &mut World<S>, locker: &mut Locker) -> WlSurface {
    let lock = locker.lock.clone();
    world.as_guest(&mut locker.guest, |world| {
        let surface = world.lock_surface(&lock, BLUE);
        world.until(|told| told.lock == ["locked"], "the lock told locked");
        surface
    })
}

/// The session unlocked by `locker`'s lock; waits until it is.
pub(crate) fn unlock<S: Screen>(world: &mut World<S>, locker: &mut Locker) {
    let lock = locker.lock.clone();
    world.as_guest(&mut locker.guest, |world| {
        lock.unlock_and_destroy();
        world.until_session(|session| !session.desktop().is_locked(), "the unlock");
    });
}

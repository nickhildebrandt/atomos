// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `atomos_keys_v1`: each key of a `wl_keyboard` told as the compositor
//! resolved it -- its keysym, the modifiers in effect and consumed, the
//! text it types after the compositor's composer, and the composition
//! pending -- immediately before the `wl_keyboard.key` event of the same
//! key, as `zwp_input_timestamps_v1` sends its timestamps. Written for
//! atomos; Smithay has no such protocol.
//!
//! The compositor resolves and composes; this module only sends what it is
//! told, with each key the seat sends ([`SeatState::key`]), to the
//! `atomos_keyboard_v1` of each `wl_keyboard` it sends the key to. A
//! `wl_keyboard` has one `atomos_keyboard_v1` at most (the protocol's
//! `keyboard_taken`), so a client holds no more of them than of its
//! keyboards ([`crate::quota::SEAT_OBJECTS`]); one whose `wl_keyboard` is
//! released is forgotten with it and told nothing more.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::{
    self, AtomosKeyboardV1, Handling, Modifier,
};
use atomos_wayland_protocols::atomos_keys::server::atomos_keys_v1::{self, AtomosKeysV1};
use atomos_wayland_protocols::wayland::server::wl_keyboard::WlKeyboard;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use super::{Inner, SeatState};
use crate::locking::locked;

/// The version of `atomos_keys_v1` and `atomos_keyboard_v1` served.
pub const KEYS_VERSION: u32 = 1;

/// What a key means, as the compositor resolved it: the arguments of
/// `atomos_keyboard_v1.key` but the key's code, and the composition the
/// key left pending where it changed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedKey {
    /// The keysym the key gives in the layout in effect, or 0.
    pub keysym: u32,
    /// The keysym shortcuts are matched by.
    pub latin_keysym: u32,
    /// The modifiers in effect.
    pub modifiers: Modifier,
    /// Those of them the key's translation used.
    pub consumed: Modifier,
    /// Whether the client acts on the key, or the composer took it.
    pub handling: Handling,
    /// What the key types, or empty.
    pub text: String,
    /// The composition pending after the key, where the key changed it:
    /// told before the key.
    pub composing: Option<String>,
}

/// What an `atomos_keys_v1` instance, and the global, carries: the seat
/// whose keyboards it resolves keys of.
#[derive(Debug)]
pub struct KeysData {
    inner: Arc<Mutex<Inner>>,
}

/// What an `atomos_keyboard_v1` carries: the `wl_keyboard` whose keys it
/// tells, and the seat that tells them.
#[derive(Debug)]
pub struct ResolvingData {
    keyboard: WlKeyboard,
    inner: Arc<Mutex<Inner>>,
}

/// A string as the wire carries it: one with a NUL -- which neither a
/// compose table's nor XKB's text holds -- told as empty.
fn wire(text: &str) -> WireString {
    WireString::new(text).unwrap_or_default()
}

impl SeatState {
    /// Serves `atomos_keys_v1` on `display`, to every client: a client
    /// learns of no key but its own, as by `wl_keyboard`.
    #[must_use]
    pub fn serve_keys<D>(&self, display: &DisplayHandle) -> GlobalId
    where
        D: GlobalDispatch<AtomosKeysV1, KeysData> + 'static,
    {
        display.create_global::<D, AtomosKeysV1, KeysData>(
            KEYS_VERSION,
            KeysData {
                inner: Arc::clone(&self.inner),
            },
        )
    }

    /// The composition pending changed without a key: `text` told to the
    /// client with the focus, on each of its keyboards that resolves keys.
    pub fn set_composing(&self, text: &str) {
        let inner = locked(&self.inner);
        let Some(client) = super::keyboard::focused_client(&inner) else {
            return;
        };
        for resolving in super::of_client(&inner.keyboards, &client)
            .filter_map(|keyboard| resolving_of(&inner, keyboard))
        {
            resolving.composing(wire(text));
        }
    }
}

/// The `atomos_keyboard_v1` of `keyboard`, where it has one.
fn resolving_of<'a>(inner: &'a Inner, keyboard: &WlKeyboard) -> Option<&'a AtomosKeyboardV1> {
    inner.resolving.iter().find(|resolving| {
        resolving
            .data::<ResolvingData>()
            .is_some_and(|data| data.keyboard == *keyboard)
    })
}

/// `resolved`, the key `key`'s meaning, told to the `atomos_keyboard_v1` of
/// `keyboard` where it has one: the composition first, where the key
/// changed it, then the key; what the seat does before it sends the key's
/// `wl_keyboard.key`.
pub(super) fn tell(inner: &Inner, keyboard: &WlKeyboard, key: u32, resolved: &ResolvedKey) {
    let Some(resolving) = resolving_of(inner, keyboard) else {
        return;
    };
    if let Some(composing) = &resolved.composing {
        resolving.composing(wire(composing));
    }
    resolving.key(
        key,
        resolved.keysym,
        resolved.latin_keysym,
        resolved.modifiers,
        resolved.consumed,
        resolved.handling,
        wire(&resolved.text),
    );
}

/// Forgets the `atomos_keyboard_v1` of `keyboard`, released: it is told
/// nothing more.
pub(super) fn forget(inner: &mut Inner, keyboard: &WlKeyboard) {
    inner.resolving.retain(|resolving| {
        resolving
            .data::<ResolvingData>()
            .is_some_and(|data| data.keyboard != *keyboard)
    });
}

impl<D> GlobalDispatch<AtomosKeysV1, KeysData, D> for SeatState
where
    D: GlobalDispatch<AtomosKeysV1, KeysData>
        + Dispatch<AtomosKeysV1, KeysData>
        + Make<AtomosKeysV1, KeysData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<AtomosKeysV1>,
        global_data: &KeysData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(
                resource,
                KeysData {
                    inner: Arc::clone(&global_data.inner),
                },
            )
            .1
    }
}

impl<D> Dispatch<AtomosKeysV1, KeysData, D> for SeatState
where
    D: Dispatch<AtomosKeysV1, KeysData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _keys: &AtomosKeysV1,
        request: atomos_keys_v1::Request,
        _data: &KeysData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The destructor: the keyboards made stay.
            atomos_keys_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<AtomosKeysV1, KeysData, D> for SeatState
where
    D: Dispatch<AtomosKeyboardV1, ResolvingData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        keys: &AtomosKeysV1,
        making: atomos_keys_v1::Making,
        data: &KeysData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let atomos_keys_v1::Making::GetKeyboard { id, keyboard } = making;
        let mut inner = locked(&data.inner);
        if resolving_of(&inner, &keyboard).is_some() {
            return data_init.refuse_on(
                id,
                &keys.id(),
                atomos_keys_v1::Error::KeyboardTaken,
                "the keyboard's keys are resolved for it already",
            );
        }
        let (resolving, taken) = data_init.init(
            id,
            ResolvingData {
                keyboard,
                inner: Arc::clone(&data.inner),
            },
        );
        inner.resolving.push(resolving);
        taken
    }
}

impl<D> Dispatch<AtomosKeyboardV1, ResolvingData, D> for SeatState
where
    D: Dispatch<AtomosKeyboardV1, ResolvingData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _resolving: &AtomosKeyboardV1,
        _request: atomos_keyboard_v1::Request,
        _data: &ResolvingData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Destroy, the one request: the destructor forgets the instance.
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        resolving: &AtomosKeyboardV1,
        data: &ResolvingData,
    ) {
        // Where its keyboard went first, `forget` forgot it with it.
        locked(&data.inner)
            .resolving
            .retain(|held| held.id() != resolving.id());
    }
}

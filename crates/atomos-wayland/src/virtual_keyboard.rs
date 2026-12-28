// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `zwp_virtual_keyboard_manager_v1` and `zwp_virtual_keyboard_v1`: keys
//! typed by a program rather than a person (decision 0222). The input
//! method makes one: a key it holds the keyboard for and does not turn into
//! text -- an arrow, a shortcut, a key of a field it composes nothing in --
//! it types back through it, to the field's client.
//!
//! **Only the seat's keymap is taken.** A virtual keyboard names its keymap
//! by a file; a client reads keys by the keymap it was handed, so a key of
//! another keymap would mean another key there, or the compositor would
//! have to compile the program's keymap -- XKB's parser, in C, on a
//! program's input -- and hand it to every client. The input methods atomos
//! serves hand back the keymap their keyboard grab was handed
//! (`zwp_input_method_keyboard_grab_v2.keymap`), the seat's own; this module
//! takes a keymap only where it is that one, byte for byte
//! ([`crate::seat::KeymapFile::is_held_by`]), read and never compiled. A
//! keyboard whose keymap is another's types nothing, and the compositor is
//! told once ([`VirtualKeyboardHandler::keymap_refused`]). A key before any
//! keymap is the protocol's `no_keymap` error.
//!
//! **The global is the compositor's to show**, as the input method's is
//! ([`crate::input_method`]): a virtual keyboard types into whatever field
//! has the focus.
//!
//! **What a keyboard holds when it can type no release of it is let go**:
//! the keys it pressed and never released are handed to the compositor
//! ([`VirtualKeyboardHandler::virtual_keys_let_go`]), which releases them,
//! as the keyboard goes -- so that an input method that ends mid-key leaves
//! no key held -- and as it names a keymap other than the seat's, by which
//! it types nothing, a release no more than a press. And
//! only what a keyboard holds is released: fcitx5 types back the release of
//! each key it composed with, whose press it kept, and a field is never
//! handed a key going up that it never saw go down. A code above the
//! kernel's last ([`KEY_MAX`]) is no key, and types nothing.

use std::fs::File;
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_manager_v1::{
    self, ZwpVirtualKeyboardManagerV1,
};
use atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_v1::{
    self, ZwpVirtualKeyboardV1,
};
use atomos_wayland_protocols::wayland::server::wl_keyboard::{KeyState, KeymapFormat};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::exhausted;
use crate::input_method::Filter;
use crate::locking::locked;
use crate::quota;
use crate::seat::{KeymapFile, Modifiers};

/// The version of the virtual keyboard's interfaces served: 1, the only
/// one.
pub const VIRTUAL_KEYBOARD_VERSION: u32 = 1;

/// The kernel's last key code, `KEY_MAX` of `<linux/input-event-codes.h>`:
/// a virtual keyboard types no key above it.
pub const KEY_MAX: u32 = 0x2ff;

/// What the compositor is told by this module.
pub trait VirtualKeyboardHandler {
    /// The key `key` -- the kernel's code -- pressed or released at `time`,
    /// in milliseconds, on a virtual keyboard of the seat's keymap.
    fn virtual_key(&mut self, time: u32, key: u32, pressed: bool);

    /// The modifiers and layout a virtual keyboard of the seat's keymap
    /// says are in effect.
    fn virtual_modifiers(&mut self, modifiers: Modifiers);

    /// A virtual keyboard named a keymap that is not the seat's: it types
    /// nothing until it names the seat's.
    fn keymap_refused(&mut self);

    /// A virtual keyboard let go of `held`, its keys pressed and not
    /// released: it went, or named a keymap other than the seat's, by
    /// which it can type no release of them.
    fn virtual_keys_let_go(&mut self, held: Vec<u32>);
}

/// The `zwp_virtual_keyboard_manager_v1` global.
#[derive(Debug)]
pub struct VirtualKeyboardManagerState {
    global: GlobalId,
}

/// What the global and a manager carry: the seat's keymap, the virtual
/// keyboards made, and who sees the global.
pub struct VirtualKeyboardGlobalData {
    keymap: Arc<KeymapFile>,
    keyboards: Arc<Mutex<Vec<ZwpVirtualKeyboardV1>>>,
    filter: Filter,
}

impl std::fmt::Debug for VirtualKeyboardGlobalData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VirtualKeyboardGlobalData")
            .finish_non_exhaustive()
    }
}

/// What a manager carries: the same, the filter left with the global.
#[derive(Debug)]
pub struct VirtualKeyboardManagerData {
    keymap: Arc<KeymapFile>,
    keyboards: Arc<Mutex<Vec<ZwpVirtualKeyboardV1>>>,
}

/// Which keymap a virtual keyboard named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keymap {
    /// None yet.
    Unnamed,
    /// The seat's.
    Seat,
    /// Another's, which types nothing.
    Foreign,
}

/// A virtual keyboard's state: its keymap, and the keys it holds.
#[derive(Debug)]
struct Instance {
    keymap: Keymap,
    held: Vec<u32>,
}

/// What a `zwp_virtual_keyboard_v1` carries.
#[derive(Debug)]
pub struct VirtualKeyboardData {
    seat_keymap: Arc<KeymapFile>,
    keyboards: Arc<Mutex<Vec<ZwpVirtualKeyboardV1>>>,
    instance: Mutex<Instance>,
}

impl VirtualKeyboardManagerState {
    /// The global, made on `display`, seen only by the clients `filter`
    /// lets see it; a keyboard's keymap is held to `keymap`, the seat's.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle, keymap: Arc<KeymapFile>, filter: Filter) -> Self
    where
        D: GlobalDispatch<ZwpVirtualKeyboardManagerV1, VirtualKeyboardGlobalData> + 'static,
    {
        let global = display
            .create_global::<D, ZwpVirtualKeyboardManagerV1, VirtualKeyboardGlobalData>(
                VIRTUAL_KEYBOARD_VERSION,
                VirtualKeyboardGlobalData {
                    keymap,
                    keyboards: Arc::new(Mutex::new(Vec::new())),
                    filter,
                },
            );
        Self { global }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }
}

/// Which keymap a keyboard names by `file` of `size` bytes in `format`:
/// the seat's, where it is that one byte for byte.
fn named(seat: &KeymapFile, format: u32, file: &File, size: u32) -> Keymap {
    if format == u32::from(KeymapFormat::XkbV1) && seat.is_held_by(file, size) {
        Keymap::Seat
    } else {
        Keymap::Foreign
    }
}

impl<D> GlobalDispatch<ZwpVirtualKeyboardManagerV1, VirtualKeyboardGlobalData, D>
    for VirtualKeyboardManagerState
where
    D: GlobalDispatch<ZwpVirtualKeyboardManagerV1, VirtualKeyboardGlobalData>
        + Dispatch<ZwpVirtualKeyboardManagerV1, VirtualKeyboardManagerData>
        + Make<ZwpVirtualKeyboardManagerV1, VirtualKeyboardManagerData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpVirtualKeyboardManagerV1>,
        global_data: &VirtualKeyboardGlobalData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(
                resource,
                VirtualKeyboardManagerData {
                    keymap: Arc::clone(&global_data.keymap),
                    keyboards: Arc::clone(&global_data.keyboards),
                },
            )
            .1
    }

    fn can_view(client: Client, global_data: &VirtualKeyboardGlobalData) -> bool {
        (global_data.filter)(&client)
    }
}

impl<D> Dispatch<ZwpVirtualKeyboardManagerV1, VirtualKeyboardManagerData, D>
    for VirtualKeyboardManagerState
where
    D: Dispatch<ZwpVirtualKeyboardManagerV1, VirtualKeyboardManagerData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ZwpVirtualKeyboardManagerV1,
        request: zwp_virtual_keyboard_manager_v1::Request,
        _data: &VirtualKeyboardManagerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // The protocol's one request makes a keyboard: none is left here.
        match request {}
    }
}

impl<D> Make<ZwpVirtualKeyboardManagerV1, VirtualKeyboardManagerData, D>
    for VirtualKeyboardManagerState
where
    D: Dispatch<ZwpVirtualKeyboardV1, VirtualKeyboardData> + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _manager: &ZwpVirtualKeyboardManagerV1,
        making: zwp_virtual_keyboard_manager_v1::Making,
        data: &VirtualKeyboardManagerData,
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let zwp_virtual_keyboard_manager_v1::Making::CreateVirtualKeyboard { id, .. } = making;
        let (keyboard, taken) = data_init.init(
            id,
            VirtualKeyboardData {
                seat_keymap: Arc::clone(&data.keymap),
                keyboards: Arc::clone(&data.keyboards),
                instance: Mutex::new(Instance {
                    keymap: Keymap::Unnamed,
                    held: Vec::new(),
                }),
            },
        );
        let mut keyboards = locked(&data.keyboards);
        let made = keyboards
            .iter()
            .filter(|held| held.client().is_some_and(|its| its.id() == client.id()))
            .count();
        if made >= quota::VIRTUAL_KEYBOARDS {
            drop(keyboards);
            exhausted(
                client,
                handle,
                &format!(
                    "a client may make {} virtual keyboards",
                    quota::VIRTUAL_KEYBOARDS
                ),
            );
            return taken;
        }
        keyboards.push(keyboard);
        taken
    }
}

impl<D> Dispatch<ZwpVirtualKeyboardV1, VirtualKeyboardData, D> for VirtualKeyboardManagerState
where
    D: Dispatch<ZwpVirtualKeyboardV1, VirtualKeyboardData> + VirtualKeyboardHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        keyboard: &ZwpVirtualKeyboardV1,
        request: zwp_virtual_keyboard_v1::Request,
        data: &VirtualKeyboardData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let mut instance = locked(&data.instance);
        match request {
            zwp_virtual_keyboard_v1::Request::Keymap { format, fd, size } => {
                // Read once, and closed with its count as it goes.
                let file = fd.map(File::from);
                let keymap = named(&data.seat_keymap, format, file.get(), size);
                drop(file);
                let refused = keymap == Keymap::Foreign && instance.keymap != Keymap::Foreign;
                instance.keymap = keymap;
                // A keymap that is not the seat's types nothing, the release
                // of a key held no more than a press: what it held is let go.
                let let_go = if keymap == Keymap::Seat {
                    Vec::new()
                } else {
                    std::mem::take(&mut instance.held)
                };
                drop(instance);
                if !let_go.is_empty() {
                    state.virtual_keys_let_go(let_go);
                }
                if refused {
                    state.keymap_refused();
                }
            }
            zwp_virtual_keyboard_v1::Request::Key {
                time,
                key,
                state: pressed,
            } => {
                let pressed = pressed == u32::from(KeyState::Pressed);
                match instance.keymap {
                    Keymap::Unnamed => keyboard.post_error(
                        zwp_virtual_keyboard_v1::Error::NoKeymap,
                        "a virtual keyboard typed a key before it named a keymap",
                    ),
                    Keymap::Foreign => {}
                    // A code above the kernel's last is no key: held, the
                    // codes would grow the seat's array of pressed keys
                    // past what one message carries.
                    Keymap::Seat if key > KEY_MAX => {}
                    Keymap::Seat => {
                        if pressed {
                            if !instance.held.contains(&key) {
                                instance.held.push(key);
                            }
                        } else if let Some(at) = instance.held.iter().position(|held| *held == key)
                        {
                            instance.held.swap_remove(at);
                        } else {
                            // A release whose press it never typed: the
                            // field never saw that key go down.
                            return;
                        }
                        drop(instance);
                        state.virtual_key(time, key, pressed);
                    }
                }
            }
            zwp_virtual_keyboard_v1::Request::Modifiers {
                mods_depressed,
                mods_latched,
                mods_locked,
                group,
            } => match instance.keymap {
                Keymap::Unnamed => keyboard.post_error(
                    zwp_virtual_keyboard_v1::Error::NoKeymap,
                    "a virtual keyboard set modifiers before it named a keymap",
                ),
                Keymap::Foreign => {}
                Keymap::Seat => {
                    drop(instance);
                    state.virtual_modifiers(Modifiers {
                        depressed: mods_depressed,
                        latched: mods_latched,
                        locked: mods_locked,
                        group,
                    });
                }
            },
            // The destructor: what it held is let go below.
            zwp_virtual_keyboard_v1::Request::Destroy => {}
        }
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        keyboard: &ZwpVirtualKeyboardV1,
        data: &VirtualKeyboardData,
    ) {
        locked(&data.keyboards).retain(|held| held.id() != keyboard.id());
        let held = std::mem::take(&mut locked(&data.instance).held);
        state.virtual_keys_let_go(held);
    }
}

/// Delegates the virtual keyboard's interfaces to
/// [`VirtualKeyboardManagerState`] for the compositor's state type
/// `$state`.
#[macro_export]
macro_rules! delegate_virtual_keyboard {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1: $crate::virtual_keyboard::VirtualKeyboardGlobalData] => $crate::virtual_keyboard::VirtualKeyboardManagerState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1: $crate::virtual_keyboard::VirtualKeyboardManagerData] => $crate::virtual_keyboard::VirtualKeyboardManagerState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1: $crate::virtual_keyboard::VirtualKeyboardManagerData] => $crate::virtual_keyboard::VirtualKeyboardManagerState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::virtual_keyboard::server::zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1: $crate::virtual_keyboard::VirtualKeyboardData] => $crate::virtual_keyboard::VirtualKeyboardManagerState);
    };
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::VirtualKeyboardGlobalData;
    use crate::seat::KeymapFile;

    #[test]
    fn the_global_s_data_is_shown_without_its_filter_or_keymap() {
        let data = VirtualKeyboardGlobalData {
            keymap: Arc::new(KeymapFile::new("xkb_keymap { };").expect("a keymap's file")),
            keyboards: Arc::new(Mutex::new(Vec::new())),
            filter: Box::new(|_| false),
        };
        assert_eq!(format!("{data:?}"), "VirtualKeyboardGlobalData { .. }");
    }
}

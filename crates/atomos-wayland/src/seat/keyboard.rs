// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; rewritten for atomos as decision 0112 records.

//! `wl_keyboard`: the keymap every client reads keys by, how keys repeat,
//! and the keys and modifiers sent to the client whose surface has the
//! keyboard's focus.

use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt as _;
use std::sync::{Arc, Mutex};

use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_wayland_protocols::wayland::server::wl_keyboard::{
    self, KeyState, KeymapFormat, WlKeyboard,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::backend::ClientId;
use wayland_server::{Client, DataInit, Dispatch, DisplayHandle, Resource};

use super::{Inner, SeatState, of_client};
use crate::locking::locked;
use crate::quota;
use crate::serial::{Serial, SerialCounter};

/// The keymap clients read keys by: its text in XKB's format, NUL ended, in
/// a memfd sealed against every change, so that one descriptor of it can
/// be handed to every client and none can change it under the others.
#[derive(Debug)]
pub struct KeymapFile {
    file: File,
    size: u32,
}

impl KeymapFile {
    /// The keymap whose XKB text is `text`.
    ///
    /// # Errors
    ///
    /// When the memfd cannot be made, written or sealed, or the text is
    /// longer than [`quota::KEYMAP_BYTES`].
    pub fn new(text: &str) -> Result<Self, io::Error> {
        if text.len() >= quota::KEYMAP_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the keymap's {} bytes are more than a client is handed",
                    text.len()
                ),
            ));
        }
        // Within the bound, the size and its NUL fit the protocol's number.
        let size = u32::try_from(text.len() + 1).unwrap_or(u32::MAX);
        let file = File::from(atomos_syscall::fs::memfd_create(
            "atomos-keymap",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?);
        // Written at its places, so that the file's offset, which every
        // client's descriptor shares, stays at its start.
        file.write_all_at(text.as_bytes(), 0)?;
        // xkbcommon reads the text as a C string: the NUL is part of it.
        file.write_all_at(&[0], u64::from(size) - 1)?;
        atomos_syscall::fs::fcntl_add_seals(
            &file,
            SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
        )?;
        Ok(Self { file, size })
    }

    /// Its size in bytes, the NUL that ends it counted.
    #[must_use]
    pub const fn size(&self) -> u32 {
        self.size
    }

    /// Its file.
    #[must_use]
    pub const fn file(&self) -> &File {
        &self.file
    }

    /// Whether `file`, said to hold a keymap of `size` bytes, holds this
    /// one, byte for byte: what a virtual keyboard's keymap is held to
    /// ([`crate::virtual_keyboard`]). The file is asked first whether it is
    /// memory -- by the one order that cannot wait (`crate::shm`) -- and
    /// only then read, never mapped; a file that is no memory, of another
    /// size, or shorter than it says, holds no keymap of the seat's. No
    /// keymap of a client's is ever compiled here.
    #[must_use]
    pub fn is_held_by(&self, file: &File, size: u32) -> bool {
        if size != self.size || crate::shm::memory(file).is_err() {
            return false;
        }
        let mut theirs = vec![0; self.size as usize];
        let mut ours = vec![0; self.size as usize];
        file.read_exact_at(&mut theirs, 0).is_ok()
            && self.file.read_exact_at(&mut ours, 0).is_ok()
            && theirs == ours
    }
}

/// How a held key repeats: at this rate after this delay. A keyboard of
/// version 10 or later is told a rate of nought and hears each repeat
/// from the compositor, as a key in the protocol's `repeated` state
/// ([`SeatState::key_repeated`]); an older keyboard's client is told the
/// rate and the delay and repeats the key itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repeat {
    /// Repeats a second; nought repeats nothing.
    pub rate: i32,
    /// Milliseconds from the press to the first repeat.
    pub delay: i32,
}

/// The state of the modifiers and the layout, as XKB serialises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Modifiers {
    /// The modifiers held down.
    pub depressed: u32,
    /// The modifiers latched until the next key.
    pub latched: u32,
    /// The modifiers locked, Caps Lock among them.
    pub locked: u32,
    /// The layout in effect.
    pub group: u32,
}

/// What a `wl_keyboard` instance carries: the seat it is of.
#[derive(Debug)]
pub struct KeyboardData {
    pub(super) inner: Arc<Mutex<Inner>>,
}

/// The keys as the protocol's array carries them: each a 32-bit number in
/// the machine's order.
fn key_array(keys: &[u32]) -> Vec<u8> {
    keys.iter().flat_map(|key| key.to_ne_bytes()).collect()
}

/// A new keyboard told what every keyboard knows: the keymap, how keys
/// repeat, and, where its client has the focus, that it has it.
pub(super) fn introduce(keyboard: &WlKeyboard, inner: &Inner, serials: &SerialCounter) {
    keyboard.keymap(
        KeymapFormat::XkbV1,
        inner.keymap.file().as_fd(),
        inner.keymap.size(),
    );
    if keyboard.version() >= wl_keyboard::EVENT_REPEAT_INFO_SINCE {
        // From version 10 the compositor repeats: a rate of nought keeps
        // the client from repeating too, the delay told all the same.
        let rate = if repeats_itself(keyboard) {
            inner.repeat.rate
        } else {
            0
        };
        keyboard.repeat_info(rate, inner.repeat.delay);
    }
    if let Some(surface) = &inner.keyboard.surface
        && surface.id().same_client_as(&keyboard.id())
    {
        enter(keyboard, surface, inner, serials.next_serial());
    }
}

/// Whether `keyboard`'s client repeats a held key itself: one older than
/// version 10, which has no `repeated` state.
fn repeats_itself(keyboard: &WlKeyboard) -> bool {
    keyboard.version() < KeyState::Repeated.since()
}

/// `keyboard` told it has the focus on `surface`, and the modifiers.
fn enter(keyboard: &WlKeyboard, surface: &WlSurface, inner: &Inner, serial: Serial) {
    keyboard.enter(serial.into(), surface, key_array(&inner.keyboard.pressed));
    let modifiers = inner.keyboard.modifiers;
    keyboard.modifiers(
        serial.into(),
        modifiers.depressed,
        modifiers.latched,
        modifiers.locked,
        modifiers.group,
    );
}

impl SeatState {
    /// Moves the keyboard's focus to `surface`, or to none: the client that
    /// had it told it left, the client that has it told it entered, with
    /// the keys held and the modifiers. Nothing is said where the focus
    /// does not move. A client the focus moves to is offered the clipboard
    /// and the primary selection first, as `wl_data_device.selection` says
    /// ([`crate::selection`]).
    pub fn set_keyboard_focus(&self, surface: Option<&WlSurface>) {
        let mut inner = locked(&self.inner);
        if inner.keyboard.surface.as_ref() == surface {
            return;
        }
        inner
            .selections
            .focus(crate::selection::offered_client(surface));
        if let Some(old) = inner.keyboard.surface.take()
            && old.is_alive()
            && let Some(client) = old.client()
        {
            let serial = self.next_serial();
            for keyboard in of_client(&inner.keyboards, &client.id()) {
                keyboard.leave(serial.into(), &old);
            }
        }
        inner.keyboard.surface = surface.cloned();
        inner.keyboard.pressed_here.clear();
        if let Some(surface) = surface
            && let Some(client) = surface.client()
        {
            let serial = self.next_serial();
            for keyboard in of_client(&inner.keyboards, &client.id()) {
                enter(keyboard, surface, &inner, serial);
            }
        }
    }

    /// Moves the keyboard's focus to `surface` as
    /// [`SeatState::set_keyboard_focus`] does, except that the keys held
    /// now are held for nobody: the client entered is told none of them,
    /// and no client hears them go up. What a trusted surface takes is typed
    /// after it took the keyboard, never a key pressed before (roadmap
    /// M22.227: input from before the protected dialog's first frame is thrown
    /// away). Where the focus is there already, nothing changes.
    pub fn set_keyboard_focus_afresh(&self, surface: Option<&WlSurface>) {
        {
            let mut inner = locked(&self.inner);
            if inner.keyboard.surface.as_ref() == surface {
                return;
            }
            let held = std::mem::take(&mut inner.keyboard.pressed);
            inner.keyboard.withheld.extend(held);
        }
        self.set_keyboard_focus(surface);
    }

    /// The key `key` -- the kernel's code, as evdev numbers it -- pressed or
    /// released at `time`, in milliseconds, told to the client with the
    /// focus. Returns its serial, where a client was told. A key withheld
    /// when the focus was given afresh is told to nobody until it is
    /// released, its release neither.
    ///
    /// A press of a key already held is its repeat, told as
    /// [`SeatState::key_repeated`] tells one: the protocol has no press of
    /// a key that is down.
    #[must_use = "the serial is what a popup's grab is asked for with"]
    pub fn key(&self, time: u32, key: u32, pressed: bool) -> Option<Serial> {
        let mut inner = locked(&self.inner);
        if inner.keyboard.withheld.contains(&key) {
            if !pressed {
                inner.keyboard.withheld.retain(|other| *other != key);
            }
            return None;
        }
        let held = &mut inner.keyboard.pressed;
        if pressed {
            if held.contains(&key) {
                return self.repeated(&inner, time, key);
            }
            held.push(key);
            inner.keyboard.pressed_here.push(key);
        } else {
            held.retain(|other| *other != key);
            inner.keyboard.pressed_here.retain(|other| *other != key);
        }
        let client = focused_client(&inner)?;
        let serial = self.next_serial();
        let state = if pressed {
            KeyState::Pressed
        } else {
            KeyState::Released
        };
        for keyboard in of_client(&inner.keyboards, &client) {
            keyboard.key(serial.into(), time, key, state);
        }
        Some(serial)
    }

    /// The key `key`, held, repeated at `time`: told to each keyboard of
    /// version 10 or later of the client with the focus, in the `repeated`
    /// state; an older keyboard's client repeats it itself and is told
    /// nothing. Returns the serial where the key is held and the client
    /// with the focus has a keyboard of version 10; none where the key is
    /// not held -- released, withheld or forgotten --, was pressed before
    /// the focus came where it is, or no keyboard hears its repeats, so
    /// that what repeats it stops.
    #[must_use = "none says the key no longer repeats"]
    pub fn key_repeated(&self, time: u32, key: u32) -> Option<Serial> {
        self.repeated(&locked(&self.inner), time, key)
    }

    /// The held key `key` repeated at `time`, told to the focused client's
    /// keyboards that hear repeats; none where it was not pressed since the
    /// focus came where it is, or the client has no such keyboard -- one
    /// whose keyboards all repeat themselves --, so that what repeats it
    /// stops.
    fn repeated(&self, inner: &Inner, time: u32, key: u32) -> Option<Serial> {
        if !inner.keyboard.pressed_here.contains(&key) {
            return None;
        }
        let client = focused_client(inner)?;
        let mut hearing = of_client(&inner.keyboards, &client)
            .filter(|keyboard| !repeats_itself(keyboard))
            .peekable();
        hearing.peek()?;
        let serial = self.next_serial();
        for keyboard in hearing {
            keyboard.key(serial.into(), time, key, KeyState::Repeated);
        }
        Some(serial)
    }

    /// The modifiers and layout, as they are now, told to the client with
    /// the focus where they changed.
    pub fn set_modifiers(&self, modifiers: Modifiers) {
        let mut inner = locked(&self.inner);
        if inner.keyboard.modifiers == modifiers {
            return;
        }
        inner.keyboard.modifiers = modifiers;
        let Some(client) = focused_client(&inner) else {
            return;
        };
        let serial = self.next_serial();
        for keyboard in of_client(&inner.keyboards, &client) {
            keyboard.modifiers(
                serial.into(),
                modifiers.depressed,
                modifiers.latched,
                modifiers.locked,
                modifiers.group,
            );
        }
    }

    /// Whether the key `key` is held down, as the seat told it.
    #[must_use]
    pub fn is_held(&self, key: u32) -> bool {
        locked(&self.inner).keyboard.pressed.contains(&key)
    }

    /// Forgets the keys held: what the seat does once the keyboard's devices
    /// are taken from the session, whose releases it never hears.
    pub fn forget_keys(&self) {
        let mut inner = locked(&self.inner);
        inner.keyboard.pressed.clear();
        inner.keyboard.pressed_here.clear();
        inner.keyboard.withheld.clear();
    }
}

/// The client of the surface with the keyboard's focus, where it is alive.
fn focused_client(inner: &Inner) -> Option<ClientId> {
    inner
        .keyboard
        .surface
        .as_ref()
        .filter(|surface| surface.is_alive())
        .and_then(Resource::client)
        .map(|client| client.id())
}

impl<D> Dispatch<WlKeyboard, KeyboardData, D> for SeatState
where
    D: Dispatch<WlKeyboard, KeyboardData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _keyboard: &WlKeyboard,
        _request: wl_keyboard::Request,
        _data: &KeyboardData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Release, the one request: the destructor forgets the instance.
    }

    fn destroyed(_state: &mut D, _client: ClientId, keyboard: &WlKeyboard, data: &KeyboardData) {
        locked(&data.inner)
            .keyboards
            .retain(|held| held.id() != keyboard.id());
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::unix::fs::FileExt as _;

    use atomos_syscall::fs::SealFlags;

    use super::{KeymapFile, key_array};

    #[test]
    fn a_keymap_is_its_text_and_a_nul_sealed_against_every_change() {
        let keymap = KeymapFile::new("xkb_keymap {};").expect("a keymap");
        assert_eq!(keymap.size(), 15);
        // Read from where a client's descriptor stands: its start.
        let mut read = Vec::new();
        let mut file = keymap.file().try_clone().expect("the file again");
        file.read_to_end(&mut read).expect("the keymap read");
        assert_eq!(read, b"xkb_keymap {};\0");
        let seals = atomos_syscall::fs::fcntl_get_seals(keymap.file()).expect("its seals");
        assert!(seals.contains(SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE));
        assert!(seals.contains(SealFlags::SEAL));
        // Neither writing nor growing it is let through.
        assert!(keymap.file().write_at(b"X", 0).is_err());
        assert!(keymap.file().set_len(64).is_err());
    }

    #[test]
    fn a_keymap_longer_than_its_bound_is_refused() {
        let text = "x".repeat(crate::quota::KEYMAP_BYTES);
        let refused = KeymapFile::new(&text).expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert!(KeymapFile::new(&text[1..]).is_ok());
    }

    #[test]
    fn keys_go_into_the_array_as_32_bit_numbers() {
        let array = key_array(&[30, 0x0102_0304]);
        assert_eq!(array.len(), 8);
        assert_eq!(array[..4], 30_u32.to_ne_bytes());
        assert_eq!(array[4..], 0x0102_0304_u32.to_ne_bytes());
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The keyboard as XKB reads it: the keymap compiled from the machine's
//! layout with the `evdev` rules, the state its keys and modifiers are in,
//! and what clients are told of it -- the part of Mutter's
//! `MetaKeymapDescription`, `MetaSeatNative`'s xkb state and
//! `MetaWaylandKeyboard` that reads keys.
//!
//! Keys arrive as the kernel numbers them (evdev, `KEY_A` is 30); XKB
//! counts the same keys eight higher, as X did, and clients are told the
//! kernel's numbers, as `wl_keyboard` asks.
//!
//! What a key means -- its keysym, the modifiers in effect and those it
//! consumed, the text it types -- is resolved here once for every client
//! ([`Resolution`], `atomos_keys_v1`), from the keyboard's state as it was
//! before the key changed it, as a toolkit reads a key; the keys an input
//! method types back are resolved with the modifiers it says
//! ([`TypedBack`]).
//!
//! The compositor sees every key typed into the protected dialog, so it is
//! in the prompt's trusted base, and reads the system's keymaps alone
//! (decision 0297, point 2): every keymap is compiled from XKB's data in
//! [`SYSTEM_DATA`] and from nothing else ([`context`]). libxkbcommon's own
//! default looks first in the person's places -- `$XDG_CONFIG_HOME/xkb`,
//! `~/.config/xkb`, `~/.xkb` -- then in `/etc/xkb`, and in the places and
//! names its environment gives (`XKB_CONFIG_ROOT`, `XKB_CONFIG_EXTRA_PATH`,
//! `XKB_DEFAULT_*`), where a file of the person's own programs would change
//! what each key types, the lock's password field's included (the attacker
//! review's F7).

use std::path::Path;
use std::{fmt, io};

use atomos_journal::message::compositor::{
    COMPOSITOR_COMPOSE_KEY_DEFAULTED, COMPOSITOR_COMPOSE_TABLE_UNREAD, COMPOSITOR_KEYBOARD_LAYOUT,
    COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED,
};
use atomos_journal::{Priority, Said};
use atomos_secret::Zeroize;
use atomos_wayland::seat::Modifiers;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::Modifier;
use xkbcommon::xkb;

use super::capabilities::{self, Keys};
use super::composition::{ComposeTable, TextComposer};
use super::layout::{self, ComposeKey, Layout};

/// XKB's key codes are the kernel's, eight higher.
const EVDEV_OFFSET: u32 = 8;

/// The rules every layout is compiled with: the kernel's key codes.
const RULES: &str = "evdev";

/// Where XKB's data is: xkeyboard-config's, as the image lays it (Debian's
/// `xkb-data`), the one place every keymap is compiled from.
pub const SYSTEM_DATA: &str = "/usr/share/X11/xkb";

/// The context every keymap is compiled in: XKB's data in [`SYSTEM_DATA`]
/// alone, whatever the environment says -- none of libxkbcommon's default
/// places (`XKB_CONTEXT_NO_DEFAULT_INCLUDES`: the person's, `/etc/xkb`,
/// and those `XKB_CONFIG_ROOT` and `XKB_CONFIG_EXTRA_PATH` name) -- and no
/// name of the environment's for one left empty
/// (`XKB_CONTEXT_NO_ENVIRONMENT_NAMES`: `XKB_DEFAULT_MODEL` for an empty
/// model, `XKB_DEFAULT_OPTIONS` for no options, as [`Keyboard::new`] passes
/// a layout without them). Where the data is not there, no keymap compiles
/// ([`Error::Compile`]).
#[must_use]
pub fn context() -> xkb::Context {
    let mut context =
        xkb::Context::new(xkb::CONTEXT_NO_DEFAULT_INCLUDES | xkb::CONTEXT_NO_ENVIRONMENT_NAMES);
    // Refused where the directory is not there: then the context has no
    // place at all, and the compile says so.
    let _appended = context.include_path_append(Path::new(SYSTEM_DATA));
    context
}

/// Why no keymap could be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// XKB could not compile the layout: it names no layout XKB's data
    /// has, or the data is missing.
    #[error("XKB could not compile a keymap for the layout {0}")]
    Compile(Layout),
}

/// The modifiers a key binding is held with: those held down or latched,
/// never those locked, so that Caps Lock and Num Lock change no binding,
/// as in Mutter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four modifier keys, each held or not: the record a binding is matched against"
)]
pub struct Held {
    /// Shift.
    pub shift: bool,
    /// Control.
    pub control: bool,
    /// Alt (`Mod1`).
    pub alt: bool,
    /// Super, the logo key (`Mod4`).
    pub logo: bool,
}

/// The keyboard's lights: those of the locks on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Leds {
    /// Num Lock.
    pub num: bool,
    /// Caps Lock.
    pub caps: bool,
    /// Scroll Lock.
    pub scroll: bool,
}

/// XKB's eight real modifiers by their names, each with the function
/// `atomos_keyboard_v1.modifier` tells it by: the order and the mapping
/// XKB's evdev rules give every keymap the compositor compiles.
const REAL_MODIFIERS: [(&str, Modifier); 8] = [
    (xkb::MOD_NAME_SHIFT, Modifier::SHIFT),
    (xkb::MOD_NAME_CAPS, Modifier::CAPS_LOCK),
    (xkb::MOD_NAME_CTRL, Modifier::CONTROL),
    (xkb::MOD_NAME_ALT, Modifier::ALT),
    (xkb::MOD_NAME_NUM, Modifier::NUM_LOCK),
    (xkb::MOD_NAME_MOD3, Modifier::LEVEL5),
    (xkb::MOD_NAME_LOGO, Modifier::LOGO),
    (xkb::MOD_NAME_ISO_LEVEL3_SHIFT, Modifier::LEVEL3),
];

/// The modifiers that make a key a shortcut where they are in effect and
/// the key did not consume them: no text is typed with them.
const SHORTCUT_MODIFIERS: Modifier = Modifier::from_bits_retain(
    Modifier::CONTROL.bits() | Modifier::ALT.bits() | Modifier::LOGO.bits(),
);

/// What a key means, read from a keyboard's state before the key changed
/// it: what `atomos_keyboard_v1.key` tells but the composition. A
/// password's key among them: its `Debug` says what kind of key it is and
/// how much it types, never which key or what, and its text is wiped
/// wherever a copy of it ends -- the composer's, the input method's
/// watchdog's, what is held for the overview's component (decision 0156's
/// rule for a secret in memory).
#[derive(Clone, PartialEq, Eq)]
pub struct Resolution {
    /// The keysym in the layout in effect, Caps Lock applied; `NoSymbol`
    /// where the key gives none or several.
    pub keysym: xkb::Keysym,
    /// The keysym shortcuts are matched by: `keysym` where it is Latin-1,
    /// else the Latin-1 keysym the key gives at the same level in the
    /// first other layout that has one, else `keysym`.
    pub latin_keysym: xkb::Keysym,
    /// The modifiers in effect.
    pub modifiers: Modifier,
    /// Those of them the key's translation used, in XKB's mode.
    pub consumed: Modifier,
    /// The text the key types by itself, before any composition: empty
    /// where a modifier makes it a shortcut, and for a control character.
    pub text: String,
    /// The hexadecimal digit the key stands for in Unicode entry, lower
    /// case: `keysym`'s, else the first any level of the key gives in any
    /// layout, as GTK's `canonical_hex_keyval` finds it -- so that a digit
    /// is typed with Control and Shift still held, or on a layout whose
    /// digits need Shift.
    pub hex_digit: Option<char>,
}

/// The keysyms of the keys input methods switch by: keysymdef.h's
/// Japanese and Korean keys, `Kanji` to `Hangul_Special` -- among them
/// `Zenkaku_Hankaku` and `Hangul`, fcitx5's trigger keys beside
/// Ctrl+Space. The compose key below them, `Multi_key`, is not one: an
/// input method answers it.
const INPUT_METHOD_KEYSYMS: std::ops::RangeInclusive<u32> = 0xff21..=0xff3f;

impl fmt::Debug for Resolution {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Resolution")
            .field("shortcut", &self.is_shortcut())
            .field("characters", &self.text.chars().count())
            .finish_non_exhaustive()
    }
}

impl Drop for Resolution {
    fn drop(&mut self) {
        self.text.zeroize();
        self.hex_digit = None;
        self.keysym = xkb::Keysym::new(0);
        self.latin_keysym = xkb::Keysym::new(0);
    }
}

impl Resolution {
    /// Whether Control, Alt or the logo key is in effect and not consumed:
    /// the key is a shortcut, and types nothing.
    #[must_use]
    pub const fn is_shortcut(&self) -> bool {
        Modifier::from_bits_retain(self.modifiers.bits() & !self.consumed.bits())
            .intersects(SHORTCUT_MODIFIERS)
    }

    /// Whether the key may be an input method's own hotkey, which it takes
    /// without a word: a shortcut, or one of the keys input methods switch
    /// by ([measurement 0442]: fcitx5 answers its trigger key, Ctrl+Space,
    /// by nothing).
    ///
    /// [measurement 0442]: ../../../../docs/measurements/0442-fcitx5-s-answer-to-a-key-press.md
    #[must_use]
    pub fn is_input_method_hotkey(&self) -> bool {
        self.is_shortcut() || INPUT_METHOD_KEYSYMS.contains(&self.keysym.raw())
    }
}

/// Whether `keysym` is a Latin-1 keysym, whose value is its code point.
fn is_latin(keysym: xkb::Keysym) -> bool {
    (0x20..=0xff).contains(&keysym.raw())
}

/// What the key `code` means in `state` of `keymap`.
fn resolve(keymap: &xkb::Keymap, state: &xkb::State, code: u32) -> Resolution {
    let key = keycode(code);
    let keysym = state.key_get_one_sym(key);
    let mut modifiers = Modifier::empty();
    let mut consumed = Modifier::empty();
    for (name, modifier) in REAL_MODIFIERS {
        if state.mod_name_is_active(name, xkb::STATE_MODS_EFFECTIVE) {
            modifiers |= modifier;
            if state.mod_index_is_consumed(key, keymap.mod_get_index(name)) {
                consumed |= modifier;
            }
        }
    }
    let mut resolution = Resolution {
        keysym,
        latin_keysym: latin(keymap, state, key, keysym),
        modifiers,
        consumed,
        text: String::new(),
        hex_digit: hex_digit(keymap, key, keysym),
    };
    if !resolution.is_shortcut() {
        let text = state.key_get_utf8(key);
        if !text.chars().any(char::is_control) {
            resolution.text = text;
        }
    }
    resolution
}

/// The hexadecimal digit `keysym` types, lower case: a keypad's digit
/// too, as GTK reads a keysym by its character.
fn hex_digit_of(keysym: xkb::Keysym) -> Option<char> {
    char::from_u32(xkb::keysym_to_utf32(keysym))
        .filter(char::is_ascii_hexdigit)
        .map(|character| character.to_ascii_lowercase())
}

/// The hexadecimal digit the key `key`, which gives `keysym`, stands for:
/// `keysym`'s, else the first of its keysyms at any level of any of
/// `keymap`'s layouts that is one, in GTK's order.
fn hex_digit(keymap: &xkb::Keymap, key: xkb::Keycode, keysym: xkb::Keysym) -> Option<char> {
    hex_digit_of(keysym).or_else(|| {
        (0..keymap.num_layouts_for_key(key)).find_map(|layout| {
            (0..keymap.num_levels_for_key(key, layout)).find_map(|level| {
                keymap
                    .key_get_syms_by_level(key, layout, level)
                    .iter()
                    .find_map(|keysym| hex_digit_of(*keysym))
            })
        })
    })
}

/// The keysym the key `key`, which gives `keysym` in `state`, is matched
/// by as a shortcut: `keysym` where it is Latin-1, else the first Latin-1
/// keysym the key gives at the same level in another of `keymap`'s
/// layouts, as Qt's `lookupLatinKeysym` finds it, else `keysym`.
fn latin(
    keymap: &xkb::Keymap,
    state: &xkb::State,
    key: xkb::Keycode,
    keysym: xkb::Keysym,
) -> xkb::Keysym {
    if is_latin(keysym) {
        return keysym;
    }
    let current = state.key_get_layout(key);
    (0..keymap.num_layouts_for_key(key))
        .filter(|layout| *layout != current)
        .find_map(|layout| {
            let level = state.key_get_level(key, layout);
            keymap
                .key_get_syms_by_level(key, layout, level)
                .first()
                .copied()
                .filter(|symbol| is_latin(*symbol))
        })
        .unwrap_or(keysym)
}

/// The keys an input method types back through its virtual keyboard,
/// resolved with the modifiers it says rather than those the keyboard
/// holds: the seat's keymap, in a state of their own.
pub struct TypedBack {
    keymap: xkb::Keymap,
    state: xkb::State,
}

impl std::fmt::Debug for TypedBack {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("TypedBack").finish_non_exhaustive()
    }
}

impl TypedBack {
    /// The modifiers and the layout the input method says are in effect.
    pub fn set_modifiers(&mut self, modifiers: Modifiers) {
        let _changed = self.state.update_mask(
            modifiers.depressed,
            modifiers.latched,
            modifiers.locked,
            0,
            0,
            modifiers.group,
        );
    }

    /// What the key `code` typed back means.
    #[must_use]
    pub fn resolve(&self, code: u32) -> Resolution {
        resolve(&self.keymap, &self.state, code)
    }
}

/// The keymap and the state of the keys.
pub struct Keyboard {
    layout: Layout,
    keymap: xkb::Keymap,
    state: xkb::State,
    text: String,
    compose: Option<ComposeTable>,
}

impl std::fmt::Debug for Keyboard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Keyboard")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

impl Keyboard {
    /// The keyboard of `layout`, its keys all up.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`] when XKB cannot compile the layout.
    pub fn new(layout: &Layout) -> Result<Self, Error> {
        let context = context();
        // The layout's names hold XKB's characters alone (`layout::read`),
        // never a NUL, which the binding would refuse with a panic.
        let options = (!layout.options.is_empty()).then(|| layout.options.clone());
        let keymap = xkb::Keymap::new_from_names(
            &context,
            RULES,
            layout.model.as_str(),
            layout.layout.as_str(),
            layout.variant.as_str(),
            options,
            xkb::KEYMAP_COMPILE_NO_FLAGS,
        )
        .ok_or_else(|| Error::Compile(layout.clone()))?;
        let text = keymap.get_as_string(xkb::KEYMAP_FORMAT_TEXT_V1);
        let state = xkb::State::new(&keymap);
        Ok(Self {
            layout: layout.clone(),
            keymap,
            state,
            text,
            compose: None,
        })
    }

    /// The keyboard, its keys composed by `table`'s sequences
    /// ([`super::composition::TextComposer`]).
    #[must_use]
    pub fn with_compose_table(self, table: ComposeTable) -> Self {
        Self {
            compose: Some(table),
            ..self
        }
    }

    /// What the key `code` means in the keyboard's state now: read before
    /// the key's own [`Keyboard::update`].
    #[must_use]
    pub fn resolve(&self, code: u32) -> Resolution {
        resolve(&self.keymap, &self.state, code)
    }

    /// What the desktop types by: the seat's composer of the keyboard's
    /// compose table, and the seat's keymap in a state of its own for the
    /// keys an input method types back.
    #[must_use]
    pub fn typing(&self) -> (TextComposer, TypedBack) {
        let typed_back = TypedBack {
            keymap: self.keymap.clone(),
            state: xkb::State::new(&self.keymap),
        };
        (TextComposer::new(self.compose.as_ref()), typed_back)
    }

    /// The keyboard of `layout`, or of the `keyboard` field's default with
    /// the desktop's compose key `compose` where XKB cannot compile
    /// `layout`, with the line that says so.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`] when XKB cannot compile the default either: its
    /// data is missing.
    pub fn or_default(
        layout: &Layout,
        compose: ComposeKey,
    ) -> Result<(Self, Option<String>), Error> {
        match Self::new(layout) {
            Ok(keyboard) => Ok((keyboard, None)),
            Err(error) => {
                let keyboard = Self::new(&Layout::default().with_compose_key(compose))?;
                let line = format!(
                    "{}, so the keyboard is {}",
                    atomos_error::said(&error),
                    keyboard.layout
                );
                Ok((keyboard, Some(line)))
            }
        }
    }

    /// The machine's keyboard: its layout as `read` -- what reading
    /// [`layout::PATH`] gave -- says, `us` where that cannot be had, with
    /// the desktop's compose key ([`Layout::with_compose_key`]) chosen for
    /// the keys of the machine's input devices `devices` -- what reading
    /// [`capabilities::DEVICES`] gave ([`ComposeKey::for_keyboards`]) --,
    /// its keys composed by `compose`, the session's locale's table
    /// ([`ComposeTable::for_locale`]) where it could be had; with the lines
    /// to say of it, the last of which names the layout.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`] when XKB cannot compile `us` either.
    pub fn machine(
        read: Result<String, io::Error>,
        devices: Result<Vec<Keys>, io::Error>,
        compose: Result<ComposeTable, super::composition::Error>,
    ) -> Result<(Self, Vec<Said>), Error> {
        let (layout, why) = layout::chosen(read);
        let (devices, unlisted) = match devices {
            Ok(devices) => (devices, None),
            Err(error) => (
                Vec::new(),
                Some(format!(
                    "the input devices' keys could not be read from {}: {}, so the compose key is Menu",
                    capabilities::DEVICES,
                    atomos_error::said(&error)
                )),
            ),
        };
        let key = ComposeKey::for_keyboards(&devices);
        let (keyboard, fallen) = Self::or_default(&layout.with_compose_key(key), key)?;
        let (keyboard, uncomposed) = match compose {
            Ok(table) => (keyboard.with_compose_table(table), None),
            Err(error) => (
                keyboard,
                Some(format!(
                    "{}, so dead keys and the compose key compose nothing",
                    atomos_error::said(&error)
                )),
            ),
        };
        let not_used = |line| {
            (
                Priority::Warning,
                &COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED,
                line,
            )
        };
        let mut said: Vec<Said> = why
            .map(not_used)
            .into_iter()
            .chain(
                unlisted.map(|line| (Priority::Warning, &COMPOSITOR_COMPOSE_KEY_DEFAULTED, line)),
            )
            .chain(fallen.map(not_used))
            .chain(
                uncomposed.map(|line| (Priority::Warning, &COMPOSITOR_COMPOSE_TABLE_UNREAD, line)),
            )
            .collect();
        said.push((
            Priority::Info,
            &COMPOSITOR_KEYBOARD_LAYOUT,
            format!("the keyboard's layout is {}", keyboard.layout),
        ));
        Ok((keyboard, said))
    }

    /// The layout it was compiled from.
    #[must_use]
    pub const fn layout(&self) -> &Layout {
        &self.layout
    }

    /// The keymap's text in XKB's format, as clients are handed it.
    #[must_use]
    pub fn keymap_text(&self) -> &str {
        &self.text
    }

    /// The key `code` -- the kernel's number -- pressed or released.
    pub fn update(&mut self, code: u32, pressed: bool) {
        let direction = if pressed {
            xkb::KeyDirection::Down
        } else {
            xkb::KeyDirection::Up
        };
        let _changed = self.state.update_key(keycode(code), direction);
    }

    /// The modifiers and the layout, as clients are told them.
    #[must_use]
    pub fn modifiers(&self) -> Modifiers {
        Modifiers {
            depressed: self.state.serialize_mods(xkb::STATE_MODS_DEPRESSED),
            latched: self.state.serialize_mods(xkb::STATE_MODS_LATCHED),
            locked: self.state.serialize_mods(xkb::STATE_MODS_LOCKED),
            group: self.state.serialize_layout(xkb::STATE_LAYOUT_EFFECTIVE),
        }
    }

    /// The modifiers held down or latched now.
    #[must_use]
    pub fn held(&self) -> Held {
        let active = |name: &str| {
            self.state
                .mod_name_is_active(name, xkb::STATE_MODS_DEPRESSED | xkb::STATE_MODS_LATCHED)
        };
        Held {
            shift: active(xkb::MOD_NAME_SHIFT),
            control: active(xkb::MOD_NAME_CTRL),
            alt: active(xkb::MOD_NAME_ALT),
            logo: active(xkb::MOD_NAME_LOGO),
        }
    }

    /// The symbol on key `code` at its first level in the layout in effect:
    /// what a binding names the key by, whatever the modifiers make of it,
    /// so that Shift with Tab is still Tab.
    #[must_use]
    pub fn base_symbol(&self, code: u32) -> xkb::Keysym {
        let key = keycode(code);
        let layout = self.state.key_get_layout(key);
        self.keymap
            .key_get_syms_by_level(key, layout, 0)
            .first()
            .copied()
            .unwrap_or_else(|| xkb::Keysym::from(xkb::keysyms::KEY_NoSymbol))
    }

    /// The lights of the locks on, as the keymap's indicators say.
    #[must_use]
    pub fn leds(&self) -> Leds {
        Leds {
            num: self.state.led_name_is_active(xkb::LED_NAME_NUM),
            caps: self.state.led_name_is_active(xkb::LED_NAME_CAPS),
            scroll: self.state.led_name_is_active(xkb::LED_NAME_SCROLL),
        }
    }

    /// Every key up and every modifier held or latched off again, the
    /// locks kept: what the keyboard is once its devices were taken from
    /// the session, whose releases it never hears. Caps Lock and Num Lock
    /// stay on across a switch of the virtual terminal, as in Mutter, whose
    /// seat keeps its XKB state while the session is away.
    pub fn reset(&mut self) {
        let locked = self.state.serialize_mods(xkb::STATE_MODS_LOCKED);
        let group = self.state.serialize_layout(xkb::STATE_LAYOUT_LOCKED);
        self.state = xkb::State::new(&self.keymap);
        let _changed = self.state.update_mask(0, 0, locked, 0, 0, group);
    }
}

/// The kernel's key `code`, as XKB numbers it.
fn keycode(code: u32) -> xkb::Keycode {
    xkb::Keycode::new(code.saturating_add(EVDEV_OFFSET))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::message::compositor::{
        COMPOSITOR_COMPOSE_KEY_DEFAULTED, COMPOSITOR_COMPOSE_TABLE_UNREAD,
        COMPOSITOR_KEYBOARD_LAYOUT, COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED,
    };
    use atomos_journal::{Priority, Said};
    use atomos_wayland::seat::Modifiers;
    use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::Modifier;
    use xkbcommon::xkb;
    use xkbcommon::xkb::keysyms;

    use super::{Error, Held, Keyboard, Leds, keycode};
    use crate::input::capabilities;
    use crate::input::composition::{self, ComposeTable};
    use crate::input::layout::{ComposeKey, Layout};

    /// The compose table of the tests' locale.
    fn compose() -> Result<ComposeTable, composition::Error> {
        ComposeTable::for_locale(Path::new(composition::LOCALE_DATA), "C.UTF-8")
    }

    impl Keyboard {
        /// The text key `code` types with the modifiers as they are.
        fn text(&self, code: u32) -> String {
            self.state.key_get_utf8(keycode(code))
        }
    }

    /// The kernel's numbers of the keys the tests press.
    const KEY_Y: u32 = 21;
    const KEY_Z: u32 = 44;
    const KEY_TAB: u32 = 15;
    const KEY_LEFTSHIFT: u32 = 42;
    const KEY_LEFTALT: u32 = 56;
    const KEY_LEFTCTRL: u32 = 29;
    const KEY_RIGHTCTRL: u32 = 97;
    const KEY_LEFTMETA: u32 = 125;
    const KEY_CAPSLOCK: u32 = 58;

    /// What was said, by message, each with whether its text holds
    /// `datum`.
    fn named<'a>(said: &'a [Said], datum: &str) -> Vec<(Priority, &'a str, bool)> {
        said.iter()
            .map(|(priority, message, text)| (*priority, message.name, text.contains(datum)))
            .collect()
    }

    fn layout(name: &str) -> Layout {
        Layout {
            layout: name.to_owned(),
            ..Layout::default()
        }
    }

    /// Verifies: REQ-COMPOSITOR-20. Technique: exhaustive. Oracle: specification.
    ///
    /// The one context, its include path as libxkbcommon lists it
    /// (`xkb_context_include_path_get`): the system's XKB data and no other
    /// place -- none of the person's, whatever the environment of the test
    /// names (decision 0297, point 2).
    #[test]
    fn every_keymap_is_compiled_from_the_system_s_xkb_data_alone() {
        let context = super::context();
        let places: Vec<&std::path::Path> = context.include_paths().collect();
        assert_eq!(places, [std::path::Path::new(super::SYSTEM_DATA)]);
        assert_eq!(super::SYSTEM_DATA, "/usr/share/X11/xkb");
    }

    /// The variable libxkbcommon reads the options of a layout without
    /// them from, unless its context is told not to.
    const DEFAULT_OPTIONS: &str = "XKB_DEFAULT_OPTIONS";

    /// Verifies: REQ-COMPOSITOR-20. Technique: fault-injection, in a child
    /// of the test's own started with [`DEFAULT_OPTIONS`] set to
    /// `ctrl:swapcaps`. Oracle: xkeyboard-config's `us` layout, whose Caps
    /// Lock key types `Caps_Lock` -- and `Control_L` under that option.
    ///
    /// A layout without options, as [`Keyboard::new`] is given one, takes
    /// none from the environment (`XKB_CONTEXT_NO_ENVIRONMENT_NAMES`): a
    /// variable of the person's own programs changes no key.
    #[test]
    fn a_layout_without_options_takes_none_from_the_environment() {
        if std::env::var_os(DEFAULT_OPTIONS).is_some() {
            let american = Keyboard::new(&layout("us")).expect("us");
            let caps = american.state.key_get_one_sym(keycode(KEY_CAPSLOCK));
            assert_eq!(
                caps.raw(),
                xkb::keysyms::KEY_Caps_Lock,
                "Caps Lock types {}",
                xkb::keysym_get_name(caps)
            );
            return;
        }
        let said = atomos_testkit::run::test_output(
            "input::keyboard::tests::a_layout_without_options_takes_none_from_the_environment",
            DEFAULT_OPTIONS,
            "ctrl:swapcaps",
            atomos_testkit::timeout::Timeout::Start,
        )
        .expect("the child ran");
        let output = String::from_utf8_lossy(&said.stdout);
        assert!(said.status.success(), "{output}");
        assert!(output.contains("test result: ok. 1 passed"), "{output}");
    }

    #[test]
    fn a_german_keyboard_swaps_y_and_z_and_an_american_one_does_not() {
        let german = Keyboard::new(&layout("de")).expect("de");
        assert_eq!(german.text(KEY_Y), "z");
        assert_eq!(german.text(KEY_Z), "y");
        let american = Keyboard::new(&layout("us")).expect("us");
        assert_eq!(american.text(KEY_Y), "y");
        assert!(american.keymap_text().starts_with("xkb_keymap {"));
        assert_eq!(american.layout().layout, "us");
        assert!(format!("{american:?}").contains("us"));
    }

    #[test]
    fn the_machine_s_keyboard_is_its_file_s_or_us_with_why_said() {
        let (german, said) = Keyboard::machine(
            Ok(String::from("XKBLAYOUT=\"de\"\n")),
            Ok(Vec::new()),
            compose(),
        )
        .expect("de");
        assert_eq!(german.layout().layout, "de");
        assert_eq!(
            named(&said, "de on pc105, options compose:menu"),
            [(Priority::Info, COMPOSITOR_KEYBOARD_LAYOUT.name, true)]
        );
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        let (american, said) =
            Keyboard::machine(Err(missing), Ok(Vec::new()), compose()).expect("us");
        assert_eq!(american.layout().layout, "us");
        assert_eq!(
            named(&said, "us on pc105, options compose:menu"),
            [
                (
                    Priority::Warning,
                    COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED.name,
                    false
                ),
                (Priority::Info, COMPOSITOR_KEYBOARD_LAYOUT.name, true)
            ]
        );
        // The file it read, the layout it took instead, and why.
        assert!(
            said[0].2.starts_with("/etc/default/keyboard ") && said[0].2.contains(" us on pc105: "),
            "{said:?}"
        );
    }

    #[test]
    fn the_machine_s_compose_key_is_right_ctrl_where_its_keyboard_has_no_menu_key() {
        let german = || Ok(String::from("XKBLAYOUT=\"de\"\n"));
        // A keyboard with every key from Escape to D, and no Menu key.
        let without = capabilities::read("0 fffffffe").expect("a bitmap");
        let (keyboard, said) =
            Keyboard::machine(german(), Ok(vec![without]), compose()).expect("de");
        assert_eq!(keyboard.layout().options, "compose:rctrl");
        assert_eq!(
            named(&said, "de on pc105, options compose:rctrl"),
            [(Priority::Info, COMPOSITOR_KEYBOARD_LAYOUT.name, true)]
        );
        // The machine's own compose key comes first.
        let own = Ok(String::from(
            "XKBLAYOUT=\"de\"\nXKBOPTIONS=\"compose:ralt\"\n",
        ));
        let without = capabilities::read("0 fffffffe").expect("a bitmap");
        let (keyboard, _said) = Keyboard::machine(own, Ok(vec![without]), compose()).expect("de");
        assert_eq!(keyboard.layout().options, "compose:ralt");
        // Devices that cannot be listed leave Menu, said.
        let refused = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let (keyboard, said) = Keyboard::machine(german(), Err(refused), compose()).expect("de");
        assert_eq!(keyboard.layout().options, "compose:menu");
        assert_eq!(
            named(&said, "/sys/class/input"),
            [
                (
                    Priority::Warning,
                    COMPOSITOR_COMPOSE_KEY_DEFAULTED.name,
                    true
                ),
                (Priority::Info, COMPOSITOR_KEYBOARD_LAYOUT.name, false)
            ]
        );
    }

    #[test]
    fn modifiers_are_held_latched_and_locked_as_xkb_counts_them() {
        let mut keyboard = Keyboard::new(&Layout::default()).expect("us");
        assert_eq!(keyboard.held(), Held::default());
        keyboard.update(KEY_LEFTSHIFT, true);
        keyboard.update(KEY_LEFTALT, true);
        keyboard.update(KEY_LEFTCTRL, true);
        keyboard.update(KEY_LEFTMETA, true);
        assert_eq!(
            keyboard.held(),
            Held {
                shift: true,
                control: true,
                alt: true,
                logo: true,
            }
        );
        assert_ne!(keyboard.modifiers().depressed, 0);
        // The binding's symbol is Tab whatever Shift makes of it.
        assert_eq!(
            keyboard.base_symbol(KEY_TAB),
            xkb::Keysym::from(xkb::keysyms::KEY_Tab)
        );
        keyboard.reset();
        assert_eq!(keyboard.held(), Held::default());
        assert_eq!(keyboard.modifiers().depressed, 0);
        // Caps Lock locks, and is no modifier a binding is held with; its
        // light is on.
        assert_eq!(keyboard.leds(), Leds::default());
        keyboard.update(KEY_CAPSLOCK, true);
        keyboard.update(KEY_CAPSLOCK, false);
        assert_ne!(keyboard.modifiers().locked, 0);
        assert_eq!(keyboard.held(), Held::default());
        assert_eq!(keyboard.text(KEY_Y), "Y");
        assert_eq!(
            keyboard.leds(),
            Leds {
                caps: true,
                ..Leds::default()
            }
        );
        // Reset with Shift held, the lock stays and Shift goes.
        keyboard.update(KEY_LEFTSHIFT, true);
        let locked = keyboard.modifiers().locked;
        keyboard.reset();
        assert_eq!(keyboard.modifiers().locked, locked);
        assert_eq!(keyboard.modifiers().depressed, 0);
        assert!(keyboard.leds().caps);
        assert_eq!(keyboard.text(KEY_Y), "Y");
        // A code no key has has no symbol.
        assert_eq!(
            keyboard.base_symbol(0xffff),
            xkb::Keysym::from(xkb::keysyms::KEY_NoSymbol)
        );
    }

    #[test]
    fn a_layout_xkb_cannot_compile_falls_back_to_the_default_said() {
        let (keyboard, line) =
            Keyboard::or_default(&layout("atomos-none"), ComposeKey::RightControl).expect("us");
        assert_eq!(
            keyboard.layout(),
            &Layout::default().with_compose_key(ComposeKey::RightControl)
        );
        assert_eq!(
            line.as_deref(),
            Some(
                "XKB could not compile a keymap for the layout atomos-none on pc105, so the keyboard is us on pc105, options compose:rctrl"
            )
        );
        let (keyboard, line) = Keyboard::or_default(&layout("de"), ComposeKey::Menu).expect("de");
        assert_eq!((keyboard.layout().layout.as_str(), line), ("de", None));
    }

    #[test]
    fn the_keys_input_methods_switch_by_are_their_hotkeys_and_the_compose_key_is_not() {
        // Zenkaku_Hankaku on a Japanese keyboard and Hangul on a Korean
        // one: fcitx5's trigger keys beside Ctrl+Space.
        let japanese = Keyboard::new(&layout("jp")).expect("jp").resolve(41);
        assert_eq!(
            japanese.keysym,
            xkb::Keysym::from(xkb::keysyms::KEY_Zenkaku_Hankaku)
        );
        assert!(japanese.is_input_method_hotkey());
        let korean = Keyboard::new(&layout("kr")).expect("kr").resolve(122);
        assert_eq!(korean.keysym, xkb::Keysym::from(xkb::keysyms::KEY_Hangul));
        assert!(korean.is_input_method_hotkey());
        // The compose key, which an input method answers, and a letter.
        let german = Keyboard::new(&layout("de").with_compose_key(ComposeKey::Menu)).expect("de");
        assert!(!german.resolve(127).is_input_method_hotkey());
        assert!(!german.resolve(30).is_input_method_hotkey());
    }

    #[test]
    fn a_german_desktop_keyboard_types_umlauts_and_has_dead_keys_and_a_compose_key() {
        let keyboard = Keyboard::new(&layout("de").with_compose_key(ComposeKey::Menu)).expect("de");
        // The umlauts and the sharp s are keys of their own.
        for (code, text) in [
            (40, "\u{e4}"),
            (39, "\u{f6}"),
            (26, "\u{fc}"),
            (12, "\u{df}"),
        ] {
            assert_eq!(keyboard.text(code), text, "key {code}");
        }
        // The circumflex left of 1 and the acute left of Backspace are dead
        // keys, which compose with the next; Menu is the compose key.
        for (code, symbol) in [
            (41, xkb::keysyms::KEY_dead_circumflex),
            (13, xkb::keysyms::KEY_dead_acute),
            (127, xkb::keysyms::KEY_Multi_key),
        ] {
            assert_eq!(
                keyboard.base_symbol(code),
                xkb::Keysym::from(symbol),
                "key {code}"
            );
        }
        let plain = Keyboard::new(&layout("de")).expect("de");
        assert_eq!(
            plain.base_symbol(127),
            xkb::Keysym::from(xkb::keysyms::KEY_Menu)
        );
        assert_eq!(
            plain.base_symbol(KEY_RIGHTCTRL),
            xkb::Keysym::from(xkb::keysyms::KEY_Control_R)
        );
    }

    #[test]
    fn a_german_laptop_keyboard_composes_with_right_ctrl_and_keeps_left_ctrl() {
        let keyboard =
            Keyboard::new(&layout("de").with_compose_key(ComposeKey::RightControl)).expect("de");
        for (code, symbol) in [
            (KEY_RIGHTCTRL, xkb::keysyms::KEY_Multi_key),
            (KEY_LEFTCTRL, xkb::keysyms::KEY_Control_L),
            (127, xkb::keysyms::KEY_Menu),
            (41, xkb::keysyms::KEY_dead_circumflex),
        ] {
            assert_eq!(
                keyboard.base_symbol(code),
                xkb::Keysym::from(symbol),
                "key {code}"
            );
        }
    }

    #[test]
    fn a_layout_xkb_has_no_data_for_is_refused() {
        let unknown = layout("atomos-none");
        assert_eq!(
            Keyboard::new(&unknown).map(|_| ()),
            Err(Error::Compile(unknown.clone()))
        );
        assert_eq!(
            Error::Compile(unknown).to_string(),
            "XKB could not compile a keymap for the layout atomos-none on pc105"
        );
    }

    const KEY_Q: u32 = 16;
    const KEY_A: u32 = 30;
    const KEY_C: u32 = 46;
    const KEY_ENTER: u32 = 28;
    const KEY_RIGHTALT: u32 = 100;
    const KEY_NUMLOCK: u32 = 69;

    #[test]
    fn a_key_is_resolved_with_its_modifiers_in_effect_and_consumed() {
        let mut keyboard = Keyboard::new(&layout("de")).expect("de");
        let a = keyboard.resolve(KEY_A);
        assert_eq!(
            (a.keysym.raw(), a.latin_keysym.raw(), a.text.as_str()),
            (keysyms::KEY_a, keysyms::KEY_a, "a")
        );
        assert_eq!(
            (a.modifiers, a.consumed),
            (Modifier::empty(), Modifier::empty())
        );
        // Shift held: a capital, Shift consumed.
        keyboard.update(KEY_LEFTSHIFT, true);
        let capital = keyboard.resolve(KEY_A);
        assert_eq!(
            (capital.keysym.raw(), capital.text.as_str()),
            (keysyms::KEY_A, "A")
        );
        assert_eq!(
            (capital.modifiers, capital.consumed),
            (Modifier::SHIFT, Modifier::SHIFT)
        );
        keyboard.update(KEY_LEFTSHIFT, false);
        // AltGr and Q: the at sign, the third level consumed.
        keyboard.update(KEY_RIGHTALT, true);
        let at = keyboard.resolve(KEY_Q);
        assert_eq!((at.keysym.raw(), at.text.as_str()), (keysyms::KEY_at, "@"));
        assert_eq!(
            (at.modifiers, at.consumed),
            (Modifier::LEVEL3, Modifier::LEVEL3)
        );
        assert!(!at.is_shortcut());
        keyboard.update(KEY_RIGHTALT, false);
        assert!(!at.is_input_method_hotkey());
        // Control and C: a shortcut, which types nothing, and which an
        // input method may take as its own.
        keyboard.update(KEY_LEFTCTRL, true);
        let copy = keyboard.resolve(KEY_C);
        assert!(copy.is_shortcut());
        assert!(copy.is_input_method_hotkey());
        assert_eq!(
            (copy.keysym.raw(), copy.text.as_str(), copy.modifiers),
            (keysyms::KEY_c, "", Modifier::CONTROL)
        );
        keyboard.update(KEY_LEFTCTRL, false);
        // Alt and the logo key, each its own bit.
        keyboard.update(KEY_LEFTALT, true);
        keyboard.update(KEY_LEFTMETA, true);
        let both = keyboard.resolve(KEY_A);
        assert_eq!(both.modifiers, Modifier::ALT | Modifier::LOGO);
        assert!(both.is_shortcut());
        assert_eq!(both.text, "");
        keyboard.reset();
        // Num Lock locked.
        keyboard.update(KEY_NUMLOCK, true);
        keyboard.update(KEY_NUMLOCK, false);
        assert_eq!(keyboard.resolve(KEY_A).modifiers, Modifier::NUM_LOCK);
        // Return types a control character: no text, the client acts on
        // its keysym.
        let enter = keyboard.resolve(KEY_ENTER);
        assert_eq!(
            (
                enter.keysym.raw(),
                enter.latin_keysym.raw(),
                enter.text.as_str()
            ),
            (keysyms::KEY_Return, keysyms::KEY_Return, "")
        );
    }

    #[test]
    fn a_shortcut_s_keysym_is_the_latin_layout_s_where_the_one_in_effect_is_not_latin() {
        let keyboard = Keyboard::new(&layout("us,ru")).expect("us,ru");
        let (_composer, mut typed_back) = keyboard.typing();
        typed_back.set_modifiers(Modifiers {
            group: 1,
            ..Modifiers::default()
        });
        let es = typed_back.resolve(KEY_C);
        assert_eq!(
            (es.keysym.raw(), es.latin_keysym.raw(), es.text.as_str()),
            (keysyms::KEY_Cyrillic_es, keysyms::KEY_c, "\u{441}")
        );
        // At the same level: Shift gives the Latin capital.
        typed_back.set_modifiers(Modifiers {
            depressed: 1,
            group: 1,
            ..Modifiers::default()
        });
        assert_eq!(typed_back.resolve(KEY_C).latin_keysym.raw(), keysyms::KEY_C);
        typed_back.set_modifiers(Modifiers::default());
        let c = typed_back.resolve(KEY_C);
        assert_eq!(
            (c.keysym.raw(), c.latin_keysym.raw()),
            (keysyms::KEY_c, keysyms::KEY_c)
        );
        // A keymap without a Latin layout keeps the keysym in effect.
        let greek = Keyboard::new(&layout("gr")).expect("gr").resolve(KEY_C);
        assert_eq!(greek.keysym.raw(), keysyms::KEY_Greek_psi);
        assert_eq!(greek.latin_keysym, greek.keysym);
        assert!(format!("{typed_back:?}").starts_with("TypedBack"));
    }

    #[test]
    fn a_key_s_hexadecimal_digit_is_found_at_any_level_of_any_layout() {
        const KEY_1: u32 = 2;
        const KEY_A: u32 = 30;
        const KEY_Q: u32 = 16;
        let keyboard = Keyboard::new(&layout("fr,ru")).expect("fr,ru");
        let (_composer, mut typed_back) = keyboard.typing();
        // French: the key of 1 gives & alone, 1 with Shift; the key of A
        // on a US keyboard gives Q.
        let ampersand = typed_back.resolve(KEY_1);
        assert_eq!(
            (ampersand.keysym.raw(), ampersand.hex_digit),
            (keysyms::KEY_ampersand, Some('1'))
        );
        // Control and Shift held, as Unicode entry begins.
        typed_back.set_modifiers(Modifiers {
            depressed: 0x5,
            ..Modifiers::default()
        });
        assert_eq!(typed_back.resolve(KEY_1).hex_digit, Some('1'));
        assert_eq!(typed_back.resolve(KEY_Q).hex_digit, Some('a'));
        // Russian: the key of F gives a Cyrillic letter; the French layout
        // of the same key gives the digit's letter.
        typed_back.set_modifiers(Modifiers {
            group: 1,
            ..Modifiers::default()
        });
        let ef = typed_back.resolve(KEY_A);
        assert_eq!(
            (ef.keysym.raw(), ef.hex_digit),
            (keysyms::KEY_Cyrillic_ef, None)
        );
        assert_eq!(typed_back.resolve(KEY_Q).hex_digit, Some('a'));
    }

    #[test]
    fn a_compose_table_that_cannot_be_had_is_said_and_keys_go_uncomposed() {
        let missing = ComposeTable::for_locale(Path::new("/atomos-nowhere"), "C");
        let (keyboard, said) = Keyboard::machine(
            Ok(String::from("XKBLAYOUT=\"de\"\n")),
            Ok(Vec::new()),
            missing,
        )
        .expect("de");
        assert_eq!(
            named(&said, "/atomos-nowhere/en_US.UTF-8/Compose"),
            [
                (
                    Priority::Warning,
                    COMPOSITOR_COMPOSE_TABLE_UNREAD.name,
                    true
                ),
                (Priority::Info, COMPOSITOR_KEYBOARD_LAYOUT.name, false)
            ]
        );
        assert!(
            said[0].2.starts_with(
                "the compose table /atomos-nowhere/en_US.UTF-8/Compose could not be read"
            ) && said[0]
                .2
                .ends_with(", so dead keys and the compose key compose nothing"),
            "{said:?}"
        );
        let (composer, _typed_back) = keyboard.typing();
        assert!(format!("{composer:?}").contains("composes: false"));
    }
}

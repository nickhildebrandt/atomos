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

use std::io;
use std::path::Path;

use atomos_journal::message::compositor::{
    COMPOSITOR_COMPOSE_KEY_DEFAULTED, COMPOSITOR_KEYBOARD_LAYOUT,
    COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED,
};
use atomos_journal::{Priority, Said};
use atomos_wayland::seat::Modifiers;
use xkbcommon::xkb;

use super::capabilities::{self, Keys};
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

/// The keymap and the state of the keys.
pub struct Keyboard {
    layout: Layout,
    keymap: xkb::Keymap,
    state: xkb::State,
    text: String,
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
        })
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
    /// [`capabilities::DEVICES`] gave ([`ComposeKey::for_keyboards`]); with
    /// the lines to say of it, the last of which names the layout.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`] when XKB cannot compile `us` either.
    pub fn machine(
        read: Result<String, io::Error>,
        devices: Result<Vec<Keys>, io::Error>,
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
        let compose = ComposeKey::for_keyboards(&devices);
        let (keyboard, fallen) = Self::or_default(&layout.with_compose_key(compose), compose)?;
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
    use atomos_journal::message::compositor::{
        COMPOSITOR_COMPOSE_KEY_DEFAULTED, COMPOSITOR_KEYBOARD_LAYOUT,
        COMPOSITOR_KEYBOARD_LAYOUT_NOT_USED,
    };
    use atomos_journal::{Priority, Said};
    use xkbcommon::xkb;

    use super::{Error, Held, Keyboard, Leds, keycode};
    use crate::input::capabilities;
    use crate::input::layout::{ComposeKey, Layout};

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
        let (german, said) =
            Keyboard::machine(Ok(String::from("XKBLAYOUT=\"de\"\n")), Ok(Vec::new())).expect("de");
        assert_eq!(german.layout().layout, "de");
        assert_eq!(
            named(&said, "de on pc105, options compose:menu"),
            [(Priority::Info, COMPOSITOR_KEYBOARD_LAYOUT.name, true)]
        );
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        let (american, said) = Keyboard::machine(Err(missing), Ok(Vec::new())).expect("us");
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
        let (keyboard, said) = Keyboard::machine(german(), Ok(vec![without])).expect("de");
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
        let (keyboard, _said) = Keyboard::machine(own, Ok(vec![without])).expect("de");
        assert_eq!(keyboard.layout().options, "compose:ralt");
        // Devices that cannot be listed leave Menu, said.
        let refused = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let (keyboard, said) = Keyboard::machine(german(), Err(refused)).expect("de");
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
}

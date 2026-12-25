// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine's keyboard layout, as the `keyboard` module wrote it into
//! `/etc/default/keyboard`: the file Debian's `console-setup` reads for the
//! console and systemd reads as `/etc/vconsole.conf`, so that the console
//! and the desktop mean the same by every key (docs/modules/keyboard.md).
//! Mutter takes its first layout from the system's in the same way, through
//! systemd-localed, which on Debian reads this file.
//!
//! The file is a fragment of shell. Only the four XKB assignments are read,
//! each a word of XKB's own characters, bare or in one pair of quotes; any
//! other assignment is no layout's, and is passed over. Anything a shell
//! would expand -- a `$`, a backquote, a backslash -- or a line that is no
//! assignment is refused, so that what is read is what a shell would have
//! read too.

use std::fmt;

use super::capabilities::{KEY_COMPOSE, Keys};

/// Where the machine's layout is written.
pub const PATH: &str = "/etc/default/keyboard";

/// The key the desktop makes its compose key (decision 0222), with which
/// `Menu a e` types the ligature ae: the Menu key where a keyboard has one,
/// right Ctrl where none does. Right Alt, GNOME's first offer, is the key a
/// German keyboard types `@`, `{` and the euro with; Caps Lock and the
/// Windows keys each have a use of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposeKey {
    /// The Menu key, `compose:menu`: a key of nearly every desktop
    /// keyboard that no layout types with and GTK opens a context menu
    /// with, which Shift+F10 opens as well.
    Menu,
    /// Right Ctrl, `compose:rctrl`: for a keyboard without a Menu key, as
    /// most laptops' are, where left Ctrl is Control still.
    RightControl,
}

impl ComposeKey {
    /// The compose key for the machine's input devices `devices`: Menu,
    /// unless keyboards are among them and none has a Menu key. A device
    /// that is no keyboard decides nothing, nor does a machine without a
    /// keyboard, which may have one plugged in later.
    #[must_use]
    pub fn for_keyboards(devices: &[Keys]) -> Self {
        let mut keyboards = devices.iter().filter(|keys| keys.is_keyboard()).peekable();
        if keyboards.peek().is_some() && !keyboards.any(|keys| keys.has(KEY_COMPOSE)) {
            Self::RightControl
        } else {
            Self::Menu
        }
    }

    /// XKB's option that makes it the compose key.
    #[must_use]
    pub const fn option(self) -> &'static str {
        match self {
            Self::Menu => "compose:menu",
            Self::RightControl => "compose:rctrl",
        }
    }

    /// The XKB options that give the key another use, each by its name: a
    /// layout switch, a level, Control or Super on Menu; a layout switch, a
    /// level, Alt, the Windows key or a Korean key on right Ctrl. An option
    /// that only adds the key's function to another key -- `caps:menu`,
    /// `ctrl:ralt_rctrl` -- leaves it free.
    const fn taken_by(self) -> &'static [&'static str] {
        match self {
            Self::Menu => &[
                "grp:menu_switch",
                "grp:win_menu_select",
                "grp:menu_toggle",
                "grp:lctrl_lwin_rctrl_menu",
                "lv3:menu_switch",
                "lv5:menu_switch",
                "ctrl:menu_rctrl",
                "altwin:menu",
                "altwin:menu_win",
            ],
            Self::RightControl => &[
                "grp:rctrl_switch",
                "grp:ctrl_select",
                "grp:rctrl_rshift_toggle",
                "grp:ctrl_shift_toggle_bidir",
                "grp:rctrl_ralt_toggle",
                "grp:ctrl_alt_toggle_bidir",
                "grp:rctrl_toggle",
                "grp:lctrl_lwin_rctrl_menu",
                "lv3:switch",
                "lv5:rctrl_switch",
                "ctrl:rctrl_ralt",
                "ctrl:swap_ralt_rctl",
                "ctrl:swap_rwin_rctl",
                "korean:rctrl_hangul",
                "korean:rctrl_hanja",
            ],
        }
    }
}

/// A keyboard layout as XKB names it: its rules' model, layout, variant and
/// options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The keyboard's model, `pc105`.
    pub model: String,
    /// The layout, `de`; several, comma-separated, are several groups.
    pub layout: String,
    /// The layout's variant, `nodeadkeys`; empty for the layout itself.
    pub variant: String,
    /// XKB's options, comma-separated; empty for none.
    pub options: String,
}

impl Default for Layout {
    /// The `keyboard` field's own default: `us`, on a `pc105` keyboard.
    fn default() -> Self {
        Self {
            model: String::from("pc105"),
            layout: String::from("us"),
            variant: String::new(),
            options: String::new(),
        }
    }
}

impl Layout {
    /// The layout with the desktop's compose key `key` among its options,
    /// unless they name a compose key already -- the machine's own choice,
    /// which comes first -- or give `key` another use (an option that moves
    /// that key elsewhere): what the machine's owner chose wins. The console
    /// has no compose key; the file the console reads is not changed.
    #[must_use]
    pub fn with_compose_key(mut self, key: ComposeKey) -> Self {
        let named = self
            .options
            .split(',')
            .any(|option| option.starts_with("compose:") || key.taken_by().contains(&option));
        if !named {
            if !self.options.is_empty() {
                self.options.push(',');
            }
            self.options.push_str(key.option());
        }
        self
    }
}

impl fmt::Display for Layout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.layout)?;
        if !self.variant.is_empty() {
            write!(formatter, " ({})", self.variant)?;
        }
        write!(formatter, " on {}", self.model)?;
        if !self.options.is_empty() {
            write!(formatter, ", options {}", self.options)?;
        }
        Ok(())
    }
}

/// Why the file was not read as a layout.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line is no assignment.
    #[error("line {line} is no assignment")]
    NoAssignment {
        /// The line, counted from 1.
        line: usize,
    },
    /// A value is quoted unevenly, or holds what a shell would expand.
    #[error("line {line}'s value is not a word a shell reads as it is")]
    Unquotable {
        /// The line, counted from 1.
        line: usize,
    },
    /// A value holds a character no XKB name has.
    #[error("line {line}'s value holds {character:?}, which no XKB name has")]
    Character {
        /// The line, counted from 1.
        line: usize,
        /// The character.
        character: char,
    },
    /// No layout is named.
    #[error("no XKBLAYOUT is set")]
    NoLayout,
}

/// The layout `text`, the file's content, names.
///
/// # Errors
///
/// When a line is no assignment, a value is not one plain word, or the
/// file names no layout.
pub fn read(text: &str) -> Result<Layout, Error> {
    let mut layout = Layout {
        layout: String::new(),
        ..Layout::default()
    };
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .filter(|(name, _)| is_name(name))
            .ok_or(Error::NoAssignment { line: number })?;
        let value = unquoted(value).ok_or(Error::Unquotable { line: number })?;
        let field = match name {
            "XKBMODEL" => &mut layout.model,
            "XKBLAYOUT" => &mut layout.layout,
            "XKBVARIANT" => &mut layout.variant,
            "XKBOPTIONS" => &mut layout.options,
            _ => continue,
        };
        if let Some(character) = value.chars().find(|character| !is_xkb(*character)) {
            return Err(Error::Character {
                line: number,
                character,
            });
        }
        value.clone_into(field);
    }
    if layout.layout.is_empty() {
        return Err(Error::NoLayout);
    }
    Ok(layout)
}

/// The layout of the file whose reading gave `read`: the file's, or the
/// `keyboard` field's default where the file could not be read or names
/// no layout, with the line that says why.
#[must_use]
pub fn chosen(read: Result<String, std::io::Error>) -> (Layout, Option<String>) {
    let why = match read {
        Ok(text) => match self::read(&text) {
            Ok(layout) => return (layout, None),
            Err(error) => error.to_string(),
        },
        Err(error) => atomos_error::said(&error),
    };
    let layout = Layout::default();
    let line = format!("{PATH} gave no layout, so the keyboard is {layout}: {why}");
    (layout, Some(line))
}

/// Whether `name` is a shell variable's name.
fn is_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// `value` without its one pair of quotes, where a shell would read it as
/// it stands: nothing it expands or escapes, no whitespace outside quotes.
fn unquoted(value: &str) -> Option<&str> {
    let (inner, bare) = match value.as_bytes() {
        [b'"', .., b'"'] | [b'\'', .., b'\''] => (&value[1..value.len() - 1], false),
        _ => (value, true),
    };
    let quote_or_expansion = |character: char| matches!(character, '"' | '\'' | '$' | '`' | '\\');
    let expands = inner.contains(quote_or_expansion);
    let splits = bare && inner.contains(char::is_whitespace);
    (!expands && !splits).then_some(inner)
}

/// Whether `character` may stand in an XKB name or a list of them: the
/// rules' names are made of letters, digits and `_-+:().,`.
fn is_xkb(character: char) -> bool {
    character.is_ascii_alphanumeric() || "_-+:().,".contains(character)
}

#[cfg(test)]
mod tests {
    use super::{ComposeKey, Error, Layout, chosen, read};
    use crate::input::capabilities;

    #[test]
    fn the_file_the_keyboard_module_writes_is_read_whole() {
        let text = "# KEYBOARD CONFIGURATION FILE\n\nXKBMODEL=\"pc105\"\nXKBLAYOUT=\"de\"\nXKBVARIANT=\"\"\nXKBOPTIONS=\"\"\nBACKSPACE=\"guess\"\nKEYMAP=de\n";
        assert_eq!(
            read(text),
            Ok(Layout {
                model: "pc105".to_owned(),
                layout: "de".to_owned(),
                variant: String::new(),
                options: String::new(),
            })
        );
    }

    #[test]
    fn bare_and_single_quoted_values_variants_and_options_are_read() {
        let layout = read(
            "XKBMODEL=pc104\nXKBLAYOUT='de,us'\n  XKBVARIANT=nodeadkeys\nXKBOPTIONS=\"grp:alt_shift_toggle,ctrl:nocaps\"\n",
        )
        .expect("a layout");
        assert_eq!(layout.model, "pc104");
        assert_eq!(layout.layout, "de,us");
        assert_eq!(layout.variant, "nodeadkeys");
        assert_eq!(layout.options, "grp:alt_shift_toggle,ctrl:nocaps");
        assert_eq!(
            layout.to_string(),
            "de,us (nodeadkeys) on pc104, options grp:alt_shift_toggle,ctrl:nocaps"
        );
        assert_eq!(Layout::default().to_string(), "us on pc105");
    }

    #[test]
    fn what_a_shell_would_read_otherwise_is_refused() {
        assert_eq!(
            read("XKBLAYOUT=\"$LAYOUT\"\n"),
            Err(Error::Unquotable { line: 1 })
        );
        assert_eq!(read("XKBLAYOUT=\"de\n"), Err(Error::Unquotable { line: 1 }));
        assert_eq!(
            read("XKBLAYOUT=de us\n"),
            Err(Error::Unquotable { line: 1 })
        );
        assert_eq!(read("XKBLAYOUT=`x`\n"), Err(Error::Unquotable { line: 1 }));
        assert_eq!(
            read("\nexport XKBLAYOUT\n"),
            Err(Error::NoAssignment { line: 2 })
        );
        assert_eq!(read("1X=de\n"), Err(Error::NoAssignment { line: 1 }));
        assert_eq!(read("=de\n"), Err(Error::NoAssignment { line: 1 }));
        assert_eq!(
            read("XKBLAYOUT=\"d e\"\n"),
            Err(Error::Character {
                line: 1,
                character: ' '
            })
        );
        // Another assignment is no layout's, whatever its value.
        assert_eq!(
            read("BACKSPACE=\"guess me\"\nXKBLAYOUT=us\n").map(|layout| layout.layout),
            Ok("us".to_owned())
        );
    }

    #[test]
    fn the_machine_s_layout_is_the_file_s_or_us_said_why() {
        assert_eq!(chosen(Ok("XKBLAYOUT=de\n".to_owned())).0.layout, "de");
        assert_eq!(chosen(Ok("XKBLAYOUT=de\n".to_owned())).1, None);
        let (layout, line) = chosen(Err(std::io::Error::from(std::io::ErrorKind::NotFound)));
        assert_eq!(layout, Layout::default());
        assert!(
            line.as_deref().is_some_and(|line| line.starts_with(
                "/etc/default/keyboard gave no layout, so the keyboard is us on pc105: "
            )),
            "{line:?}"
        );
        let (_, line) = chosen(Ok("XKBLAYOUT=\"\"\n".to_owned()));
        assert!(line.is_some_and(|line| line.ends_with("no XKBLAYOUT is set")));
    }

    /// The default layout with `options`.
    fn with_options(options: &str) -> Layout {
        Layout {
            options: options.to_owned(),
            ..Layout::default()
        }
    }

    #[test]
    fn the_desktop_s_compose_key_joins_the_options_unless_one_is_named() {
        for key in [ComposeKey::Menu, ComposeKey::RightControl] {
            let plain = Layout::default().with_compose_key(key);
            assert_eq!(plain.options, key.option());
            let switching = with_options("grp:alt_shift_toggle").with_compose_key(key);
            assert_eq!(
                switching.options,
                format!("grp:alt_shift_toggle,{}", key.option())
            );
            // The machine's own compose key comes first.
            let own = with_options("ctrl:nocaps,compose:ralt");
            assert_eq!(own.clone().with_compose_key(key), own);
        }
        assert_eq!(ComposeKey::Menu.option(), "compose:menu");
        assert_eq!(ComposeKey::RightControl.option(), "compose:rctrl");
    }

    #[test]
    fn an_option_that_gives_the_key_another_use_keeps_it_and_one_that_adds_to_it_does_not() {
        // A layout switch, a level, Control or Super on the Menu key is the
        // owner's choice, and keeps the key.
        for taken in [
            "grp:menu_toggle",
            "lv3:menu_switch",
            "ctrl:menu_rctrl",
            "altwin:menu",
            "grp:lctrl_lwin_rctrl_menu",
        ] {
            let layout = with_options(taken);
            assert_eq!(layout.clone().with_compose_key(ComposeKey::Menu), layout);
        }
        // So is a layout switch, a level, Alt, the Windows key or a Korean
        // key on right Ctrl.
        for taken in [
            "grp:rctrl_toggle",
            "lv3:switch",
            "ctrl:swap_rwin_rctl",
            "ctrl:rctrl_ralt",
            "korean:rctrl_hangul",
            "grp:lctrl_lwin_rctrl_menu",
        ] {
            let layout = with_options(taken);
            assert_eq!(
                layout.clone().with_compose_key(ComposeKey::RightControl),
                layout
            );
        }
        // Caps Lock as another Menu key leaves Menu free, and right Alt as
        // another Control leaves right Ctrl free; neither takes the other
        // key.
        assert_eq!(
            with_options("caps:menu")
                .with_compose_key(ComposeKey::Menu)
                .options,
            "caps:menu,compose:menu"
        );
        assert_eq!(
            with_options("ctrl:ralt_rctrl")
                .with_compose_key(ComposeKey::RightControl)
                .options,
            "ctrl:ralt_rctrl,compose:rctrl"
        );
        assert_eq!(
            with_options("lv3:switch")
                .with_compose_key(ComposeKey::Menu)
                .options,
            "lv3:switch,compose:menu"
        );
    }

    #[test]
    fn every_option_named_as_taking_a_key_is_one_xkb_knows() {
        let rules = std::fs::read_to_string("/usr/share/X11/xkb/rules/evdev.lst")
            .expect("XKB's list of options");
        let known: Vec<&str> = rules
            .lines()
            .skip_while(|line| *line != "! option")
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        for key in [ComposeKey::Menu, ComposeKey::RightControl] {
            for option in key.taken_by() {
                assert!(known.contains(option), "{option}");
            }
            assert!(known.contains(&key.option()), "{key:?}");
        }
    }

    #[test]
    fn the_compose_key_is_menu_unless_the_machine_s_keyboards_have_none() {
        let keys = |bitmap: &str| capabilities::read(bitmap).expect("a bitmap");
        // Every key from Escape to D, with Menu and without.
        let menu = keys("8000000000000000 fffffffe");
        let without = keys("0 fffffffe");
        let power = keys("8000 10000000000000 0");
        assert_eq!(ComposeKey::for_keyboards(&[]), ComposeKey::Menu);
        assert_eq!(
            ComposeKey::for_keyboards(std::slice::from_ref(&power)),
            ComposeKey::Menu,
            "no keyboard, which may be plugged in later"
        );
        assert_eq!(
            ComposeKey::for_keyboards(&[power.clone(), menu.clone()]),
            ComposeKey::Menu
        );
        assert_eq!(
            ComposeKey::for_keyboards(&[power, without.clone()]),
            ComposeKey::RightControl
        );
        assert_eq!(
            ComposeKey::for_keyboards(&[without.clone(), menu]),
            ComposeKey::Menu,
            "a keyboard plugged in with a Menu key"
        );
        assert_eq!(
            ComposeKey::for_keyboards(&[without.clone(), without]),
            ComposeKey::RightControl
        );
    }

    #[test]
    fn a_file_that_names_no_layout_is_refused() {
        assert_eq!(read(""), Err(Error::NoLayout));
        assert_eq!(read("XKBLAYOUT=\"\"\n"), Err(Error::NoLayout));
        assert_eq!(
            Error::Character {
                line: 3,
                character: '%'
            }
            .to_string(),
            "line 3's value holds '%', which no XKB name has"
        );
    }

    mod properties {
        //! A keyboard file written from a layout reads back as that layout,
        //! whatever else it holds that a shell passes over; one line planted
        //! that the reader must refuse is refused, by its kind and its line.

        use proptest::prelude::*;

        use super::super::{Error, Layout, read};

        /// A value of one of the four fields, as XKB names it: its rules'
        /// characters, `empty` or not; `plain` keeps to those a shell reads
        /// unquoted, without its parentheses.
        fn an_xkb_value(empty: bool, plain: bool) -> impl Strategy<Value = String> {
            let least = usize::from(!empty);
            let characters = if plain {
                "[a-z0-9_+:.,-]"
            } else {
                "[a-z0-9_+:().,-]"
            };
            proptest::string::string_regex(&format!("{characters}{{{least},12}}"))
                .expect("a pattern")
        }

        /// The line `name=value`, its value bare where `quoting` is 0, else in
        /// double quotes (1) or single quotes, and the line indented or not.
        fn written(name: &str, value: &str, quoting: u8, indented: bool) -> String {
            let indent = if indented { "  " } else { "" };
            match quoting {
                0 => format!("{indent}{name}={value}"),
                1 => format!("{indent}{name}=\"{value}\""),
                _ => format!("{indent}{name}='{value}'"),
            }
        }

        /// An assignment of `name` to an XKB value, which it gives with it:
        /// bare where the value is plain, else quoted.
        fn an_assignment(
            name: &'static str,
            empty: bool,
        ) -> impl Strategy<Value = (String, String)> {
            (0..3_u8, any::<bool>()).prop_flat_map(move |(quoting, indented)| {
                an_xkb_value(empty, quoting == 0)
                    .prop_map(move |value| (written(name, &value, quoting, indented), value))
            })
        }

        /// A line a shell that sources the file passes over, as the reader
        /// does: a comment, a blank line, or an assignment of another name
        /// to a word a shell reads as it is.
        fn a_line_passed_over() -> impl Strategy<Value = String> {
            prop_oneof![
                "#[^\n]{0,30}",
                Just(String::new()),
                "[ \t]{1,3}",
                (
                    "(KEYMAP|BACKSPACE|XKB_EXTRA)",
                    "[a-zA-Z0-9_%/.@-]{0,12}",
                    0..3_u8
                )
                    .prop_map(|(name, value, quoting)| written(&name, &value, quoting, false)),
            ]
        }

        /// A keyboard file written from a layout, and the layout: each of the
        /// four fields assigned last its value, or -- but the layout -- left
        /// out, the field's own default then; a field given an earlier value
        /// first, which the last replaces; lines a shell passes over
        /// anywhere.
        fn a_file_and_its_layout() -> impl Strategy<Value = (Vec<String>, Layout)> {
            let field = |name: &'static str| {
                (
                    proptest::option::of(an_assignment(name, true)),
                    proptest::option::of(an_assignment(name, true)),
                )
            };
            (
                (field("XKBMODEL"), field("XKBVARIANT"), field("XKBOPTIONS")),
                proptest::option::of(an_assignment("XKBLAYOUT", true)),
                an_assignment("XKBLAYOUT", false),
                proptest::collection::vec(a_line_passed_over(), 0..6),
            )
                .prop_flat_map(|((model, variant, options), first, layout, passed)| {
                    let mut earlier = Vec::new();
                    let mut last = vec![layout.0.clone()];
                    let mut read = Layout {
                        layout: layout.1,
                        ..Layout::default()
                    };
                    earlier.extend(first.map(|(line, _)| line));
                    for ((before, final_value), field) in [
                        (model, &mut read.model),
                        (variant, &mut read.variant),
                        (options, &mut read.options),
                    ] {
                        if let Some((line, value)) = final_value {
                            earlier.extend(before.map(|(line, _)| line));
                            last.push(line);
                            *field = value;
                        }
                    }
                    last.extend(passed);
                    (Just(earlier), Just(last).prop_shuffle(), Just(read))
                })
                .prop_map(|(mut earlier, last, read)| {
                    earlier.extend(last);
                    (earlier, read)
                })
        }

        /// How the reader refuses a line.
        #[derive(Debug, Clone, Copy)]
        enum Refusal {
            /// As no assignment.
            NoAssignment,
            /// As a value a shell would not read as it stands.
            Unquotable,
            /// As a value holding this character, which no XKB name has.
            Character(char),
        }

        impl Refusal {
            /// The error the reader says of the refused line `line`.
            fn at(self, line: usize) -> Error {
                match self {
                    Self::NoAssignment => Error::NoAssignment { line },
                    Self::Unquotable => Error::Unquotable { line },
                    Self::Character(character) => Error::Character { line, character },
                }
            }
        }

        /// A line the reader refuses, and how: no `=`, or no shell
        /// variable's name before it; a value a shell would expand, unquote
        /// unevenly or split; a value of one of the four fields holding a
        /// character no XKB name has, the first such.
        fn a_refused_line() -> impl Strategy<Value = (String, Refusal)> {
            prop_oneof![
                "[a-z]{1,8}( [a-z]{1,8})?".prop_map(|line| (line, Refusal::NoAssignment)),
                "[0-9-][A-Z]{0,6}=[a-z]{0,4}".prop_map(|line| (line, Refusal::NoAssignment)),
                (
                    "(XKBLAYOUT|XKBMODEL|KEYMAP)",
                    "[a-z]{0,3}",
                    "(\\$|`|\\\\|\"|')",
                    "[a-z]{0,3}",
                    0..3_u8,
                )
                    .prop_map(|(name, before, bad, after, quoting)| {
                        let value = format!("{before}{bad}{after}");
                        (written(&name, &value, quoting, false), Refusal::Unquotable)
                    }),
                ("(XKBLAYOUT|KEYMAP)", "[a-z]{1,3}", "[a-z]{1,3}").prop_map(
                    |(name, before, after)| (
                        format!("{name}={before} {after}"),
                        Refusal::Unquotable
                    )
                ),
                (
                    "(XKBMODEL|XKBLAYOUT|XKBVARIANT|XKBOPTIONS)",
                    "[a-z0-9_+:.,-]{0,4}",
                    proptest::sample::select(vec![
                        '%', ';', '/', '@', '~', '*', '!', ' ', '\u{e9}'
                    ]),
                    "[a-z0-9_+:.,%-]{0,4}",
                    1..3_u8,
                )
                    .prop_map(|(name, before, bad, after, quoting)| {
                        let value = format!("{before}{bad}{after}");
                        (
                            written(&name, &value, quoting, false),
                            Refusal::Character(bad),
                        )
                    }),
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: R21.10. Technique: property, partition. Oracle:
            /// specification (the layout the file was written from).
            ///
            /// A keyboard file written from a layout as keyboard(5) has it --
            /// each field's last assignment, bare or quoted, an earlier one
            /// replaced, a field left out at its default, lines a shell
            /// passes over anywhere -- reads back as that layout.
            #[test]
            fn a_keyboard_file_reads_back_as_the_layout_it_was_written_from(
                (lines, layout) in a_file_and_its_layout()
            ) {
                let text = lines.join("\n");
                prop_assert_eq!(read(&text), Ok(layout), "{:?}", text);
            }

            /// Verifies: R21.10, R18.2. Technique: property, partition. Oracle:
            /// specification (the refusal planted, at its line).
            ///
            /// One line the reader must refuse, planted anywhere in a file
            /// that would read, is refused by its kind and its line: no
            /// assignment; a value a shell would not read as it stands; a
            /// field's value with a character no XKB name has, named. A file
            /// that names no layout, or an empty one, is refused as naming
            /// none.
            #[test]
            fn a_keyboard_file_with_a_line_it_must_refuse_is_refused_at_that_line(
                (lines, _) in a_file_and_its_layout(),
                (refused, refusal) in a_refused_line(),
                at in any::<proptest::sample::Index>(),
                emptied in any::<bool>(),
            ) {
                let mut planted = lines.clone();
                let place = at.index(planted.len() + 1);
                planted.insert(place, refused);
                let text = planted.join("\n");
                prop_assert_eq!(read(&text), Err(refusal.at(place + 1)), "{:?}", text);
                // No layout named: every assignment of it taken out, or the
                // last made empty.
                let mut unnamed: Vec<String> = lines
                    .into_iter()
                    .filter(|line| !line.trim_start().starts_with("XKBLAYOUT="))
                    .collect();
                if emptied {
                    unnamed.push("XKBLAYOUT=\"\"".to_owned());
                }
                let text = unnamed.join("\n");
                prop_assert_eq!(read(&text), Err(Error::NoLayout), "{:?}", text);
            }

            #[test]
            fn a_written_layout_is_read_back(
                layout in "[a-z]{2,3}(,[a-z]{2,3}){0,3}",
                variant in "[a-z_]{0,12}",
            ) {
                let text = format!("XKBMODEL=\"pc105\"\nXKBLAYOUT=\"{layout}\"\nXKBVARIANT=\"{variant}\"\nXKBOPTIONS=\"\"\n");
                let read = read(&text).expect("a layout");
                prop_assert_eq!(read.layout, layout);
                prop_assert_eq!(read.variant, variant);
            }
        }
    }
}

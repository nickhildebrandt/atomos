// SPDX-License-Identifier: Apache-2.0

//! A key as a person presses it: one key, named by its X keysym name as
//! xkbcommon and GDK name it (`n`, `F5`, `Return`, `Page_Down`, `KP_Add`),
//! and the modifiers held with it. The type every key table of the
//! desktop is written in, without a toolkit: today's kit sets GTK's
//! accelerators from it, the UI library's application layer matches its
//! key events against it.
//!
//! A key is made by a `const fn` that refuses a name no keysym has the
//! form of -- empty, or holding anything but ASCII letters, digits and
//! underscores -- and a capital letter where the key is a letter: a
//! letter is one key whatever the case it types, and is written lower
//! case, as GTK writes it back, so that one key has one spelling and two
//! rows of a table compare equal where they name it.
//!
//! ```
//! use atomos_desktop_vocabulary::key::Key;
//!
//! const SAVE_AS: Key = Key::named("s").control().shift();
//! assert_eq!(SAVE_AS.to_string(), "<Shift><Control>s");
//! ```
//!
//! ```compile_fail
//! use atomos_desktop_vocabulary::key::Key;
//!
//! // Refused when the program is compiled: a letter is written lower case.
//! const SAVE_AS: Key = Key::named("S").control().shift();
//! ```

use std::fmt;

/// What a refused key's constructor says, when the program is compiled.
const REFUSED: &str = "a key is named by its keysym name: ASCII letters, digits and underscores, a letter written lower case";

/// The modifiers held with a key.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field for each modifier a key is held with, as GDK's modifier mask has a bit for each"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Modifiers {
    /// Shift.
    pub shift: bool,
    /// Control, "Ctrl" on the key cap.
    pub control: bool,
    /// Alt.
    pub alt: bool,
    /// The logo key, Super: the system's (R7.3).
    pub logo: bool,
}

/// A key and the modifiers held with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    /// The modifiers.
    modifiers: Modifiers,
    /// The keysym name.
    name: &'static str,
}

impl Key {
    /// The key whose keysym name is `name`, pressed alone.
    ///
    /// # Panics
    ///
    /// Where `name` is no keysym name's form: in a constant, when the
    /// program is compiled.
    #[must_use]
    pub const fn named(name: &'static str) -> Self {
        assert!(is_keysym_name(name), "{}", REFUSED);
        Self {
            modifiers: Modifiers {
                shift: false,
                control: false,
                alt: false,
                logo: false,
            },
            name,
        }
    }

    /// The key with Control held as well.
    #[must_use]
    pub const fn control(self) -> Self {
        let mut held = self;
        held.modifiers.control = true;
        held
    }

    /// The key with Shift held as well.
    #[must_use]
    pub const fn shift(self) -> Self {
        let mut held = self;
        held.modifiers.shift = true;
        held
    }

    /// The key with Alt held as well.
    #[must_use]
    pub const fn alt(self) -> Self {
        let mut held = self;
        held.modifiers.alt = true;
        held
    }

    /// The key with the logo key held as well.
    #[must_use]
    pub const fn logo(self) -> Self {
        let mut held = self;
        held.modifiers.logo = true;
        held
    }

    /// The keysym name.
    #[must_use]
    pub const fn keysym(self) -> &'static str {
        self.name
    }

    /// The modifiers held with it.
    #[must_use]
    pub const fn modifiers(self) -> Modifiers {
        self.modifiers
    }

    /// Whether it is the key `other` is: the same keysym name and the same
    /// modifiers. `const`, for the checks a table holds when the program is
    /// compiled.
    #[must_use]
    pub const fn is(self, other: Self) -> bool {
        self.modifiers.shift == other.modifiers.shift
            && self.modifiers.control == other.modifiers.control
            && self.modifiers.alt == other.modifiers.alt
            && self.modifiers.logo == other.modifiers.logo
            && same_text(self.name, other.name)
    }
}

/// A key in GTK's accelerator syntax, its modifiers in the order GTK writes
/// them back (`gtk_accelerator_name`): `<Shift><Control>s`. The form the
/// kit hands GTK, and the form a finding names a key in.
impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (held, written) in [
            (self.modifiers.shift, "<Shift>"),
            (self.modifiers.control, "<Control>"),
            (self.modifiers.alt, "<Alt>"),
            (self.modifiers.logo, "<Super>"),
        ] {
            if held {
                formatter.write_str(written)?;
            }
        }
        formatter.write_str(self.name)
    }
}

/// Whether `name` has a keysym name's form: ASCII letters, digits and
/// underscores, not empty, a single letter lower case.
const fn is_keysym_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() == 1 && bytes[0].is_ascii_uppercase() {
        return false;
    }
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if !(byte.is_ascii_alphanumeric() || byte == b'_') {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `left` and `right` are the same text, in a `const fn`.
pub(crate) const fn same_text(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Key, Modifiers, REFUSED, is_keysym_name};

    #[test]
    fn a_key_is_written_as_gtk_writes_it_back() {
        for (key, written) in [
            (Key::named("F5"), "F5"),
            (Key::named("n").control(), "<Control>n"),
            (Key::named("s").control().shift(), "<Shift><Control>s"),
            (Key::named("s").shift().control(), "<Shift><Control>s"),
            (Key::named("d").control().alt(), "<Control><Alt>d"),
            (Key::named("Return").alt(), "<Alt>Return"),
            (Key::named("e").logo().shift(), "<Shift><Super>e"),
            (Key::named("Page_Down").control(), "<Control>Page_Down"),
        ] {
            assert_eq!(key.to_string(), written);
        }
    }

    #[test]
    fn a_key_says_its_name_and_modifiers() {
        let key = Key::named("z").control().shift();
        assert_eq!(key.keysym(), "z");
        assert_eq!(
            key.modifiers(),
            Modifiers {
                shift: true,
                control: true,
                alt: false,
                logo: false,
            }
        );
        assert_eq!(Key::named("F1").modifiers(), Modifiers::default());
    }

    #[test]
    fn a_key_is_another_where_its_name_and_modifiers_are() {
        let key = Key::named("n").control();
        assert!(key.is(Key::named("n").control()));
        assert!(!key.is(Key::named("n").control().shift()));
        assert!(!key.is(Key::named("n").control().alt()));
        assert!(!key.is(Key::named("n").control().logo()));
        assert!(!key.is(Key::named("n")));
        assert!(!key.is(Key::named("m").control()));
        assert!(!key.is(Key::named("nn").control()));
        // It is judged when the program is compiled, too.
        const { assert!(Key::named("F5").is(Key::named("F5"))) };
    }

    #[test]
    fn a_name_no_keysym_has_the_form_of_is_refused_with_the_rule() {
        for name in ["", "N", "Page Down", "<Control>n", "\u{e9}", "a-b"] {
            assert!(!is_keysym_name(name), "{name:?}");
            let refused = std::panic::catch_unwind(|| Key::named(Box::leak(name.into())));
            let said = refused
                .err()
                .and_then(|payload| payload.downcast_ref::<String>().cloned());
            assert_eq!(said.as_deref(), Some(REFUSED), "{name:?}");
        }
        for name in [
            "n",
            "F10",
            "Page_Down",
            "KP_Add",
            "question",
            "0",
            "XF86Copy",
        ] {
            assert!(is_keysym_name(name), "{name:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_keysym_name_is_admitted_exactly_where_it_has_the_form(name in "[A-Za-z0-9_ <>-]{0,8}") {
            let form = !name.is_empty()
                && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                && !(name.len() == 1 && name.bytes().all(|byte| byte.is_ascii_uppercase()));
            prop_assert_eq!(is_keysym_name(&name), form);
        }
    }
}

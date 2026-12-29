// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/keyboard/cc-input-list-box.c`,
//! `panels/keyboard/cc-keyboard-panel.blp`; ported to Rust, the machine's layouts shown read
//! only and named from XKB's `evdev.lst`.
//!
//! The Keyboard page: GNOME Settings' `panels/keyboard/cc-keyboard-panel.blp`,
//! its input sources, made of the machine's layout as systemd-localed says
//! it (`org.freedesktop.locale1`'s `X11Layout` and `X11Variant`, which it
//! reads from `/etc/default/keyboard`, the file the compositor compiles its
//! keymap from too) and named by XKB's own list of layouts,
//! `/usr/share/X11/xkb/rules/evdev.lst`.
//!
//! On atomos the layout is the configuration's (the `keyboard` module), so
//! the page shows it, and says so, where upstream lets the person add,
//! remove and order input sources: a layout of the person's own waits for
//! the compositor to read one (roadmap M22.18). Upstream names a layout by
//! libgnome-desktop's reading of `evdev.xml`; the list in `evdev.lst`
//! holds the same names, in a form read without an XML reader. A name is
//! shown in the person's language as libgnome-desktop shows it
//! (`gnome-xkb-info.c`): looked up in xkeyboard-config's own catalogue,
//! the translation domain [`DOMAIN`], whose identifiers are the English
//! names the list holds (roadmap M22.129).

use std::collections::BTreeMap;

use atomos_gettext::Message;

use crate::text::Text;
use crate::view::{Group, Kind, Row, View};

/// Where XKB lists its layouts and variants.
pub const LIST: &str = "/usr/share/X11/xkb/rules/evdev.lst";

/// xkeyboard-config's translation domain, whose catalogues translate the
/// names of its layouts and variants (`XKEYBOARD_CONFIG_GETTEXT_PACKAGE`
/// in libgnome-desktop).
pub const DOMAIN: &str = "xkeyboard-config";

/// The most lines a list may have: `evdev.lst` has about 1,100.
pub const LINES: usize = 20_000;

/// The most bytes of a list read: Debian 13's `evdev.lst` has 46 kB, a
/// line 120 bytes at most.
pub const BYTES: usize = 1024 * 1024;

/// The page's messages: upstream's, and the port's own.
pub(crate) mod messages {
    use atomos_gettext::Message;

    /// The group's title.
    pub(crate) const INPUT_SOURCES: Message = Message::new("Input Sources");
    /// Where the layouts come from: the port's.
    pub(crate) const DECLARED: Message =
        Message::new("The keyboard layouts are part of the system configuration.");
}

/// Why a list could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line of a layout's or variant's section that names none.
    #[error("line {0} of the layout list names no layout")]
    Malformed(usize),
    /// A variant whose description names no layout.
    #[error("line {0} of the layout list names a variant of no layout")]
    Orphan(usize),
    /// More lines than a list has.
    #[error("the layout list has more than {LINES} lines")]
    TooLong,
}

/// XKB's names of its layouts and variants.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registry {
    /// Each layout's description, by its name.
    layouts: BTreeMap<String, String>,
    /// Each variant's description, by its layout's name and its own.
    variants: BTreeMap<(String, String), String>,
}

/// The section of the list a line is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    /// Before the first heading, or a section not read.
    Other,
    /// `! layout`.
    Layout,
    /// `! variant`.
    Variant,
}

/// The list `input`, as `evdev.lst` writes it: a heading `! <section>`,
/// then a line per entry, its name, white space and its description.
///
/// # Errors
///
/// [`Error`] for a line of a layout's or variant's that names none, a
/// variant of no layout, and a list longer than [`LINES`].
pub fn read(input: &str) -> Result<Registry, Error> {
    let mut registry = Registry::default();
    let mut section = Section::Other;
    for (index, line) in input.lines().enumerate() {
        let number = index + 1;
        if number > LINES {
            return Err(Error::TooLong);
        }
        if let Some(heading) = line.strip_prefix('!') {
            section = match heading.trim() {
                "layout" => Section::Layout,
                "variant" => Section::Variant,
                _ => Section::Other,
            };
            continue;
        }
        if section == Section::Other || line.trim().is_empty() {
            continue;
        }
        let entry = line.trim_start();
        let (name, description) = entry
            .split_once(char::is_whitespace)
            .map(|(name, rest)| (name, rest.trim()))
            .filter(|(_, description)| !description.is_empty())
            .ok_or(Error::Malformed(number))?;
        if section == Section::Layout {
            registry
                .layouts
                .insert(name.to_owned(), description.to_owned());
        } else {
            let (layout, description) =
                description.split_once(": ").ok_or(Error::Orphan(number))?;
            registry
                .variants
                .insert((layout.to_owned(), name.to_owned()), description.to_owned());
        }
    }
    Ok(registry)
}

impl Registry {
    /// The description of `layout`'s `variant`, or of `layout` itself for
    /// an empty variant, where the list has one.
    #[must_use]
    pub(crate) fn name(&self, layout: &str, variant: &str) -> Option<&str> {
        if variant.is_empty() {
            self.layouts.get(layout)
        } else {
            self.variants.get(&(layout.to_owned(), variant.to_owned()))
        }
        .map(String::as_str)
    }
}

/// The layouts localed says -- `layouts` and `variants` comma-separated,
/// one group of the keymap each -- named by `registry` where it names
/// them, each name as `translated` gives it in the person's language; by
/// XKB's own words where not, which no catalogue translates.
#[must_use]
pub fn view(
    layouts: &str,
    variants: &str,
    registry: &Registry,
    translated: &dyn Fn(&str) -> String,
) -> View {
    let mut variants = variants.split(',');
    let rows = layouts
        .split(',')
        .map(str::trim)
        .filter(|layout| !layout.is_empty())
        .enumerate()
        .map(|(index, layout)| {
            let variant = variants.next().unwrap_or_default().trim();
            let title = registry.name(layout, variant).map_or_else(
                || {
                    if variant.is_empty() {
                        Text::verbatim(layout)
                    } else {
                        Text::verbatim(&format!("{layout} ({variant})"))
                    }
                },
                |name| Text::verbatim(&translated(name)),
            );
            Row::new(&format!("layout-{index}"), title, Kind::Value(None))
                .with_icon("input-keyboard-symbolic")
        })
        .collect();
    View {
        groups: vec![Group {
            key: "input-sources",
            title: Some(Text::of(messages::INPUT_SOURCES)),
            description: Some(Text::of(messages::DECLARED)),
            header: Vec::new(),
            rows,
        }],
        status: None,
    }
}

/// Every message the page can show.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    vec![messages::INPUT_SOURCES, messages::DECLARED]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BYTES, Error, LINES, Registry, all, messages, read, view};
    use crate::text::Text;

    const LIST: &str = "! model\n  pc105           Generic 105-key PC\n\n\
        ! layout\n  us              English (US)\n  de              German\n\
        ! variant\n  nodeadkeys      de: German (no dead keys)\n  intl            us: English (US, intl., with dead keys)\n\
        ! option\n  grp             Switching to another layout\n";

    fn registry() -> Registry {
        read(LIST).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The names as the list has them: English, no catalogue bound.
    fn english(name: &str) -> String {
        name.to_owned()
    }

    #[test]
    fn layouts_and_variants_are_named_by_the_list() {
        let names = registry();
        assert_eq!(names.name("de", ""), Some("German"));
        assert_eq!(
            names.name("de", "nodeadkeys"),
            Some("German (no dead keys)")
        );
        assert_eq!(
            names.name("us", "intl"),
            Some("English (US, intl., with dead keys)")
        );
        assert_eq!(names.name("fr", ""), None);
        assert_eq!(names.name("pc105", ""), None);
    }

    #[test]
    fn the_machine_s_layouts_are_shown_one_row_each() {
        let shown = view("de,us", "nodeadkeys,", &registry(), &english);
        let titles: Vec<String> = shown.groups[0]
            .rows
            .iter()
            .map(|row| row.title.to_string())
            .collect();
        assert_eq!(titles, ["German (no dead keys)", "English (US)"]);
        assert_eq!(
            shown.groups[0].title,
            Some(Text::of(messages::INPUT_SOURCES))
        );
        assert_eq!(
            shown.groups[0].description,
            Some(Text::of(messages::DECLARED))
        );
        assert_eq!(all().len(), 2);
    }

    #[test]
    fn a_layout_the_list_does_not_name_is_shown_by_xkb_s_words() {
        let shown = view("xx, yy", "var", &Registry::default(), &english);
        let titles: Vec<String> = shown.groups[0]
            .rows
            .iter()
            .map(|row| row.title.to_string())
            .collect();
        assert_eq!(titles, ["xx (var)", "yy"]);
        assert_eq!(
            view("", "", &Registry::default(), &english).groups[0].rows,
            []
        );
    }

    #[test]
    fn a_named_layout_is_shown_as_its_catalogue_translates_it() {
        let german = |name: &str| match name {
            "German (no dead keys)" => String::from("Deutsch (ohne Akzenttasten)"),
            other => other.to_owned(),
        };
        let shown = view("de,xx", "nodeadkeys,", &registry(), &german);
        let titles: Vec<String> = shown.groups[0]
            .rows
            .iter()
            .map(|row| row.title.to_string())
            .collect();
        // A code no list names is XKB's word, never looked up.
        assert_eq!(titles, ["Deutsch (ohne Akzenttasten)", "xx"]);
        assert_eq!(super::DOMAIN, "xkeyboard-config");
    }

    #[test]
    fn a_line_that_names_nothing_is_refused_with_its_number() {
        assert_eq!(read("! layout\n  us\n"), Err(Error::Malformed(2)));
        assert_eq!(read("! variant\n  intl  English\n"), Err(Error::Orphan(2)));
        let long = "\n".repeat(LINES + 1);
        assert_eq!(read(&long), Err(Error::TooLong));
    }

    #[test]
    fn the_machine_s_own_list_is_read() {
        // The list every image with the desktop configured carries and every
        // machine the tests run on (xkb-data, which ci/host-setup.sh installs).
        let list = std::fs::read_to_string(super::LIST)
            .unwrap_or_else(|error| panic!("{}: {}", super::LIST, atomos_error::said(&error)));
        assert!(list.len() < BYTES);
        let names = read(&list).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(names.name("us", ""), Some("English (US)"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn no_input_panics(input in "(! (layout|variant|model)\n|[ a-z:]{0,20}\n){0,20}") {
            let _ = read(&input);
        }
    }
}

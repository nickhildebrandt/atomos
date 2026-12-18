// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager's keys: one table of what each does, the keys it
//! takes, and the section and title the shortcuts dialog shows it under
//! (File Roller 44.8's accelerators in `src/fr-application-menu.c` and
//! `src/fr-window-actions-entries.h`, and `src/ui/help-overlay.ui`). The
//! application's accelerators are set from it, and the shortcuts dialog is
//! built from it, so that neither can name a key the other does not (the
//! rulebook, R7.3).
//!
//! A key an action carries names the action, and the dialog shows the keys
//! the application has for it at the time. A key the window handles itself
//! (`Delete` on the list, `Escape` while it works) is written out.

use atomos_desktop_kit::shortcuts::{Item, Keys, Section};

use crate::messages::{self, Message, translated};

/// One key of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    /// The detailed action the keys activate, where an action carries them.
    pub action: Option<&'static str>,
    /// The keys, in GTK's accelerator syntax.
    pub keys: &'static [&'static str],
    /// The section of the shortcuts dialog.
    pub section: Message,
    /// What the dialog says it does.
    pub title: Message,
}

/// A key an action carries.
const fn bound(
    section: Message,
    title: Message,
    action: &'static str,
    keys: &'static [&'static str],
) -> Shortcut {
    Shortcut {
        action: Some(action),
        keys,
        section,
        title,
    }
}

/// Every key of the Archive Manager, in the order of the shortcuts dialog.
pub const TABLE: [Shortcut; 25] = [
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_HELP,
        "app.help",
        &["F1"],
    ),
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_SHORTCUTS,
        "app.shortcuts",
        &["<Control>question"],
    ),
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_CLOSE,
        "window.close",
        &["<Control>w"],
    ),
    bound(
        messages::SECTION_GENERAL,
        messages::SHORTCUT_QUIT,
        "app.quit",
        &["<Control>q"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_NEW,
        "app.new",
        &["<Control>n"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_OPEN,
        "app.open",
        &["<Control>o"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_EXTRACT,
        "win.extract-files",
        &["<Control>e"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_ADD,
        "win.add-files",
        &["<Control>plus"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_SAVE_AS,
        "win.save-as",
        &["<Shift><Control>s"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_PROPERTIES,
        "win.view-properties",
        &["<Alt>Return"],
    ),
    bound(
        messages::SECTION_ARCHIVE,
        messages::SHORTCUT_RENAME,
        "win.rename",
        &["F2"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_SIDEBAR,
        "win.view-sidebar",
        &["F9"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FLAT,
        "win.list-mode::all-files",
        &["<Control>1"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_AS_FOLDER,
        "win.list-mode::as-folder",
        &["<Control>2"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_RELOAD,
        "win.reload",
        &["<Control>r"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_LOCATION,
        "win.focus-location",
        &["<Control>l"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_BACK,
        "win.go-back",
        &["<Alt>Left"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_FORWARD,
        "win.go-forward",
        &["<Alt>Right"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_UP,
        "win.go-up",
        &["<Alt>Up"],
    ),
    bound(
        messages::SECTION_VIEW,
        messages::SHORTCUT_HOME,
        "win.go-home",
        &["<Alt>Home"],
    ),
    bound(
        messages::SECTION_COMMON,
        messages::SHORTCUT_FIND,
        "win.find",
        &["<Control>f"],
    ),
    bound(
        messages::SECTION_COMMON,
        messages::SHORTCUT_SELECT_ALL,
        "win.select-all",
        &["<Control>a"],
    ),
    bound(
        messages::SECTION_COMMON,
        messages::SHORTCUT_DESELECT_ALL,
        "win.deselect-all",
        &["<Shift><Control>a"],
    ),
    // Keys of the list and of the window while it works, not accelerators:
    // an accelerator would take them from every entry.
    Shortcut {
        action: None,
        keys: &["Delete"],
        section: messages::SECTION_COMMON,
        title: messages::SHORTCUT_DELETE,
    },
    Shortcut {
        action: None,
        keys: &["Escape"],
        section: messages::SECTION_COMMON,
        title: messages::SHORTCUT_STOP,
    },
];

/// Gives the application the table's accelerators.
pub fn set(application: &impl gtk::prelude::GtkApplicationExt) {
    for shortcut in TABLE {
        if let Some(action) = shortcut.action {
            application.set_accels_for_action(action, shortcut.keys);
        }
    }
}

/// The table as the shortcuts dialog shows it, in the user's language.
#[must_use]
pub fn sections() -> Vec<Section> {
    let mut sections: Vec<Section> = Vec::new();
    for shortcut in TABLE {
        let title = translated(shortcut.section);
        let keys = shortcut.action.map_or_else(
            || {
                Keys::Written(
                    shortcut
                        .keys
                        .first()
                        .copied()
                        .unwrap_or_default()
                        .to_owned(),
                )
            },
            |action| Keys::Action(action.to_owned()),
        );
        let item = Item {
            title: translated(shortcut.title),
            keys,
        };
        match sections.last_mut() {
            Some(section) if section.title == title => section.items.push(item),
            _ => sections.push(Section {
                title,
                items: vec![item],
            }),
        }
    }
    sections
}

#[cfg(test)]
mod tests {
    use super::{Shortcut, TABLE, bound, sections};
    use crate::messages;

    #[test]
    fn a_bound_key_names_its_action() {
        assert_eq!(
            bound(
                messages::SECTION_GENERAL,
                messages::SHORTCUT_HELP,
                "app.help",
                &["F1"],
            ),
            Shortcut {
                action: Some("app.help"),
                keys: &["F1"],
                section: messages::SECTION_GENERAL,
                title: messages::SHORTCUT_HELP,
            }
        );
        assert_eq!(TABLE[0].action, Some("app.help"));
        assert_eq!(
            sections()
                .iter()
                .map(|section| section.items.len())
                .sum::<usize>(),
            TABLE.len()
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What kind of element a person sees: the role of each kind the library's
//! components have, and the word a golden writes it with.

use std::fmt;

/// The kind of element a person sees, one for each kind of the library's
/// components that a person can tell apart (design §6.3), and no more.
///
/// A component of no kind of its own takes the role a person reads it as:
/// a row of a boxed list is a [`Role::ListItem`], an expander row one with
/// the [`crate::State::Expanded`] state, a menu button a [`Role::Button`]
/// that is expanded while its menu is open, a chart an [`Role::Image`]. A
/// node only of layout -- a box, a clamp, a scrolled view -- has no role at
/// all: it has no [`crate::Semantics`], and its children stand in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// A window of an app, the root of its tree.
    Window,
    /// A dialog: preferences, About, the shortcuts, a popover that is no
    /// menu.
    Dialog,
    /// A dialog that asks a person to decide before going on.
    AlertDialog,
    /// A menu: a popover menu, a context menu.
    Menu,
    /// A tooltip.
    Tooltip,
    /// A toast: a short message that goes by itself.
    Toast,
    /// A banner: a message across the top of a view until it is dealt
    /// with.
    Banner,
    /// A group of elements: a preferences group, a status page, a header
    /// bar's part.
    Group,
    /// A heading: a page's, a group's or a dialog's title.
    Heading,
    /// A separator between elements.
    Separator,
    /// A toolbar: a header bar, a bottom bar, a path bar.
    Toolbar,
    /// A list: a boxed list, a sidebar, a grid of items, a completion's
    /// choices.
    List,
    /// An item of a list: an action row, an expander row, a grid's item.
    ListItem,
    /// A table: a column view.
    Table,
    /// A row of a table.
    TableRow,
    /// A column's header in a table.
    ColumnHeader,
    /// A cell of a table's row.
    TableCell,
    /// The tabs a view is switched by: a tab bar, a view switcher.
    TabList,
    /// A tab of a tab list.
    Tab,
    /// The view a tab shows: a tab's page, a view stack's page.
    TabPanel,
    /// A text a person reads.
    Label,
    /// A picture, an icon or a chart.
    Image,
    /// A link: the About dialog's website, a link in a label's text.
    Link,
    /// A button.
    Button,
    /// A button that stays pressed until pressed again.
    ToggleButton,
    /// A check box.
    CheckBox,
    /// A radio button: one choice of several.
    RadioButton,
    /// A switch, alone or in a switch row.
    Switch,
    /// A slider.
    Slider,
    /// A spin button, alone or in a spin row.
    SpinButton,
    /// A combo box: a drop-down, a combo row.
    ComboBox,
    /// An item of a menu.
    MenuItem,
    /// An item of a menu that is checked or not.
    CheckMenuItem,
    /// An item of a menu that is one choice of several.
    RadioMenuItem,
    /// A field of one line of text: an entry, an entry row.
    TextField,
    /// A field a search is typed in.
    SearchField,
    /// A field a password is typed in: its value is always
    /// [`crate::Value::Masked`].
    PasswordField,
    /// An area of several lines of text: a text view.
    TextArea,
    /// A progress bar.
    ProgressBar,
    /// A meter: a level bar.
    Meter,
    /// A spinner, shown while a piece of work runs.
    Spinner,
    /// A canvas a person draws or acts on.
    Canvas,
}

impl Role {
    /// Every role, in the order the enum declares them.
    pub const ALL: [Self; 42] = [
        Self::Window,
        Self::Dialog,
        Self::AlertDialog,
        Self::Menu,
        Self::Tooltip,
        Self::Toast,
        Self::Banner,
        Self::Group,
        Self::Heading,
        Self::Separator,
        Self::Toolbar,
        Self::List,
        Self::ListItem,
        Self::Table,
        Self::TableRow,
        Self::ColumnHeader,
        Self::TableCell,
        Self::TabList,
        Self::Tab,
        Self::TabPanel,
        Self::Label,
        Self::Image,
        Self::Link,
        Self::Button,
        Self::ToggleButton,
        Self::CheckBox,
        Self::RadioButton,
        Self::Switch,
        Self::Slider,
        Self::SpinButton,
        Self::ComboBox,
        Self::MenuItem,
        Self::CheckMenuItem,
        Self::RadioMenuItem,
        Self::TextField,
        Self::SearchField,
        Self::PasswordField,
        Self::TextArea,
        Self::ProgressBar,
        Self::Meter,
        Self::Spinner,
        Self::Canvas,
    ];

    /// The word a golden writes the role with: its name, its words in
    /// lower case and joined by hyphens (`check-box`).
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::Dialog => "dialog",
            Self::AlertDialog => "alert-dialog",
            Self::Menu => "menu",
            Self::Tooltip => "tooltip",
            Self::Toast => "toast",
            Self::Banner => "banner",
            Self::Group => "group",
            Self::Heading => "heading",
            Self::Separator => "separator",
            Self::Toolbar => "toolbar",
            Self::List => "list",
            Self::ListItem => "list-item",
            Self::Table => "table",
            Self::TableRow => "table-row",
            Self::ColumnHeader => "column-header",
            Self::TableCell => "table-cell",
            Self::TabList => "tab-list",
            Self::Tab => "tab",
            Self::TabPanel => "tab-panel",
            Self::Label => "label",
            Self::Image => "image",
            Self::Link => "link",
            Self::Button => "button",
            Self::ToggleButton => "toggle-button",
            Self::CheckBox => "check-box",
            Self::RadioButton => "radio-button",
            Self::Switch => "switch",
            Self::Slider => "slider",
            Self::SpinButton => "spin-button",
            Self::ComboBox => "combo-box",
            Self::MenuItem => "menu-item",
            Self::CheckMenuItem => "check-menu-item",
            Self::RadioMenuItem => "radio-menu-item",
            Self::TextField => "text-field",
            Self::SearchField => "search-field",
            Self::PasswordField => "password-field",
            Self::TextArea => "text-area",
            Self::ProgressBar => "progress-bar",
            Self::Meter => "meter",
            Self::Spinner => "spinner",
            Self::Canvas => "canvas",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Role;

    /// The place of `role` in [`Role::ALL`]: a match the compiler holds to
    /// every variant, so that a role added to the enum is added to the list
    /// too.
    const fn place(role: Role) -> usize {
        match role {
            Role::Window => 0,
            Role::Dialog => 1,
            Role::AlertDialog => 2,
            Role::Menu => 3,
            Role::Tooltip => 4,
            Role::Toast => 5,
            Role::Banner => 6,
            Role::Group => 7,
            Role::Heading => 8,
            Role::Separator => 9,
            Role::Toolbar => 10,
            Role::List => 11,
            Role::ListItem => 12,
            Role::Table => 13,
            Role::TableRow => 14,
            Role::ColumnHeader => 15,
            Role::TableCell => 16,
            Role::TabList => 17,
            Role::Tab => 18,
            Role::TabPanel => 19,
            Role::Label => 20,
            Role::Image => 21,
            Role::Link => 22,
            Role::Button => 23,
            Role::ToggleButton => 24,
            Role::CheckBox => 25,
            Role::RadioButton => 26,
            Role::Switch => 27,
            Role::Slider => 28,
            Role::SpinButton => 29,
            Role::ComboBox => 30,
            Role::MenuItem => 31,
            Role::CheckMenuItem => 32,
            Role::RadioMenuItem => 33,
            Role::TextField => 34,
            Role::SearchField => 35,
            Role::PasswordField => 36,
            Role::TextArea => 37,
            Role::ProgressBar => 38,
            Role::Meter => 39,
            Role::Spinner => 40,
            Role::Canvas => 41,
        }
    }

    /// A Rust name in upper camel case written as its words in lower case,
    /// joined by hyphens: the rule [`Role::word`] states.
    fn hyphenated(name: &str) -> String {
        let mut word = String::new();
        for character in name.chars() {
            if character.is_ascii_uppercase() && !word.is_empty() {
                word.push('-');
            }
            word.push(character.to_ascii_lowercase());
        }
        word
    }

    /// Verifies: R11.5. Technique: exhaustive. Oracle: specification (the
    /// word is the variant's name in lower case, its words joined by
    /// hyphens).
    #[test]
    fn every_role_is_written_as_its_name_in_hyphenated_lower_case() {
        for (at, role) in Role::ALL.into_iter().enumerate() {
            assert_eq!(place(role), at, "{role:?} stands at its place");
            assert_eq!(role.word(), hyphenated(&format!("{role:?}")));
            assert_eq!(role.to_string(), role.word(), "its Display is its word");
        }
    }

    /// Verifies: R11.5. Technique: exhaustive. Oracle: invariant (no two
    /// roles share a word, so a golden's line names one role).
    #[test]
    fn no_two_roles_are_written_alike() {
        let words: BTreeSet<&str> = Role::ALL.iter().map(|role| role.word()).collect();
        assert_eq!(words.len(), Role::ALL.len());
    }
}

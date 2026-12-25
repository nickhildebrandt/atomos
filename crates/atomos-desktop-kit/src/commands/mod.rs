// SPDX-License-Identifier: Apache-2.0

//! The command search (the desktop's rulebook, R7.5): every command a
//! window offers, found by typing a part of its name, and run from the list
//! -- KDE's command bar (`KCommandBar`) and the search of a Mac's Help menu,
//! in every app of the atomos Desktop at once, with nothing written per app.
//!
//! A window's commands are what it already offers a person, read where they
//! are, so that the search cannot name a command the window does not have,
//! nor miss one it does:
//!
//! - every item of the menus of the window's header bars -- the primary
//!   menu, its standard group and the actions apps offer on the file shown
//!   (R23.2), a view's options (R23.4) -- by the words the menu shows them
//!   with, without their access keys, and none a menu hides while it
//!   cannot run (`hidden-when="action-disabled"`) while it cannot;
//! - every row of the app's key table that names an action (R7.3), by its
//!   title in the shortcuts dialog, under its section;
//! - every button of the window's header bars that runs an action, by the
//!   words it shows -- its label, or its `AdwButtonContent`'s -- or else
//!   its tooltip, the words a button that shows an icon is named by
//!   (R11.1).
//!
//! A command more than one of them lists is found once, by the words of the
//! first: a menu's, then the table's, whose titles say what a command does
//! where a button's tooltip may say why it cannot. A key the
//! table lists without an action -- one the widget with the focus gives a
//! meaning -- is no command: what it does depends on the focus, which the
//! search's own entry holds while it is open.
//!
//! The search is [`search`]'s: `app.commands`, `Shift+Ctrl+P` in every app,
//! a row of the kit's common ones ([`crate::shortcuts::common`]).

pub mod search;

use std::ops::Range;

use adw::prelude::*;
use atomos_journal::Priority;
use atomos_matching::{Candidate, Pattern};

use crate::program::Program;
use crate::{journal, menu, shortcuts, translation, widgets};

/// The application's action that opens the command search over its active
/// window, and closes it where it is open.
pub const ACTION: &str = "app.commands";

/// The key of the command search, in every app of either keyboard, written
/// here alone -- the common keys and every app's table name it from here:
/// the command palette's key of the editors and terminals that have one --
/// Visual Studio Code's, Sublime Text's, Windows Terminal's -- and, with
/// `Shift`, a key no program in a terminal reads. The GNOME HIG's list
/// gives it to Print Preview, which no app of atomos offers as a command:
/// the key stands pending the owner's word (the desktop's rulebook, R7.5).
pub const KEY: &str = "<Shift><Control>p";

/// The attribute of a menu item that `GtkPopoverMenu` hides it by.
const HIDDEN_WHEN: &str = "hidden-when";

/// The value of [`HIDDEN_WHEN`] that hides an item while its action is
/// disabled or missing.
const HIDDEN_WHILE_DISABLED: &str = "action-disabled";

/// One command of a window: an action a person can run, by its name.
#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    /// The action's name with its group's prefix: `win.undo`.
    pub action: String,
    /// The action's target, where a menu item or a key gives it one:
    /// `win.view::basic`'s `"basic"`.
    pub target: Option<glib::Variant>,
    /// What it is called, in the person's language, without an access key.
    pub title: String,
    /// Where the window shows it: the menu's name, or the section of the
    /// shortcuts dialog that lists it; nothing for a header bar's button,
    /// which is in sight.
    pub place: String,
    /// Whether it is left out while it cannot run, as the menu that holds
    /// it hides it (`hidden-when="action-disabled"`).
    pub hidden_while_disabled: bool,
}

impl Command {
    /// The action and its target as one detailed name: `win.view::basic`,
    /// what the application's keys are set for.
    #[must_use]
    pub fn detailed(&self) -> String {
        gio::Action::print_detailed_name(&self.action, self.target.as_ref()).into()
    }
}

/// A command found by what was typed: its place in the window's list, and
/// the parts of its title the typed words matched, in bytes, to highlight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Its index in the list searched.
    pub index: usize,
    /// The parts of its title matched; none where nothing was typed.
    pub matched: Vec<Range<usize>>,
}

/// Every command of `window`, an app's window made of `program`: the items
/// of its header bars' menus as shown, then the rows of its key table that
/// name an action, then its header bars' buttons that run an action, each
/// action and target once -- the first place found -- and none the command
/// search itself.
#[must_use]
pub fn of(window: &impl IsA<gtk::Window>, program: &Program) -> Vec<Command> {
    let window = window.upcast_ref::<gtk::Window>();
    let mut commands = Vec::new();
    for button in widgets::every(window, |button: &gtk::MenuButton| {
        button.is_mapped() && in_header_bar(button) && !menu::in_tab_overview(button)
    }) {
        if let Some(model) = menu::model(&button) {
            let place = button.tooltip_text().map_or_default(String::from);
            items(&model, &place, &mut commands);
        }
    }
    for row in shortcuts::table(program) {
        let Some(detailed) = row.action else {
            continue;
        };
        match gio::Action::parse_detailed_name(detailed) {
            Ok((action, target)) => commands.push(Command {
                action: action.into(),
                target,
                title: translation::message(program.domain, &row.title.message()),
                place: translation::message(program.domain, &row.section),
                hidden_while_disabled: false,
            }),
            // A malformed name runs nothing by its key either; the kit's
            // conformance test refuses it (`keys::violations`).
            Err(error) => journal::failed(
                Priority::Warning,
                "a key's action was left out of the command search",
                &error,
            ),
        }
    }
    commands.extend(
        widgets::every(window, |button: &gtk::Button| {
            button.is_mapped() && in_header_bar(button)
        })
        .filter_map(|button| of_button(&button)),
    );
    distinct(commands)
}

/// The command `button` runs: its action, by the words it shows -- its
/// label, or its `AdwButtonContent`'s -- or else its tooltip. None for a
/// button that runs no action, or has no words.
fn of_button(button: &gtk::Button) -> Option<Command> {
    let action = button.action_name()?;
    let content = button.child().and_downcast::<adw::ButtonContent>();
    let shown = button
        .label()
        .map(|label| (label, button.uses_underline()))
        .or_else(|| {
            content
                .as_ref()
                .map(|content| (content.label(), content.uses_underline()))
        })
        .map(|(label, underlined)| {
            if underlined {
                without_access_key(&label)
            } else {
                label.into()
            }
        });
    let title = shown
        .filter(|title| !title.is_empty())
        .or_else(|| button.tooltip_text().map(String::from))
        .filter(|title| !title.is_empty())?;
    Some(Command {
        action: action.into(),
        target: button.action_target_value(),
        title,
        place: String::new(),
        hidden_while_disabled: false,
    })
}

/// `commands` without the command search, each action and target once,
/// where it came first.
fn distinct(commands: Vec<Command>) -> Vec<Command> {
    let mut kept: Vec<Command> = Vec::with_capacity(commands.len());
    for command in commands {
        let seen = command.action == ACTION
            || kept
                .iter()
                .any(|other| other.action == command.action && other.target == command.target);
        if !seen {
            kept.push(command);
        }
    }
    kept
}

/// Whether `widget` is in a header bar (R23.1): the window's, not a row's
/// own.
fn in_header_bar(widget: &impl IsA<gtk::Widget>) -> bool {
    widget.ancestor(adw::HeaderBar::static_type()).is_some()
}

/// The commands of `model`'s items, in order, into `commands`: an item
/// that runs an action, at `place`; a section's items where the section
/// is; a submenu's items at the submenu's name.
fn items(model: &gio::MenuModel, place: &str, commands: &mut Vec<Command>) {
    for index in 0..model.n_items() {
        let label = model
            .item_attribute_value(
                index,
                gio::MENU_ATTRIBUTE_LABEL,
                Some(glib::VariantTy::STRING),
            )
            .and_then(|label| label.get::<String>())
            .map(|label| without_access_key(&label));
        if let Some(section) = model.item_link(index, gio::MENU_LINK_SECTION) {
            items(&section, place, commands);
        }
        if let Some(submenu) = model.item_link(index, gio::MENU_LINK_SUBMENU) {
            items(&submenu, label.as_deref().unwrap_or(place), commands);
        }
        let action = model
            .item_attribute_value(
                index,
                gio::MENU_ATTRIBUTE_ACTION,
                Some(glib::VariantTy::STRING),
            )
            .and_then(|action| action.get::<String>());
        let hidden = model
            .item_attribute_value(index, HIDDEN_WHEN, Some(glib::VariantTy::STRING))
            .and_then(|hidden| hidden.get::<String>());
        if let (Some(action), Some(title)) = (action, label) {
            commands.push(Command {
                action,
                target: model.item_attribute_value(index, gio::MENU_ATTRIBUTE_TARGET, None),
                title,
                place: place.to_owned(),
                hidden_while_disabled: hidden.as_deref() == Some(HIDDEN_WHILE_DISABLED),
            });
        }
    }
}

/// `label` as it is read, without the access key GTK marks with an
/// underscore before its character: `_New Window` is `New Window`, and two
/// underscores are one written out (`gtk_label_set_text_with_mnemonic`).
#[must_use]
pub fn without_access_key(label: &str) -> String {
    let mut read = String::with_capacity(label.len());
    let mut characters = label.chars();
    while let Some(character) = characters.next() {
        if character == '_' {
            read.extend(characters.next());
        } else {
            read.push(character);
        }
    }
    read
}

/// The commands of `commands` that `typed` finds, the best first: those
/// whose title matches every typed word, each word's characters in order
/// (`atomos_matching`'s fuzzy match, decision 0205), ranked by the match
/// and, where two rank alike, in the window's order. Every command, in the
/// window's order, where nothing is typed.
#[must_use]
pub fn found(typed: &str, commands: &[Command]) -> Vec<Found> {
    let Some(pattern) = Pattern::new(typed) else {
        return (0..commands.len())
            .map(|index| Found {
                index,
                matched: Vec::new(),
            })
            .collect();
    };
    let mut matched: Vec<(atomos_matching::Rank, Found)> = commands
        .iter()
        .enumerate()
        .filter_map(|(index, command)| {
            let found = pattern.fuzzy(&Candidate::new(&command.title))?;
            Some((
                found.rank(),
                Found {
                    index,
                    matched: found.ranges().to_vec(),
                },
            ))
        })
        .collect();
    // The better rank first; the earlier in the window where two rank alike.
    matched.sort_by(|(rank, first), (other, second)| {
        other.cmp(rank).then(first.index.cmp(&second.index))
    });
    matched.into_iter().map(|(_, found)| found).collect()
}

/// `title` as Pango markup, the parts `matched` names in bold: what a row of
/// the search shows, the rest escaped.
#[must_use]
pub fn highlighted(title: &str, matched: &[Range<usize>]) -> String {
    let mut markup = String::with_capacity(title.len() + 7 * matched.len());
    let mut written = 0;
    for range in matched {
        let (Some(before), Some(part)) =
            (title.get(written..range.start), title.get(range.clone()))
        else {
            continue;
        };
        markup.push_str(&glib::markup_escape_text(before));
        markup.push_str("<b>");
        markup.push_str(&glib::markup_escape_text(part));
        markup.push_str("</b>");
        written = range.end;
    }
    markup.push_str(&glib::markup_escape_text(
        title.get(written..).unwrap_or_default(),
    ));
    markup
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use glib::variant::ToVariant;

    use super::{ACTION, Command, Found, distinct, found, highlighted, without_access_key};

    fn command(action: &str, title: &str) -> Command {
        Command {
            action: action.to_owned(),
            target: None,
            title: title.to_owned(),
            place: String::new(),
            hidden_while_disabled: false,
        }
    }

    #[test]
    fn an_access_key_is_read_without_its_underscore() {
        assert_eq!(without_access_key("_New Window"), "New Window");
        assert_eq!(without_access_key("Open in Consol_e"), "Open in Console");
        assert_eq!(without_access_key("snake__case"), "snake_case");
        assert_eq!(without_access_key("end_"), "end");
        assert_eq!(without_access_key(""), "");
    }

    #[test]
    fn nothing_typed_finds_every_command_in_the_window_s_order() {
        let commands = [command("win.a", "Undo"), command("win.b", "Redo")];
        assert_eq!(
            found("  ", &commands),
            [
                Found {
                    index: 0,
                    matched: Vec::new()
                },
                Found {
                    index: 1,
                    matched: Vec::new()
                }
            ]
        );
    }

    #[test]
    fn the_best_match_comes_first_and_alike_ones_keep_their_order() {
        let commands = [
            command("win.a", "Show Preferences"),
            command("win.b", "Print"),
            command("win.c", "Paste"),
            command("win.d", "Undo"),
        ];
        let order: Vec<usize> = found("p", &commands)
            .into_iter()
            .map(|found| found.index)
            .collect();
        // Print and Paste start with it, alike and in order; Preferences
        // has it at a word's start after another word.
        assert_eq!(order, [1, 2, 0]);
        let print = found("prnt", &commands);
        assert_eq!(print.len(), 1);
        assert_eq!(print[0].index, 1);
        assert_eq!(print[0].matched, [0..2, 3..5]);
    }

    #[test]
    fn a_match_is_found_in_any_case_and_accent() {
        let commands = [command("win.a", "R\u{e9}p\u{e9}ter")];
        assert_eq!(found("REPE", &commands).len(), 1);
    }

    #[test]
    fn a_title_is_highlighted_where_it_matched_and_escaped() {
        assert_eq!(
            highlighted("Save & Close", &[0..1, 7..8]),
            "<b>S</b>ave &amp; <b>C</b>lose"
        );
        assert_eq!(highlighted("<i>", &[]), "&lt;i&gt;");
        // A range off a character's boundary is left unmarked.
        assert_eq!(
            highlighted("\u{e9}t\u{e9}", &[Range { start: 1, end: 2 }]),
            "\u{e9}t\u{e9}"
        );
    }

    #[test]
    fn a_command_is_kept_once_where_it_came_first_and_the_search_never() {
        let mut first = command("win.view", "Basic");
        first.target = Some("basic".to_variant());
        let mut other = command("win.view", "Scientific");
        other.target = Some("scientific".to_variant());
        let mut again = command("win.view", "Basic Mode");
        again.target = Some("basic".to_variant());
        let kept = distinct(vec![
            first.clone(),
            command(ACTION, "Search Commands"),
            other.clone(),
            again,
        ]);
        assert_eq!(kept, [first.clone(), other]);
        assert_eq!(first.detailed(), "win.view::basic");
    }

    /// Whether every word of `typed` is a subsequence of `title`, both in
    /// lower-case ASCII: the oracle of a fuzzy match over such texts,
    /// written apart from the matcher.
    fn holds(typed: &str, title: &str) -> bool {
        typed.split_whitespace().all(|word| {
            let mut rest = title.chars();
            word.chars()
                .all(|wanted| rest.any(|character| character == wanted))
        })
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A label written with its underscores doubled and an access key
        /// put before any of its characters reads as the label.
        #[test]
        fn a_label_reads_without_its_access_key(
            label in "[ -~]{0,24}",
            at in 0_usize..=24,
        ) {
            let escaped = label.replace('_', "__");
            proptest::prop_assert_eq!(without_access_key(&escaped), label.clone());
            let characters: Vec<char> = escaped.chars().collect();
            // The marker goes before a character, never into a doubled
            // underscore.
            let mut place = at.min(characters.len());
            while place > 0 && place < characters.len() && characters[place - 1] == '_' {
                place -= 1;
            }
            let marked: String = characters[..place]
                .iter()
                .chain(['_'].iter())
                .chain(characters[place..].iter())
                .collect();
            proptest::prop_assume!(place < characters.len());
            proptest::prop_assert_eq!(without_access_key(&marked), label);
        }

        /// What typing finds is exactly the commands whose titles hold
        /// every typed word's characters in order, each once; nothing
        /// typed finds every command in the window's order.
        #[test]
        fn typing_finds_exactly_the_titles_that_hold_it(
            titles in proptest::collection::vec("[a-e ]{1,12}", 0..12),
            typed in "[a-e ]{0,6}",
        ) {
            let commands: Vec<Command> = titles
                .iter()
                .enumerate()
                .map(|(index, title)| command(&format!("win.c{index}"), title))
                .collect();
            let found = found(&typed, &commands);
            let mut indices: Vec<usize> = found.iter().map(|found| found.index).collect();
            if typed.trim().is_empty() {
                proptest::prop_assert_eq!(indices, (0..commands.len()).collect::<Vec<usize>>());
            } else {
                indices.sort_unstable();
                let expected: Vec<usize> = titles
                    .iter()
                    .enumerate()
                    .filter(|(_, title)| holds(&typed, title))
                    .map(|(index, _)| index)
                    .collect();
                proptest::prop_assert_eq!(indices, expected);
            }
        }

        /// A title highlighted reads as the title, whatever it holds and
        /// wherever it matched.
        #[test]
        fn a_highlighted_title_reads_as_the_title(
            title in "[ -~\u{e9}\u{4e2d}]{0,16}",
            typed in "[a-z ]{0,4}",
        ) {
            let commands = [command("win.a", &title)];
            let matched = found(&typed, &commands)
                .pop()
                .map_or_default(|found| found.matched);
            let markup = highlighted(&title, &matched);
            // Read by Pango as a row shows it: markup that is no markup
            // reads as nothing, which is not the title.
            let text = gtk::pango::parse_markup(&markup, '\0')
                .ok()
                .map(|(_, text, _)| text.to_string());
            proptest::prop_assert_eq!(text, Some(title));
        }
    }
}

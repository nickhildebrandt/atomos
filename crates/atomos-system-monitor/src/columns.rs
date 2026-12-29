// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/column-view-persister.c`; ported to Rust, one helper
//! for both tables, the columns kept by their words and the widths written at close.
//!
//! A table's columns as a person left them -- which are shown, in which
//! order, how wide, and which one sorts -- kept in the table's child schema
//! (`settings::table`'s keys) and given back when the table is made again:
//! upstream's `GsmColumnViewPersister` (`src/column-view-persister.c`) and
//! its tree view's `col-N-visible`, `col-N-width`, `columns-order`,
//! `sort-col` and `sort-order`, one helper for both of the port's tables.
//!
//! - **Shown and order**: `columns`, the columns shown by their words, in
//!   the order shown. A column a person drags elsewhere is written there at
//!   once; a column shown again goes back where the table's own order puts
//!   it among those shown, before the first that comes after it there. The
//!   last column shown is never hidden.
//! - **The chooser**: one stateful action a column, `<prefix>.column-<word>`,
//!   its state whether the column is shown, and a menu of them labelled by
//!   the columns' titles, which is every column's header menu (a header's
//!   right click) and the view options' "Information Fields" (the
//!   rulebook, R23.4 and R23.10: the view's state is kept where it is
//!   shown, never in the preferences).
//! - **Widths**: `column-widths`, the widths of the columns a person
//!   resized, written when the window closes ([`Kept::remember_widths`]):
//!   a column being dragged wider is no setting, and a write per pixel no
//!   change of one (a departure from R8.3, the port record's section 5).
//! - **Sort**: `sort-column` and `sort-descending`, written when the
//!   person sorts by another column or turns the order.
//! - **Narrow**: below the compact width a table keeps only its compact
//!   columns among those shown ([`Kept::set_narrow`]), and shows them all
//!   again above it, without a write: the width is the window's, not the
//!   person's choice.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use gtk::prelude::*;

use crate::settings::{self, table};

/// A table's columns, kept.
#[derive(Debug, Clone)]
pub struct Kept {
    inner: Rc<Inner>,
}

/// What [`Kept`] holds.
#[derive(Debug)]
struct Inner {
    /// The table.
    view: gtk::ColumnView,
    /// The table's child schema.
    settings: gio::Settings,
    /// Every column, by its word, in the table's own order.
    columns: Vec<(&'static str, gtk::ColumnViewColumn)>,
    /// The words of the columns kept below the compact width.
    compact: &'static [&'static str],
    /// The prefix the chooser's actions are inserted under.
    prefix: &'static str,
    /// The chooser's actions.
    actions: gio::SimpleActionGroup,
    /// The chooser's action of each column, by its word, in the table's
    /// own order.
    toggles: Vec<(&'static str, gio::SimpleAction)>,
    /// The chooser's menu.
    menu: gio::Menu,
    /// Whether the table is below the compact width.
    narrow: Cell<bool>,
    /// Whether the columns are being laid out from the settings, which
    /// writes nothing back.
    applying: Cell<bool>,
    /// Whether a look at the columns' order is due once the table is done
    /// moving them.
    moving: Cell<bool>,
}

impl Kept {
    /// The columns of `view` kept in `settings`, a table's child schema:
    /// `columns`, every column by its word in the table's own order, each
    /// already a column of `view`; `compact`, the words of those kept below
    /// the compact width; `prefix`, under which the window inserts
    /// [`Kept::actions`]. The columns are laid out, sized and sorted as the
    /// settings say, and kept so from then on.
    #[must_use]
    pub fn new(
        view: &gtk::ColumnView,
        settings: gio::Settings,
        columns: Vec<(&'static str, gtk::ColumnViewColumn)>,
        compact: &'static [&'static str],
        prefix: &'static str,
    ) -> Self {
        let toggles = columns
            .iter()
            .map(|(word, _)| {
                let action = gio::SimpleAction::new_stateful(
                    &format!("column-{word}"),
                    None,
                    &false.to_variant(),
                );
                (*word, action)
            })
            .collect();
        let kept = Self {
            inner: Rc::new(Inner {
                view: view.clone(),
                settings,
                columns,
                compact,
                prefix,
                actions: gio::SimpleActionGroup::new(),
                toggles,
                menu: gio::Menu::new(),
                narrow: Cell::new(false),
                applying: Cell::new(false),
                moving: Cell::new(false),
            }),
        };
        kept.build();
        kept
    }

    /// The chooser's actions, one a column, which the window inserts under
    /// the prefix given.
    #[must_use]
    pub fn actions(&self) -> gio::SimpleActionGroup {
        self.inner.actions.clone()
    }

    /// The chooser's menu: a toggle a column, labelled by its title.
    #[must_use]
    pub fn menu(&self) -> gio::Menu {
        self.inner.menu.clone()
    }

    /// The chooser's action of the column of `word`'s state: whether it is
    /// shown.
    #[must_use]
    pub fn is_shown(&self, word: &str) -> Option<bool> {
        self.inner
            .actions
            .action_state(&format!("column-{word}"))
            .and_then(|state| state.get())
    }

    /// The words of the columns shown, in the order shown: each the table
    /// has, once, where it is first named; the schema's default where the
    /// setting names none the table has -- a word written by hand, or one
    /// a version before named otherwise. The layout, the chooser's states
    /// and the person's next choice all start from this one list.
    #[must_use]
    pub fn shown(&self) -> Vec<String> {
        let settings = &self.inner.settings;
        let chosen = self.known(
            settings
                .strv(table::COLUMNS)
                .iter()
                .map(ToString::to_string),
        );
        if !chosen.is_empty() {
            return chosen;
        }
        self.known(
            settings
                .default_value(table::COLUMNS)
                .and_then(|value| value.get::<Vec<String>>())
                .unwrap_or_default(),
        )
    }

    /// The words of `words` the table has, each once, where it is first
    /// named.
    fn known(&self, words: impl IntoIterator<Item = String>) -> Vec<String> {
        let mut known: Vec<String> = Vec::new();
        for word in words {
            if self.position(&word).is_some() && !known.contains(&word) {
                known.push(word);
            }
        }
        known
    }

    /// Keeps only the compact columns among those shown, where `narrow`.
    pub fn set_narrow(&self, narrow: bool) {
        if self.inner.narrow.replace(narrow) != narrow {
            self.apply();
        }
    }

    /// Writes the widths of the columns a person resized: when the window
    /// closes.
    pub fn remember_widths(&self) {
        let widths: BTreeMap<String, i32> = self
            .inner
            .columns
            .iter()
            .filter(|(_, column)| column.fixed_width() > 0)
            .map(|(word, column)| ((*word).to_owned(), column.fixed_width()))
            .collect();
        settings::kept(
            self.inner
                .settings
                .set_value(table::COLUMN_WIDTHS, &widths.to_variant()),
            &mut atomos_journal::Process,
        );
    }

    /// The column of `word`'s place in the table's own order.
    fn position(&self, word: &str) -> Option<usize> {
        self.inner.columns.iter().position(|(own, _)| *own == word)
    }

    /// Makes the chooser, lays the columns out, sizes and sorts them, and
    /// follows the settings and the person from then on.
    fn build(&self) {
        let inner = &self.inner;
        for ((word, column), (_, action)) in inner.columns.iter().zip(&inner.toggles) {
            let word: &'static str = word;
            column.set_id(Some(word));
            action.connect_change_state(glib::clone!(
                #[weak(rename_to = kept)]
                self.inner,
                move |_, state| {
                    if let Some(shown) = state.and_then(glib::Variant::get::<bool>) {
                        Self { inner: kept }.toggled(word, shown);
                    }
                }
            ));
            inner.actions.add_action(action);
            #[expect(
                clippy::disallowed_methods,
                reason = "the entry that shows or hides a column names the column (ci/owners.tsv)"
            )]
            inner.menu.append(
                Some(&column.title().unwrap_or_default()),
                Some(&format!("{}.column-{word}", inner.prefix)),
            );
        }
        for (_, column) in &inner.columns {
            column.set_header_menu(Some(&inner.menu));
        }
        self.widths();
        self.apply();
        self.sort();
        inner.settings.connect_changed(
            Some(table::COLUMNS),
            glib::clone!(
                #[weak(rename_to = kept)]
                self.inner,
                move |_, _| Self { inner: kept }.apply()
            ),
        );
        inner.view.columns().connect_items_changed(glib::clone!(
            #[weak(rename_to = kept)]
            self.inner,
            move |_, _, _, _| Self { inner: kept }.moved()
        ));
        // A column view always has its sorter.
        let _ = inner.view.sorter().inspect(|sorter| {
            sorter.connect_changed(glib::clone!(
                #[weak(rename_to = kept)]
                self.inner,
                move |_, _| Self { inner: kept }.sorted()
            ));
        });
    }

    /// Lays the columns out as `columns` says: those shown in its order,
    /// the compact ones alone where narrow, the others hidden after them.
    fn apply(&self) {
        let inner = &self.inner;
        let shown = self.shown();
        let visible: Vec<&String> = if inner.narrow.get() {
            let compact: Vec<&String> = shown
                .iter()
                .filter(|word| inner.compact.contains(&word.as_str()))
                .collect();
            if compact.is_empty() {
                shown.iter().take(1).collect()
            } else {
                compact
            }
        } else {
            shown.iter().collect()
        };
        let hidden = inner
            .columns
            .iter()
            .filter(|(word, _)| !shown.iter().any(|shown| shown == word))
            .map(|(_, column)| (column, false));
        let laid: Vec<(&gtk::ColumnViewColumn, bool)> = shown
            .iter()
            .filter_map(|word| self.position(word))
            .map(|index| {
                let (word, column) = &inner.columns[index];
                (column, visible.iter().any(|shown| shown == word))
            })
            .chain(hidden)
            .collect();
        inner.applying.set(true);
        let columns = inner.view.columns();
        for (place, (column, shown)) in (0..).zip(laid) {
            // A column already in its place is left there: moving it would
            // be a change of the view's columns, and nothing changed.
            if columns.item(place).as_ref() != Some(column.upcast_ref::<glib::Object>()) {
                inner.view.insert_column(place, column);
            }
            column.set_visible(shown);
        }
        inner.applying.set(false);
        self.states();
    }

    /// Looks at the columns' order once the table is done moving them: a
    /// column dragged elsewhere is taken out and put back in, and only the
    /// order after both is the person's.
    fn moved(&self) {
        let inner = &self.inner;
        if inner.applying.get() || inner.moving.replace(true) {
            return;
        }
        glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = kept)]
            self.inner,
            move || {
                kept.moving.set(false);
                Self { inner: kept }.reordered();
            }
        ));
    }

    /// Shows or hides the column of `word`, as the person chose: the last
    /// column shown stays.
    fn toggled(&self, word: &str, show: bool) {
        let mut shown = self.shown();
        let present = shown.iter().any(|own| own == word);
        if show && !present {
            let place = self.position(word).unwrap_or(usize::MAX);
            let at = shown
                .iter()
                .position(|own| self.position(own).is_some_and(|other| other > place))
                .unwrap_or(shown.len());
            shown.insert(at, word.to_owned());
        } else if !show && present && shown.len() > 1 {
            shown.retain(|own| own != word);
        } else {
            // Nothing changes: the action's state stays the setting's.
            self.states();
            return;
        }
        self.write_columns(&shown);
    }

    /// Writes the columns shown as the table now orders them, after a
    /// person dragged one elsewhere.
    fn reordered(&self) {
        let inner = &self.inner;
        if inner.narrow.get() {
            return;
        }
        let shown = self.shown();
        let columns = inner.view.columns();
        let ordered: Vec<String> = (0..columns.n_items())
            .filter_map(|position| {
                columns
                    .item(position)
                    .and_downcast::<gtk::ColumnViewColumn>()
            })
            .filter_map(|column| column.id().map(String::from))
            .filter(|word| shown.contains(word))
            .collect();
        // Every column shown is in the table once it is done moving them;
        // the order is written only where it is another.
        if ordered.len() == shown.len() && ordered != shown {
            self.write_columns(&ordered);
        }
    }

    /// Writes `shown` as the columns shown.
    fn write_columns(&self, shown: &[String]) {
        let words: Vec<&str> = shown.iter().map(String::as_str).collect();
        settings::kept(
            self.inner.settings.set_strv(table::COLUMNS, words),
            &mut atomos_journal::Process,
        );
    }

    /// Sets each action's state to whether its column is shown.
    fn states(&self) {
        let shown = self.shown();
        for (word, action) in &self.inner.toggles {
            action.set_state(&shown.iter().any(|own| own == word).to_variant());
        }
    }

    /// Gives each column the width a person last left it at.
    fn widths(&self) {
        let widths: HashMap<String, i32> = self
            .inner
            .settings
            .value(table::COLUMN_WIDTHS)
            .get()
            .unwrap_or_default();
        for (word, column) in &self.inner.columns {
            if let Some(width) = widths.get(*word).filter(|width| **width > 0) {
                column.set_fixed_width(*width);
            }
        }
    }

    /// Sorts the table as the person last sorted it.
    fn sort(&self) {
        let inner = &self.inner;
        let word = inner.settings.string(table::SORT_COLUMN);
        let order = if inner.settings.boolean(table::SORT_DESCENDING) {
            gtk::SortType::Descending
        } else {
            gtk::SortType::Ascending
        };
        // The sort is laid before the table's sorter is followed: sorting
        // by the setting writes nothing back.
        if let Some(index) = self.position(&word) {
            inner
                .view
                .sort_by_column(Some(&inner.columns[index].1), order);
        }
    }

    /// Writes the column the person sorted by, and its direction; nothing
    /// where the sort was taken away.
    fn sorted(&self) {
        let inner = &self.inner;
        let Some((word, order)) = inner
            .view
            .sorter()
            .and_downcast::<gtk::ColumnViewSorter>()
            .and_then(|sorter| {
                Some((
                    sorter.primary_sort_column()?.id()?,
                    sorter.primary_sort_order(),
                ))
            })
        else {
            return;
        };
        let descending = order == gtk::SortType::Descending;
        let settings = &inner.settings;
        if settings.string(table::SORT_COLUMN) != word {
            settings::kept(
                settings.set_string(table::SORT_COLUMN, &word),
                &mut atomos_journal::Process,
            );
        }
        if settings.boolean(table::SORT_DESCENDING) != descending {
            settings::kept(
                settings.set_boolean(table::SORT_DESCENDING, descending),
                &mut atomos_journal::Process,
            );
        }
    }
}

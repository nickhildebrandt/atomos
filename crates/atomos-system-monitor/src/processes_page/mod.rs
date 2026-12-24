// SPDX-License-Identifier: GPL-3.0-or-later

//! The Processes page (upstream's `src/proctable.cpp` and the Processes
//! page of `data/interface.ui`): every process the table holds, filtered by
//! whose they are and by the search, flat or as the tree of their parents
//! (upstream's Show Dependencies), sorted by the column chosen, and the
//! selection's actions in the action bar and the rows' context menu.
//!
//! One list for both views: a `gtk::TreeListModel` over a `gio::ListStore`
//! of the processes at its top, each [`Process`] holding a store of its
//! children; flat, every process shown is at the top and none has
//! children. Which process hangs under which is the model's to decide
//! ([`forest`]), from which processes are shown ([`Shown::shows`],
//! [`matches`]). A table changes the items in place, adds the processes
//! that started and takes away those that ended, and every store is made
//! to hold exactly what it should, in place: the selection
//! (`gtk::MultiSelection`) follows its processes rather than its rows, and
//! the list does not jump when the selected one ends (upstream's issues
//! #144 and #261); a process that moves to another store, as the tree is
//! turned on or off, is selected again in its new row. The rows are sorted within each level by the column
//! view's sorter through a `gtk::TreeListRowSorter`, by the model's order
//! of each column ([`compare`]).
//!
//! The columns are made here from the model's table of upstream's columns
//! ([`Column::ALL`]): a label each, its text the item's
//! ([`Process::text`]) bound to the item's revision, a number aligned to
//! the end (upstream's #375; its header cannot be, as GTK's column titles
//! offer no alignment), the name in a `gtk::TreeExpander`. Which are shown,
//! their order, widths and the sort are kept by [`Kept`].
//!
//! As upstream, the kernel's threads' parent (`kthreadd`, ID 2) is
//! collapsed when it is first shown in the tree: its hundreds of threads
//! would bury the rest.
//!
//! [`forest`]: atomos_system_monitor_model::processes::forest
//! [`matches`]: atomos_system_monitor_model::processes::matches
//! [`Shown::shows`]: atomos_system_monitor_model::processes::Shown::shows
//! [`compare`]: atomos_system_monitor_model::processes::compare

mod imp;

use std::collections::{HashMap, HashSet};

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::search::Search;
use atomos_system_monitor_model::processes::{self, Column, Process as Value};
use atomos_system_monitor_model::sample::Extras;
use atomos_system_monitor_model::signal::{self, Target};

use crate::columns::Kept;
use crate::messages::{self, Units};
use crate::process::Process;

glib::wrapper! {
    /// The Processes page.
    pub struct ProcessesPage(ObjectSubclass<imp::ProcessesPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// The ID of the kernel's threads' parent, `kthreadd`.
const KERNEL_THREADS: u32 = 2;

/// The columns kept below the compact width.
const COMPACT: &[&str] = &["name", "cpu"];

/// The prefix of the column chooser's actions, inserted on the window.
pub const ACTIONS: &str = "processes";

impl ProcessesPage {
    /// Makes the list, its columns and its context menu.
    fn build(&self) {
        let imp = self.imp();
        let rows = gtk::TreeListRowSorter::new(imp.column_view.sorter());
        let sorted = gtk::SortListModel::new(Some(imp.tree.clone()), Some(rows));
        imp.selection.set_model(Some(&sorted));
        imp.column_view.set_model(Some(&imp.selection));
        for column in Column::ALL {
            imp.column_view.append_column(&self.column(column));
        }
        imp.selection.connect_selection_changed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_, _, _| page.selection_changed()
        ));
        imp.selection.connect_items_changed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_, _, _, _| page.selection_changed()
        ));
        imp.search_bar.connect_entry(&*imp.search_entry);
        atomos_desktop_kit::accessible::name_toggle(&imp.signals_button);
        Search::new(
            &imp.search_entry,
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |text: &str| page.searched(text)
            ),
        );
        imp.context.set_menu_model(Some(&*imp.process_menu));
        imp.context.set_parent(&*imp.column_view);
        imp.context.set_has_arrow(false);
        imp.context.set_halign(gtk::Align::Start);
    }

    /// The column of `column`: its title, its cells and its order.
    fn column(&self, column: Column) -> gtk::ColumnViewColumn {
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_, object| {
                if let Some(cell) = object.downcast_ref::<gtk::ColumnViewCell>() {
                    page.cell(cell, column);
                }
            }
        ));
        let shown =
            gtk::ColumnViewColumn::new(Some(&messages::translated(column.title())), Some(factory));
        shown.set_id(Some(column.word()));
        shown.set_resizable(true);
        shown.set_expand(column == Column::Name);
        shown.set_sorter(Some(&order(column)));
        shown
    }

    /// Fills `cell` of `column`: a label bound to its process's text, a
    /// number's aligned to the end, the name's in the tree's expander and
    /// with the command line as its tooltip; a right click opens the
    /// process menu at the row.
    fn cell(&self, cell: &gtk::ColumnViewCell, column: Column) {
        let label = gtk::Label::new(None);
        if column.is_numeric() {
            label.set_xalign(1.0);
            label.add_css_class("numeric");
        } else {
            label.set_xalign(0.0);
            label.set_ellipsize(gtk::pango::EllipsizeMode::End);
        }
        let row = gtk::PropertyExpression::new(
            gtk::ColumnViewCell::static_type(),
            gtk::Expression::NONE,
            "item",
        );
        let process = row.chain_property::<gtk::TreeListRow>("item");
        let revision = process.chain_property::<Process>("revision");
        gtk::ClosureExpression::with_callback(
            [process.clone().upcast(), revision.upcast()],
            move |values: &[glib::Value]| {
                values
                    .get(1)
                    .and_then(|value| value.get::<Option<glib::Object>>().ok().flatten())
                    .and_downcast::<Process>()
                    .map_or_else(String::new, |process| process.text(column))
            },
        )
        .bind(&label, "label", Some(cell));
        let child: gtk::Widget = if column == Column::Name {
            process
                .chain_property::<Process>("arguments")
                .bind(&label, "tooltip-text", Some(cell));
            let expander = gtk::TreeExpander::new();
            expander.set_child(Some(&label));
            // The cell's row, and none once the cell is let go.
            row.bind(&expander, "list-row", Some(cell));
            process
                .chain_property::<Process>("leaf")
                .bind(&expander, "hide-expander", Some(cell));
            gtk::ObjectExpression::new(self)
                .chain_property::<Self>("dependencies")
                .bind(&expander, "indent-for-icon", gtk::Widget::NONE);
            expander.upcast()
        } else {
            label.upcast()
        };
        let click = gtk::GestureClick::new();
        click.set_button(gtk::gdk::BUTTON_SECONDARY);
        click.connect_pressed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            #[weak]
            cell,
            #[weak]
            child,
            move |_, _, x, y| page.context_menu(Some((&child, x, y, cell.position())))
        ));
        child.add_controller(click);
        cell.set_child(Some(&child));
    }

    /// Keeps the columns in `settings`, the processes' child schema; the
    /// window inserts the chooser's actions under [`ACTIONS`].
    #[must_use]
    pub fn keep(&self, settings: gio::Settings) -> Kept {
        let imp = self.imp();
        let columns = Column::ALL
            .into_iter()
            .filter_map(|column| self.view_column(column).map(|shown| (column.word(), shown)))
            .collect();
        let kept = Kept::new(&imp.column_view, settings, columns, COMPACT, ACTIONS);
        kept.set_narrow(imp.narrow.get());
        let _ = imp.kept.set(kept.clone());
        kept
    }

    /// The columns kept, once the window has kept them.
    #[must_use]
    pub fn kept(&self) -> Option<Kept> {
        self.imp().kept.get().cloned()
    }

    /// The files of each process the columns shown need beyond those every
    /// table reads.
    #[must_use]
    pub fn extras(&self) -> Extras {
        self.imp()
            .kept
            .get()
            .map_or_else(Vec::new, Kept::shown)
            .iter()
            .filter_map(|word| word.parse::<Column>().ok())
            .filter_map(Column::extra)
            .collect()
    }

    /// The column view's column of `column`.
    fn view_column(&self, column: Column) -> Option<gtk::ColumnViewColumn> {
        let columns = self.imp().column_view.columns();
        (0..columns.n_items())
            .filter_map(|position| {
                columns
                    .item(position)
                    .and_downcast::<gtk::ColumnViewColumn>()
            })
            .find(|shown| shown.id().as_deref() == Some(column.word()))
    }

    /// Takes the processes of a new `table`, for the person of `own_uid`:
    /// each process already listed changed in place, each new one added,
    /// each that ended taken away; then laid out and sorted anew.
    pub fn show_table(&self, table: Vec<Value>, own_uid: u32) {
        let imp = self.imp();
        imp.own_uid.set(own_uid);
        let units = self.units();
        let now = glib::DateTime::now_local().ok();
        let mut next: HashMap<(u32, u64), Value> = table
            .into_iter()
            .map(|value| ((value.pid, value.start_ticks), value))
            .collect();
        {
            let mut items = imp.items.borrow_mut();
            items.retain(|key, item| {
                next.remove(key)
                    .map(|value| item.set_value(value, units, now.as_ref()))
                    .is_some()
            });
            for (key, value) in next {
                items.insert(key, Process::new(value, units, now.as_ref()));
            }
        }
        self.relaid();
        // The items changed in place, which no sorter sees: the column
        // view's, which it always has, is asked to sort anew.
        let _ = imp
            .column_view
            .sorter()
            .inspect(|sorter| sorter.changed(gtk::SorterChange::Different));
        self.selection_changed();
    }

    /// How the processes' sizes are written.
    #[must_use]
    pub fn units(&self) -> Units {
        Units {
            iec: self.imp().memory_in_iec.get(),
            bits: false,
        }
    }

    /// Writes every process's texts anew, in the units now chosen.
    fn rewritten(&self) {
        let units = self.units();
        let now = glib::DateTime::now_local().ok();
        for item in self.imp().items.borrow().values() {
            item.rewritten(units, now.as_ref());
        }
    }

    /// Lays the processes shown out: each at the top, or under its parent
    /// in the dependencies' tree, every store made to hold exactly its own;
    /// the processes selected stay selected where they are still shown.
    fn relaid(&self) {
        let imp = self.imp();
        let chosen = self.chosen();
        {
            let items = imp.items.borrow();
            let by_pid: HashMap<u32, &Process> =
                items.values().map(|item| (item.pid(), item)).collect();
            let values: Vec<Value> = items.values().filter_map(Process::value).collect();
            let shown = imp.shown.get();
            let own_uid = imp.own_uid.get();
            let query = imp.query.borrow().clone();
            let laid = processes::forest(
                &values,
                |value| shown.shows(value, own_uid) && processes::matches(value, &query),
                imp.dependencies.get(),
            );
            let mut children: HashMap<u32, Vec<Process>> = HashMap::new();
            let mut roots = Vec::new();
            for (item, parent) in laid
                .into_iter()
                .filter_map(|(pid, parent)| by_pid.get(&pid).map(|item| ((*item).clone(), parent)))
            {
                match parent {
                    Some(parent) => children.entry(parent).or_default().push(item),
                    None => roots.push(item),
                }
            }
            for item in items.values() {
                let own = children.remove(&item.pid()).unwrap_or_default();
                item.set_leaf_shown(own.is_empty());
                placed(&item.children(), &own);
            }
            placed(&imp.roots, &roots);
        }
        self.collapse_kernel_threads();
        self.reselected(&chosen);
    }

    /// Selects again those of `chosen` the list shows: a process moved to
    /// another store -- the tree turned on or off, its parent shown or
    /// hidden -- is a new row, which the selection does not know.
    fn reselected(&self, chosen: &[Process]) {
        if chosen.is_empty() {
            return;
        }
        let selection = &self.imp().selection;
        let wanted: HashSet<&Process> = chosen.iter().collect();
        for position in 0..selection.n_items() {
            if !selection.is_selected(position)
                && self
                    .process_at(position)
                    .is_some_and(|item| wanted.contains(&item))
            {
                selection.select_item(position, false);
            }
        }
    }

    /// Collapses the kernel's threads' parent the first time the tree
    /// shows it.
    fn collapse_kernel_threads(&self) {
        let imp = self.imp();
        if !imp.dependencies.get() {
            return;
        }
        let tree = &imp.tree;
        let first = (0..tree.n_items())
            .filter_map(|position| tree.row(position))
            .find(|row| {
                row.item().and_downcast::<Process>().is_some_and(|item| {
                    item.pid() == KERNEL_THREADS && !item.collapsed_once().replace(true)
                })
            });
        if let Some(row) = first {
            row.set_expanded(false);
        }
    }

    /// The process of the list's row at `position`.
    fn process_at(&self, position: u32) -> Option<Process> {
        self.imp()
            .selection
            .item(position)
            .and_downcast::<gtk::TreeListRow>()
            .and_then(|row| row.item())
            .and_downcast::<Process>()
    }

    /// The processes selected, in the list's order.
    fn chosen(&self) -> Vec<Process> {
        let selection = &self.imp().selection;
        let chosen = selection.selection();
        (0..selection.n_items())
            .filter(|position| chosen.contains(*position))
            .filter_map(|position| self.process_at(position))
            .collect()
    }

    /// The processes selected, as a signal is sent to them, in the list's
    /// order.
    #[must_use]
    pub fn selected(&self) -> Vec<Target> {
        self.chosen().iter().filter_map(Process::target).collect()
    }

    /// The one process selected, which a process's dialog shows; none where
    /// none or several are.
    #[must_use]
    pub fn selected_process(&self) -> Option<Value> {
        match self.chosen().as_slice() {
            [one] => one.value(),
            _ => None,
        }
    }

    /// The list's rows, in the order shown: for the tests.
    #[must_use]
    pub fn rows(&self) -> Vec<Process> {
        (0..self.imp().selection.n_items())
            .filter_map(|position| self.process_at(position))
            .collect()
    }

    /// The depth of each row in the tree, in the order shown: for the
    /// tests.
    #[must_use]
    pub fn depths(&self) -> Vec<u32> {
        let selection = &self.imp().selection;
        (0..selection.n_items())
            .filter_map(|position| selection.item(position).and_downcast::<gtk::TreeListRow>())
            .map(|row| row.depth())
            .collect()
    }

    /// Selects the row at `position` of the list shown: alone, where
    /// `alone`, else beside those selected.
    pub fn select(&self, position: u32, alone: bool) {
        self.imp().selection.select_item(position, alone);
    }

    /// The search entry, which the window's typing is captured into.
    #[must_use]
    pub fn search_entry(&self) -> gtk::SearchEntry {
        self.imp().search_entry.clone()
    }

    /// The rows' context menu: for the tests.
    #[must_use]
    pub fn context(&self) -> gtk::PopoverMenu {
        self.imp().context.clone()
    }

    /// Sorts the list by `column` in `order`.
    pub fn sort_by(&self, column: Column, order: gtk::SortType) {
        let shown = self.view_column(column);
        self.imp().column_view.sort_by_column(shown.as_ref(), order);
    }

    /// Opens the process menu: at the row a person right-clicked -- the
    /// point `x`, `y` of `widget`, the row at `position`, selected alone
    /// where it was not -- or, from the keyboard, over the list, where a
    /// process is selected.
    fn context_menu(&self, at: Option<(&gtk::Widget, f64, f64, u32)>) {
        let imp = self.imp();
        let context = &imp.context;
        match at {
            Some((widget, x, y, position)) => {
                if !imp.selection.is_selected(position) {
                    imp.selection.select_item(position, true);
                }
                let point = widget.compute_point(
                    &*imp.column_view,
                    &gtk::graphene::Point::new(narrowed(x), narrowed(y)),
                );
                context.set_pointing_to(point.map(pointed).as_ref());
            }
            None if self.chosen().is_empty() => return,
            None => context.set_pointing_to(None),
        }
        context.popup();
    }

    /// Filters the list by the search's new `query`.
    fn searched(&self, query: &str) {
        self.imp().query.replace(query.to_owned());
        self.relaid();
    }

    /// Captures typing anywhere in `widget` into the search, or nowhere.
    pub fn set_key_capture(&self, widget: Option<&gtk::Widget>) {
        self.imp().search_bar.set_key_capture_widget(widget);
    }

    /// Shows the action bar while a process is selected, and says whether
    /// a signal may be sent to the selection and whether one process's
    /// dialogs may be opened.
    fn selection_changed(&self) {
        let imp = self.imp();
        let selected = self.selected();
        imp.action_bar.set_revealed(!selected.is_empty());
        let own_uid = imp.own_uid.get();
        let signallable = !selected.is_empty()
            && selected
                .iter()
                .all(|target| signal::permitted(target, own_uid));
        let single = selected.len() == 1;
        let single_own = single && signallable;
        if imp.signallable.replace(signallable) != signallable {
            self.notify_signallable();
        }
        if imp.single.replace(single) != single {
            self.notify_single();
        }
        if imp.single_own.replace(single_own) != single_own {
            self.notify_single_own();
        }
    }
}

/// A pointer's coordinate as graphene takes it.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a coordinate within a window is far inside a single's range"
)]
fn narrowed(coordinate: f64) -> f32 {
    coordinate as f32
}

/// The rectangle of one pixel at `point`, which a popover points to.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a point within a window is far inside an integer's range"
)]
fn pointed(point: gtk::graphene::Point) -> gtk::gdk::Rectangle {
    gtk::gdk::Rectangle::new(point.x().round() as i32, point.y().round() as i32, 1, 1)
}

/// Makes `store` hold exactly `wanted`, in place: the items it holds and
/// should keep stay where they are, those it should not are taken out, the
/// others added at its end -- the order is the sorter's.
fn placed(store: &gio::ListStore, wanted: &[Process]) {
    let wanted_set: HashSet<&Process> = wanted.iter().collect();
    store.retain(|object| {
        object
            .downcast_ref::<Process>()
            .is_some_and(|item| wanted_set.contains(item))
    });
    let held: HashSet<Process> = (0..store.n_items())
        .filter_map(|position| store.item(position).and_downcast::<Process>())
        .collect();
    let added: Vec<Process> = wanted
        .iter()
        .filter(|item| !held.contains(*item))
        .cloned()
        .collect();
    if !added.is_empty() {
        store.extend_from_slice(&added);
    }
}

/// The sorter of a column: the model's order of `column` over the list's
/// processes, anything else equal to all.
#[must_use]
pub fn order(column: Column) -> gtk::CustomSorter {
    gtk::CustomSorter::new(move |one, another| {
        match (
            one.downcast_ref::<Process>(),
            another.downcast_ref::<Process>(),
        ) {
            (Some(one), Some(another)) => one.compared(another, column).into(),
            _ => gtk::Ordering::Equal,
        }
    })
}

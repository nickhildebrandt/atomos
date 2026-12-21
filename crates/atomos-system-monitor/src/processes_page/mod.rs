// SPDX-License-Identifier: GPL-3.0-or-later

//! The Processes page (upstream's `src/proctable.cpp` and the Processes
//! page of `data/interface.ui`): every process the table holds, filtered by
//! whose they are and by the search, sorted by the column chosen -- the
//! processors' share, largest first, as upstream starts -- and the
//! selection's signals in the action bar.
//!
//! The list is a `gio::ListStore` of [`Process`] items under a
//! `gtk::FilterListModel` and a `gtk::SortListModel` whose sorter is the
//! column view's (the rulebook, R4.3). A table changes the items in place,
//! adds the processes that started and takes away those that ended, so the
//! selection follows its processes rather than its rows and the list does
//! not jump when the selected one ends (upstream's issues #144 and #261).
//! What is shown and in what order is the model's to decide
//! (`atomos_system_monitor_model::processes`' [`matches`], [`Shown::shows`]
//! and [`compare`]).
//!
//! [`matches`]: atomos_system_monitor_model::processes::matches
//! [`Shown::shows`]: atomos_system_monitor_model::processes::Shown::shows
//! [`compare`]: atomos_system_monitor_model::processes::compare

mod imp;

use std::collections::HashMap;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_system_monitor_model::processes::{Column, Process as Value};
use atomos_system_monitor_model::signal::{self, Target};

use crate::process::Process;

glib::wrapper! {
    /// The Processes page.
    pub struct ProcessesPage(ObjectSubclass<imp::ProcessesPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl ProcessesPage {
    /// Makes the list, its columns' sorters and its search; the
    /// columns' cells are the template's.
    fn build(&self) {
        let imp = self.imp();
        imp.filter.set_filter_func(glib::clone!(
            #[weak(rename_to = page)]
            self,
            #[upgrade_or]
            false,
            move |item| {
                let imp = page.imp();
                item.downcast_ref::<Process>().is_some_and(|process| {
                    process.is_shown(imp.shown.get(), imp.own_uid.get(), &imp.query.borrow())
                })
            }
        ));
        let filtered = gtk::FilterListModel::new(Some(imp.store.clone()), Some(imp.filter.clone()));
        let sorted = gtk::SortListModel::new(Some(filtered), imp.column_view.sorter());
        imp.selection.set_model(Some(&sorted));
        imp.column_view.set_model(Some(&imp.selection));
        let columns = [
            (&imp.name_column, Column::Name),
            (&imp.cpu_column, Column::Cpu),
            (&imp.pid_column, Column::Pid),
            (&imp.memory_column, Column::Memory),
            (&imp.disk_read_column, Column::DiskRead),
            (&imp.disk_write_column, Column::DiskWrite),
        ];
        for (column, sorted_by) in columns {
            column.set_sorter(Some(&order(sorted_by)));
        }
        imp.column_view
            .sort_by_column(Some(&imp.cpu_column), gtk::SortType::Descending);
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
        imp.search_entry.connect_search_changed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |entry| page.searched(&entry.text())
        ));
    }

    /// Takes the processes of a new `table`, for the person of `own_uid`:
    /// each process already listed changed in place, each new one added,
    /// each that ended taken away; then sorted and filtered anew.
    pub fn show_table(&self, table: Vec<Value>, own_uid: u32) {
        let imp = self.imp();
        imp.own_uid.set(own_uid);
        let mut next: HashMap<(u32, u64), Value> = table
            .into_iter()
            .map(|value| ((value.pid, value.start_ticks), value))
            .collect();
        imp.store.retain(|item| {
            let renewed = item.downcast_ref::<Process>().and_then(|process| {
                let target = process.target()?;
                let value = next.remove(&(target.pid, target.start_ticks))?;
                process.set_value(value);
                Some(())
            });
            renewed.is_some()
        });
        let mut added: Vec<Value> = next.into_values().collect();
        added.sort_by_key(|value| value.pid);
        let items: Vec<Process> = added.into_iter().map(Process::new).collect();
        imp.store.extend_from_slice(&items);
        self.refiltered();
        // The items changed in place, which no sorter sees: the column
        // view's, which it always has, is asked to sort anew.
        let _ = imp
            .column_view
            .sorter()
            .inspect(|sorter| sorter.changed(gtk::SorterChange::Different));
        self.selection_changed();
    }

    /// The processes selected, as a signal is sent to them, in the list's
    /// order.
    #[must_use]
    pub fn selected(&self) -> Vec<Target> {
        let selection = &self.imp().selection;
        let chosen = selection.selection();
        (0..selection.n_items())
            .filter(|position| chosen.contains(*position))
            .filter_map(|position| selection.item(position).and_downcast::<Process>())
            .filter_map(|process| process.target())
            .collect()
    }

    /// The list's rows, in the order shown: for the tests.
    #[must_use]
    pub fn rows(&self) -> Vec<Process> {
        let selection = &self.imp().selection;
        (0..selection.n_items())
            .filter_map(|position| selection.item(position).and_downcast::<Process>())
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

    /// Sorts the list by `column` in `order`.
    pub fn sort_by(&self, column: Column, order: gtk::SortType) {
        let imp = self.imp();
        let shown = match column {
            Column::Name => &imp.name_column,
            Column::Pid => &imp.pid_column,
            Column::Memory => &imp.memory_column,
            Column::DiskRead => &imp.disk_read_column,
            Column::DiskWrite => &imp.disk_write_column,
            Column::Cpu => &imp.cpu_column,
        };
        imp.column_view.sort_by_column(Some(shown), order);
    }

    /// Filters the list by the search's new `query`.
    fn searched(&self, query: &str) {
        self.imp().query.replace(query.to_owned());
        self.refiltered();
    }

    /// Filters the list anew.
    fn refiltered(&self) {
        self.imp().filter.changed(gtk::FilterChange::Different);
    }

    /// Captures typing anywhere in `widget` into the search, or nowhere.
    pub fn set_key_capture(&self, widget: Option<&gtk::Widget>) {
        self.imp().search_bar.set_key_capture_widget(widget);
    }

    /// Shows the action bar while a process is selected, and says whether
    /// a signal may be sent to the selection.
    fn selection_changed(&self) {
        let imp = self.imp();
        let selected = self.selected();
        imp.action_bar.set_revealed(!selected.is_empty());
        let own_uid = imp.own_uid.get();
        let signallable = !selected.is_empty()
            && selected
                .iter()
                .all(|target| signal::permitted(target, own_uid));
        if imp.signallable.replace(signallable) != signallable {
            self.notify_signallable();
        }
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

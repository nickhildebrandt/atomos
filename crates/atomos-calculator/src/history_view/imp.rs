// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `src/math-history.vala`; ported to Rust, the tape grown into a
//! pane with a search.
//!
//! The history pane's subclass: its search bar, its pages and its list.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::history_entry::HistoryEntry;

/// The history pane's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/history_view.ui")]
pub struct HistoryView {
    /// The search bar.
    #[template_child]
    pub(super) search_bar: TemplateChild<gtk::SearchBar>,
    /// The search's entry.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The list, the empty history, or no results.
    #[template_child]
    pub(super) pages: TemplateChild<adw::ViewStack>,
    /// The rows.
    #[template_child]
    pub(super) list: TemplateChild<gtk::ListView>,
}

#[glib::object_subclass]
impl ObjectSubclass for HistoryView {
    const NAME: &'static str = "AtomosCalculatorHistoryView";
    type Type = super::HistoryView;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        HistoryEntry::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for HistoryView {
    fn constructed(&self) {
        self.parent_constructed();
        // The list, the empty history and no results are states of one
        // view: one crossfades into another.
        atomos_desktop_kit::motion::content(&self.pages);
        let view = self.obj();
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, list_item| super::set_up(list_item));
        self.list.set_factory(Some(&factory));
        self.list.connect_activate(glib::clone!(
            #[weak]
            view,
            move |_, position| view.activated(position)
        ));
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(glib::clone!(
            #[weak]
            view,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, modifiers| view.list_key(key, modifiers)
        ));
        self.list.add_controller(keys);
    }
}

impl WidgetImpl for HistoryView {}

impl BinImpl for HistoryView {}

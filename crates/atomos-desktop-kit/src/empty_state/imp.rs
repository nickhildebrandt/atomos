// SPDX-License-Identifier: Apache-2.0

//! The empty state's subclass: its template's status page and button,
//! bound to its properties, and what its kind shows of them.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use gtk::prelude::*;

use super::Kind;
use crate::operations::Operation;

/// The empty state's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::EmptyState)]
#[template(file = "../../data/ui/empty_state.ui")]
pub struct EmptyState {
    /// What the view is: empty, without results or failed.
    #[property(get, set = Self::set_kind, builder(Kind::Empty))]
    pub(super) kind: Cell<Kind>,
    /// The status page's symbolic icon, where the kind shows the app's.
    #[property(get, set = Self::set_icon_name)]
    pub(super) icon_name: RefCell<String>,
    /// The title: what is not there ("No Alarms"), or what failed. While
    /// the state follows an operation, the status page writes the
    /// operation's title instead, and this one again once it ends.
    #[property(get, set = Self::set_title)]
    pub(super) title: RefCell<String>,
    /// The hint under the title, as text: what to do.
    #[property(get, set = Self::set_description)]
    pub(super) description: RefCell<String>,
    /// The button's label, with its mnemonic: "_Add Alarm".
    #[property(get, set = Self::set_label)]
    pub(super) label: RefCell<String>,
    /// The button's detailed action, the one the header's "+" runs too.
    #[property(get, set = Self::set_action_name, nullable)]
    pub(super) action_name: RefCell<Option<String>>,
    /// Whether the state sits in a small place -- a popover, a sidebar, a
    /// dialog's list -- and is drawn smaller.
    #[property(get, set = Self::set_compact)]
    pub(super) compact: Cell<bool>,
    /// The operation the state shows while the view loads, in its kind's
    /// place -- the one way a state loads -- and the watch of its end.
    pub(super) operation: RefCell<Option<(Operation, glib::SignalHandlerId)>>,
    /// The status page.
    #[template_child]
    pub(super) status_page: TemplateChild<adw::StatusPage>,
    /// The button.
    #[template_child]
    pub(super) button: TemplateChild<gtk::Button>,
}

#[glib::object_subclass]
impl ObjectSubclass for EmptyState {
    const NAME: &'static str = "AtomosKitEmptyState";
    type Type = super::EmptyState;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl EmptyState {
    /// Sets the kind, and shows what it shows: what the view's load
    /// found, so that the operation it showed is let go.
    fn set_kind(&self, kind: Kind) {
        self.kind.set(kind);
        self.let_go();
        self.shown();
    }

    /// Lets the operation it follows go, and its watch with it.
    pub(super) fn let_go(&self) {
        if let Some((operation, watch)) = self.operation.take() {
            operation.disconnect(watch);
        }
    }

    /// Sets the title the kind shows.
    fn set_title(&self, title: String) {
        self.title.replace(title);
        self.shown();
    }

    /// Sets the app's icon, shown where the kind shows it.
    fn set_icon_name(&self, icon_name: String) {
        self.icon_name.replace(icon_name);
        self.shown();
    }

    /// Sets the hint, written as text: a name or a reason in it is never
    /// read as markup.
    fn set_description(&self, description: String) {
        self.description.replace(description);
        self.shown();
    }

    /// Sets the button's label, and whether the button shows.
    fn set_label(&self, label: String) {
        self.label.replace(label);
        self.shown();
    }

    /// Sets the button's action, and whether the button shows.
    fn set_action_name(&self, action_name: Option<String>) {
        self.action_name.replace(action_name);
        self.shown();
    }

    /// Sets whether the state is drawn smaller.
    fn set_compact(&self, compact: bool) {
        self.compact.set(compact);
        if compact {
            self.status_page.add_css_class("compact");
        } else {
            self.status_page.remove_css_class("compact");
        }
    }

    /// Shows what the state shows: while it follows an operation, a
    /// spinner, the operation's title and no hint; else the kind's icon --
    /// the app's or the search's -- the app's title and its hint, escaped;
    /// and the button only where the kind has one, the app gave both its
    /// label and its action, and the view does not load.
    pub(super) fn shown(&self) {
        let kind = self.kind.get();
        let followed = self
            .operation
            .borrow()
            .as_ref()
            .map(|(operation, _)| operation.title());
        let loading = followed.is_some();
        if let Some(title) = followed {
            self.status_page.set_title(&title);
            self.status_page.set_description(None);
        } else {
            self.status_page.set_title(&self.title.borrow());
            self.status_page
                .set_description(Some(&glib::markup_escape_text(&self.description.borrow())));
        }
        match (loading, kind) {
            (true, _) => {
                self.status_page.set_icon_name(None);
                let spinner = adw::SpinnerPaintable::new(Some(&*self.status_page));
                self.status_page.set_paintable(Some(&spinner));
            }
            (false, Kind::NoResults) => {
                self.status_page.set_paintable(gtk::gdk::Paintable::NONE);
                self.status_page.set_icon_name(Some(super::SEARCH_ICON));
            }
            (false, Kind::Empty | Kind::Failed) => {
                self.status_page.set_paintable(gtk::gdk::Paintable::NONE);
                let icon_name = self.icon_name.borrow();
                self.status_page
                    .set_icon_name((!icon_name.is_empty()).then_some(icon_name.as_str()));
            }
        }
        let acts = self.action_name.borrow().is_some() && !self.label.borrow().is_empty();
        self.button
            .set_visible(!loading && kind.has_button() && acts);
    }
}

#[glib::derived_properties]
impl ObjectImpl for EmptyState {
    fn constructed(&self) {
        self.parent_constructed();
        self.shown();
    }

    fn dispose(&self) {
        self.let_go();
    }
}

impl WidgetImpl for EmptyState {
    fn grab_focus(&self) -> bool {
        self.button.is_visible() && self.button.grab_focus()
    }
}

impl BinImpl for EmptyState {}

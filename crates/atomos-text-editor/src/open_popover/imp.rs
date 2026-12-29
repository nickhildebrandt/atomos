// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-open-popover.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The open popover's subclass.

#![expect(
    clippy::disallowed_types,
    reason = "the template's stack, held by its widget's struct and given its kind by atomos_desktop_kit::motion as the widget is constructed (rulebook R20.8); the module's, since gtk4-macros' CompositeTemplate names each child's type again in an impl of its own"
)]

use std::cell::RefCell;
use std::sync::LazyLock;

use glib::subclass::Signal;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::recent::Recent;
use crate::recent_row::RecentRow;

/// The open popover's subclass.
#[derive(Debug, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::OpenPopover)]
#[template(file = "../../data/ui/open_popover.ui")]
pub struct OpenPopover {
    /// The search over the recent documents.
    #[template_child]
    pub(super) search_entry: TemplateChild<gtk::SearchEntry>,
    /// The empty states and the list.
    #[template_child]
    pub(super) stack: TemplateChild<adw::ViewStack>,
    /// Scrolls the list.
    #[template_child]
    pub(super) recent: TemplateChild<gtk::ScrolledWindow>,
    /// The recent documents that match the search.
    #[template_child]
    pub(super) list_view: TemplateChild<gtk::ListView>,
    /// The session's recent documents, in its order.
    #[property(get, set = Self::set_model, explicit_notify, nullable)]
    pub(super) model: RefCell<Option<gio::ListModel>>,
    /// The search as it was typed; empty for none. Every row follows it,
    /// to highlight its matches.
    #[property(get)]
    pub(super) query: RefCell<String>,
    /// The documents the list shows: the model's that match the search,
    /// best first.
    pub(super) shown: gio::ListStore,
    /// The handler that ranks the list again when the model changes.
    pub(super) model_handler: RefCell<Option<glib::SignalHandlerId>>,
}

impl Default for OpenPopover {
    fn default() -> Self {
        Self {
            search_entry: TemplateChild::default(),
            stack: TemplateChild::default(),
            recent: TemplateChild::default(),
            list_view: TemplateChild::default(),
            model: RefCell::new(None),
            query: RefCell::new(String::new()),
            shown: gio::ListStore::new::<Recent>(),
            model_handler: RefCell::new(None),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for OpenPopover {
    const NAME: &'static str = "AtomosTextEditorOpenPopover";
    type Type = super::OpenPopover;
    type ParentType = gtk::Popover;

    fn class_init(class: &mut Self::Class) {
        RecentRow::ensure_type();
        class.bind_template();
        // Up on the list's first row goes back to the search: the list
        // view itself does not say when it cannot move up (upstream).
        class.install_action("open-popover.move-up", None, |popover, _, _| {
            popover.move_up();
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for OpenPopover {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // A person chose a recent document: the window opens it,
                // or raises its page where it is open.
                Signal::builder("recent-activated")
                    .param_types([Recent::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        self.obj().set_up();
    }

    fn dispose(&self) {
        self.disconnect_model();
    }
}

impl WidgetImpl for OpenPopover {}

impl PopoverImpl for OpenPopover {}

impl OpenPopover {
    /// Lists `model`'s documents, ranked again whenever it changes.
    fn set_model(&self, model: Option<gio::ListModel>) {
        if *self.model.borrow() == model {
            return;
        }
        self.disconnect_model();
        if let Some(model) = &model {
            self.model_handler
                .replace(Some(self.obj().follow_model(model)));
        }
        self.model.replace(model);
        let popover = self.obj();
        popover.notify_model();
        popover.rank();
    }

    /// Stops following the model.
    fn disconnect_model(&self) {
        if let (Some(handler), Some(model)) =
            (self.model_handler.take(), self.model.borrow().as_ref())
        {
            model.disconnect(handler);
        }
    }
}

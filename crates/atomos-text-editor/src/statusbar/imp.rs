// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-statusbar.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The status bar's subclass: its template's children and what it follows.

use gtk::subclass::prelude::*;

use crate::document::Document;
use crate::page::Page;

/// The status bar's subclass.
#[derive(Debug, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/statusbar.ui")]
pub struct Statusbar {
    /// Vim's command line: `:w`, a search.
    #[template_child]
    pub(super) command_bar_text: TemplateChild<gtk::Label>,
    /// The keys of a Vim command being typed.
    #[template_child]
    pub(super) command_text: TemplateChild<gtk::Label>,
    /// How many lines, or characters within one line, are selected.
    #[template_child]
    pub(super) selection_count: TemplateChild<gtk::Label>,
    /// The cursor's line and column.
    #[template_child]
    pub(super) position: TemplateChild<gtk::Label>,
    /// The page shown.
    pub(super) page: glib::WeakRef<Page>,
    /// Vim's two texts, bound to their labels while a page with Vim's keys
    /// is shown.
    pub(super) vim_bindings: glib::BindingGroup,
    /// The shown document's cursor and loading.
    pub(super) document_signals: glib::SignalGroup,
}

impl Default for Statusbar {
    fn default() -> Self {
        Self {
            command_bar_text: TemplateChild::default(),
            command_text: TemplateChild::default(),
            selection_count: TemplateChild::default(),
            position: TemplateChild::default(),
            page: glib::WeakRef::default(),
            vim_bindings: glib::BindingGroup::new(),
            document_signals: glib::SignalGroup::new::<Document>(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Statusbar {
    const NAME: &'static str = "AtomosTextEditorStatusbar";
    type Type = super::Statusbar;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        // Upstream's stylesheet styles `box.statusbar`.
        class.set_css_name("box");
        class.set_accessible_role(gtk::AccessibleRole::Group);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for Statusbar {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().wire();
    }

    fn dispose(&self) {
        self.vim_bindings.set_source(None::<&glib::Object>);
        self.document_signals.set_target(None::<&glib::Object>);
        self.dispose_template();
        // The box is no template child of its own: unparented here.
        while let Some(child) = gtk::prelude::WidgetExt::first_child(&*self.obj()) {
            gtk::prelude::WidgetExt::unparent(&child);
        }
    }
}

impl WidgetImpl for Statusbar {}

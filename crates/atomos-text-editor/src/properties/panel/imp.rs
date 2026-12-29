// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-properties-panel.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The properties panel's subclass.

use adw::subclass::prelude::*;
use gtk::prelude::*;

use crate::page::Page;
use crate::properties::{Properties, Statistics};

/// The properties panel's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::Panel)]
#[template(file = "../../../data/ui/properties_panel.ui")]
pub struct Panel {
    /// The properties the panel shows, of the page it is given.
    #[template_child]
    pub(super) properties: TemplateChild<Properties>,
    /// The mark that the location row opens the folder.
    #[template_child]
    pub(super) open_image: TemplateChild<gtk::Image>,
    /// The page whose properties are shown.
    #[property(
        name = "page",
        get = |panel: &Self| panel.properties.page(),
        set = Self::set_page,
        type = Option<Page>,
        nullable,
        explicit_notify
    )]
    pub(super) page: std::marker::PhantomData<Option<Page>>,
    /// The properties the panel shows.
    #[property(
        name = "properties",
        get = |panel: &Self| panel.properties.get(),
        type = Properties
    )]
    pub(super) shown: std::marker::PhantomData<Properties>,
}

#[glib::object_subclass]
impl ObjectSubclass for Panel {
    const NAME: &'static str = "AtomosTextEditorPropertiesPanel";
    type Type = super::Panel;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        Properties::ensure_type();
        Statistics::ensure_type();
        class.bind_template();
        class.install_action_async("panel.open-folder", None, |panel, _, _| async move {
            panel.open_folder().await;
        });
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for Panel {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().follow();
    }
}

impl WidgetImpl for Panel {}

impl BinImpl for Panel {}

impl Panel {
    /// Shows the properties of `page`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the properties macro hands the setter the value it owns"
    )]
    fn set_page(&self, page: Option<Page>) {
        if self.properties.page() != page {
            self.properties.set_page(page.as_ref());
            self.obj().notify_page();
        }
    }
}

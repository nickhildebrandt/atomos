// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/disks.c`; ported to Rust as a GTK 4 subclass of the
//! port's template.
//!
//! The File Systems page's subclass: its template's children and its list.

use adw::subclass::prelude::*;

use crate::file_system::FileSystem;

/// The File Systems page's subclass.
#[derive(Debug, gtk::CompositeTemplate)]
#[template(file = "../../data/ui/file_systems_page.ui")]
pub struct FileSystemsPage {
    /// The list.
    #[template_child]
    pub(super) column_view: TemplateChild<gtk::ColumnView>,
    /// The column of the devices.
    #[template_child]
    pub(super) device_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the directories.
    #[template_child]
    pub(super) directory_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the types.
    #[template_child]
    pub(super) type_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of the sizes.
    #[template_child]
    pub(super) total_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of what is free.
    #[template_child]
    pub(super) free_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of what is available.
    #[template_child]
    pub(super) available_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The column of what is used.
    #[template_child]
    pub(super) used_column: TemplateChild<gtk::ColumnViewColumn>,
    /// The file systems listed.
    pub(super) store: gio::ListStore,
}

impl Default for FileSystemsPage {
    fn default() -> Self {
        Self {
            column_view: TemplateChild::default(),
            device_column: TemplateChild::default(),
            directory_column: TemplateChild::default(),
            type_column: TemplateChild::default(),
            total_column: TemplateChild::default(),
            free_column: TemplateChild::default(),
            available_column: TemplateChild::default(),
            used_column: TemplateChild::default(),
            store: gio::ListStore::new::<FileSystem>(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for FileSystemsPage {
    const NAME: &'static str = "AtomosSystemMonitorFileSystemsPage";
    type Type = super::FileSystemsPage;
    type ParentType = adw::Bin;

    fn class_init(class: &mut Self::Class) {
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

impl ObjectImpl for FileSystemsPage {
    fn constructed(&self) {
        self.parent_constructed();
        self.obj().build();
    }
}

impl WidgetImpl for FileSystemsPage {}

impl BinImpl for FileSystemsPage {}

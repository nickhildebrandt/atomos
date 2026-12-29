// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The folder pane, new in the port (the owner, 2026-12-20; roadmap
//! M12.22): the folder a window opened, as a tree in a utility pane at the
//! start of the window, below its header bar.
//!
//! The tree is a `GtkListView` over a `GtkTreeListModel` whose every level
//! is one directory (the module `directory`): listed without waiting, a
//! directory at a time as it is expanded, and followed by a file monitor
//! (the module `listing`), so that what is made, removed or renamed in the
//! folder shows by itself. Hidden entries,
//! and the entries the folder's `.gitignore` files ignore, are not shown
//! unless the pane's menu shows them ("Show Hidden Files", "Show Ignored
//! Files"), each remembered for the application. Activating a file opens
//! it in the window ([`FolderPane::connect_file_activated`]); activating a
//! folder expands or collapses it. Only a regular file -- or a link to
//! one -- is opened: a FIFO or a device is passed over, as reading one
//! would wait for good.
//!
//! The pane changes no file: making, renaming, moving and removing them is
//! Files's work, and its menu opens the folder there. One folder per
//! window, which the session keeps with the window.

mod directory;
mod imp;
mod listing;

use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_desktop_kit::toast;
use atomos_journal::Priority;
use atomos_journal::message::text_editor::TEXT_EDITOR_FOLDER_NOT_SHOWN;

use self::directory::{Directory, Folder};
use crate::messages::{self, translated};

glib::wrapper! {
    /// The folder pane.
    pub struct FolderPane(ObjectSubclass<imp::FolderPane>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl FolderPane {
    /// Calls `activated` with the file a person activated in the tree.
    pub fn connect_file_activated<F: Fn(&Self, &gio::File) + 'static>(
        &self,
        activated: F,
    ) -> glib::SignalHandlerId {
        self.connect_closure(
            "file-activated",
            false,
            glib::closure_local!(move |pane: &Self, file: &gio::File| activated(pane, file)),
        )
    }

    /// The tree's rows, as the list view shows them.
    #[must_use]
    pub fn list_view(&self) -> gtk::ListView {
        self.imp().list_view.clone()
    }

    /// Builds the tree's rows and follows their activation.
    fn set_up(&self) {
        let imp = self.imp();
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, item| {
            item.downcast_ref::<gtk::ListItem>()
                .into_iter()
                .for_each(|item| item.set_child(Some(&row_widget())));
        });
        factory.connect_bind(|_, item| {
            let _ = item.downcast_ref::<gtk::ListItem>().and_then(bind);
        });
        factory.connect_unbind(|_, item| {
            item.downcast_ref::<gtk::ListItem>()
                .and_then(|item| item.child().and_downcast::<gtk::TreeExpander>())
                .into_iter()
                .for_each(|expander| expander.set_list_row(None));
        });
        imp.list_view.set_factory(Some(&factory));
        imp.list_view.connect_activate(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            move |list, position| {
                let _ = pane.activated(list, position);
            }
        ));
        self.show(None);
    }

    /// Shows `folder`'s tree, or none.
    fn show(&self, folder: Option<&gio::File>) {
        let imp = self.imp();
        self.action_set_enabled("folder.open-in-files", folder.is_some());
        self.action_set_enabled("folder.close", folder.is_some());
        imp.stack.set_visible_child_name("tree");
        let Some(folder) = folder else {
            imp.list_view.set_model(None::<&gtk::SingleSelection>);
            imp.shared.replace(None);
            imp.root.replace(None);
            imp.name.set_label("");
            imp.name.set_tooltip_text(None);
            return;
        };
        let shared = Folder::new(self.show_hidden(), self.show_ignored());
        let (root, entries) = Directory::root(folder, &shared);
        let expanded = Rc::clone(&shared);
        let tree = gtk::TreeListModel::new(entries, false, false, move |item| {
            subdirectory(&expanded, item)
        });
        let selection = gtk::SingleSelection::new(Some(tree));
        selection.set_autoselect(false);
        selection.set_can_unselect(true);
        imp.list_view.set_model(Some(&selection));
        imp.name.set_label(&shown_name(folder));
        imp.name.set_tooltip_text(Some(&folder.parse_name()));
        root.listing().connect_failed(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            move |error| pane.failed(error)
        ));
        imp.shared.replace(Some(shared));
        imp.root.replace(Some(root));
    }

    /// The folder could not be listed: the pane says why, in place of the
    /// tree.
    fn failed(&self, error: &glib::Error) {
        let imp = self.imp();
        imp.failure
            .set_description(Some(&glib::markup_escape_text(&atomos_error::said(error))));
        imp.stack.set_visible_child_name("failed");
    }

    /// The row at `position` was activated: a folder expands or
    /// collapses, a regular file is opened.
    fn activated(&self, list: &gtk::ListView, position: u32) -> Option<()> {
        let row: gtk::TreeListRow = list.model()?.item(position).and_downcast()?;
        let info = row.item().and_downcast::<gio::FileInfo>()?;
        match info.file_type() {
            gio::FileType::Directory => row.set_expanded(!row.is_expanded()),
            gio::FileType::Regular => {
                self.emit_by_name::<()>("file-activated", &[&entry_file(&info)?]);
            }
            _ => {}
        }
        Some(())
    }

    /// Opens the folder in Files, through the file manager's interface
    /// on the session bus (`org.freedesktop.FileManager1`'s `ShowFolders`,
    /// which GTK's launcher calls `ShowItems` of for a file); where it
    /// cannot, a toast says so and the journal why.
    fn open_in_files(&self) {
        // The action is enabled only while the pane shows a folder.
        self.folder().into_iter().for_each(|folder| {
            glib::spawn_future_local(glib::clone!(
                #[weak(rename_to = pane)]
                self,
                async move {
                    if let Err(error) = show_folder(&folder).await {
                        atomos_journal::say(
                            Priority::Warning,
                            &TEXT_EDITOR_FOLDER_NOT_SHOWN,
                            format_args!(
                                "the folder {} could not be opened in Files: {}",
                                folder.uri(),
                                atomos_error::said(&error)
                            ),
                        );
                        if let Some(window) = pane.root() {
                            toast::show(&window, &translated(messages::FOLDER_NOT_SHOWN));
                        }
                    }
                }
            ));
        });
    }
}

/// The file manager's bus name, path and interface (the freedesktop.org
/// file manager interface).
pub const FILE_MANAGER: &str = "org.freedesktop.FileManager1";

/// The file manager's object.
const FILE_MANAGER_PATH: &str = "/org/freedesktop/FileManager1";

/// Asks the file manager to show `folder` open.
async fn show_folder(folder: &gio::File) -> Result<(), glib::Error> {
    let bus = gio::bus_get_future(gio::BusType::Session).await?;
    let folders = vec![folder.uri().to_string()];
    bus.call_future(
        Some(FILE_MANAGER),
        FILE_MANAGER_PATH,
        FILE_MANAGER,
        "ShowFolders",
        Some(&(folders, String::new()).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        -1,
    )
    .await
    .map(|_| ())
}

/// The entries of the subdirectory `item` of the tree, which GTK asks for
/// as it is expanded; none for an entry that is no directory.
fn subdirectory(folder: &Rc<Folder>, item: &glib::Object) -> Option<gio::ListModel> {
    let info = item.downcast_ref::<gio::FileInfo>()?;
    if info.file_type() != gio::FileType::Directory {
        return None;
    }
    let file = entry_file(info)?;
    let parent = folder.directory_of(&file)?;
    let (_, entries) = parent.child(&file, info.name().as_os_str());
    Some(entries.upcast())
}

/// The file of an entry GTK listed.
fn entry_file(info: &gio::FileInfo) -> Option<gio::File> {
    info.attribute_object(listing::FILE_ATTRIBUTE)
        .and_downcast()
}

/// The name the pane gives `folder`: its last component as a person
/// reads it, or its address where it has no path.
fn shown_name(folder: &gio::File) -> String {
    folder.path().map_or_else(
        || folder.uri().to_string(),
        |path| glib::filename_display_basename(path).to_string(),
    )
}

/// A row of the tree: its expander, the entry's icon and its name.
fn row_widget() -> gtk::TreeExpander {
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    content.append(&gtk::Image::new());
    content.append(
        &gtk::Label::builder()
            .xalign(0.0)
            .ellipsize(gtk::pango::EllipsizeMode::Middle)
            .build(),
    );
    let expander = gtk::TreeExpander::new();
    expander.set_indent_for_icon(true);
    expander.set_child(Some(&content));
    expander
}

/// Shows `item`'s entry in its row.
fn bind(item: &gtk::ListItem) -> Option<()> {
    let row = item.item().and_downcast::<gtk::TreeListRow>()?;
    let expander = item.child().and_downcast::<gtk::TreeExpander>()?;
    expander.set_list_row(Some(&row));
    let info = row.item().and_downcast::<gio::FileInfo>()?;
    let content = expander.child()?;
    let name = content.last_child().and_downcast::<gtk::Label>()?;
    name.set_label(&info.display_name());
    // Asked as an attribute: GIO's resources give no symbolic icon, and
    // `symbolic_icon` would complain of the missing attribute.
    let icon = content.first_child().and_downcast::<gtk::Image>()?;
    icon.set_from_gicon(
        &info
            .attribute_object(gio::FILE_ATTRIBUTE_STANDARD_SYMBOLIC_ICON)
            .and_downcast::<gio::Icon>()?,
    );
    Some(())
}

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
//! A row has a context menu (the rulebook, R23.18), opened by a secondary
//! click or a long press on it, or by the Menu key or Shift+F10 where the
//! list has the focus, for the row selected: "Open" opens the entry as
//! activating its row does, and "Open in Files" shows it in Files -- a
//! folder opened there, a file in its folder. The menu is the kit's, held
//! by the host around the list.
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
use atomos_desktop_kit::{menu, toast};
use atomos_journal::Priority;
use atomos_journal::message::text_editor::TEXT_EDITOR_FOLDER_NOT_SHOWN;
use gtk::gdk::{Key, ModifierType};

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

    /// Builds the tree's rows and follows their activation and their
    /// context menu's keys.
    fn set_up(&self) {
        let imp = self.imp();
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            move |_, item| {
                item.downcast_ref::<gtk::ListItem>()
                    .into_iter()
                    .for_each(|item| item.set_child(Some(&pane.menu_row_widget())));
            }
        ));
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
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, modifiers| pane.list_key(key, modifiers)
        ));
        imp.list_view.add_controller(keys);
        self.show(None);
    }

    /// A row of the tree: its expander, the entry's icon and its name; a
    /// secondary click or a touch's long press on it opens its context
    /// menu where it was pressed.
    fn menu_row_widget(&self) -> gtk::TreeExpander {
        let expander = row_widget();
        let click = gtk::GestureClick::builder()
            .button(gtk::gdk::BUTTON_SECONDARY)
            .build();
        click.connect_pressed(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            #[weak(rename_to = widget)]
            expander,
            move |click, _, x, y| {
                click.set_state(gtk::EventSequenceState::Claimed);
                let _ = pane.open_row_menu(widget.list_row(), widget.upcast_ref(), Some((x, y)));
            }
        ));
        expander.add_controller(click);
        let press = gtk::GestureLongPress::builder().touch_only(true).build();
        press.connect_pressed(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            #[weak(rename_to = widget)]
            expander,
            move |press, x, y| {
                // Claimed, so that the press's release does not also
                // activate the row, as the list does on a single click's
                // release.
                press.set_state(gtk::EventSequenceState::Claimed);
                let _ = pane.open_row_menu(widget.list_row(), widget.upcast_ref(), Some((x, y)));
            }
        ));
        expander.add_controller(press);
        expander
    }

    /// What a key on the list does: the Menu key and Shift+F10 open the
    /// context menu of the row selected, pointing at the list; any other
    /// passes on.
    fn list_key(&self, key: Key, modifiers: ModifierType) -> glib::Propagation {
        // The modifiers a key binding weighs: Caps Lock and Num Lock not.
        let modifiers = modifiers & gtk::accelerator_get_default_mod_mask();
        let asked = key == Key::Menu || (key == Key::F10 && modifiers == ModifierType::SHIFT_MASK);
        if !asked {
            return glib::Propagation::Proceed;
        }
        let imp = self.imp();
        let selected = imp
            .list_view
            .model()
            .and_downcast::<gtk::SingleSelection>()
            .and_then(|selection| selection.selected_item())
            .and_downcast::<gtk::TreeListRow>();
        let _ = self.open_row_menu(selected, imp.list_view.upcast_ref(), None);
        glib::Propagation::Stop
    }

    /// Opens the context menu of `row`, where there is one, for `owner`,
    /// at its point `at` or pointing at the whole of it: the row selected,
    /// and kept for the menu's items to act on.
    fn open_row_menu(
        &self,
        row: Option<gtk::TreeListRow>,
        owner: &gtk::Widget,
        at: Option<(f64, f64)>,
    ) -> Option<()> {
        let imp = self.imp();
        let row = row?;
        imp.list_view
            .model()
            .and_downcast::<gtk::SingleSelection>()?
            .select_item(row.position(), true);
        imp.menu_row.replace(Some(row));
        menu::open(&menu::context(&*imp.menu_host, owner, &*imp.row_menu, at));
        Some(())
    }

    /// The menu's "Open": the row it was opened for opens -- a file in the
    /// window, a folder unfolded, never folded as activating an unfolded
    /// one does.
    fn open_entry(&self) -> Option<()> {
        let row = self.imp().menu_row.borrow().clone()?;
        if row.is_expandable() {
            row.set_expanded(true);
            Some(())
        } else {
            self.entered(&row)
        }
    }

    /// The menu's "Open in Files": the entry of the row it was opened for
    /// in Files -- a folder opened, a file's folder opened.
    fn open_entry_in_files(&self) -> Option<()> {
        let row = self.imp().menu_row.borrow().clone()?;
        let info = row.item().and_downcast::<gio::FileInfo>()?;
        let file = entry_file(&info)?;
        let folder = if info.file_type() == gio::FileType::Directory {
            file
        } else {
            file.parent()?
        };
        self.shown_in_files(folder);
        Some(())
    }

    /// Shows `folder`'s tree, or none.
    fn show(&self, folder: Option<&gio::File>) {
        let imp = self.imp();
        self.action_set_enabled("folder.open-in-files", folder.is_some());
        self.action_set_enabled("folder.close", folder.is_some());
        // The rows a menu was opened for go with the tree.
        menu::close(&*imp.menu_host);
        imp.menu_row.replace(None);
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

    /// The row at `position` was activated: it is opened
    /// ([`Self::entered`]).
    fn activated(&self, list: &gtk::ListView, position: u32) -> Option<()> {
        let row: gtk::TreeListRow = list.model()?.item(position).and_downcast()?;
        self.entered(&row)
    }

    /// Opens `row` as activating it does: a folder expands or collapses,
    /// a regular file is opened.
    fn entered(&self, row: &gtk::TreeListRow) -> Option<()> {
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

    /// Opens the folder in Files ([`Self::shown_in_files`]).
    fn open_in_files(&self) {
        // The action is enabled only while the pane shows a folder.
        self.folder()
            .into_iter()
            .for_each(|folder| self.shown_in_files(folder));
    }

    /// Opens `folder` in Files -- the app that opens folders -- through
    /// GTK's file launcher, as the Console's Show in Files does; where it
    /// cannot, a toast says so and the journal why. No atomos program
    /// serves `org.freedesktop.FileManager1`, which the pane asked before
    /// (2026-12-29), so a file's folder opens without the file marked:
    /// Files's own interface brings that (its port's row).
    fn shown_in_files(&self, folder: gio::File) {
        let window = self.root().and_downcast::<gtk::Window>();
        let launcher = gtk::FileLauncher::new(Some(&folder));
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = pane)]
            self,
            async move {
                if let Err(error) = launcher.launch_future(window.as_ref()).await
                    && !error.matches(gtk::DialogError::Dismissed)
                {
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
    }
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

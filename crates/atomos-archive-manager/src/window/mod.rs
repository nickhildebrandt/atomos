// SPDX-License-Identifier: GPL-3.0-or-later

//! The Archive Manager's window: the archive's folders in a sidebar, its
//! files in a list, the location bar, the search, the progress of the work
//! running, and the dialogs every operation asks through (File Roller
//! 44.8's `FrWindow`, `src/fr-window.c`).
//!
//! The window is the view of its [`Session`](crate::session::Session):
//! what the list shows, where it is, whether work runs, are the session's
//! properties, bound here. The operations -- extract, add, delete, rename, save as, test, open a member
//! -- are in [`operations`], each asking what it needs and running the
//! engine through the session.

mod actions;
mod imp;
pub mod operations;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_archive_manager_model::path::EntryPath;
use atomos_desktop_kit::window_state;
use gtk::gdk::{Key, ModifierType};

use crate::item::Item;
use crate::messages::{self, translated};
use crate::session::probe_io;
use crate::settings::{self, ListMode, SortMethod, SortType, keys};

glib::wrapper! {
    /// The Archive Manager's window.
    pub struct Window(ObjectSubclass<imp::Window>)
        @extends adw::ApplicationWindow, gtk::ApplicationWindow, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

/// Writes the column the list is sorted by, and which way.
fn saved_sort(settings: &gio::Settings, sorter: &gtk::ColumnViewSorter) {
    let method = sorter
        .primary_sort_column()
        .map_or(SortMethod::Name, |column| match column.id().as_deref() {
            Some("size") => SortMethod::Size,
            Some("type") => SortMethod::Type,
            Some("time") => SortMethod::Time,
            Some("path") => SortMethod::Path,
            _ => SortMethod::Name,
        });
    let order = match sorter.primary_sort_order() {
        gtk::SortType::Descending => SortType::Descending,
        _ => SortType::Ascending,
    };
    settings::set_enumerated(settings, keys::SORT_METHOD, method);
    settings::set_enumerated(settings, keys::SORT_TYPE, order);
}

/// The sections of the list: folders, then files.
fn folders_first() -> gtk::NumericSorter {
    gtk::NumericSorter::builder()
        .expression(gtk::PropertyExpression::new(
            Item::static_type(),
            gtk::Expression::NONE,
            "folder",
        ))
        .sort_order(gtk::SortType::Descending)
        .build()
}

impl Window {
    /// A window of the application, laid out as the settings say, with no
    /// archive.
    #[must_use]
    pub fn new(application: &adw::Application, settings: &gio::Settings) -> Self {
        let window: Self = glib::Object::builder()
            .property("application", application)
            .property("settings", settings)
            .build();
        window.made();
        window
    }

    /// Joins the template's parts to the session and the settings.
    fn made(&self) {
        let imp = self.imp();
        let session = self.session();
        let settings = self.settings();
        // Folders first whichever way a column sorts, as upstream: they are
        // the list's sections, which a column's order does not turn round.
        let sorted = gtk::SortListModel::new(Some(session.items()), imp.list.sorter());
        sorted.set_section_sorter(Some(&folders_first()));
        let selection = &imp.selection.0;
        selection.set_model(Some(&sorted));
        imp.list.set_model(Some(selection));
        selection.connect_selection_changed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, _, _| window.update_actions()
        ));
        self.sorters();
        self.sidebar();
        self.bound();
        self.keys();
        remembered(self, &settings);
        imp.split_view
            .set_show_sidebar(settings.boolean(keys::VIEW_SIDEBAR));
        // The sidebar as wide as the settings say, as upstream's pane.
        let sidebar = f64::from(settings.int(keys::SIDEBAR_WIDTH).max(150));
        imp.split_view.set_sidebar_width_fraction(0.0);
        imp.split_view.set_min_sidebar_width(sidebar);
        imp.split_view.set_max_sidebar_width(sidebar);
        imp.name_column
            .set_fixed_width(settings.int(keys::NAME_COLUMN_WIDTH));
        session.set_all_files(
            settings::enumerated::<ListMode>(&settings, keys::LIST_MODE) == ListMode::AllFiles,
        );
        for (column, key) in [
            (&imp.size_column, keys::SHOW_SIZE),
            (&imp.type_column, keys::SHOW_TYPE),
            (&imp.time_column, keys::SHOW_TIME),
        ] {
            settings.bind(key, &**column, "visible").get_only().build();
        }
        settings.connect_changed(
            Some(keys::SHOW_PATH),
            glib::clone!(
                #[weak(rename_to = window)]
                self,
                move |_, _| window.arranged()
            ),
        );
        for property in ["loaded", "all-files"] {
            session.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_, _| window.arranged()
                ),
            );
        }
        self.arranged();
        self.sorted_as_saved();
        actions::stateful(self);
        session
            .bind_property("modifiable", &*imp.add_button, "sensitive")
            .sync_create()
            .build();
        // A menu button names itself, not the toggle inside it that takes
        // the focus and that a screen reader reads: the toggle is labelled
        // by its menu button.
        for button in [&*imp.add_button, &*imp.menu_button] {
            let mut child = button.first_child();
            while let Some(part) = child {
                if part.is::<gtk::ToggleButton>() {
                    part.update_relation(&[gtk::accessible::Relation::LabelledBy(&[
                        button.upcast_ref()
                    ])]);
                }
                child = part.next_sibling();
            }
        }
        self.update_actions();
    }

    /// Shows the parts that depend on what is listed: the location bar for
    /// a folder of an archive, the location column for every file, as
    /// upstream.
    fn arranged(&self) {
        let imp = self.imp();
        let session = self.session();
        imp.location_bar
            .set_visible(session.loaded() && !session.all_files());
        imp.path_column
            .set_visible(session.all_files() && self.settings().boolean(keys::SHOW_PATH));
    }

    /// Each column's order, by the property it shows; names and locations
    /// as a person counts (`a2` before `a10`), as GLib collates file names.
    fn sorters(&self) {
        let imp = self.imp();
        let property = |name: &str| {
            gtk::PropertyExpression::new(Item::static_type(), gtk::Expression::NONE, name)
        };
        let text = |name: &str| {
            gtk::StringSorter::builder()
                .expression(property(name))
                .collation(gtk::Collation::Filename)
                .build()
        };
        let number = |name: &str| gtk::NumericSorter::new(Some(property(name)));
        // Rows a column holds alike are in the order of their names.
        let then_name = |sorter: &gtk::Sorter| {
            let both = gtk::MultiSorter::new();
            both.append(sorter.clone());
            both.append(text("name"));
            both
        };
        imp.name_column.set_sorter(Some(&text("name")));
        imp.size_column
            .set_sorter(Some(&then_name(number("size").upcast_ref())));
        imp.type_column
            .set_sorter(Some(&then_name(text("kind").upcast_ref())));
        imp.time_column
            .set_sorter(Some(&then_name(number("time").upcast_ref())));
        imp.path_column
            .set_sorter(Some(&then_name(text("location").upcast_ref())));
    }

    /// Sorts the list as the settings say.
    fn sorted_as_saved(&self) {
        let imp = self.imp();
        let settings = self.settings();
        let column = match settings::enumerated::<SortMethod>(&settings, keys::SORT_METHOD) {
            SortMethod::Name => &imp.name_column,
            SortMethod::Size => &imp.size_column,
            SortMethod::Type => &imp.type_column,
            SortMethod::Time => &imp.time_column,
            SortMethod::Path => &imp.path_column,
        };
        let order = match settings::enumerated::<SortType>(&settings, keys::SORT_TYPE) {
            SortType::Ascending => gtk::SortType::Ascending,
            SortType::Descending => gtk::SortType::Descending,
        };
        imp.list.sort_by_column(Some(&**column), order);
    }

    /// The sidebar: the archive's folders as a tree, its top the archive;
    /// a folder chosen there is shown.
    fn sidebar(&self) {
        let imp = self.imp();
        let session = self.session();
        let tree = gtk::TreeListModel::new(
            session.roots(),
            false,
            false,
            glib::clone!(
                #[weak]
                session,
                #[upgrade_or]
                None,
                move |item| {
                    let folder = item.downcast_ref::<Item>()?.path();
                    let rows = session.subfolders(&folder);
                    (!rows.is_empty()).then(|| {
                        let store = gio::ListStore::new::<Item>();
                        store.extend_from_slice(&rows);
                        store.upcast()
                    })
                }
            ),
        );
        let selection = gtk::SingleSelection::builder()
            .model(&tree)
            .autoselect(false)
            .can_unselect(true)
            .build();
        imp.sidebar_view.set_model(Some(&selection));
        imp.sidebar_view.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |view, position| {
                let folder = view
                    .model()
                    .and_then(|model| model.item(position))
                    .and_downcast::<gtk::TreeListRow>()
                    .and_then(|row| row.item())
                    .and_downcast::<Item>()
                    .map(|item| item.path());
                if let Some(folder) = folder {
                    window.session().set_all_files(false);
                    window.session().go_to(&folder);
                }
            }
        ));
    }

    /// Binds the window's parts to the session's properties.
    fn bound(&self) {
        let imp = self.imp();
        let session = self.session();
        session
            .bind_property("title", self, "title")
            .transform_to(|_, title: String| {
                Some(if title.is_empty() {
                    translated(messages::ARCHIVE_MANAGER)
                } else {
                    title
                })
            })
            .sync_create()
            .build();
        session
            .bind_property("loaded", &*imp.pages, "visible-child-name")
            .transform_to(|_, loaded: bool| Some(if loaded { "archive" } else { "empty" }))
            .sync_create()
            .build();
        session
            .bind_property("busy", &*imp.progress_bar, "revealed")
            .sync_create()
            .build();
        session
            .bind_property("fraction", &*imp.progress, "fraction")
            .sync_create()
            .build();
        session
            .bind_property("message", &*imp.progress_message, "label")
            .sync_create()
            .build();
        session
            .bind_property("location", &*imp.location_entry, "text")
            .sync_create()
            .build();
        session
            .bind_property("refused", &*imp.refused_banner, "revealed")
            .transform_to(|_, refused: u32| Some(refused > 0))
            .sync_create()
            .build();
        session
            .bind_property("refused", &*imp.refused_banner, "title")
            .transform_to(|_, refused: u32| {
                Some(messages::counted(messages::REFUSED, u64::from(refused)))
            })
            .sync_create()
            .build();
        imp.search_entry.connect_search_changed(glib::clone!(
            #[weak]
            session,
            move |entry| session.set_query(entry.text().to_string())
        ));
        imp.search_bar
            .connect_search_mode_enabled_notify(glib::clone!(
                #[weak]
                session,
                move |bar| {
                    if !bar.is_search_mode() {
                        session.set_query(String::new());
                    }
                }
            ));
        imp.location_entry.connect_activate(glib::clone!(
            #[weak]
            session,
            move |entry| {
                if !session.go_to_location(&entry.text()) {
                    entry.add_css_class("error");
                }
            }
        ));
        imp.location_entry
            .connect_changed(|entry| entry.remove_css_class("error"));
        for property in [
            "busy",
            "loaded",
            "modifiable",
            "all-files",
            "can-go-back",
            "can-go-forward",
            "can-go-up",
        ] {
            session.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = window)]
                    self,
                    move |_, _| window.update_actions()
                ),
            );
        }
        imp.list.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, position| window.activated(position)
        ));
    }

    /// The list's own keys and its context menu: Delete deletes, the menu
    /// key and Shift+F10 open the menu, a secondary click opens it where it
    /// was clicked; and Escape stops the work running.
    fn keys(&self) {
        let imp = self.imp();
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, modifiers| window.list_key(key, modifiers)
        ));
        imp.list.add_controller(keys);
        let click = gtk::GestureClick::builder()
            .button(gtk::gdk::BUTTON_SECONDARY)
            .build();
        click.connect_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, _, x, y| window.show_menu(Some((x, y)))
        ));
        imp.list.add_controller(click);
        let stop = gtk::EventControllerKey::new();
        stop.set_propagation_phase(gtk::PropagationPhase::Capture);
        stop.connect_key_pressed(glib::clone!(
            #[weak(rename_to = window)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| {
                if key == Key::Escape && window.session().busy() {
                    window.session().stop();
                    return glib::Propagation::Stop;
                }
                glib::Propagation::Proceed
            }
        ));
        self.add_controller(stop);
    }

    /// What a key on the list does.
    fn list_key(&self, key: Key, modifiers: ModifierType) -> glib::Propagation {
        let menu = key == Key::Menu || (key == Key::F10 && modifiers == ModifierType::SHIFT_MASK);
        if key == Key::Delete && modifiers.is_empty() {
            let _ = WidgetExt::activate_action(self, "win.delete", None);
        } else if menu {
            self.show_menu(None);
        } else {
            return glib::Propagation::Proceed;
        }
        glib::Propagation::Stop
    }

    /// Opens the context menu of the selection: a folder's or a file's, at
    /// `point` or at the list's top.
    fn show_menu(&self, point: Option<(f64, f64)>) {
        let imp = self.imp();
        let selected = self.selected();
        let Some(first) = selected.first() else {
            return;
        };
        let model = if first.folder() {
            &imp.folder_menu
        } else {
            &imp.file_menu
        };
        let popover = gtk::PopoverMenu::from_model(Some(&**model));
        popover.set_parent(&*imp.list);
        popover.set_has_arrow(false);
        popover.set_halign(gtk::Align::Start);
        if let Some((x, y)) = point {
            // Truncated to the pixel the pointer is on.
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a pointer's place on the screen"
            )]
            popover.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));
        }
        popover.connect_closed(|popover| {
            let popover = popover.clone();
            glib::idle_add_local_once(move || popover.unparent());
        });
        popover.popup();
    }

    /// The rows selected, in the list's order.
    #[must_use]
    pub fn selected(&self) -> Vec<Item> {
        let selection = &self.imp().selection.0;
        let chosen = selection.selection();
        (0..chosen.size())
            .filter_map(|index| u32::try_from(index).ok())
            .filter_map(|index| selection.item(chosen.nth(index)))
            .filter_map(|item| item.downcast::<Item>().ok())
            .collect()
    }

    /// The row the list shows at `position`.
    #[must_use]
    pub fn row(&self, position: u32) -> Option<Item> {
        self.imp().selection.0.item(position).and_downcast::<Item>()
    }

    /// A row activated: a folder is entered, a file opened.
    fn activated(&self, position: u32) {
        let Some(item) = self.row(position) else {
            return;
        };
        if item.folder() {
            self.session().set_all_files(false);
            self.session().go_to(&item.path());
        } else {
            operations::open_member(self, &item, false);
        }
    }

    /// Turns each action on where it can act now.
    pub(crate) fn update_actions(&self) {
        actions::update(self);
    }

    /// Writes whether the sidebar shows, the name column's width and the
    /// sort, as upstream did as the window closed; the kit writes its size
    /// ([`remembered`]).
    pub(crate) fn save(&self) {
        let imp = self.imp();
        let settings = self.settings();
        let _ = settings.set_boolean(keys::VIEW_SIDEBAR, imp.split_view.shows_sidebar());
        let _ = settings.set_int(keys::NAME_COLUMN_WIDTH, imp.name_column.fixed_width());
        imp.list
            .sorter()
            .and_downcast::<gtk::ColumnViewSorter>()
            .iter()
            .for_each(|sorter| saved_sort(&settings, sorter));
    }

    /// The window's own folder, which members are opened from: made under
    /// the user's cache folder, off the main thread, when first needed,
    /// and removed with the window. Its name holds the process's ID, so
    /// that one a process left behind is swept by the next
    /// ([`crate::application::swept`]).
    pub async fn opened_folder(&self) -> Option<std::path::PathBuf> {
        let imp = self.imp();
        if imp.opened.borrow().is_none() {
            let cache = glib::user_cache_dir().join(crate::messages::DOMAIN);
            let made = probe_io(move || {
                std::fs::create_dir_all(&cache).and_then(|()| {
                    tempfile::Builder::new()
                        .prefix(&crate::application::opened_prefix())
                        .tempdir_in(&cache)
                })
            })
            .await;
            match made {
                Ok(folder) => {
                    // Two members opened at once make two, and the window
                    // may close while one is made: the first is kept while
                    // the window is open, any other removed.
                    let mut opened = imp.opened.borrow_mut();
                    if opened.is_some() || self.session().is_closed() {
                        removed(self.application(), folder);
                    } else {
                        *opened = Some(folder);
                    }
                }
                Err(error) => {
                    atomos_desktop_kit::journal::failed(
                        atomos_journal::Priority::Warning,
                        "the folder members are opened from could not be made",
                        &error,
                    );
                    self.toast(&translated(messages::UNLAUNCHED));
                    return None;
                }
            }
        }
        imp.opened
            .borrow()
            .as_ref()
            .map(|folder| folder.path().to_path_buf())
    }

    /// A folder of its own for one member opened: made fresh beneath the
    /// window's folder, off the main thread, and never written again, so
    /// that a file handed to an application is never replaced under it --
    /// by a link of another archive opened in the window, say -- and
    /// nothing an earlier opening left is found in its place.
    pub async fn member_folder(&self) -> Option<std::path::PathBuf> {
        let window_folder = self.opened_folder().await?;
        let made = probe_io(move || {
            tempfile::Builder::new()
                .prefix("member-")
                .tempdir_in(&window_folder)
                .map(tempfile::TempDir::keep)
        })
        .await;
        made.inspect_err(|error| {
            atomos_desktop_kit::journal::failed(
                atomos_journal::Priority::Warning,
                "the folder a member is opened from could not be made",
                error,
            );
            self.toast(&translated(messages::UNLAUNCHED));
        })
        .ok()
    }

    /// Says `text` in a toast, as plain text: a name an archive holds
    /// (`Tom & Jerry.pdf`) is never read as markup.
    pub fn toast(&self, text: &str) {
        let toast = adw::Toast::builder().title(text).use_markup(false).build();
        self.imp().toasts.add_toast(toast);
    }

    /// Opens the archive at `path` in this window.
    pub fn open(&self, path: &std::path::Path) {
        operations::open(self, path);
    }

    /// Shows the folder of the archive at `path`.
    pub fn show_folder(&self, path: &EntryPath) {
        self.session().set_all_files(false);
        self.session().go_to(path);
    }
}

/// Gives `window` the size and maximised state it had when it last closed,
/// and has them written when it closes (the kit's `window_state`, the
/// rulebook's R23.13). A schema without their keys is said in the journal,
/// and the window keeps its template's size.
pub fn remembered(window: &impl IsA<gtk::Window>, settings: &gio::Settings) {
    if let Err(error) = window_state::remember(window, settings) {
        atomos_desktop_kit::journal::failed(
            atomos_journal::Priority::Error,
            "the window's size cannot be remembered",
            &error,
        );
    }
}

/// Removes `folder` -- a window's own, with the members opened into it --
/// off the main thread, the application held until it is gone.
fn removed(application: Option<gtk::Application>, folder: tempfile::TempDir) {
    let held = application.map(|application| application.hold());
    glib::spawn_future_local(async move {
        let _ = gio::spawn_blocking(move || drop(folder)).await;
        drop(held);
    });
}
